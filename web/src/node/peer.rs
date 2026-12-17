use super::*;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use spareroom_storage::{
    Kind, ObjectId, Store, admission::Admission, receiver::Receiver, volume::Volume,
};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Serialize, Deserialize)]
pub(super) enum Request {
    Status,
    Update,
    RosterSince(u64),
    Page(u64),
    Publish,
    Raft,
    RaftEpoch(usize),
    Attest,
    Expiration,
    Credential(u64),
    Cached(u64),
    Cache,
    Sync,
    Copy(u64, String),
    Release(u64, String),
    Put(u8),
    Resume(String, u64),
    Check(u64, String),
    Get(u64, String),
}
#[derive(Serialize, Deserialize)]
pub(super) struct Status {
    pub count: usize,
    pub tip: String,
    pub repaired: u64,
    pub occupied: u64,
    pub temporary: u64,
    #[serde(default)]
    pub reserved: Option<u64>,
    #[serde(default)]
    pub headroom: Option<u64>,
    pub free: u64,
    pub quota: u64,
}

// Reserve one small slice at a time across all connections. No sleeping
// under a lock and no credit for idle time.
use std::time::Instant;
struct Pacer(Mutex<Option<Instant>>);
static UP: Pacer = Pacer::new();
static DOWN: Pacer = Pacer::new();
impl Pacer {
    const fn new() -> Self {
        Self(Mutex::new(None))
    }
    fn reserve(&self, t: Instant, bytes: usize, kib: u64) -> Duration {
        let mut next = self.0.lock().unwrap();
        if kib == 0 {
            *next = None;
            return Duration::ZERO;
        }
        let end = next.unwrap_or(t).max(t)
            + Duration::from_secs_f64(bytes as f64 / (1024.0 * kib as f64));
        *next = Some(end);
        end.duration_since(t)
    }
    fn pace(&self, bytes: usize, upload: bool) {
        let delay = self.reserve(Instant::now(), bytes, admin::bandwidth(upload));
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
    }
}
impl Request {
    fn upload(&self) -> bool {
        matches!(self, Self::Put(_) | Self::Publish)
    }
    fn download(&self) -> bool {
        matches!(self, Self::Get(..) | Self::Page(_))
    }
}
fn send(stream: impl Write, data: &[u8]) -> io::Result<()> {
    write_frame(stream, data, false)
}
fn write_frame(mut stream: impl Write, data: &[u8], bulk: bool) -> io::Result<()> {
    if data.len() > MAX_INDEX {
        return Err(invalid());
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    if bulk && admin::bandwidth(true) != 0 {
        for part in data.chunks(8192) {
            UP.pace(part.len(), true);
            stream.write_all(part)?;
            stream.flush()?;
        }
    } else {
        stream.write_all(data)?;
    }
    stream.flush()
}
fn receive(stream: impl Read, bound: usize) -> io::Result<Vec<u8>> {
    read_frame(stream, bound, false)
}
fn read_frame(mut stream: impl Read, bound: usize, bulk: bool) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let size = u32::from_be_bytes(len) as usize;
    if size > bound {
        return Err(invalid());
    }
    let mut data = vec![0; size];
    if bulk && admin::bandwidth(false) != 0 {
        for part in data.chunks_mut(8192) {
            DOWN.pace(part.len(), false);
            stream.read_exact(part)?;
        }
    } else {
        stream.read_exact(&mut data)?;
    }
    Ok(data)
}
fn deadlines(socket: &TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(20)))?;
    socket.set_write_timeout(Some(Duration::from_secs(20)))?;
    socket.set_nodelay(true)
}

impl Node {
    pub(super) fn rpc(&self, slot: usize, request: Request, body: &[u8]) -> io::Result<Vec<u8>> {
        self.net.rpc(self.namespace, slot, request, body)
    }
}
impl Network {
    pub(super) fn rpc(
        &self,
        namespace: usize,
        slot: usize,
        request: Request,
        body: &[u8],
    ) -> io::Result<Vec<u8>> {
        if self.retired.contains(&slot) {
            return Err(invalid());
        }
        let worker = self.members.get(slot).ok_or_else(invalid)?;
        let cooldown = &self.retry_after[slot];
        if cooldown.load(Ordering::Relaxed) > now()? {
            return Err(io::Error::other("worker offline"));
        }
        let target = if Some(slot) == self.local {
            "127.0.0.1:8443"
        } else {
            &worker.address
        };
        let socket = target
            .to_socket_addrs()
            .and_then(|addresses| {
                addresses
                    .take(4)
                    .find_map(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok())
                    .ok_or_else(|| io::Error::other("peer unreachable"))
            })
            .inspect_err(|_| {
                cooldown.store(now().unwrap_or_default() + 3, Ordering::Relaxed);
            })?;
        // An unreachable peer behind a relay can accept TCP but never
        // finish TLS. Keep the handshake shorter than object transfer.
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
        socket.set_nodelay(true)?;
        let conn = ClientConnection::new(
            self.client.clone(),
            worker.name.clone().try_into().map_err(|_| invalid())?,
        )
        .map_err(io::Error::other)?;
        let mut stream = StreamOwned::new(conn, socket);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).inspect_err(|_| {
                cooldown.store(now().unwrap_or_default() + 5, Ordering::Relaxed);
            })?;
        }
        deadlines(&stream.sock)?;
        peer_tls::peer_leaf(&stream.conn, &decode(&worker.cert)?)?;
        let bound = match request {
            Request::Page(_) => MAX_INDEX,
            Request::RosterSince(_) => enroll::MAX,
            Request::Expiration | Request::Credential(_) | Request::Cached(_) => 65536,
            Request::Get(..) => spareroom_protocol::envelope::MAX_ENVELOPE,
            _ => 1024,
        };
        if self.local.is_some() {
            if let Some(pin) = self.recovery {
                stream.write_all(b"SRP3")?;
                stream.write_all(&pin)?;
            } else {
                stream.write_all(b"SRP2")?;
            }
            stream.write_all(&self.cluster)?;
            stream.write_all(&[namespace as u8])?;
        } else {
            stream.write_all(b"SRP1")?;
        }
        send(&mut stream, &serde_json::to_vec(&request)?)?;
        let remote = Some(slot) != self.local;
        write_frame(&mut stream, body, remote && request.upload())?;
        // A receiver may still be draining a buffered upload at its own
        // configured rate. A copy or sync can include nested peer transfers.
        if request.upload() || matches!(request, Request::Copy(..) | Request::Sync) {
            stream
                .sock
                .set_read_timeout(Some(Duration::from_secs(300)))?;
        }
        read_frame(stream, bound, remote && request.download())
    }
}
impl Node {
    pub(super) fn status(&self, worker: usize) -> io::Result<Status> {
        Ok(serde_json::from_slice(&self.rpc(
            worker,
            Request::Status,
            &[],
        )?)?)
    }
    pub(super) fn fetch(
        &self,
        seq: u64,
        object: &history::Object,
        attempt: usize,
    ) -> io::Result<Vec<u8>> {
        let mut replicas = object.receipts.keys().copied().collect::<Vec<_>>();
        // Other workers may have gained a copy through additive repair.
        for i in self.workers() {
            if self.eligible(i) && !replicas.contains(&i) {
                replicas.push(i)
            }
        }
        let worker = *replicas.get(attempt).ok_or_else(invalid)?;
        let data = self.rpc(worker, Request::Get(seq, object.id.clone()), &[])?;
        if data.len() as u64 != object.bytes || hex(&Sha256::digest(&data)) != object.id {
            return Err(invalid());
        }
        Ok(data)
    }
}
// Bound history-driven scrub work between ticks. Pages are immutable and
// numbered from one; finish the current sweep before adopting a newer tip.
const REPAIR_OBJECTS_PER_TICK: usize = 64;
const REPAIR_PAGES_PER_TICK: usize = 8;
const REPAIR_SYNC_PAGES_PER_TICK: usize = 8;

#[derive(Default)]
struct RepairCursor {
    sequence: u64,
    offset: usize,
}
impl RepairCursor {
    fn begin(&mut self, tip: u64) {
        if self.sequence == 0 {
            self.sequence = tip;
        }
    }

    fn take(&mut self, len: usize, remaining: &mut usize) -> std::ops::Range<usize> {
        let start = self.offset;
        let count = (len - start).min(*remaining);
        let end = start + count;
        *remaining -= count;
        if end == len {
            self.sequence -= 1;
            self.offset = 0;
        } else {
            self.offset = end;
        }
        start..end
    }
}

// Quota migration is a background scan, not the explicit operator drain.
const BALANCE_REFS_PER_TICK: usize = 64;
const BALANCE_PAGES_PER_TICK: usize = 8;

#[derive(Default)]
struct BalanceCursor {
    source: usize,
    position: Option<(u64, usize)>,
    saw_verified: bool,
}
impl BalanceCursor {
    fn position(&mut self, tip: u64, expired: u64) -> Option<(u64, usize)> {
        let (seq, offset) = *self.position.get_or_insert((tip, 0));
        (seq > expired).then_some((seq, offset))
    }

    // Record only completed checks. A selected allocation advances the
    // cursor before protection so a blocked move cannot starve later ones.
    fn examined(&mut self, page_len: usize) {
        let (seq, offset) = self.position.unwrap();
        self.position = Some(if offset + 1 >= page_len {
            (seq - 1, 0)
        } else {
            (seq, offset + 1)
        });
    }

    // Return whether a completed sweep encountered a verified allocation.
    fn advance_source(&mut self, sources: usize) -> Option<bool> {
        self.position = None;
        self.source += 1;
        if self.source == sources {
            self.source = 0;
            return Some(std::mem::take(&mut self.saw_verified));
        }
        None
    }
}

fn pressure(enabled: bool, occupied: u64, quota: u64) -> bool {
    enabled && occupied > quota
}
static BALANCE: Mutex<(u64, String)> = Mutex::new((0, String::new()));
pub fn balance_status() -> io::Result<serde_json::Value> {
    let state = BALANCE.lock().map_err(|_| invalid())?;
    Ok(serde_json::json!({"moved":state.0,"message":state.1}))
}
#[derive(Clone, Copy, Serialize)]
pub(super) struct StorageObservation {
    at: u64,
    scope: &'static str,
    orphan: u64,
    missing: u64,
    corrupt: u64,
    unexpected: u64,
}
#[derive(Default)]
struct HealthySweep {
    source: usize,
    page: RepairCursor,
    stable: drain::Stability,
}

struct Worker {
    nodes: Nodes,
    slot: usize,
    repaired: AtomicU64,
    receiver: Mutex<Receiver>,
    storage_observation: Mutex<Option<StorageObservation>>,
    volume: Volume,
    quota: AtomicU64,
    gate: Admission,
}
impl Worker {
    fn resume(&self, node: &Node, dep: Dependency) -> io::Result<Vec<u8>> {
        let claim = history::claim(node, self.slot, dep)?;
        let mut receiver = self.receiver.lock().map_err(|_| invalid())?;
        if let Ok(receipt) = receiver.resume(claim) {
            return Ok(receipt.to_vec());
        }
        if node.eligible(self.slot) {
            for epoch in node.net.zones.previous_epochs(self.slot) {
                let old = history::claim_at(node, self.slot, dep, epoch)?;
                if receiver.resume(old).is_ok() {
                    let _permit = self
                        .gate
                        .reserve(claim.transfer, 32768, || self.volume.sample())
                        .map_err(|_| invalid())?;
                    if let Ok(receipt) = receiver.relocate(old, claim) {
                        return Ok(receipt.to_vec());
                    }
                }
            }
        }
        Ok(vec![])
    }

    // Move at most one published allocation per pass. Exclude staging
    // bytes from the trigger so temporary writes don't force evacuation.
    fn balance(&self, cursor: &mut BalanceCursor, healthy: &mut HealthySweep) -> io::Result<()> {
        let net = &self.nodes[0].net;
        let quota = self.quota.load(Ordering::Acquire);
        let used = self.volume.sample()?.occupied;
        if !pressure(admin::balancing(false), used, quota) {
            *cursor = BalanceCursor::default();
            BALANCE.lock().unwrap().1.clear();
            if used > 0
                && used <= quota
                && !net.voters.contains(&self.slot)
                && admin::balancing(true)
            {
                self.smooth(healthy, used, quota)?;
            } else {
                *healthy = HealthySweep::default();
            }
            return Ok(());
        }
        *healthy = HealthySweep::default();
        if net.voters.contains(&self.slot) {
            BALANCE.lock().unwrap().1 =
                "A voter cannot release protected copies. Increase capacity or replace this voter."
                    .into();
            return Ok(());
        }

        let mut pages = BALANCE_PAGES_PER_TICK;
        let mut refs = BALANCE_REFS_PER_TICK;
        while pages > 0 && refs > 0 {
            let node = &self.nodes[cursor.source];
            let position = if node.eligible(self.slot) {
                cursor.position(node.count() as u64, retention::expired(node))
            } else {
                None
            };
            let Some((seq, start)) = position else {
                if let Some(saw_verified) = cursor.advance_source(self.nodes.len()) {
                    if !saw_verified {
                        BALANCE.lock().unwrap().1 =
                            "No more verified allocations to move. Staging and unverified files are retained."
                                .into();
                    }
                    return Ok(());
                }
                continue;
            };
            pages -= 1;
            let page = node.page(seq)?;
            let dependencies = &page.index.dependencies;
            if dependencies.is_empty() {
                cursor.examined(0);
                continue;
            }
            let pending = dependencies.get(start..).ok_or_else(invalid)?;
            for object in pending.iter().take(refs) {
                refs -= 1;
                let receipt = self.resume(node, object.dep()?)?;
                cursor.examined(dependencies.len());
                if !receipt.is_empty() {
                    cursor.saw_verified = true;
                    return self.move_for_quota(node, seq, object);
                }
            }
        }

        let mut state = BALANCE.lock().unwrap();
        if state.1.is_empty() || state.1.starts_with("No more verified allocations") {
            state.1 = "Checking retained allocations for quota migration.".into();
        }
        Ok(())
    }

    fn move_for_quota(&self, node: &Node, seq: u64, object: &history::Object) -> io::Result<()> {
        let claim = history::claim(node, self.slot, object.dep()?)?;
        let _guard = admin::exclusive()?;
        if seq <= retention::expired(node)
            || !pressure(
                admin::balancing(false),
                self.volume.sample()?.occupied,
                self.quota.load(Ordering::Acquire),
            )
        {
            return Ok(());
        }
        drain::protect(&self.nodes, node, seq, object, self.slot)?;
        self.receiver
            .lock()
            .map_err(|_| invalid())?
            .release(claim)
            .map_err(io::Error::other)?;
        let mut state = BALANCE.lock().unwrap();
        state.0 += 1;
        state.1 = "Rebalancing toward the local quota.".into();
        Ok(())
    }
    // Visit one history page per tick. Only probe voters for one local
    // allocation, even if many dependencies were duplicated across pages.
    fn smooth(&self, sweep: &mut HealthySweep, used: u64, quota: u64) -> io::Result<()> {
        let node = &self.nodes[sweep.source];
        sweep.page.begin(node.count() as u64);
        let seq = sweep.page.sequence;
        if !node.eligible(self.slot) || seq <= retention::expired(node) {
            sweep.source = (sweep.source + 1) % self.nodes.len();
            sweep.page = RepairCursor::default();
            return Ok(());
        }
        let page = node.page(seq)?;
        let deps = &page.index.dependencies;
        let mut budget = REPAIR_OBJECTS_PER_TICK;
        while budget > 0 {
            let range = sweep.page.take(deps.len(), &mut 1);
            if sweep.page.sequence == 0 {
                sweep.source = (sweep.source + 1) % self.nodes.len();
            }
            let Some(object) = deps[range].first() else {
                break;
            };
            let dep = object.dep()?;
            let claim = history::claim(node, self.slot, dep)?;
            if self.resume(node, dep)?.is_empty() {
                sweep.stable.ready(claim.transfer, None, Instant::now());
                if sweep.page.sequence != seq {
                    break;
                }
                budget -= 1;
                continue;
            }
            let proposal = drain::plan(node, seq, object, used, quota);
            let ready = sweep.stable.ready(
                claim.transfer,
                proposal.as_ref().ok().copied().flatten(),
                Instant::now(),
            );
            proposal?;
            let Some(plan) = ready else { break };
            let _guard = admin::exclusive()?;
            if !admin::balancing(true)
                || quota != self.quota.load(Ordering::Acquire)
                || drain::plan(node, seq, object, self.volume.sample()?.occupied, quota)?
                    != Some(plan)
            {
                break;
            }
            drain::protect_with(&self.nodes, node, seq, object, self.slot, &plan.keepers)?;
            self.receiver
                .lock()
                .map_err(|_| invalid())?
                .release(claim)
                .map_err(io::Error::other)?;
            let mut state = BALANCE.lock().unwrap();
            state.0 += 1;
            state.1 = if plan.excess {
                "Removed a verified excess copy."
            } else {
                "Moved a copy to a less full voter."
            }
            .into();
            break;
        }
        Ok(())
    }
    fn reclaim(&self, node: &Node) -> io::Result<()> {
        if node.home() || !node.eligible(self.slot) {
            return Ok(());
        }
        let Some(through) = retention::refresh(node)? else {
            return Ok(());
        };
        // Only a verified expiration can justify a full sync before delete.
        node.sync()?;
        for (_, dep) in retention::unused(node, through)?.values() {
            let claim = history::claim(node, self.slot, *dep)?;
            let receiver = self.receiver.lock().map_err(|_| invalid())?;
            if receiver.resume(claim).is_ok() {
                receiver.release(claim).map_err(io::Error::other)?;
            }
        }
        Ok(())
    }
    fn repair(&self, node: &Node, cursor: &mut RepairCursor) -> io::Result<()> {
        if node.home() {
            return Ok(());
        }
        node.sync_with_budget(REPAIR_SYNC_PAGES_PER_TICK)?;
        if !node.eligible(self.slot) {
            return Ok(());
        }
        cursor.begin(node.count() as u64);
        let mut remaining = REPAIR_OBJECTS_PER_TICK;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..REPAIR_PAGES_PER_TICK {
            let seq = cursor.sequence;
            if seq <= retention::expired(node) {
                *cursor = RepairCursor::default();
                break;
            }
            if remaining == 0 {
                break;
            }
            let page = node.page(seq)?;
            let deps = &page.index.dependencies;
            for object in &deps[cursor.take(deps.len(), &mut remaining)] {
                let dep = object.dep()?;
                if seen.insert(dep.id)
                    && let Err(error) = self.repair_object(node, seq, object, dep)
                {
                    eprintln!("Repair object check failed: {error}");
                }
            }
        }
        Ok(())
    }

    fn repair_object(
        &self,
        node: &Node,
        seq: u64,
        object: &history::Object,
        dep: Dependency,
    ) -> io::Result<()> {
        if !self.resume(node, dep)?.is_empty() {
            return Ok(());
        }
        // Missing locally. Count only fresh verified copies elsewhere.
        let mut good = std::collections::BTreeMap::new();
        for slot in node.workers() {
            if slot == self.slot || !node.eligible(slot) {
                continue;
            }
            if let Ok(receipt) = node.rpc(slot, Request::Check(seq, object.id.clone()), &[])
                && history::verify_receipt(node, slot, dep, &receipt).is_ok()
            {
                good.insert(node.zone(slot), slot);
            }
        }
        if good.len() != 1 || good.contains_key(&node.zone(self.slot)) {
            return Ok(());
        }
        let donor = *good.values().next().ok_or_else(invalid)?;
        let Ok(bytes) = node.rpc(donor, Request::Get(seq, object.id.clone()), &[]) else {
            return Ok(());
        };
        if bytes.len() as u64 != dep.bytes || hex(&Sha256::digest(&bytes)) != object.id {
            return Ok(());
        }
        let claim = history::claim(node, self.slot, dep)?;
        match self
            .receiver
            .lock()
            .map_err(|_| invalid())?
            .repair_admitted(claim, &bytes[..], &self.gate, 32768, || {
                self.volume.sample()
            }) {
            Ok(_) => {
                self.repaired.fetch_add(1, Ordering::Relaxed);
                eprintln!("Verified additive repair of {} bytes", dep.bytes);
            }
            Err(error) => eprintln!("Repair blocked: {error}"),
        }
        Ok(())
    }

    fn copy_for_drain(
        &self,
        node: &Node,
        seq: u64,
        id: String,
        donor: usize,
    ) -> io::Result<Vec<u8>> {
        if !node.net.voters.contains(&self.slot)
            || node.net.voters.contains(&donor)
            || !node.eligible(self.slot)
            || !node.eligible(donor)
        {
            return Err(invalid());
        }
        // A returning voter can be behind the donor. Verify the complete
        // committed prefix before accepting a replacement for a newer page.
        if seq > node.count() as u64 {
            let count = node.status(donor)?.count as u64;
            if seq > count {
                return Err(invalid());
            }
            for n in (node.count() as u64 + 1)..=seq {
                node.append(&node.rpc(donor, Request::Page(n), &[])?)?;
            }
        }
        let dep = node.page(seq)?.object(&id)?.dep()?;
        let existing = self.resume(node, dep)?;
        if !existing.is_empty() {
            return Ok(existing);
        }
        let receipt = node.rpc(donor, Request::Check(seq, id.clone()), &[])?;
        history::verify_receipt(node, donor, dep, &receipt)?;
        let bytes = node.rpc(donor, Request::Get(seq, id), &[])?;
        let claim = history::claim(node, self.slot, dep)?;
        Ok(self
            .receiver
            .lock()
            .map_err(|_| invalid())?
            .receive_admitted(claim, &bytes[..], &self.gate, 32768, || {
                self.volume.sample()
            })
            .map_err(io::Error::other)?
            .to_vec())
    }

    fn release(&self, node: &Node, seq: u64, id: String, body: &[u8]) -> io::Result<Vec<u8>> {
        if self.quota.load(Ordering::Acquire) != 0 || !body.is_empty() {
            return Err(invalid());
        }
        let page = node.page(seq)?;
        let obj = page.object(&id)?;
        let claim = history::claim(node, self.slot, obj.dep()?)?;
        drain::protect(&self.nodes, node, seq, obj, self.slot)?;
        self.receiver
            .lock()
            .map_err(|_| invalid())?
            .release(claim)
            .map_err(io::Error::other)?;
        Ok(b"ok".to_vec())
    }
    fn handle(&self, socket: TcpStream) -> io::Result<()> {
        deadlines(&socket)?;
        let net = &self.nodes[0].net;
        let conn = ServerConnection::new(net.server.clone()).map_err(io::Error::other)?;
        let mut stream = StreamOwned::new(conn, socket);
        let mut magic = [0; 4];
        stream.read_exact(&mut magic)?;
        let namespace = if net.local.is_some() {
            if let Some(pin) = net.recovery {
                if &magic != b"SRP3" {
                    return Err(invalid());
                }
                let mut actual = [0; 32];
                stream.read_exact(&mut actual)?;
                if actual != pin {
                    return Err(invalid());
                }
            } else if &magic != b"SRP2" {
                return Err(invalid());
            }
            let mut cluster = [0; 16];
            stream.read_exact(&mut cluster)?;
            if cluster != net.cluster {
                return Err(invalid());
            }
            let mut slot = [0];
            stream.read_exact(&mut slot)?;
            slot[0] as usize
        } else {
            if &magic != b"SRP1" {
                return Err(invalid());
            }
            0
        };
        let node = self.nodes.get(namespace).ok_or_else(invalid)?;
        let sender = net
            .members
            .iter()
            .chain(&net.extra)
            .position(|member| {
                decode(&member.cert)
                    .is_ok_and(|cert| peer_tls::peer_leaf(&stream.conn, &cert).is_ok())
            })
            .ok_or_else(invalid)?;
        if net.retired.contains(&sender) {
            return Err(invalid());
        }
        let source = if net.local.is_some() {
            sender == namespace
        } else {
            sender == net.members.len()
        };
        let request: Request = serde_json::from_slice(&receive(&mut stream, 256)?)?;
        let request = match request {
            Request::Raft if !net.prior.is_empty() => return Err(invalid()),
            Request::RaftEpoch(epoch) if epoch == net.prior.len() && epoch > 0 => Request::Raft,
            other => other,
        };
        let bound = match request {
            Request::Update if source && net.local.is_some() => 1024 * 1024,
            Request::Raft if net.voters.contains(&sender) && net.local.is_some() => 2 * 1024 * 1024,
            Request::Attest | Request::Cache if source && net.local.is_some() => 65536,
            Request::Release(..) if sender == self.slot && net.local.is_some() => 65536,
            Request::Publish if source => MAX_INDEX,
            Request::Put(_) if source => spareroom_protocol::envelope::MAX_ENVELOPE,
            _ => 0,
        };
        let body = read_frame(&mut stream, bound, sender != self.slot && request.upload())?;
        let bulk = sender != self.slot && request.download();
        let result = match request {
            Request::Raft if net.local.is_some() && net.voters.contains(&sender) => {
                net.consensus
                    .get()
                    .ok_or_else(invalid)?
                    .receive(sender, &body, net)?;
                vec![]
            }
            Request::Attest if source && net.local.is_some() => net
                .consensus
                .get()
                .ok_or_else(invalid)?
                .attest(&self.nodes, node, &body)?,
            Request::Expiration if net.local.is_some() => {
                net.consensus.get().ok_or_else(invalid)?.expiration(node)?
            }
            Request::Credential(seq) if net.local.is_some() => net
                .consensus
                .get()
                .ok_or_else(invalid)?
                .credential(node, seq)?,
            Request::Cached(seq) if net.local.is_some() => rotation::cached(node, seq)?,
            Request::Cache if source && net.local.is_some() => rotation::cache(node, &body)?,
            Request::Copy(seq, id) if net.local.is_some() => {
                self.copy_for_drain(node, seq, id, sender)?
            }
            Request::Release(seq, id) if sender == self.slot && net.local.is_some() => {
                self.release(node, seq, id, &body)?
            }
            Request::Sync if sender == self.slot && net.local.is_some() => {
                node.sync()?;
                b"ok".to_vec()
            }
            Request::Update if source && net.local.is_some() => {
                admin::receive_roster(&body, net.revision)?;
                b"ok".to_vec()
            }
            Request::RosterSince(revision) if source && net.local.is_some() => {
                if revision < net.revision {
                    enroll::dashboard::export()?
                } else {
                    vec![]
                }
            }
            Request::Status => {
                let usage = self.volume.sample()?;
                let (reserved, headroom) = self.gate.capacity(&usage).map_err(|_| invalid())?;
                let history = node.history.lock().unwrap();
                serde_json::to_vec(&Status {
                    count: history.len(),
                    tip: history
                        .last()
                        .map(|page| page.signature.clone())
                        .unwrap_or_default(),
                    repaired: self.repaired.load(Ordering::Relaxed),
                    occupied: usage.occupied,
                    temporary: usage.temporary,
                    reserved: Some(reserved),
                    headroom: Some(headroom),
                    free: usage.free,
                    quota: self.quota.load(Ordering::Acquire),
                })?
            }
            Request::Page(seq) => node.page(seq)?.encode()?,
            Request::Publish if source => {
                node.append(&body)?;
                b"ok".to_vec()
            }
            Request::Put(kind) if source && node.eligible(self.slot) => {
                let dep = Dependency {
                    kind: history::kind(kind)?,
                    bytes: body.len() as u64,
                    id: Sha256::digest(&body).into(),
                };
                let claim = history::claim(node, self.slot, dep)?;
                let existing = self.resume(node, dep)?;
                if existing.is_empty() {
                    self.receiver
                        .lock()
                        .map_err(|_| invalid())?
                        .receive_admitted(claim, &body[..], &self.gate, 32768, || {
                            self.volume.sample()
                        })
                        .map_err(io::Error::other)?
                        .to_vec()
                } else {
                    existing
                }
            }
            Request::Resume(digest, bytes) if source => self.resume(
                node,
                Dependency {
                    id: fixed(&digest)?,
                    kind: ObjectKind::Chunk,
                    bytes,
                },
            )?,
            Request::Check(seq, digest) => {
                self.resume(node, node.page(seq)?.object(&digest)?.dep()?)?
            }
            Request::Get(seq, digest) => {
                let page = node.page(seq)?;
                let dep = page.object(&digest)?.dep()?;
                let kind = match dep.kind {
                    ObjectKind::Chunk => Kind::Chunk,
                    ObjectKind::Metadata => Kind::Metadata,
                };
                Store::open("/storage")?.read_verified(
                    kind,
                    ObjectId::from_digest(dep.id),
                    dep.bytes,
                )?
            }
            _ => return Err(invalid()),
        };
        write_frame(stream, &result, bulk)
    }
}

static ACTIVE_WORKER: OnceLock<Arc<Worker>> = OnceLock::new();
pub(super) fn reserved_storage() -> Option<u64> {
    ACTIVE_WORKER.get()?.gate.reserved_bytes()
}
pub(super) fn storage_observation() -> Option<StorageObservation> {
    *ACTIVE_WORKER.get()?.storage_observation.lock().ok()?
}

pub fn set_quota(value: u64) -> io::Result<()> {
    let worker = ACTIVE_WORKER.get().ok_or_else(invalid)?;
    worker.gate.set_quota(value).map_err(|_| invalid())?;
    worker.quota.store(value, Ordering::Release);
    Ok(())
}
pub(super) fn serve(nodes: Nodes) -> io::Result<()> {
    let net = &nodes[0].net;
    let slot = net.slot().ok_or_else(invalid)?;
    let quota = admin::quota()?;
    let receiver = Receiver::open(
        Store::open("/storage")?,
        "/state",
        net.cluster,
        net.me.device,
        net.signing.clone(),
    )
    .map_err(io::Error::other)?;
    let audit = receiver.inventory().map_err(io::Error::other)?;
    let counts = audit.counts();
    eprintln!(
        concat!(
            "{} inventory: {} entries, {} occupied bytes ({} quarantined), {} staging bytes; ",
            "{} receipted, {} pending, {} orphan, {} missing, {} corrupt, {} staged, {} evidence, {} unexpected"
        ),
        net.me.name,
        audit.files.len(),
        audit.occupied,
        audit.quarantined,
        audit.temporary,
        counts.receipted,
        counts.pending,
        counts.orphan,
        counts.missing,
        counts.corrupt,
        counts.staging,
        counts.quarantined,
        counts.unexpected
    );
    let worker = Arc::new(Worker {
        nodes,
        slot,
        repaired: AtomicU64::new(0),
        receiver: Mutex::new(receiver),
        storage_observation: Mutex::new(now().ok().map(|at| StorageObservation {
            at,
            scope: "startup",
            orphan: counts.orphan as u64,
            missing: counts.missing as u64,
            corrupt: counts.corrupt as u64,
            unexpected: counts.unexpected as u64,
        })),
        volume: Volume::open("/storage")?,
        quota: AtomicU64::new(quota),
        gate: Admission::new(quota),
    });
    ACTIVE_WORKER.set(worker.clone()).map_err(|_| invalid())?;
    let listener = TcpListener::bind("0.0.0.0:8443")?;
    // Bound concurrent frames and filesystem work, including unauthenticated handshakes.
    std::thread::spawn(move || {
        std::thread::scope(|scope| {
            if worker.nodes[0].net.local.is_some() {
                scope.spawn(|| {
                    let mut cursor=BalanceCursor::default();
                    let mut healthy=HealthySweep::default();
                    loop {
                        std::thread::sleep(Duration::from_secs(10));
                        retention::process(&worker.nodes[worker.slot]);
                        if !admin::balancing(false) && !admin::balancing(true) {
                            healthy=HealthySweep::default();
                            cursor=BalanceCursor::default();
                        } else if worker.balance(&mut cursor,&mut healthy).is_err() {
                            let message="Waiting for two eligible voter copies, quota and agreement. Retrying automatically.";
                            BALANCE.lock().unwrap().1=message.into();
                        }
                    }
                });
                scope.spawn(|| {
                    loop {
                        std::thread::sleep(Duration::from_secs(20));
                        for n in worker.nodes.iter() {
                            if let Err(e) = worker.reclaim(n) {
                                eprintln!("Expiration pending: {e}");
                            }
                        }
                    }
                });
            }
            scope.spawn(|| {
                use spareroom_storage::reconcile::{Sweep, Totals};
                loop {
                    let mut sweep = Sweep::default();
                    let mut totals = Totals::default();
                    loop {
                        let result = worker
                            .receiver
                            .lock()
                            .expect("worker receiver")
                            .reconcile_step(&worker.volume, &mut sweep, &mut totals, 16);
                        match result {
                            Ok(true) => {
                                eprintln!("Storage reconciliation complete: {totals:?}");
                                if let Ok(at) = now()
                                    && let Ok(mut last) = worker.storage_observation.lock()
                                {
                                    *last = Some(StorageObservation {
                                        at,
                                        scope: "sweep",
                                        orphan: totals.orphans,
                                        missing: totals.missing,
                                        corrupt: totals.corrupt,
                                        unexpected: totals.unexpected,
                                    });
                                }
                                break;
                            }
                            Ok(false) => std::thread::sleep(Duration::from_secs(2)),
                            Err(e) => {
                                eprintln!("Storage reconciliation interrupted: {e}");
                                break;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_secs(60));
                }
            });
            scope.spawn(|| {
                let mut cursors: Vec<_> = worker
                    .nodes
                    .iter()
                    .map(|_| RepairCursor::default())
                    .collect();
                loop {
                    std::thread::sleep(Duration::from_secs(45));
                    for (node, cursor) in worker.nodes.iter().zip(&mut cursors) {
                        if let Err(e) = worker.repair(node, cursor) {
                            eprintln!("Repair scan failed: {e}");
                        }
                    }
                }
            });
            for _ in 0..6 {
                scope.spawn(|| {
                    for socket in listener.incoming().flatten() {
                        if let Err(error) = worker.handle(socket) {
                            eprintln!("Peer operation failed: {error}");
                        }
                    }
                });
            }
        })
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn balancing_needs_opt_in_and_real_pressure() {
        assert!(!super::pressure(false, 100, 0));
        assert!(!super::pressure(true, 100, 100));
        assert!(super::pressure(true, 100, 99));
        assert!(super::pressure(true, 1, 0));
    }
    use super::*;
    #[test]
    fn repair_cursor_finishes_old_history_even_if_new_pages_arrive() {
        let mut cursor = RepairCursor::default();
        cursor.begin(0);
        assert_eq!(cursor.sequence, 0);
        cursor.begin(3);
        let mut budget = 64;
        assert_eq!(cursor.take(67, &mut budget), 0..64);
        assert_eq!((cursor.sequence, cursor.offset, budget), (3, 64, 0));

        cursor.begin(5);
        let mut budget = 64;
        assert_eq!(cursor.take(67, &mut budget), 64..67);
        assert_eq!(cursor.sequence, 2);
        assert_eq!(cursor.take(0, &mut budget), 0..0);
        assert_eq!(cursor.sequence, 1);
        assert_eq!(cursor.take(9, &mut budget), 0..9);
        assert_eq!((cursor.sequence, cursor.offset, budget), (0, 0, 52));

        cursor.begin(5);
        assert_eq!(cursor.sequence, 5);
    }

    #[test]
    fn balance_cursor_resumes_after_a_candidate_and_rotates_sources() {
        let mut cursor = BalanceCursor::default();
        assert_eq!(cursor.position(3, 0), Some((3, 0)));
        for _ in 0..BALANCE_REFS_PER_TICK {
            cursor.examined(67);
        }
        assert_eq!(cursor.position(8, 0), Some((3, 64)));
        cursor.examined(67); // A candidate was selected for a move.
        cursor.saw_verified = true;
        assert_eq!(cursor.position(8, 0), Some((3, 65)));
        cursor.examined(67);
        cursor.examined(67);
        assert_eq!(cursor.position(8, 1), Some((2, 0)));
        cursor.examined(0); // Empty page.
        assert_eq!(cursor.position(8, 1), None); // Now expired.
        assert_eq!(cursor.advance_source(2), None);
        assert_eq!(cursor.source, 1);
        assert_eq!(cursor.position(1, 0), Some((1, 0)));
        cursor.examined(1);
        assert_eq!(cursor.position(1, 0), None);
        assert_eq!(cursor.advance_source(2), Some(true));
        assert_eq!(cursor.source, 0);
        assert_eq!(cursor.position(8, 0), Some((8, 0)));
    }

    #[test]
    fn frames_reject_overflow_and_short_payloads_before_dispatch() {
        assert!(receive(&[255; 4][..], MAX_INDEX).is_err());
        assert!(receive(&[0, 0, 0, 2, 1][..], 2).is_err());
        let mut frame = vec![];
        send(&mut frame, b"ok").unwrap();
        assert_eq!(frame, [0, 0, 0, 2, b'o', b'k']);
        assert_eq!(receive(frame.as_slice(), 2).unwrap(), b"ok");
        assert!(receive(frame.as_slice(), 0).is_err());
    }
}

#[test]
fn shared_pacing_and_unlimited_default() {
    let clock = Pacer::new();
    let t = std::time::Instant::now();
    assert_eq!(clock.reserve(t, 8192, 128), Duration::from_micros(62500));
    assert_eq!(clock.reserve(t, 8192, 128), Duration::from_millis(125));
    assert_eq!(clock.reserve(t, 8192, 0), Duration::ZERO);
}
