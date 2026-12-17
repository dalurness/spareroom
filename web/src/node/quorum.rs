//! Three zone-separated voters. SQLite stores Raft hard state and log before
//! replies leave the machine. The applied projection can be replayed in full.
//! A gateway validates a majority certificate offline, even without a leader.
mod blocks;
use super::*;
use prost::Message as Prost;
use raft::{
    Config, RawNode, StateRole,
    eraftpb::{Entry, EntryType, HardState, Message, MessageType},
};
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use spareroom_protocol::receipt::{Signature, Signer};
use std::{
    collections::BTreeMap,
    sync::mpsc::{self, SyncSender},
    time::Instant,
};
const DB: &str = "/state/consensus.sqlite";
type Log = BTreeMap<(usize, u64), Decision>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Decision {
    cluster: [u8; 16],
    source: usize,
    sequence: u64,
    previous: [u8; 32],
    head: [u8; 32],
    page: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    placement: Option<u64>,
}
#[derive(Serialize, Deserialize)]
struct Proposal {
    value: Decision,
    signature: String,
}
impl Decision {
    pub fn new(node: &Node, page: &history::Page, head: VerifiedHead) -> io::Result<Self> {
        Ok(Self {
            cluster: node.scope.cluster,
            source: node.namespace,
            sequence: head.head().sequence,
            previous: head.head().previous,
            head: head.id(),
            data: None,
            member: None,
            placement: page.index.placement,
            page: Sha256::digest(page.message()?).into(),
        })
    }
    // 0..32 remain the original snapshot streams. Roster edits, login
    // changes and generation fences cannot consume snapshot sequence numbers.
    pub fn administrative(
        cluster: [u8; 16],
        source: usize,
        sequence: u64,
        previous: [u8; 32],
        data: &impl Serialize,
    ) -> io::Result<Self> {
        let encoded = serde_json::to_string(data)?;
        let head = Sha256::digest(encoded.as_bytes()).into();
        let placement = (source == 32 && zone_edit(&encoded)).then_some(sequence);
        Ok(Self {
            cluster,
            source,
            sequence,
            previous,
            head,
            page: head,
            data: Some(encoded),
            member: None,
            placement,
        })
    }
    pub(super) fn by_member(mut self, slot: usize) -> io::Result<Self> {
        self.member = (slot != 0).then_some(slot);
        self.issuer()?;
        Ok(self)
    }
    pub(super) fn member(&self) -> Option<usize> {
        self.member
    }
    fn issuer(&self) -> io::Result<usize> {
        if self.source >= 32
            && self.placement
                != (self.source == 32 && self.data.as_deref().is_some_and(zone_edit))
                    .then_some(self.sequence)
        {
            return Err(invalid());
        }
        if let Some(slot) = self.member
            && (!(1..32).contains(&slot) || !matches!(self.source, 32 | 97 | 98))
        {
            return Err(invalid());
        }
        match (self.source, &self.data) {
            (0..=31, None) => Ok(self.source),
            (32..=130, Some(s))
                if <[u8; 32]>::from(Sha256::digest(s.as_bytes())) == self.head
                    && self.head == self.page =>
            {
                Ok(match self.source {
                    32 | 97 | 98 => self.member.unwrap_or(0),
                    33..=64 => serde_json::from_str::<serde_json::Value>(s)?
                        .get("writer")
                        .and_then(|w| w.as_u64())
                        .map_or(self.source - 33, |i| i as usize),
                    99..=130 => self.source - 99,
                    _ => self.source - 65,
                })
            }
            _ => Err(invalid()),
        }
    }
    pub fn hash(&self) -> [u8; 32] {
        self.head
    }
    fn message(&self, witness: bool) -> io::Result<Vec<u8>> {
        let mut data = b"SpareRoomPublication\x01".to_vec();
        data.push(u8::from(witness));
        serde_json::to_writer(&mut data, self)?;
        Ok(data)
    }
    pub fn verify_vote(&self, net: &Network, slot: usize, sig: &str) -> io::Result<()> {
        self.witness(net, slot, &fixed(sig)?)
    }
    fn witness(&self, net: &Network, slot: usize, sig: &[u8; 64]) -> io::Result<()> {
        if !net.voters.contains(&slot) {
            return Err(invalid());
        }
        net.members[slot]
            .key()?
            .verify_strict(&self.message(true)?, &Signature::from_bytes(sig))
            .map_err(|_| invalid())
    }
    pub fn verify_certificate(
        &self,
        net: &Network,
        cert: &BTreeMap<usize, String>,
    ) -> io::Result<()> {
        // A certificate must belong to one complete generation. Never mix
        // individual votes from separate configurations.
        std::iter::once(&net.voters)
            .chain(&net.prior)
            .find_map(|v| self.verify_members(&net.members, v, cert).ok())
            .ok_or_else(invalid)
    }
    pub fn verify_members(
        &self,
        members: &[Member],
        voters: &[usize],
        cert: &BTreeMap<usize, String>,
    ) -> io::Result<()> {
        if cert.len() < 2 {
            return Err(invalid());
        }
        for (&slot, sig) in cert {
            if !voters.contains(&slot) {
                return Err(invalid());
            }
            members
                .get(slot)
                .ok_or_else(invalid)?
                .key()?
                .verify_strict(&self.message(true)?, &Signature::from_bytes(&fixed(sig)?))
                .map_err(|_| invalid())?;
        }
        Ok(())
    }
    pub fn signed(&self, net: &Network) -> io::Result<String> {
        if Some(self.issuer()?) != net.local {
            return Err(invalid());
        }
        let signature = hex(&net.signing.sign(&self.message(false)?).to_bytes());
        Ok(serde_json::to_string(&Proposal {
            value: self.clone(),
            signature,
        })?)
    }
    pub fn obsolete(&self, node: &Node) -> io::Result<bool> {
        let bytes = self.signed(&node.net)?.into_bytes();
        Ok(node
            .net
            .voters
            .iter()
            .filter(|&&slot| {
                node.rpc(slot, peer::Request::Attest, &bytes)
                    .is_ok_and(|reply| reply == b"obsolete-placement")
            })
            .take(2)
            .count()
            == 2)
    }
    pub fn certify(&self, node: &Node) -> io::Result<BTreeMap<usize, String>> {
        self.certify_with(node, None)
    }
    pub fn certify_with(
        &self,
        node: &Node,
        required: Option<[usize; 2]>,
    ) -> io::Result<BTreeMap<usize, String>> {
        let net = &node.net;
        if self.issuer()? != node.namespace || !node.home() {
            return Err(invalid());
        }
        let bytes = self.signed(net)?.into_bytes();
        let mut votes = BTreeMap::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            for &slot in &net.voters {
                if !votes.contains_key(&slot)
                    && let Ok(answer) = node.rpc(slot, peer::Request::Attest, &bytes)
                    && let Ok(sig) = <&[u8; 64]>::try_from(answer.as_slice())
                    && required.is_none_or(|pair| pair.contains(&slot))
                    && self.witness(net, slot, sig).is_ok()
                {
                    votes.insert(slot, hex(sig));
                    if votes.len() >= 2 {
                        return Ok(votes);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        Err(io::Error::other("snapshot pending a voting majority"))
    }
}
pub(super) fn proposal(net: &Network, bytes: &[u8]) -> io::Result<Decision> {
    let p: Proposal = serde_json::from_slice(bytes)?;
    if p.value.cluster != net.cluster || p.value.sequence == 0 {
        return Err(invalid());
    }
    let source = net.members.get(p.value.issuer()?).ok_or_else(invalid)?;
    source
        .key()?
        .verify_strict(
            &p.value.message(false)?,
            &Signature::from_bytes(&fixed(&p.signature)?),
        )
        .map_err(|_| invalid())?;
    Ok(p.value)
}
fn zone_edit(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data)
        .ok()
        .is_some_and(|value| {
            value[1]["data"]["Zone"].is_string() || value[1]["data"]["Pair"].is_object()
        })
}
fn placement_epoch(log: &Log) -> Option<u64> {
    log.range((32, 1)..=(32, u64::MAX))
        .rev()
        .find_map(|(_, edit)| edit.placement)
}
fn apply(log: &mut Log, value: Decision) {
    // Order a pairing against concurrent credential changes and the first
    // publication on the proposed device. A losing proposal can be retried.
    if value.source == 32
        && let Some(link) = value.data.as_deref().and_then(enroll::pair_edit)
        && (log.contains_key(&(33 + link.owner, link.revision))
            || log.contains_key(&(value.member.unwrap_or(0), 1)))
    {
        return;
    }
    if value.source < 32 && value.placement != placement_epoch(log) {
        return;
    }
    let prev = if value.sequence == 1 || value.source >= 65 {
        Some([0; 32])
    } else {
        log.get(&(value.source, value.sequence - 1)).map(|d| d.head)
    };
    if prev == Some(value.previous) {
        log.entry((value.source, value.sequence)).or_insert(value);
    }
}

enum Event {
    Wire(Box<Message>),
    Propose(Vec<u8>),
}
pub(super) struct Control {
    tx: SyncSender<Event>,
    applied: Arc<Mutex<Log>>,
}
fn decode_raft_message(wire: &[u8], sender: usize, receiver: usize) -> io::Result<Message> {
    use MessageType::*;
    let msg = Message::decode(wire).map_err(io::Error::other)?;
    // Reject unknown raw values before calling raft-proto's typed accessors,
    // which assume the enum discriminant is valid.
    let kind = MessageType::from_i32(msg.msg_type).ok_or_else(invalid)?;
    if msg.from != sender as u64 + 1
        || msg.to != receiver as u64 + 1
        || !matches!(
            kind,
            MsgAppend
                | MsgAppendResponse
                | MsgRequestVote
                | MsgRequestVoteResponse
                | MsgRequestPreVote
                | MsgRequestPreVoteResponse
                | MsgHeartbeat
                | MsgHeartbeatResponse
        )
        || msg.entries.iter().any(|entry| {
            entry.entry_type != EntryType::EntryNormal as i32 || entry.data.len() > 65536
        })
    {
        return Err(invalid());
    }
    Ok(msg)
}
impl Control {
    pub fn receive(&self, sender: usize, wire: &[u8], net: &Network) -> io::Result<()> {
        let msg = decode_raft_message(wire, sender, net.local.ok_or_else(invalid)?)?;
        self.tx
            .try_send(Event::Wire(Box::new(msg)))
            .map_err(|_| invalid())
    }
    fn current_key(
        log: &Log,
        owner: &Node,
    ) -> io::Result<spareroom_web::recovery_login::AccountKey> {
        let first = owner.page(1)?;
        let committed = log.get(&(owner.namespace, 1)).ok_or_else(invalid)?;
        if committed.page != <[u8; 32]>::from(Sha256::digest(first.message()?)) {
            return Err(invalid());
        }
        let account = first.index.account.signed()?.record;
        let mut key = spareroom_web::recovery_login::AccountKey {
            cluster: account.cluster,
            account: account.account,
            revision: account.revision,
            active: true,
            public: account.credential.ok_or_else(invalid)?.public,
        };
        while let Some(decision) = log.get(&(33 + owner.namespace, key.revision)) {
            let data = decision.data.as_deref().ok_or_else(invalid)?;
            key = rotation::verify(&serde_json::from_str(data)?, key)?.0;
        }
        Ok(key)
    }
    fn validate_expiration(log: &Log, node: &Node, value: &Decision) -> io::Result<()> {
        let fence: retention::Fence =
            serde_json::from_str(value.data.as_deref().ok_or_else(invalid)?)?;
        let plan = &fence.plan;
        let account = node.page(1)?.index.account.signed()?.record;
        let mut key = spareroom_web::recovery_login::AccountKey {
            cluster: account.cluster,
            account: account.account,
            revision: account.revision,
            active: true,
            public: account.credential.ok_or_else(invalid)?.public,
        };
        while key.revision < plan.revision {
            let data = log
                .get(&(33 + node.owner_slot(), key.revision))
                .and_then(|d| d.data.as_deref())
                .ok_or_else(invalid)?;
            key = rotation::verify(&serde_json::from_str(data)?, key)?.0;
        }
        plan.verify(node, key.public)?;
        if plan.through == 0
            || plan.through >= plan.preview_tip
            || key.revision != plan.revision
            || !plan.ready()?
            || plan.through != value.sequence
            || plan.preview_tip > fence.tip
            || value.previous != [0; 32]
            || log
                .get(&(node.namespace, fence.tip))
                .is_none_or(|v| hex(&v.head) != fence.head)
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn expiration(&self, node: &Node) -> io::Result<Vec<u8>> {
        let log = self.applied.lock().map_err(|_| invalid())?;
        if log.contains_key(&(32, node.net.revision + 1)) {
            return Err(invalid());
        }
        let source = 99 + node.namespace;
        let Some((_, value)) = log.range((source, 1)..=(source, u64::MAX)).next_back() else {
            return Ok(vec![]);
        };
        Self::validate_expiration(&log, node, value)?;
        let sig = hex(&node.net.signing.sign(&value.message(true)?).to_bytes());
        Ok(serde_json::to_vec(&(value, sig))?)
    }
    pub fn credential(&self, node: &Node, seq: u64) -> io::Result<Vec<u8>> {
        let log = self.applied.lock().map_err(|_| invalid())?;
        if log.contains_key(&(32, node.net.revision + 1)) {
            return Err(invalid());
        }
        let Some(value) = log.get(&(33 + node.owner_slot(), seq)) else {
            return Ok(vec![]);
        };
        let sig = hex(&node.net.signing.sign(&value.message(true)?).to_bytes());
        Ok(serde_json::to_vec(&(value, sig))?)
    }
    pub fn attest(&self, nodes: &Nodes, node: &Node, body: &[u8]) -> io::Result<Vec<u8>> {
        let value = proposal(&node.net, body)?;
        if value.issuer()? != node.namespace || node.net.retired.contains(&node.namespace) {
            return Err(invalid());
        }
        let pairing = if value.source == 32 {
            enroll::validate_proposal(
                node.net.revision,
                node.namespace,
                value.previous,
                value.data.as_deref().ok_or_else(invalid)?,
            )?
        } else {
            None
        };
        if (65..97).contains(&value.source) {
            drain::validate(
                nodes,
                node.namespace,
                value.sequence,
                value.data.as_deref().ok_or_else(invalid)?,
            )?;
        }
        let log = self.applied.lock().map_err(|_| invalid())?;
        if let Some(link) = pairing {
            let owner = nodes.get(link.owner).ok_or_else(invalid)?;
            let current = Self::current_key(&log, owner)?;
            if current.public.to_bytes() != link.public
                || current.revision != link.revision
                || log.contains_key(&(node.namespace, 1))
            {
                return Err(invalid());
            }
        }
        if (33..=64).contains(&value.source) {
            if value.source != 33 + node.owner_slot() {
                return Err(invalid());
            }
            if !log.contains_key(&(value.source, value.sequence)) {
                let key = Self::current_key(&log, &nodes[node.owner_slot()])?;
                if key.revision != value.sequence {
                    return Err(invalid());
                }
                rotation::verify(
                    &serde_json::from_str(value.data.as_deref().ok_or_else(invalid)?)?,
                    key,
                )?;
            }
        }
        if (65..97).contains(&value.source)
            && (node.net.voters.contains(&node.namespace) || value.previous != [0; 32])
        {
            return Err(invalid());
        }
        if value.source >= 99 {
            Self::validate_expiration(&log, node, &value)?;
            let f: retention::Fence =
                serde_json::from_str(value.data.as_deref().ok_or_else(invalid)?)?;
            if !log.contains_key(&(value.source, value.sequence))
                && (log.contains_key(&(33 + node.owner_slot(), f.plan.revision))
                    || log.contains_key(&(node.namespace, f.tip.saturating_add(1))))
            {
                return Err(invalid());
            }
        }
        if value.source < 32
            && value.placement != node.net.zones.latest()
            && log.get(&(value.source, value.sequence)) != Some(&value)
        {
            // A caught-up voter has applied the certified zone barrier. No
            // later log entry can authorize this old-epoch candidate.
            if value.placement < node.net.zones.latest()
                && placement_epoch(&log) == node.net.zones.latest()
            {
                return Ok(b"obsolete-placement".to_vec());
            }
            return Err(invalid());
        }
        if value.source == 32 && value.sequence != node.net.revision + 1 {
            return Err(invalid());
        }
        if value.source != 32 && log.contains_key(&(32, node.net.revision + 1)) {
            return Err(invalid());
        }
        match log.get(&(value.source, value.sequence)) {
            Some(known) if *known == value => Ok(node
                .net
                .signing
                .sign(&value.message(true)?)
                .to_bytes()
                .to_vec()),
            Some(_) => Err(invalid()),
            None => {
                self.tx
                    .try_send(Event::Propose(body.to_vec()))
                    .map_err(|_| invalid())?;
                Ok(vec![])
            }
        }
    }
}

fn database(pin: Option<[u8; 32]>) -> String {
    pin.map(|id| format!("/state/consensus-{}.sqlite", hex(&id)))
        .unwrap_or_else(|| DB.into())
}
pub fn initialize(cluster: [u8; 16], pin: Option<[u8; 32]>) -> io::Result<()> {
    let db = Connection::open(database(pin)).map_err(io::Error::other)?;
    db.execute_batch("PRAGMA synchronous=EXTRA;
        CREATE TABLE IF NOT EXISTS raft_state (id INTEGER PRIMARY KEY CHECK(id=1),cluster BLOB NOT NULL, hard BLOB NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS raft_log (idx INTEGER PRIMARY KEY, entry BLOB NOT NULL) STRICT;
        PRAGMA user_version=1;").map_err(io::Error::other)?;
    db.execute(
        "INSERT OR IGNORE INTO raft_state VALUES(1,?1,x'')",
        [cluster],
    )
    .map_err(io::Error::other)?;
    Ok(())
}
// Even an old majority may exchange Raft traffic until the last restart.
// No decision beyond the handoff can get both signatures. Start the new
// transport epoch from exactly the certified prefix, once per database.
fn activate_epoch(
    db: &mut Connection,
    epoch: usize,
    hs: &mut HardState,
    last: u64,
    barrier: Option<u64>,
) -> io::Result<()> {
    let tx = db.transaction().map_err(io::Error::other)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS raft_epoch_v1 (id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL) STRICT; INSERT OR IGNORE INTO raft_epoch_v1 VALUES(1,0);").map_err(io::Error::other)?;
    let epoch = epoch as i64;
    let old: i64 = tx
        .query_row("SELECT generation FROM raft_epoch_v1 WHERE id=1", [], |r| {
            r.get(0)
        })
        .map_err(io::Error::other)?;
    if old > epoch {
        return Err(invalid());
    }
    if old < epoch {
        match barrier {
            Some(idx) if idx > 0 && idx <= hs.commit && idx <= last => {
                hs.commit = idx;
                hs.term = blocks::read(&tx, idx, idx + 1, 0)?[0]
                    .term
                    .checked_add(1)
                    .ok_or_else(invalid)?;
                hs.vote = 0;
                blocks::truncate(&tx, idx)?;
                tx.execute(
                    "UPDATE raft_state SET hard=?1 WHERE id=1",
                    [hs.encode_to_vec()],
                )
                .map_err(io::Error::other)?;
            }
            None if old == 0 && last == 0 && hs.term == 0 && hs.commit == 0 => {}
            _ => return Err(io::Error::other("Missing committed voter handoff")),
        }
        tx.execute("UPDATE raft_epoch_v1 SET generation=?1 WHERE id=1", [epoch])
            .map_err(io::Error::other)?;
    }
    tx.commit().map_err(io::Error::other)
}
fn read_log(net: &Network) -> io::Result<(Connection, HardState, u64)> {
    let db = Connection::open_with_flags(database(net.recovery), OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(io::Error::other)?;
    db.execute_batch(
        "PRAGMA synchronous=EXTRA; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;",
    )
    .map_err(io::Error::other)?;
    let hard:Vec<u8>=db.query_row("SELECT hard FROM raft_state WHERE id=1 AND cluster=?1 AND (SELECT user_version FROM pragma_user_version)=1",[net.cluster],|r|r.get(0)).map_err(io::Error::other)?;
    let hs = HardState::decode(hard.as_slice()).map_err(io::Error::other)?;
    blocks::schema(&db)?;
    let last = blocks::last(&db)?;
    let through = blocks::boundary(&db)?;
    let overlap:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM raft_log WHERE idx<=?1) OR EXISTS(SELECT 1 FROM raft_blocks_v1 WHERE last_idx<=0 OR last_idx%64<>0)",[through as i64],|r|r.get(0)).map_err(io::Error::other)?;
    if overlap || through > hs.commit || hs.commit > last {
        return Err(invalid());
    }
    Ok((db, hs, last))
}
fn scan(
    db: &Connection,
    hs: &HardState,
    last: u64,
    mut visit: impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<()> {
    let mut start = 1;
    while start <= last {
        let entries = blocks::read(db, start, last + 1, 1024 * 1024)?;
        for entry in entries {
            if entry.term > hs.term {
                return Err(invalid());
            }
            start += 1;
            visit(entry)?;
        }
    }
    Ok(())
}
fn restore(net: &Network) -> io::Result<blocks::Store> {
    let (mut db, mut hs, last) = read_log(net)?;
    let required = net
        .barrier
        .filter(|_| net.local != net.voters.last().copied());
    let mut barrier = None;
    scan(&db, &hs, last, |entry| {
        if let Some((seq, hash)) = required
            && barrier.is_none()
            && let Ok(d) = proposal(net, &entry.data)
            && d.source == 32
            && d.sequence == seq
            && d.hash() == hash
        {
            barrier = Some(entry.index);
        }
        Ok(())
    })?;
    if required.is_some() && barrier.is_none() {
        return Err(invalid());
    }
    activate_epoch(&mut db, net.prior.len(), &mut hs, last, barrier)?;
    blocks::compact(&mut db, hs.commit)?;
    let voters = net.voters.iter().map(|s| *s as u64 + 1).collect::<Vec<_>>();
    Ok(blocks::Store {
        db,
        state: raft::RaftState::new(hs, (voters, vec![]).into()),
    })
}
fn persist(db: &mut Connection, entries: &[Entry], hard: Option<&HardState>) -> io::Result<()> {
    if entries.is_empty() && hard.is_none() {
        return Ok(());
    }
    let tx = db.transaction().map_err(io::Error::other)?;
    if let Some(first) = entries.first() {
        tx.execute("DELETE FROM raft_log WHERE idx>=?1", [first.index as i64])
            .map_err(io::Error::other)?;
        for entry in entries {
            tx.execute(
                "INSERT INTO raft_log VALUES(?1,?2)",
                params![entry.index as i64, entry.encode_to_vec()],
            )
            .map_err(io::Error::other)?;
        }
    }
    if let Some(hs) = hard {
        tx.execute(
            "UPDATE raft_state SET hard=?1 WHERE id=1",
            [hs.encode_to_vec()],
        )
        .map_err(io::Error::other)?;
    }
    tx.commit().map_err(io::Error::other)
}
// Export only the durable committed application prefix. Empty Raft
// leadership entries, old terms, votes and any uncommitted tail stay local.
pub(super) fn checkpoint(net: &Network) -> io::Result<Vec<String>> {
    let (db, hs, last) = read_log(net)?;
    export(&db, &hs, last)
}
fn export(db: &Connection, hs: &HardState, last: u64) -> io::Result<Vec<String>> {
    let mut records = vec![];
    scan(db, hs, last, |entry| {
        if entry.index <= hs.commit && !entry.data.is_empty() {
            records.push(String::from_utf8(entry.data.to_vec()).map_err(io::Error::other)?);
        }
        Ok(())
    })?;
    Ok(records)
}
pub(super) fn review(nodes: &Nodes, records: &[String], previous: [u8; 32]) -> io::Result<()> {
    let net = &nodes[0].net;
    let mut log = Log::new();
    for bytes in records {
        if bytes.len() > 65536 {
            return Err(invalid());
        }
        apply(&mut log, proposal(net, bytes.as_bytes())?);
    }
    if log.contains_key(&(32, net.revision + 1))
        || (net.revision > 0 && log.get(&(32, net.revision)).map(Decision::hash) != Some(previous))
    {
        return Err(io::Error::other("roster differs from committed log"));
    }
    let check = |d: Decision| -> io::Result<()> {
        if log.get(&(d.source, d.sequence)) != Some(&d) {
            return Err(io::Error::other(
                "checkpoint conflicts with certified local history",
            ));
        }
        Ok(())
    };
    for node in nodes.iter() {
        for seq in 1..=node.count() as u64 {
            let page = node.page(seq)?;
            check(Decision::new(
                node,
                &page,
                page.verified.ok_or_else(invalid)?,
            )?)?;
        }
        for change in rotation::certified_history(node)? {
            check(change)?;
        }
        if let Some(expiration) = retention::certified_history(node)? {
            check(expiration)?;
        }
    }
    Ok(())
}
// A new transport identity has its own database. An interrupted install
// may repeat the exact seed before the atomic roster switch.
pub(super) fn seed(net: &Network, pin: [u8; 32], records: &[String]) -> io::Result<()> {
    initialize(net.cluster, Some(pin))?;
    let mut db = Connection::open(database(Some(pin))).map_err(io::Error::other)?;
    db.execute_batch("PRAGMA synchronous=EXTRA")
        .map_err(io::Error::other)?;
    let entries = records
        .iter()
        .enumerate()
        .map(|(i, bytes)| Entry {
            index: i as u64 + 1,
            term: 1,
            data: bytes.as_bytes().to_vec(),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    let hs = HardState {
        term: 2,
        commit: entries.len() as u64,
        ..Default::default()
    };
    persist(&mut db, &entries, Some(&hs))?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS raft_epoch_v1 (id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL) STRICT;").map_err(io::Error::other)?;
    db.execute(
        "INSERT OR REPLACE INTO raft_epoch_v1 VALUES(1,?1)",
        [net.prior.len() as i64 + 1],
    )
    .map_err(io::Error::other)?;
    fs::File::open("/state")?.sync_all()
}
pub fn start(net: &Arc<Network>) -> io::Result<()> {
    let local = net.local.ok_or_else(invalid)?;
    if !net.voters.contains(&local) {
        return Ok(());
    }
    let store = restore(net)?;
    // Never expose an earlier roster or fence while replaying successive
    // batches. The exact post-handoff prefix must be visible before voting.
    let hard = &store.state.hard_state;
    let mut projection = Log::new();
    scan(&store.db, hard, hard.commit, |entry| {
        if !entry.data.is_empty() {
            apply(&mut projection, proposal(net, &entry.data)?);
        }
        Ok(())
    })?;
    let cfg = Config {
        applied: hard.commit,
        id: local as u64 + 1,
        election_tick: 12,
        heartbeat_tick: 3,
        check_quorum: true,
        pre_vote: true,
        max_size_per_msg: 1024 * 1024,
        max_committed_size_per_ready: 1024 * 1024,
        max_inflight_msgs: 32,
        ..Default::default()
    };
    let logger = slog::Logger::root(slog::Discard, slog::o!());
    let mut raft = RawNode::new(&cfg, store, &logger).map_err(io::Error::other)?;
    let (tx, rx) = mpsc::sync_channel(256);
    let applied = Arc::new(Mutex::new(projection));
    net.consensus
        .set(Control {
            tx,
            applied: applied.clone(),
        })
        .map_err(|_| invalid())?;
    let mut out = BTreeMap::new();
    for &slot in &net.voters {
        if slot == local {
            continue;
        }
        let (send, recv) = mpsc::sync_channel::<Message>(32);
        out.insert(slot as u64 + 1, send);
        let net = net.clone();
        std::thread::spawn(move || {
            for message in recv {
                let request = if net.prior.is_empty() {
                    peer::Request::Raft
                } else {
                    peer::Request::RaftEpoch(net.prior.len())
                };
                let _ = net.rpc(0, slot, request, &message.encode_to_vec());
            }
        });
    }
    let net = net.clone();
    std::thread::spawn(move || {
        let mut drive = move || -> io::Result<()> {
            let mut last = Instant::now();
            let mut proposed = BTreeMap::new();
            loop {
                if last.elapsed() >= Duration::from_millis(200) {
                    raft.tick();
                    last = Instant::now();
                }
                if raft.has_ready() {
                    let mut ready = raft.ready();
                    if !ready.snapshot().is_empty() {
                        return Err(invalid());
                    }
                    raft.mut_store().save(ready.entries(), ready.hs())?;
                    let mut messages = ready.take_messages();
                    messages.extend(ready.take_persisted_messages());
                    let mut committed = ready.take_committed_entries();
                    let mut light = raft.advance(ready);
                    if let Some(commit) = light.commit_index() {
                        let mut hard = raft.store().state.hard_state.clone();
                        hard.commit = commit;
                        raft.mut_store().save(&[], Some(&hard))?;
                    }
                    committed.extend(light.take_committed_entries());
                    for entry in committed {
                        if !entry.data.is_empty() {
                            let value = proposal(&net, &entry.data)?;
                            proposed.remove(&(value.source, value.sequence));
                            apply(&mut *applied.lock().map_err(|_| invalid())?, value);
                        }
                    }
                    raft.advance_apply();
                    messages.extend(light.take_messages());
                    for msg in messages {
                        if let Some(sender) = out.get(&msg.to) {
                            let _ = sender.try_send(msg);
                        }
                    }
                }
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(Event::Wire(msg)) => {
                        let _ = raft.step(*msg);
                    }
                    Ok(Event::Propose(bytes)) if raft.raft.state == StateRole::Leader => {
                        let value = proposal(&net, &bytes)?;
                        let id = (value.source, value.sequence);
                        if !applied.lock().map_err(|_| invalid())?.contains_key(&id)
                            && proposed.get(&id) != Some(&raft.raft.term)
                            && raft.propose(vec![], bytes).is_ok()
                        {
                            proposed.insert(id, raft.raft.term);
                        }
                    }
                    _ => {}
                }
            }
        };
        if let Err(error) = drive() {
            eprintln!("Voting disabled: {error}");
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_snapshots_keep_their_signature_bytes_and_operations_are_scoped() {
        let legacy = Decision {
            cluster: [7; 16],
            source: 1,
            sequence: 1,
            previous: [0; 32],
            head: [1; 32],
            page: [2; 32],
            data: None,
            member: None,
            placement: None,
        };
        let frame = serde_json::to_vec(&legacy).unwrap();
        assert!(!String::from_utf8_lossy(&frame).contains("data"));
        assert_eq!(serde_json::from_slice::<Decision>(&frame).unwrap(), legacy);
        for (stream, issuer) in [
            (32, 0),
            (33, 0),
            (64, 31),
            (65, 0),
            (96, 31),
            (97, 0),
            (98, 0),
        ] {
            let mut d = Decision::administrative([7; 16], stream, 1, [0; 32], &"test").unwrap();
            assert_eq!(d.issuer().unwrap(), issuer);
            d.data = Some("forged".into());
            assert!(d.issuer().is_err());
        }
        assert!(
            Decision::administrative([7; 16], 1, 1, [0; 32], &"test")
                .unwrap()
                .issuer()
                .is_err()
        );
    }
    #[test]
    fn active_member_proposals_preserve_legacy_signatures_and_device_scope() {
        for stream in [32, 97, 98] {
            let original =
                Decision::administrative([1; 16], stream, 1, [0; 32], &"change").unwrap();
            let legacy_bytes = original.message(true).unwrap();
            assert_eq!(
                legacy_bytes,
                original
                    .clone()
                    .by_member(0)
                    .unwrap()
                    .message(true)
                    .unwrap()
            );
            let member = original.clone().by_member(3).unwrap();
            assert_ne!(legacy_bytes, member.message(true).unwrap());
            assert_eq!(member.issuer().unwrap(), 3);
            assert!(original.by_member(32).is_err());
        }
        for stream in [33, 65, 99] {
            assert!(
                Decision::administrative([1; 16], stream, 1, [0; 32], &"change")
                    .unwrap()
                    .by_member(3)
                    .is_err()
            );
        }
    }
    #[test]
    fn handoff_discards_old_tail_once_and_never_rewinds_new_votes() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE raft_log(idx INTEGER PRIMARY KEY,entry BLOB); CREATE TABLE raft_state(id INTEGER PRIMARY KEY,hard BLOB); INSERT INTO raft_state VALUES (1,x'');").unwrap();
        let mut hs = HardState {
            term: 8,
            vote: 3,
            commit: 3,
        };
        let entries: Vec<Entry> = (1..=3)
            .map(|index| Entry {
                index,
                term: index,
                ..Default::default()
            })
            .collect();
        blocks::schema(&db).unwrap();
        persist(&mut db, &entries, Some(&hs)).unwrap();
        assert!(activate_epoch(&mut db, 1, &mut hs, 3, Some(4)).is_err());
        activate_epoch(&mut db, 1, &mut hs, 3, Some(2)).unwrap();
        assert_eq!((blocks::last(&db).unwrap(), hs.commit, hs.vote), (2, 2, 0));
        hs.vote = 4;
        activate_epoch(&mut db, 1, &mut hs, 3, Some(2)).unwrap();
        assert_eq!(hs.vote, 4);
        assert!(activate_epoch(&mut db, 0, &mut hs, 2, Some(1)).is_err());
    }
    #[test]
    fn a_zone_barrier_rejects_late_snapshots_in_the_old_epoch() {
        let mut log = Log::new();
        let edit = Decision::administrative(
            [1; 16],
            32,
            1,
            [0; 32],
            &serde_json::json!(["genesis", {"data":{"Zone":"north"}, "signature":"test"}]),
        )
        .unwrap();
        assert_eq!(edit.placement, Some(1));
        apply(&mut log, edit);
        let mut page = Decision {
            cluster: [1; 16],
            source: 0,
            sequence: 1,
            previous: [0; 32],
            head: [1; 32],
            page: [2; 32],
            data: None,
            member: None,
            placement: None,
        };
        apply(&mut log, page.clone());
        assert!(!log.contains_key(&(0, 1)));
        page.placement = Some(1);
        apply(&mut log, page.clone());
        assert_eq!(log.get(&(0, 1)), Some(&page));
    }
    #[test]
    fn accepts_only_recognized_raft_message_and_entry_types() {
        let mut message = Message {
            from: 1,
            to: 2,
            msg_type: MessageType::MsgAppend as i32,
            entries: vec![Entry::default()],
            ..Default::default()
        };
        assert!(decode_raft_message(&message.encode_to_vec(), 0, 1).is_ok());
        assert!(decode_raft_message(&message.encode_to_vec(), 1, 0).is_err());

        message.msg_type = i32::MAX;
        assert!(decode_raft_message(&message.encode_to_vec(), 0, 1).is_err());
        message.msg_type = MessageType::MsgAppend as i32;
        message.entries[0].entry_type = i32::MAX;
        assert!(decode_raft_message(&message.encode_to_vec(), 0, 1).is_err());
        message.entries[0].entry_type = EntryType::EntryConfChange as i32;
        assert!(decode_raft_message(&message.encode_to_vec(), 0, 1).is_err());
    }

    #[test]
    fn reads_v1_raft_log_encoding() {
        // eraftpb HardState(term=9, vote=2, commit=4) and an ordinary Entry
        // (term=9, index=4, data="test") in the existing SQLite wire format.
        let hard = [0x08, 9, 0x10, 2, 0x18, 4];
        let entry = [0x10, 9, 0x18, 4, 0x22, 4, b't', b'e', b's', b't'];
        let state = HardState::decode(hard.as_slice()).unwrap();
        let record = Entry::decode(entry.as_slice()).unwrap();
        assert_eq!((state.term, state.vote, state.commit), (9, 2, 4));
        assert_eq!((record.term, record.index), (9, 4));
        assert_eq!(record.data.as_slice(), b"test");
        assert_eq!(state.encode_to_vec(), hard);
        assert_eq!(record.encode_to_vec(), entry);
    }

    #[test]
    fn replay_never_replaces_a_committed_sibling_or_skips_a_parent() {
        let mut log = Log::new();
        let first = Decision {
            cluster: [1; 16],
            source: 0,
            sequence: 1,
            previous: [0; 32],
            head: [3; 32],
            page: [4; 32],
            data: None,
            member: None,
            placement: None,
        };
        let next = Decision {
            sequence: 2,
            previous: first.head,
            head: [5; 32],
            ..first.clone()
        };
        apply(&mut log, next.clone());
        assert!(log.is_empty());
        apply(&mut log, first.clone());
        apply(
            &mut log,
            Decision {
                head: [7; 32],
                ..first.clone()
            },
        );
        apply(&mut log, next.clone());
        assert_eq!(log[&(0, 1)], first);
        assert_eq!(log[&(0, 2)], next);
    }
}
