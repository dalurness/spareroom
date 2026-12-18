//! Each source gets its own history and account scope. All sources on a
//! physical host share one pinned transport, storage gate and Raft instance.
mod admin;
mod drain;
mod enroll;
mod health;
mod quorum;
mod retention;
mod rotation;
mod zones;
use enroll::Member;
use std::path::PathBuf;
use std::sync::{OnceLock, atomic::AtomicU64};
use zones::ZoneHistory;
mod history;
mod http;
mod peer;

use rustls::{ClientConfig, ServerConfig};
use serde::{Deserialize, Serialize};
use spareroom_protocol::{
    head::{Dependency, Head, Scope, VerifiedHead},
    receipt::{ObjectKind, Receipt, SigningKey, VerifyingKey},
};
use spareroom_web::{peer_tls, snapshot::hex};
use std::process::ExitCode;
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const LOCAL_WORKERS: [&str; 3] = ["worker1", "worker2", "worker3"];
const MAX_INDEX: usize = 32 * 1024 * 1024;

fn invalid() -> io::Error {
    io::Error::other("invalid cluster data")
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}
fn read<const N: usize>(file: &str) -> io::Result<[u8; N]> {
    fs::read(file)?.try_into().map_err(|_| invalid())
}
fn decode(s: &str) -> io::Result<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err(invalid());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| invalid()))
        .collect()
}
fn fixed<const N: usize>(s: &str) -> io::Result<[u8; N]> {
    decode(s)?.try_into().map_err(|_| invalid())
}
fn public(role: &str) -> io::Result<VerifyingKey> {
    VerifyingKey::from_bytes(&read(&format!("/state/public/{role}.pub"))?).map_err(|_| invalid())
}
fn id(role: &str) -> io::Result<[u8; 16]> {
    read(&format!("/state/public/{role}.id"))
}
fn leaf(role: &str) -> io::Result<Vec<u8>> {
    fs::read(format!("/state/public/{role}.der"))
}
fn install(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or_else(invalid)?;
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    if let Err(e) = f.persist_noclobber(path)
        && (e.error.kind() != io::ErrorKind::AlreadyExists || fs::read(path)? != bytes)
    {
        return Err(e.error);
    }
    fs::File::open(dir)?.sync_all()
}

type Nodes = Arc<Vec<Arc<Node>>>;
struct Network {
    cluster: [u8; 16],
    members: Vec<Member>,
    local: Option<usize>,
    me: Member,
    extra: Vec<Member>,
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    zones: ZoneHistory,
    links: std::collections::BTreeMap<usize, enroll::Pair>,
    retired: std::collections::BTreeSet<usize>,
    revision: u64,
    retry_after: Vec<AtomicU64>,
    signing: SigningKey,
    voters: Vec<usize>,
    prior: Vec<Vec<usize>>,
    recovery: Option<[u8; 32]>,
    barrier: Option<(u64, [u8; 32])>,
    consensus: OnceLock<quorum::Control>,
}

struct Node {
    net: Arc<Network>,
    namespace: usize,
    source: Member,
    scope: Scope,
    dir: PathBuf,
    history: Mutex<Vec<history::Summary>>,
    expired: AtomicU64,
}

fn legacy(name: &str) -> io::Result<Member> {
    Ok(Member {
        name: name.into(),
        address: format!("{name}:8443"),
        zone: String::new(),
        device: id(name)?,
        account: read("/state/public/account")?,
        paired_owner: None,
        signing: public(name)?.to_bytes(),
        authority: public("authority")?.to_bytes(),
        cert: hex(&leaf(name)?),
        ca: hex(&fs::read("/state/public/ca.der")?),
    })
}

impl Network {
    fn open() -> io::Result<Nodes> {
        Self::open_with(None)
    }
    fn open_with(group: Option<enroll::Group>) -> io::Result<Nodes> {
        let role = fs::read_to_string("/state/role")?;
        let (
            cluster,
            members,
            extra,
            me,
            local,
            retired,
            revision,
            zones,
            links,
            voters,
            prior,
            recovery,
            barrier,
        ) = if role == "host" {
            let enroll::Group {
                cluster,
                members,
                local,
                retired,
                revision,
                zones,
                links,
                voters,
                prior,
                recovery,
                barrier,
            } = match group {
                Some(g) => g,
                None => enroll::roster()?,
            };
            let me = members[local].clone();
            (
                cluster,
                members,
                vec![],
                me,
                Some(local),
                retired,
                revision,
                zones,
                links,
                voters,
                prior,
                recovery,
                barrier,
            )
        } else {
            (
                read("/state/public/cluster")?,
                LOCAL_WORKERS
                    .into_iter()
                    .map(legacy)
                    .collect::<io::Result<Vec<_>>>()?,
                vec![legacy("source")?, legacy("recovery")?],
                legacy(&role)?,
                None,
                Default::default(),
                0,
                ZoneHistory::default(),
                Default::default(),
                vec![],
                vec![],
                None,
                None,
            )
        };
        let signing = SigningKey::from_bytes(&read("/state/signing")?);
        if signing.verifying_key() != me.key()? {
            return Err(invalid());
        }
        let cas = members
            .iter()
            .map(|m| decode(&m.ca).map(Into::into))
            .collect::<io::Result<Vec<_>>>()?;
        let (client, server) = peer_tls::identities(
            cas,
            vec![decode(&me.cert)?.into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(fs::read(if local.is_some() {
                enroll::tls_path(&me)?
            } else {
                PathBuf::from("/state/tls.pk8")
            })?)
            .into(),
        )?;
        let retry_after = (0..members.len()).map(|_| AtomicU64::new(0)).collect();
        let net = Arc::new(Self {
            cluster,
            members,
            local,
            me,
            extra,
            signing,
            client,
            server,
            zones,
            links,
            retired,
            revision,
            retry_after,
            voters,
            prior,
            recovery,
            barrier,
            consensus: OnceLock::new(),
        });
        let sources = if local.is_some() {
            &net.members[..]
        } else {
            &net.extra[..1]
        };
        let mut nodes = vec![];
        for (namespace, source) in sources.iter().enumerate() {
            let scope = Scope {
                cluster,
                account: source.paired_owner.unwrap_or(source.account),
                source: source.device,
            };
            let mut dir = PathBuf::from("/state/history");
            if local.is_some() {
                dir.push(hex(&scope.source));
                fs::create_dir_all(&dir)?;
            }
            let node = Arc::new(Node {
                net: net.clone(),
                source: source.clone(),
                namespace,
                scope,
                dir,
                history: Mutex::new(vec![]),
                expired: AtomicU64::new(0),
            });
            node.load()?;
            retention::restore(&node)?;
            nodes.push(node)
        }
        Ok(Arc::new(nodes))
    }
    fn slot(&self) -> Option<usize> {
        self.members.iter().position(|m| m.device == self.me.device)
    }
}
impl Node {
    fn owner_slot(&self) -> usize {
        self.net
            .links
            .get(&self.namespace)
            .map_or(self.namespace, |p| p.owner)
    }
    fn owner(&self) -> &Member {
        if self.net.local.is_some() {
            &self.net.members[self.owner_slot()]
        } else {
            &self.source
        }
    }
    fn shared_account(&self) -> bool {
        self.net
            .links
            .values()
            .any(|p| p.owner == self.owner_slot())
    }
    fn home(&self) -> bool {
        self.net.me.device == self.scope.source
    }
    fn workers(&self) -> std::ops::Range<usize> {
        0..self.net.members.len()
    }
    fn eligible(&self, slot: usize) -> bool {
        !self.net.retired.contains(&slot) && self.historically_eligible(slot)
    }
    fn historically_eligible(&self, slot: usize) -> bool {
        self.eligible_at(slot, self.net.zones.latest())
    }
    fn eligible_at(&self, slot: usize, revision: Option<u64>) -> bool {
        let worker = &self.net.members[slot];
        self.net.local.is_none()
            || (worker.device != self.scope.source
                && self.zone_at(slot, revision) != self.zone_at(self.namespace, revision))
    }
    fn zone(&self, slot: usize) -> String {
        self.zone_at(slot, self.net.zones.latest())
    }
    fn zone_at(&self, slot: usize, revision: Option<u64>) -> String {
        if self.net.local.is_none() {
            slot.to_string()
        } else {
            self.net.zones.zone(&self.net.members, slot, revision)
        }
    }
}

fn instance_lock() -> io::Result<fs::File> {
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open("/state/instance-v1.lock")?;
    lock.try_lock()
        .map_err(|_| io::Error::other("Stop the node before offline recovery"))?;
    Ok(lock)
}
pub fn run() -> io::Result<ExitCode> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        if args[0] == "drain" {
            return drain::cli(&args);
        }
        return enroll::cli(&args);
    }
    if std::env::var_os("SR_WIZARD").is_some() && !Path::new("/state/roster.json").try_exists()? {
        return http::wizard();
    }
    let _instance = if Path::new("/state/roster.json").try_exists()? {
        Some(instance_lock()?)
    } else {
        None
    };
    let nodes = Network::open()?;
    let net = &nodes[0].net;
    if net.local.is_some() {
        enroll::check_start(net.prior.len())?;
        admin::load_preferences()?;
        quorum::start(net)?;
    }
    if net.slot().is_some() {
        peer::serve(nodes.clone())?;
        if let Some(local) = net.local {
            enroll::dashboard::follow(nodes[local].clone());
        }
        if net.local.is_none() {
            loop {
                std::thread::park()
            }
        }
    }
    http::run(nodes)
}
