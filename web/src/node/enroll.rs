//! Offline genesis. Export only a signed invitation, signed public claim or
//! signed public roster. The host keeps its device and transport private keys.
pub(super) mod dashboard;
mod devices;
pub(super) use devices::{Pair, pair, resume};
mod recovery;
use super::*;
pub(super) use recovery::check_start;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use spareroom_protocol::receipt::{Signature, Signer};
use std::collections::BTreeSet;

const ME: &str = "/state/host.json";
const ROOT: &str = "/state/root.json";
const ACTIVE: &str = "/state/roster.json";
pub(super) const MAX: usize = 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub(super) struct Member {
    pub name: String,
    pub address: String,
    pub zone: String,
    pub device: [u8; 16],
    pub account: [u8; 16],
    #[serde(skip)]
    pub paired_owner: Option<[u8; 16]>,
    pub signing: [u8; 32],
    pub authority: [u8; 32],
    pub cert: String,
    pub ca: String,
}
impl Member {
    pub fn key(&self) -> io::Result<VerifyingKey> {
        key(self.signing)
    }
    pub fn zone_id(&self) -> String {
        if self.zone.is_empty() {
            format!("owner-{}", hex(&self.paired_owner.unwrap_or(self.account)))
        } else {
            self.zone.clone()
        }
    }
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Root {
    cluster: [u8; 16],
    issuer: [u8; 32],
}
#[derive(Serialize, Deserialize, Clone)]
struct Invite {
    root: Root,
    name: String,
    expires: u64,
    challenge: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    author: Option<usize>,
}
impl Invite {
    fn matches_recipient_at(&self, name: &str, at: u64) -> bool {
        self.name == name && at < self.expires
    }
}
#[derive(Serialize, Deserialize)]
struct Offer {
    ticket: Signed<Invite>,
    secret: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roster: Option<Package>,
}
#[derive(Serialize, Deserialize)]
struct Claim {
    ticket: Signed<Invite>,
    member: Signed<Member>,
    proof: String,
}
#[derive(Serialize, Deserialize, Clone)]
struct Signed<T> {
    data: T,
    signature: String,
}
#[derive(Serialize, Deserialize)]
struct Roster {
    root: Root,
    members: Vec<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    voters: Option<[usize; 3]>,
}
fn select_voters<T: Ord>(zones: &[T], explicit: Option<[usize; 3]>) -> io::Result<Vec<usize>> {
    let mut seen = BTreeSet::new();
    let selected = explicit.map(Vec::from).unwrap_or_else(|| {
        zones
            .iter()
            .enumerate()
            .filter(|(_, z)| seen.insert(*z))
            .take(3)
            .map(|(i, _)| i)
            .collect()
    });
    seen.clear();
    require(
        selected.len() == 3
            && selected
                .iter()
                .all(|&i| zones.get(i).is_some_and(|z| seen.insert(z))),
        "choose three voters in different zones",
    )?;
    Ok(selected)
}

fn key(data: [u8; 32]) -> io::Result<VerifyingKey> {
    VerifyingKey::from_bytes(&data)
        .ok()
        .filter(|k| !k.is_weak())
        .ok_or_else(invalid)
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| invalid())?;
    Ok(bytes)
}
pub(super) fn label(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.ends_with('-')
}
fn endpoint(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    port.parse::<u16>()
        .is_ok_and(|p| p > 0 && p.to_string() == port)
        && (s.parse::<std::net::SocketAddr>().is_ok()
            || (host.len() <= 253
                && host.split('.').all(|part| {
                    (1..=63).contains(&part.len())
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })))
}
fn require(ok: bool, msg: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}
fn validate(m: &Member) -> io::Result<()> {
    require(
        label(&m.name) && endpoint(&m.address) && (m.zone.is_empty() || label(&m.zone)),
        "invalid login, address or zone",
    )?;
    key(m.signing)?;
    key(m.authority)?;
    require(
        m.device != [0; 16] && m.account != [0; 16] && m.authority != m.signing,
        "invalid identity",
    )?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(decode(&m.ca)?.into()).map_err(io::Error::other)?;
    let leaf: rustls::pki_types::CertificateDer<'_> = decode(&m.cert)?.into();
    let parsed = rustls::server::ParsedCertificate::try_from(&leaf).map_err(io::Error::other)?;
    rustls::client::verify_server_name(&parsed, &m.name.as_str().try_into().map_err(|_| invalid())?)
        .map_err(io::Error::other)
}
fn validate_group(members: &[Member]) -> io::Result<()> {
    require((3..=32).contains(&members.len()), "enroll 3 to 32 hosts")?;
    let mut zones = BTreeSet::new();
    for (i, m) in members.iter().enumerate() {
        validate(m)?;
        require(
            members[..i].iter().all(|p| {
                p.name != m.name
                    && p.device != m.device
                    && p.account != m.account
                    && p.address != m.address
                    && p.cert != m.cert
                    && p.signing != m.signing
                    && p.authority != m.authority
                    && p.authority != m.signing
                    && p.signing != m.authority
            }),
            "duplicate host identity or address",
        )?;
        zones.insert(m.zone_id());
    }
    require(zones.len() >= 3, "the three voters need independent zones")
}
fn message(data: &impl Serialize) -> io::Result<Vec<u8>> {
    let mut bytes = b"SpareRoomGenesis\x01".to_vec();
    serde_json::to_writer(&mut bytes, data)?;
    Ok(bytes)
}
fn fingerprint(data: &impl Serialize) -> io::Result<String> {
    Ok(hex(&Sha256::digest(message(data)?)))
}
fn sign<T: Serialize>(data: T) -> io::Result<Signed<T>> {
    let signature = SigningKey::from_bytes(&read("/state/signing")?).sign(&message(&data)?);
    Ok(Signed {
        data,
        signature: hex(&signature.to_bytes()),
    })
}
fn verify<T: Serialize>(s: &Signed<T>, public: [u8; 32]) -> io::Result<()> {
    key(public)?
        .verify_strict(
            &message(&s.data)?,
            &Signature::from_bytes(&fixed(&s.signature)?),
        )
        .map_err(|_| invalid())
}
fn save(path: &str, value: &impl Serialize) -> io::Result<()> {
    install(Path::new(path), &serde_json::to_vec(value)?)
}
fn load<T: DeserializeOwned>(path: &str) -> io::Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn input<T: DeserializeOwned>() -> io::Result<T> {
    let mut bytes = vec![];
    io::stdin().take((MAX + 1) as u64).read_to_end(&mut bytes)?;
    require(bytes.len() <= MAX, "input too large")?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn emit(data: &impl Serialize) -> io::Result<()> {
    println!("{}", serde_json::to_string(data)?);
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
enum Edit {
    Pair(Box<Pair>),
    Add(Member),
    Move(Signed<Relocation>),
    Zone(String),
    Retire(usize),
    ReplaceVoter(usize, usize),
    Recover(recovery::Checkpoint),
}
pub(super) fn pair_edit(data: &str) -> Option<Pair> {
    let (_, change): (String, Signed<Edit>) = serde_json::from_str(data).ok()?;
    if let Edit::Pair(link) = change.data {
        Some(*link)
    } else {
        None
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Relocation {
    cluster: [u8; 16],
    revision: u64,
    member: Member,
}
#[derive(Clone, Serialize, Deserialize)]
struct Step {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    author: Option<usize>,
    change: Signed<Edit>,
    votes: std::collections::BTreeMap<usize, String>,
}
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Pending {
    Bound {
        parent: [u8; 32],
        change: Signed<Edit>,
    },
    Legacy(Signed<Edit>),
}
const PENDING: &str = "/state/next-edit";

#[derive(Serialize, Deserialize)]
struct Package {
    #[serde(flatten)]
    genesis: Signed<Roster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    edits: Vec<Step>,
}
#[derive(Clone)]
pub(super) struct Group {
    pub cluster: [u8; 16],
    pub members: Vec<Member>,
    pub local: usize,
    pub revision: u64,
    pub zones: ZoneHistory,
    pub links: std::collections::BTreeMap<usize, Pair>,
    pub retired: BTreeSet<usize>,
    pub voters: Vec<usize>,
    pub prior: Vec<Vec<usize>>,
    pub recovery: Option<[u8; 32]>,
    pub barrier: Option<(u64, [u8; 32])>,
}
fn continuing(old: &[usize], out: usize) -> io::Result<[usize; 2]> {
    let pair: [usize; 2] = old
        .iter()
        .copied()
        .filter(|&i| i != out)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| invalid())?;
    require(
        old.len() == 3 && pair[0] != pair[1],
        "invalid outgoing voter",
    )?;
    Ok(pair)
}
impl Group {
    // Each handoff is a log barrier signed by BOTH remaining machines.
    // The incoming machine has never run Raft and must learn the prefix.
    fn edit(&mut self, author: usize, change: &Edit) -> io::Result<()> {
        if let Edit::Pair(pair) = change {
            return self.pair(author, pair);
        }
        if let Edit::Zone(label) = change {
            let member = self.members.get_mut(author).ok_or_else(invalid)?;
            let before = member.zone_id();
            require(
                !self.retired.contains(&author) && (label.is_empty() || self::label(label)),
                "invalid zone change",
            )?;
            member.zone.clone_from(label);
            require(member.zone_id() != before, "zone is unchanged")?;
            select_voters(
                &self.members.iter().map(Member::zone_id).collect::<Vec<_>>(),
                Some(self.voters.clone().try_into().map_err(|_| invalid())?),
            )?;
            self.zones.changed(self.revision + 1, author, before);
            self.revision += 1;
            return Ok(());
        }
        if let Edit::Recover(checkpoint) = change {
            recovery::transition(self, checkpoint)?;
        } else if let Edit::ReplaceVoter(out, new) = *change {
            let keep = continuing(&self.voters, out)?;
            require(
                new < self.members.len()
                    && !self.retired.contains(&new)
                    && !self.voters.contains(&new)
                    && !self.prior.iter().any(|set| set.contains(&new)),
                "choose an active member who has never voted",
            )?;
            let next = select_voters(
                &self.members.iter().map(Member::zone_id).collect::<Vec<_>>(),
                Some([keep[0], keep[1], new]),
            )?;
            self.prior.push(std::mem::replace(&mut self.voters, next));
        } else {
            apply_edit(
                &mut self.members,
                &mut self.retired,
                &self.voters,
                self.cluster,
                self.revision + 1,
                change,
            )?;
        }
        self.revision += 1;
        Ok(())
    }
}
fn apply_edit(
    members: &mut Vec<Member>,
    retired: &mut BTreeSet<usize>,
    voters: &[usize],
    cluster: [u8; 16],
    revision: u64,
    edit: &Edit,
) -> io::Result<()> {
    match edit {
        Edit::Recover(_) | Edit::ReplaceVoter(..) | Edit::Zone(_) | Edit::Pair(_) => {
            return Err(invalid());
        }
        Edit::Add(m) => members.push(m.clone()),
        Edit::Retire(slot) => {
            require(
                *slot < members.len() && !voters.contains(slot) && retired.insert(*slot),
                "cannot retire a voter or an inactive host",
            )?;
        }
        Edit::Move(request) => {
            let next = &request.data.member;
            let slot = members
                .iter()
                .position(|m| m.device == next.device)
                .ok_or_else(invalid)?;
            let old = &mut members[slot];
            verify(request, old.signing)?;
            require(
                !retired.contains(&slot)
                    && request.data.cluster == cluster
                    && request.data.revision == revision,
                "stale move request",
            )?;
            old.address.clone_from(&next.address);
            old.cert.clone_from(&next.cert);
            old.ca.clone_from(&next.ca);
            require(
                fingerprint(old)? == fingerprint(next)?,
                "a move must preserve device, owner, keys and zone",
            )?;
        }
    }
    validate_group(members)
}
impl Package {
    fn project(&self, root: &Root) -> io::Result<(Group, [u8; 32])> {
        verify(&self.genesis, root.issuer)?;
        let members = self.genesis.data.members.clone();
        validate_group(&members)?;
        require(
            self.genesis.data.root == *root && members[0].signing == root.issuer,
            "foreign roster",
        )?;
        let voters = select_voters(
            &members.iter().map(Member::zone_id).collect::<Vec<_>>(),
            self.genesis.data.voters,
        )?;
        let mut group = Group {
            cluster: root.cluster,
            members,
            local: 0,
            revision: 0,
            zones: ZoneHistory::default(),
            links: Default::default(),
            retired: BTreeSet::new(),
            voters,
            prior: vec![],
            recovery: None,
            barrier: None,
        };
        let mut previous = [0; 32];
        for (i, step) in self.edits.iter().enumerate() {
            let author = step.author.unwrap_or(0);
            require(!group.retired.contains(&author), "roster signer is retired")?;
            verify(
                &step.change,
                group.members.get(author).ok_or_else(invalid)?.signing,
            )?;
            let seq = i as u64 + 1;
            let decision = quorum::Decision::administrative(
                root.cluster,
                32,
                seq,
                previous,
                &(fingerprint(&self.genesis)?, &step.change),
            )?
            .by_member(author)?;
            if let Edit::Recover(checkpoint) = &step.change.data {
                require(
                    author == recovery::coordinator(&group, checkpoint)
                        && checkpoint.genesis == fingerprint(&self.genesis)?,
                    "wrong recovery origin",
                )?;
                recovery::add_candidates(&mut group, checkpoint)?;
                recovery::verify_step(&group, checkpoint, previous, step)?;
            } else {
                decision.verify_members(&group.members, &group.voters, &step.votes)?;
            }
            if let Edit::ReplaceVoter(out, _) = step.change.data {
                group.barrier = Some((seq, decision.hash()));
                require(
                    continuing(&group.voters, out)?
                        .iter()
                        .all(|i| step.votes.contains_key(i)),
                    "incomplete handoff",
                )?;
            }
            group.edit(author, &step.change.data)?;
            previous = decision.hash();
        }
        Ok((group, previous))
    }
    fn local(&self, root: &Root, me: &Member) -> io::Result<Group> {
        let (mut group, _) = self.project(root)?;
        let local = group
            .members
            .iter()
            .position(|m| {
                m.device == me.device && m.signing == me.signing && m.account == me.account
            })
            .ok_or_else(invalid)?;
        require(!group.retired.contains(&local), "this host was retired")?;
        let member = &group.members[local];
        if member.cert != me.cert {
            require(tls_path(member)?.try_exists()?, "missing staged TLS key")?;
        }
        group.local = local;
        Ok(group)
    }
    fn extend(&mut self, edit: Edit) -> io::Result<()> {
        require(!matches!(edit, Edit::Recover(_)), "offline recovery only")?;
        let nodes = Network::open()?;
        let author = nodes[0].net.local.ok_or_else(invalid)?;
        require(
            !matches!(edit, Edit::Retire(slot) if slot == author),
            "retire from another host",
        )?;
        let proposer = &nodes[author];
        let root = &self.genesis.data.root;
        let (mut group, prev) = self.project(root)?;
        let seq = group.revision + 1;
        let required = match edit {
            Edit::ReplaceVoter(out, _) => Some(continuing(&group.voters, out)?),
            _ => None,
        };
        group.edit(author, &edit)?;
        let change = sign(edit)?;
        let decision = quorum::Decision::administrative(
            root.cluster,
            32,
            seq,
            prev,
            &(fingerprint(&self.genesis)?, &change),
        )?;
        let decision = decision.by_member(author)?;
        // Persist the exact request before proposing. No second edit can
        // overtake a committed change after a crash or a lost response.
        if Path::new(PENDING).try_exists()? {
            let pending = load::<Pending>(PENDING)?;
            let prior = match pending {
                Pending::Bound { parent, change } if parent == prev => change,
                Pending::Legacy(change) => change,
                _ => {
                    return Err(io::Error::other(
                        "resolve the superseded pending edit first",
                    ));
                }
            };
            require(
                fingerprint(&prior)? == fingerprint(&change)?,
                "retry the pending change",
            )?;
        } else {
            save(
                PENDING,
                &Pending::Bound {
                    parent: prev,
                    change: change.clone(),
                },
            )?;
        }
        let votes = decision.certify_with(proposer, required)?;
        self.edits.push(Step {
            author: decision.member(),
            change,
            votes,
        });
        self.replace()?;
        fs::remove_file("/state/next-edit")?;
        if matches!(
            self.edits.last().map(|s| &s.change.data),
            Some(Edit::Pair(_))
        ) {
            return Ok(());
        }
        emit(self)
    }
    fn replace(&self) -> io::Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in("/state")?;
        serde_json::to_writer(&mut tmp, self)?;
        tmp.as_file().sync_all()?;
        tmp.persist(ACTIVE).map_err(|err| err.error)?;
        fs::File::open("/state")?.sync_all()
    }
}
/// Validate the edit before committing its position in stream 32. A
/// malformed proposal must not occupy the next revision indefinitely.
pub(super) fn validate_proposal(
    revision: u64,
    author: usize,
    previous: [u8; 32],
    data: &str,
) -> io::Result<Option<Pair>> {
    let package: Package = load(ACTIVE)?;
    let (mut group, head) = package.project(&load(ROOT)?)?;
    let (genesis, change): (String, Signed<Edit>) = serde_json::from_str(data)?;
    require(
        group.revision == revision && previous == head && genesis == fingerprint(&package.genesis)?,
        "stale roster proposal",
    )?;
    require(
        !group.retired.contains(&author) && !matches!(change.data, Edit::Recover(_)),
        "unauthorized roster proposal",
    )?;
    verify(
        &change,
        group.members.get(author).ok_or_else(invalid)?.signing,
    )?;
    group.edit(author, &change.data)?;
    Ok(match change.data {
        Edit::Pair(link) => Some(*link),
        _ => None,
    })
}
pub(super) fn tls_path(m: &Member) -> io::Result<PathBuf> {
    let original: Member = load(ME)?;
    if original.cert == m.cert {
        return Ok("/state/tls.pk8".into());
    }
    Ok(PathBuf::from(format!(
        "/state/tls-{}.pk8",
        hex(&Sha256::digest(decode(&m.cert)?))
    )))
}
pub(super) fn roster() -> io::Result<Group> {
    let package: Package = load(ACTIVE)?;
    package.local(&load(ROOT)?, &load(ME)?)
}
fn authorize_invite(stream: usize, challenge: [u8; 32], data: &impl Serialize) -> io::Result<()> {
    let nodes = Network::open()?;
    let local = nodes[0].net.local.ok_or_else(invalid)?;
    let seq = u64::from_be_bytes(challenge[..8].try_into().unwrap()).max(1);
    quorum::Decision::administrative(
        nodes[0].scope.cluster,
        stream,
        seq,
        [0; 32],
        &(challenge, data),
    )?
    .by_member(local)?
    .certify(&nodes[local])?;
    Ok(())
}
// Either majority wait can cross the deadline. Do not start the next
// decision after expiry, even if the previous decision already committed.
fn approve_live_invite(
    ticket: &Invite,
    name: &str,
    confirm_issue: impl FnOnce() -> io::Result<()>,
    current_time: impl Fn() -> io::Result<u64>,
    consume: impl FnOnce() -> io::Result<()>,
    propose_admission: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    confirm_issue()?;
    require(
        ticket.matches_recipient_at(name, current_time()?),
        "invitation expired while waiting for voters",
    )?;
    consume()?;
    require(
        ticket.matches_recipient_at(name, current_time()?),
        "invitation expired before proposing membership",
    )?;
    propose_admission()
}
fn ticket_path(key: &[u8; 32]) -> String {
    format!("/state/invites/{}", hex(key))
}

fn invitation_deadline(at: u64, minutes: Option<&str>) -> io::Result<u64> {
    let minutes = match minutes {
        None => 1440,
        Some(value) => value.parse::<u64>().unwrap_or(0),
    };
    if !(1..=1440).contains(&minutes) {
        return Err(io::Error::other(
            "invitation lifetime must be from 1 to 1440 minutes",
        ));
    }
    at.checked_add(minutes * 60).ok_or_else(invalid)
}

pub fn cli(args: &[String]) -> io::Result<ExitCode> {
    let get = |i: usize| {
        args.get(i)
            .map(String::as_str)
            .ok_or_else(|| io::Error::other("missing argument"))
    };
    let cmd = get(0)?;
    if cmd == "init" {
        let name = get(1)?;
        let member = Member {
            name: name.into(),
            address: get(2)?.into(),
            zone: args.get(3).cloned().unwrap_or_default(),
            device: read("/state/device")?,
            account: read("/state/account")?,
            paired_owner: None,
            signing: SigningKey::from_bytes(&read("/state/signing")?)
                .verifying_key()
                .to_bytes(),
            authority: SigningKey::from_bytes(&read("/state/authority")?)
                .verifying_key()
                .to_bytes(),
            cert: hex(&fs::read("/state/leaf.der")?),
            ca: hex(&fs::read("/state/ca.der")?),
        };
        validate(&member)?;
        save(ME, &member)?;
        eprintln!("Device fingerprint {}", fingerprint(&member)?);
        return Ok(ExitCode::SUCCESS);
    }
    let me: Member = load(ME)?;
    if cmd == "fingerprint" {
        emit(&fingerprint(&me)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if cmd == "cluster-fingerprint" {
        emit(&fingerprint(&load::<Root>(ROOT)?)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if cmd == "export" {
        emit(&load::<Package>(ACTIVE)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if cmd == "update" {
        dashboard::apply_package(input()?)?;
        return Ok(ExitCode::SUCCESS);
    }
    let _lock = fs::File::open("/state")?;
    _lock.try_lock().map_err(io::Error::other)?;
    let active = Path::new(ACTIVE).try_exists()?;
    if !active && cmd.starts_with("recover-") {
        return recovery::candidate(args, me);
    }
    if !active && Path::new(recovery::BASE).try_exists()? {
        return Err(io::Error::other("finish offline enrollment first"));
    }
    if active {
        let mut package: Package = load(ACTIVE)?;
        let root: Root = load(ROOT)?;
        let group = package.local(&root, &me)?;
        if cmd.starts_with("recover-") {
            return recovery::run(args, package, group);
        }
        check_start(group.prior.len())?;
        match cmd {
            "change-zone" => {
                package.extend(Edit::Zone(get(1)?.to_owned()))?;
                return Ok(ExitCode::SUCCESS);
            }
            "prepare-move" => {
                let mut member = group.members[group.local].clone();
                member.address = get(1)?.into();
                member.cert = hex(&fs::read("/state/staged/leaf.der")?);
                member.ca = hex(&fs::read("/state/staged/ca.der")?);
                validate(&member)?;
                install(&tls_path(&member)?, &fs::read("/state/staged/tls.pk8")?)?;
                let request = sign(Relocation {
                    cluster: group.cluster,
                    revision: group.revision + 1,
                    member,
                })?;
                eprintln!("Move fingerprint {}", fingerprint(&request)?);
                emit(&request)?;
                return Ok(ExitCode::SUCCESS);
            }
            "move" => {
                let request: Signed<Relocation> = input()?;
                require(
                    fingerprint(&request)? == get(1)?,
                    "incorrect move fingerprint",
                )?;
                package.extend(Edit::Move(request))?;
                return Ok(ExitCode::SUCCESS);
            }
            "replace-voter" => {
                let slot = |name: &str| {
                    group
                        .members
                        .iter()
                        .position(|m| m.name == name)
                        .ok_or_else(invalid)
                };
                package.extend(Edit::ReplaceVoter(slot(get(1)?)?, slot(get(2)?)?))?;
                return Ok(ExitCode::SUCCESS);
            }
            "retire" => {
                let name = get(1)?;
                let slot = group
                    .members
                    .iter()
                    .position(|m| m.name == name)
                    .ok_or_else(invalid)?;
                package.extend(Edit::Retire(slot))?;
                return Ok(ExitCode::SUCCESS);
            }
            "retry" => {
                let pending = match load::<Pending>(PENDING)? {
                    Pending::Bound { parent, change } => {
                        if package.project(&root)?.1 != parent {
                            fs::remove_file(PENDING)?;
                            emit(&package)?;
                            return Ok(ExitCode::SUCCESS);
                        }
                        change
                    }
                    Pending::Legacy(change) => change,
                };
                verify(&pending, me.signing)?;
                if package
                    .edits
                    .last()
                    .is_some_and(|s| s.change.signature == pending.signature)
                {
                    fs::remove_file("/state/next-edit")?;
                    emit(&package)?;
                } else {
                    let pairing = matches!(&pending.data, Edit::Pair(_));
                    package.extend(pending.data)?;
                    if pairing {
                        emit(&package)?;
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            "invite" | "revoke" | "approve" => {}
            _ => return Err(io::Error::other("roster already installed")),
        }
    }
    match cmd {
        "found" => {
            let root = Root {
                cluster: random()?,
                issuer: me.signing,
            };
            save(ROOT, &root)?;
            eprintln!("Cluster fingerprint {}", fingerprint(&root)?);
        }
        "claim" => {
            let offer: Offer = input()?;
            let ticket = offer.ticket;
            let root = &ticket.data.root;
            require(
                fingerprint(root)? == get(1)?,
                "incorrect cluster fingerprint",
            )?;
            let issuer = match ticket.data.author {
                None => root.issuer,
                Some(slot) => {
                    let package = offer.roster.ok_or_else(invalid)?;
                    let (group, _) = package.project(root)?;
                    require(!group.retired.contains(&slot), "issuer retired")?;
                    group.members.get(slot).ok_or_else(invalid)?.signing
                }
            };
            verify(&ticket, issuer)?;
            let secret = SigningKey::from_bytes(&offer.secret);
            require(
                ticket.data.matches_recipient_at(&me.name, now()?)
                    && secret.verifying_key().to_bytes() == ticket.data.challenge,
                "wrong or expired invitation",
            )?;
            save(ROOT, root)?;
            let member = sign(me)?;
            let proof = hex(&secret.sign(&message(&(&ticket, &member))?).to_bytes());
            emit(&Claim {
                ticket,
                member,
                proof,
            })?;
        }
        "install" => {
            let roster: Package = input()?;
            let group = roster.local(&load(ROOT)?, &me)?;
            quorum::initialize(group.cluster, group.recovery)?;
            save(ACTIVE, &roster)?;
        }
        _ => {
            let root: Root = load(ROOT)?;
            let local = if active {
                roster()?.local
            } else {
                require(root.issuer == me.signing, "founder operation")?;
                0
            };
            match cmd {
                "invite" => {
                    let name = get(1)?;
                    require(label(name) && name != me.name, "invalid invitation name")?;
                    let secret = random()?;
                    let challenge = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
                    let ticket = sign(Invite {
                        root,
                        name: name.into(),
                        expires: invitation_deadline(now()?, args.get(2).map(String::as_str))?,
                        challenge,
                        author: (local != 0).then_some(local),
                    })?;
                    if active {
                        authorize_invite(97, challenge, &ticket)?;
                    }
                    save(&ticket_path(&challenge), &ticket)?;
                    eprintln!("Invitation ID {}", hex(&challenge));
                    let roster = if local != 0 {
                        Some(load(ACTIVE)?)
                    } else {
                        None
                    };
                    emit(&Offer {
                        ticket,
                        secret,
                        roster,
                    })?;
                }
                "revoke" => {
                    let path = ticket_path(&fixed(get(1)?)?);
                    require(Path::new(&path).exists(), "unknown invitation")?;
                    if active {
                        authorize_invite(98, fixed(get(1)?)?, &"cancel")?;
                    }
                    install(Path::new(&(path + ".revoked")), b"1")?;
                }
                "approve" => {
                    let Claim {
                        ticket,
                        member,
                        proof,
                    } = input()?;
                    let m = &member.data;
                    require(fingerprint(m)? == get(1)?, "incorrect device fingerprint")?;
                    verify(&ticket, me.signing)?;
                    verify(&member, m.signing)?;
                    validate(m)?;
                    let t = &ticket.data;
                    let path = ticket_path(&t.challenge);
                    require(
                        t.author.unwrap_or(0) == local
                            && t.root == root
                            && t.matches_recipient_at(&m.name, now()?)
                            && Path::new(&path).exists()
                            && !Path::new(&(path.clone() + ".revoked")).exists(),
                        "invitation unavailable",
                    )?;
                    key(t.challenge)?
                        .verify_strict(
                            &message(&(&ticket, &member))?,
                            &Signature::from_bytes(&fixed(&proof)?),
                        )
                        .map_err(|_| invalid())?;
                    if active {
                        let issued: Signed<Invite> = load(&path)?;
                        require(issued.signature == ticket.signature, "invitation mismatch")?;
                        approve_live_invite(
                            t,
                            &m.name,
                            || authorize_invite(97, t.challenge, &issued),
                            now,
                            || authorize_invite(98, t.challenge, &member),
                            || {
                                let mut package: Package = load(ACTIVE)?;
                                package.extend(Edit::Add(m.clone()))
                            },
                        )?;
                    } else {
                        save(&(path + ".approved"), m)?;
                    }
                }
                "seal" => {
                    let mut members = vec![me];
                    for item in fs::read_dir("/state/invites")? {
                        let path = item?.path();
                        if path.extension().is_some_and(|s| s == "approved")
                            && !path.with_extension("revoked").exists()
                        {
                            members.push(load(path.to_str().ok_or_else(invalid)?)?);
                        }
                    }
                    members[1..].sort_by(|a, b| a.name.cmp(&b.name));
                    validate_group(&members)?;
                    let voters = if args.len() == 1 {
                        None
                    } else {
                        require(args.len() == 4, "supply three voter names")?;
                        let mut slots = [0; 3];
                        for (slot, name) in slots.iter_mut().zip(&args[1..]) {
                            *slot = members
                                .iter()
                                .position(|m| &m.name == name)
                                .ok_or_else(invalid)?;
                        }
                        select_voters(
                            &members.iter().map(Member::zone_id).collect::<Vec<_>>(),
                            Some(slots),
                        )?;
                        Some(slots)
                    };
                    let roster = sign(Roster {
                        root,
                        members,
                        voters,
                    })?;
                    quorum::initialize(roster.data.root.cluster, None)?;
                    save(ACTIVE, &roster)?;
                    emit(&roster)?;
                }
                _ => return Err(io::Error::other("unknown host command")),
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invitation_rejects_the_wrong_recipient_and_expires_at_its_deadline() {
        let invite = Invite {
            root: Root {
                cluster: [0; 16],
                issuer: [0; 32],
            },
            name: "bob".into(),
            expires: 100,
            challenge: [0; 32],
            author: None,
        };
        assert!(invite.matches_recipient_at("bob", 99));
        assert!(!invite.matches_recipient_at("carol", 99));
        assert!(!invite.matches_recipient_at("bob", 100));
        assert!(!invite.matches_recipient_at("bob", 101));
    }

    #[test]
    fn invite_next_decision_does_not_start_after_a_wait_crosses_deadline() {
        let invite = Invite {
            root: Root {
                cluster: [0; 16],
                issuer: [0; 32],
            },
            name: "bob".into(),
            expires: 100,
            challenge: [0; 32],
            author: None,
        };
        let time = std::cell::Cell::new(98);
        for (after_confirmation, after_consumption) in [(100, 100), (99, 100), (98, 99)] {
            time.set(98);
            let consumed = std::cell::Cell::new(false);
            let admitted = std::cell::Cell::new(false);
            let result = approve_live_invite(
                &invite,
                "bob",
                || {
                    time.set(after_confirmation);
                    Ok(())
                },
                || Ok(time.get()),
                || {
                    consumed.set(true);
                    time.set(after_consumption);
                    Ok(())
                },
                || {
                    admitted.set(true);
                    Ok(())
                },
            );
            assert_eq!(consumed.get(), after_confirmation < invite.expires);
            assert_eq!(admitted.get(), after_consumption < invite.expires);
            assert_eq!(result.is_ok(), admitted.get());
        }
    }

    #[test]
    fn invitation_lifetime_can_only_shorten_the_default() {
        assert_eq!(invitation_deadline(100, None).unwrap(), 86500);
        assert_eq!(invitation_deadline(100, Some("1")).unwrap(), 160);
        assert_eq!(invitation_deadline(100, Some("1440")).unwrap(), 86500);
        for value in ["0", "1441", "-1", "", "sixty"] {
            assert!(invitation_deadline(100, Some(value)).is_err());
        }
        assert!(invitation_deadline(u64::MAX, Some("1")).is_err());
    }

    #[test]
    fn handoff_requires_both_continuing_voters() {
        let old = [0, 1, 2];
        assert_eq!(continuing(&old, 1).unwrap(), [0, 2]);
        assert!(continuing(&old, 4).is_err());
        assert!(continuing(&[0, 1, 1], 1).is_err());
    }
    #[test]
    fn voters_must_be_three_distinct_slots_and_zones() {
        let zones = ["north", "north", "east", "west"];
        assert_eq!(select_voters(&zones, None).unwrap(), [0, 2, 3]);
        assert_eq!(select_voters(&zones, Some([3, 1, 2])).unwrap(), [3, 1, 2]);
        for slots in [[0, 1, 2], [0, 0, 3], [1, 2, 4]] {
            assert!(select_voters(&zones, Some(slots)).is_err());
        }
    }
    #[test]
    fn peer_address_and_login_are_independent_of_local_dns() {
        for a in ["nas.example:8443", "10.12.4.7:9443", "[fd00::1]:8443"] {
            assert!(endpoint(a), "{a}");
        }
        for a in [
            "",
            "bad",
            "http://other:8080",
            "a:0",
            "a:65536",
            "user@host:443",
            "*:*",
        ] {
            assert!(!endpoint(a), "{a}");
        }
        assert!(label("north-1"));
        assert!(!label("../other"));
    }
}

fn emergency_voters(old: &[usize], next: [usize; 3]) -> io::Result<()> {
    require(
        old.len() == 3
            && old.contains(&next[0])
            && !old.contains(&next[1])
            && !old.contains(&next[2])
            && next[1] != next[2],
        "keep one surviving voter and choose two different non-voters",
    )
}
#[test]
fn emergency_requires_one_continuing_voter_and_two_standbys() {
    assert!(emergency_voters(&[0, 2, 3], [0, 1, 4]).is_ok());
    assert!(emergency_voters(&[0, 2, 3], [0, 1, 3]).is_err());
    assert!(emergency_voters(&[0, 2, 3], [1, 4, 5]).is_err());
    assert!(emergency_voters(&[0, 2, 3], [0, 1, 1]).is_err());
}
