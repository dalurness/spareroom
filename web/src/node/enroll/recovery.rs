//! Offline recovery only. Every remaining host must explicitly sign the
//! same checkpoint after the old voters have been permanently fenced.
use super::*;
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Checkpoint {
    cluster: [u8; 16],
    pub(super) genesis: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    candidates: Vec<Signed<Candidate>>,
    previous: [u8; 32],
    revision: u64,
    voters: [usize; 3],
    digest: [u8; 32],
}
pub(super) const BASE: &str = "/state/recovery-parent-v1";
#[derive(Clone, Serialize, Deserialize)]
struct Candidate {
    cluster: [u8; 16],
    previous: [u8; 32],
    member: Member,
}
pub(super) fn candidate(args: &[String], me: Member) -> io::Result<ExitCode> {
    if args[0] == "recover-join" && args.len() == 2 {
        let _guard = instance_lock()?;
        let package: Package = input()?;
        let root = &package.genesis.data.root;
        require(
            args[1] == fingerprint(root)?,
            "incorrect cluster fingerprint",
        )?;
        let (group, previous) = package.project(root)?;
        require(
            !group
                .members
                .iter()
                .any(|m| m.device == me.device || m.name == me.name),
            "use a fresh device and name",
        )?;
        save(ROOT, root)?;
        save(BASE, &package)?;
        let request = sign(Candidate {
            cluster: root.cluster,
            previous,
            member: me,
        })?;
        eprintln!(
            "Candidate fingerprint {}",
            fingerprint(&request.data.member)?
        );
        emit(&request)?;
        return Ok(ExitCode::SUCCESS);
    }
    let package: Package = load(BASE)?;
    let (group, _) = package.project(&load(ROOT)?)?;
    require(args[0] != "recover-export", "only a voter can export")?;
    run(args, package, group)
}
fn read_candidates() -> io::Result<Vec<Signed<Candidate>>> {
    let mut data = vec![];
    io::stdin().take((MAX + 1) as u64).read_to_end(&mut data)?;
    require(data.len() <= MAX, "candidate input too large")?;
    let claims = serde_json::Deserializer::from_slice(&data)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    require(
        (1..=2).contains(&claims.len()),
        "supply one or two signed candidates",
    )?;
    Ok(claims)
}
pub(super) fn add_candidates(group: &mut Group, c: &Checkpoint) -> io::Result<()> {
    require(c.candidates.len() <= 2, "too many candidates")?;
    for request in &c.candidates {
        let m = &request.data.member;
        verify(request, m.signing)?;
        require(
            c.voters[1..].contains(&group.members.len())
                && request.data.cluster == c.cluster
                && request.data.previous == c.previous,
            "candidate does not match the recovery roster",
        )?;
        group.members.push(m.clone());
    }
    if !c.candidates.is_empty() {
        validate_group(&group.members)?;
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
struct Bundle {
    checkpoint: Checkpoint,
    records: Vec<String>,
    founder: Option<Signed<Edit>>,
    barrier: Option<String>,
    approvals: BTreeMap<usize, String>,
}
fn pin(c: &Checkpoint) -> io::Result<String> {
    fingerprint(&("SpareRoomRecovery1", c))
}
fn lock_path(epoch: usize) -> String {
    format!("/state/recovery-choice-v1-{epoch}")
}
pub(in crate::node) fn check_start(epoch: usize) -> io::Result<()> {
    require(
        !Path::new(&lock_path(epoch)).try_exists()?,
        "recovery signed, finish offline installation first",
    )
}
pub(super) fn transition(group: &mut Group, c: &Checkpoint) -> io::Result<()> {
    emergency_voters(&group.voters, c.voters)?;
    require(
        c.cluster == group.cluster && c.revision == group.revision + 1,
        "recovery requires the current roster",
    )?;
    require(
        c.voters.iter().all(|i| !group.retired.contains(i))
            && c.voters[1..]
                .iter()
                .all(|i| !group.prior.iter().any(|set| set.contains(i))),
        "choose two active hosts that have never voted",
    )?;
    let next = select_voters(
        &group
            .members
            .iter()
            .map(Member::zone_id)
            .collect::<Vec<_>>(),
        Some(c.voters),
    )?;
    group
        .retired
        .extend(group.voters.iter().copied().filter(|i| *i != next[0]));
    group.prior.push(std::mem::replace(&mut group.voters, next));
    group.barrier = None;
    group.recovery = Some(fixed(&pin(c)?)?);
    Ok(())
}
fn required(group: &Group, c: &Checkpoint) -> BTreeSet<usize> {
    (0..group.members.len())
        .filter(|i| !group.retired.contains(i) && (!group.voters.contains(i) || *i == c.voters[0]))
        .collect()
}
// Preserve existing signed checkpoints. If the founder was retired or is
// one of the fenced voters, the sole surviving voter coordinates instead.
pub(super) fn coordinator(group: &Group, c: &Checkpoint) -> usize {
    if required(group, c).contains(&0) {
        0
    } else {
        c.voters[0]
    }
}
fn verify_approvals(
    group: &Group,
    c: &Checkpoint,
    votes: &BTreeMap<usize, String>,
    complete: bool,
) -> io::Result<()> {
    let mut missing = required(group, c);
    let data = message(&("SpareRoomRecovery1", c))?;
    for (&i, sig) in votes {
        require(missing.remove(&i), "unexpected recovery approval")?;
        group.members[i]
            .key()?
            .verify_strict(&data, &Signature::from_bytes(&fixed(sig)?))
            .map_err(|_| invalid())?;
    }
    require(
        !complete || missing.is_empty(),
        "missing survivor approvals",
    )
}
pub(super) fn verify_step(
    group: &Group,
    c: &Checkpoint,
    previous: [u8; 32],
    step: &Step,
) -> io::Result<()> {
    require(c.previous == previous, "different recovery parent")?;
    verify_approvals(group, c, &step.votes, true)
}
fn read_bundle() -> io::Result<Bundle> {
    const LIMIT: u64 = 64 * 1024 * 1024;
    let mut data = vec![];
    io::stdin().take(LIMIT + 1).read_to_end(&mut data)?;
    require(
        data.len() as u64 <= LIMIT,
        "recovery checkpoint exceeds 64 MiB",
    )?;
    Ok(serde_json::from_slice(&data)?)
}
pub(super) fn run(args: &[String], mut package: Package, mut group: Group) -> io::Result<ExitCode> {
    let _guard = instance_lock()?;
    require(
        !Path::new("/state/next-edit").try_exists()?,
        "resolve the pending roster edit first",
    )?;
    let root = &package.genesis.data.root;
    let (_, previous) = package.project(root)?;
    let genesis = fingerprint(&package.genesis)?;
    let cmd = args[0].as_str();
    let mut bundle = if cmd == "recover-export"
        && (args.len() == 3 || (args.len() == 4 && args[3] == "--join"))
    {
        let local = group.local;
        let candidates = if args.len() == 4 {
            read_candidates()?
        } else {
            Vec::new()
        };
        require(
            group.voters.contains(&local),
            "export from the surviving voter",
        )?;
        let slot = |name: &str| {
            group
                .members
                .iter()
                .chain(candidates.iter().map(|r| &r.data.member))
                .position(|m| m.name == name)
                .ok_or_else(invalid)
        };
        let voters = [local, slot(&args[1])?, slot(&args[2])?];
        let records = quorum::checkpoint(&Network::open()?[0].net)?;
        let checkpoint = Checkpoint {
            cluster: group.cluster,
            genesis: genesis.clone(),
            previous,
            revision: group.revision + 1,
            voters,
            candidates,
            digest: fixed(&fingerprint(&records)?)?,
        };
        Bundle {
            checkpoint,
            records,
            founder: None,
            barrier: None,
            approvals: BTreeMap::new(),
        }
    } else {
        require(
            matches!(cmd, "recover-sign" | "recover-install" | "recover-inspect"),
            "unknown recovery command",
        )?;
        read_bundle()?
    };
    let c = &bundle.checkpoint;
    let id = pin(c)?;
    if cmd == "recover-install"
        && group.recovery == Some(fixed(&id)?)
        && args.len() == 3
        && args[1] == id
        && args[2] == "OLD-VOTERS-FENCED"
    {
        require(
            c.digest == fixed(&fingerprint(&bundle.records)?)?,
            "changed recovery log",
        )?;
        eprintln!("Already installed recovery {id}");
        return Ok(ExitCode::SUCCESS);
    }
    require(
        c.genesis == genesis
            && c.previous == previous
            && c.digest == fixed(&fingerprint(&bundle.records)?)?,
        "wrong roster or changed recovery log",
    )?;
    add_candidates(&mut group, c)?;
    if !Path::new(ACTIVE).try_exists()? {
        let me: Member = load(ME)?;
        group.local = group
            .members
            .iter()
            .position(|m| *m == me)
            .ok_or_else(invalid)?;
        require(
            c.candidates.iter().any(|r| r.data.member == me),
            "candidate missing from checkpoint",
        )?;
    }
    let local = group.local;
    let nodes = Network::open_with(Some(group.clone()))?;
    let net = &nodes[0].net;
    require(
        required(&group, c).contains(&local),
        "host is excluded from recovery",
    )?;
    let needed = required(&group, c);
    let signer = coordinator(&group, c);
    verify_approvals(&group, c, &bundle.approvals, cmd == "recover-install")?;
    transition(&mut group, c)?;
    quorum::review(&nodes, &bundle.records, previous)?;
    if local == c.voters[0] {
        require(
            bundle.records == quorum::checkpoint(net)?,
            "surviving log changed",
        )?;
    }
    for candidate in &c.candidates {
        let m = &candidate.data.member;
        eprintln!(
            "Candidate {} at {} in {} fingerprint {}",
            m.name,
            m.address,
            m.zone_id(),
            fingerprint(m)?
        );
    }
    eprintln!("Recovery fingerprint {id}");
    eprintln!(
        "New voters {:?}, excluded voters {:?}, required approvals {:?}, committed proposals {}",
        c.voters.map(|i| &group.members[i].name),
        net.voters
            .iter()
            .filter(|&&i| i != c.voters[0])
            .map(|&i| &group.members[i].name)
            .collect::<Vec<_>>(),
        needed
            .iter()
            .map(|&i| &group.members[i].name)
            .collect::<Vec<_>>(),
        bundle.records.len()
    );
    if cmd == "recover-export" {
        require(
            serde_json::to_vec(&bundle)?.len() <= 63 * 1024 * 1024,
            "checkpoint too large",
        )?;
        emit(&bundle)?;
        return Ok(ExitCode::SUCCESS);
    }
    if cmd == "recover-inspect" && bundle.founder.is_none() {
        require(
            bundle.barrier.is_none() && bundle.approvals.is_empty(),
            "missing coordinator signature",
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    require(
        cmd == "recover-inspect"
            || args.len() == 3 && args[1] == id && args[2] == "OLD-VOTERS-FENCED",
        "confirm the fingerprint and permanently isolate the old voters first",
    )?;
    let choice = lock_path(net.prior.len());
    if cmd == "recover-sign" && local == signer && bundle.founder.is_none() {
        bundle.founder = Some(sign(Edit::Recover(c.clone()))?);
    }
    let change = bundle
        .founder
        .as_ref()
        .ok_or_else(|| io::Error::other("recovery coordinator must sign first"))?;
    verify(change, group.members[signer].signing)?;
    require(
        matches!(&change.data,Edit::Recover(candidate) if pin(candidate)?==id),
        "wrong recovery checkpoint",
    )?;
    let decision =
        quorum::Decision::administrative(c.cluster, 32, c.revision, previous, &(genesis, change))?;
    let decision = decision.by_member(signer)?;
    if cmd == "recover-sign" && local == signer {
        bundle.barrier = Some(decision.signed(net)?);
    }
    let barrier = bundle.barrier.as_ref().ok_or_else(invalid)?;
    require(
        quorum::proposal(net, barrier.as_bytes())? == decision,
        "incorrect recovery barrier",
    )?;
    require(
        barrier.len() <= 65536 && serde_json::to_vec(&package)?.len() + barrier.len() + 8192 <= MAX,
        "recovery exceeds roster or Raft size limit",
    )?;
    if cmd == "recover-inspect" {
        eprintln!("Verified {} approvals", bundle.approvals.len());
        return Ok(ExitCode::SUCCESS);
    }
    if cmd == "recover-sign" {
        // Persist a single choice before releasing ANY signature. From here
        // the normal process cannot start on the superseded roster.
        install(Path::new(&choice), id.as_bytes())?;
        let sig = net.signing.sign(&message(&("SpareRoomRecovery1", c))?);
        bundle.approvals.insert(local, hex(&sig.to_bytes()));
        emit(&bundle)?;
    } else {
        require(
            fs::read_to_string(choice)? == id,
            "sign locally before installing",
        )?;
        package.edits.push(Step {
            change: change.clone(),
            author: decision.member(),
            votes: bundle.approvals,
        });
        package.local(root, &load(ME)?)?;
        if group.voters.contains(&local) {
            bundle.records.push(barrier.clone());
            quorum::seed(net, fixed(&id)?, &bundle.records)?;
        } else {
            quorum::initialize(group.cluster, group.recovery)?;
        }
        package.replace()?;
        eprintln!("Installed recovery {id}");
    }
    Ok(ExitCode::SUCCESS)
}
