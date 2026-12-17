//! Manual drains and automatic quota migration release non-voter copies.
//! Two eligible current voters must retain the bytes. Concurrent drains
//! cannot count one another as replacements. Expiration is separate.
use super::*;
use peer::Request;
use quorum::Decision;
use std::collections::BTreeSet;
pub fn cli(args: &[String]) -> io::Result<ExitCode> {
    let execute = match args.get(1).map(String::as_str) {
        Some("apply") => true,
        None | Some("preview") => false,
        _ => return Err(invalid()),
    };
    let nodes = Network::open()?;
    let net = &nodes[0].net;
    let slot = net.local.ok_or_else(invalid)?;
    if net.voters.contains(&slot) {
        return Err(io::Error::other("voters are protected from draining"));
    }
    if execute && nodes[slot].status(slot)?.quota != 0 {
        return Err(io::Error::other(
            "set the worker quota to zero and recreate the service first",
        ));
    }
    let mut bytes = 0;
    let mut total = 0;
    let mut released = 0;
    let mut seen = BTreeSet::new();
    for node in nodes.iter() {
        if !node.eligible(slot) {
            continue;
        }
        node.rpc(slot, Request::Sync, &[])?;
        node.sync()?;
        for seq in 1..=node.count() as u64 {
            let page = node.page(seq)?;
            for obj in &page.index.dependencies {
                let dep = obj.dep()?;
                if !seen.insert(dep.id) {
                    continue;
                }
                let receipt = node.rpc(slot, Request::Check(seq, obj.id.clone()), &[])?;
                if receipt.is_empty() {
                    continue;
                }
                history::verify_receipt(node, slot, dep, &receipt)?;
                bytes += obj.bytes;
                total += 1;
                if execute {
                    match node.rpc(slot, Request::Release(seq, obj.id.clone()), &[]) {
                        Ok(response) if response == b"ok" => released += 1,
                        Ok(_) => eprintln!("Drain could not confirm release for snapshot {seq}"),
                        Err(error) => eprintln!(
                            "Drain could not complete release for snapshot {seq}: {error}"
                        ),
                    }
                }
            }
        }
    }
    println!(
        "{total} published allocations ({bytes} ciphertext bytes), {released} released. Unpublished and unverified data is retained."
    );
    if execute && released != total {
        return Err(io::Error::other(
            "drain incomplete, check voter availability and capacity before retrying",
        ));
    }
    Ok(ExitCode::SUCCESS)
}
pub fn protect(
    nodes: &Nodes,
    node: &Node,
    seq: u64,
    obj: &history::Object,
    slot: usize,
) -> io::Result<()> {
    protect_with(nodes, node, seq, obj, slot, &node.net.voters)
}

pub(super) fn protect_with(
    nodes: &Nodes,
    node: &Node,
    seq: u64,
    obj: &history::Object,
    slot: usize,
    keepers: &[usize],
) -> io::Result<()> {
    let net = &node.net;
    if Some(slot) != net.local || net.voters.contains(&slot) || !node.eligible(slot) {
        return Err(invalid());
    }
    let dep = obj.dep()?;
    let claim = history::claim(node, slot, dep)?;
    let mut survivors = vec![];
    for &keeper in keepers {
        if !net.voters.contains(&keeper) || !node.eligible(keeper) {
            continue;
        }
        if let Ok(signed) = node.rpc(keeper, Request::Copy(seq, obj.id.clone()), &[])
            && history::verify_receipt(node, keeper, dep, &signed).is_ok()
        {
            survivors.push((keeper, hex(&signed)));
        }
        if survivors.len() == 2 {
            break;
        }
    }
    if survivors.len() != 2 || node.zone(survivors[0].0) == node.zone(survivors[1].0) {
        return Err(invalid());
    }
    let sequence = u64::from_be_bytes(claim.transfer[..8].try_into().unwrap()).max(1);
    let value = (
        "SpareRoomRelease1",
        net.revision,
        node.namespace,
        hex(&claim.claim_bytes()),
        &survivors,
    );
    let decision = Decision::administrative(net.cluster, 65 + slot, sequence, [0; 32], &value)?;
    let votes = decision.certify(&nodes[slot])?;
    decision.verify_certificate(net, &votes)?;
    for (keeper, original) in survivors {
        let fresh = node.rpc(keeper, Request::Check(seq, obj.id.clone()), &[])?;
        if hex(&fresh) != original {
            return Err(invalid());
        }
        history::verify_receipt(node, keeper, dep, &fresh)?;
    }
    Ok(())
}

// Every voter independently checks the proposed release before signing.
// The sender is the outgoing worker. Historical page receipts do not
// substitute for the two replacement signatures in this decision.
#[derive(Deserialize)]
struct Release(String, u64, usize, String, Vec<(usize, String)>);
pub fn validate(nodes: &Nodes, slot: usize, sequence: u64, encoded: &str) -> io::Result<()> {
    let Release(tag, revision, source, raw, survivors) = serde_json::from_str(encoded)?;
    let node = nodes.get(source).ok_or_else(invalid)?;
    let net = &node.net;
    if tag != "SpareRoomRelease1"
        || revision != net.revision
        || net.voters.contains(&slot)
        || !node.eligible(slot)
        || survivors.len() != 2
    {
        return Err(invalid());
    }
    let claim = Receipt::decode_claim(&decode(&raw)?, net.cluster, net.members[slot].device)
        .map_err(|_| invalid())?;
    let dep = Dependency {
        id: claim.digest,
        kind: claim.kind,
        bytes: claim.bytes,
    };
    if history::claim(node, slot, dep)? != claim
        || u64::from_be_bytes(claim.transfer[..8].try_into().unwrap()).max(1) != sequence
    {
        return Err(invalid());
    }
    let mut zones = BTreeSet::new();
    for (keeper, signed) in survivors {
        if !net.voters.contains(&keeper)
            || !node.eligible(keeper)
            || !zones.insert(node.zone(keeper))
        {
            return Err(invalid());
        }
        history::verify_receipt(node, keeper, dep, &decode(&signed)?)?;
    }
    Ok(())
}

#[test]
fn move_only_if_capacity_gap_survives_the_move() {
    assert!(improves(800, 1000, 400, 1000, 100));
    assert!(!improves(800, 1000, 700, 1000, 100));
    assert!(!improves(800, 1000, 380, 500, 10));
    assert!(!improves(800, 1000, 0, 0, 10));
}

// Leave at least ten percentage points of quota utilization between hosts
// even after moving the object. Compare in basis points without overflowing.
fn improves(used: u64, quota: u64, remote: u64, limit: u64, bytes: u64) -> bool {
    if quota == 0 || limit == 0 {
        return false;
    }
    let local = u128::from(used.saturating_sub(bytes)) * 10000 / u128::from(quota);
    let destination = u128::from(remote.saturating_add(bytes)) * 10000 / u128::from(limit);
    local >= destination + 1000
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Plan {
    pub keepers: [usize; 2],
    pub excess: bool,
}

pub(super) fn plan(
    node: &Node,
    seq: u64,
    obj: &history::Object,
    used: u64,
    quota: u64,
) -> io::Result<Option<Plan>> {
    let dep = obj.dep()?;
    let mut copies = Vec::new();
    let mut candidates = Vec::new();
    for &worker in &node.net.voters {
        if !node.eligible(worker) {
            continue;
        }
        let receipt = node.rpc(worker, Request::Check(seq, obj.id.clone()), &[])?;
        if receipt.is_empty() {
            let status = node.status(worker)?;
            let free = status.headroom.unwrap_or_default();
            if free >= dep.bytes.saturating_add(32768)
                && improves(used, quota, status.occupied, status.quota, dep.bytes)
            {
                candidates.push((free, worker));
            }
        } else {
            history::verify_receipt(node, worker, dep, &receipt)?;
            copies.push(worker);
        }
    }
    let Some(&first) = copies.first() else {
        return Ok(None);
    };
    let distinct = |other: usize| node.zone(other) != node.zone(first);
    if let Some(second) = copies.into_iter().find(|&i| distinct(i)) {
        return Ok(Some(Plan {
            keepers: [first, second],
            excess: true,
        }));
    }
    Ok(candidates
        .into_iter()
        .filter(|&(_, i)| distinct(i))
        .max()
        .map(|(_, second)| Plan {
            keepers: [first, second],
            excess: false,
        }))
}

#[derive(Default)]
pub(super) struct Stability(std::collections::BTreeMap<[u8; 16], (Plan, std::time::Instant)>);
impl Stability {
    pub fn ready(
        &mut self,
        key: [u8; 16],
        proposal: Option<Plan>,
        now: std::time::Instant,
    ) -> Option<Plan> {
        let previous = self.0.remove(&key);
        let plan = proposal?;
        if let Some((old, since)) = previous
            && old == plan
        {
            if now.duration_since(since) >= Duration::from_secs(6 * 3600) {
                return Some(plan);
            }
            self.0.insert(key, (plan, since));
        } else if self.0.len() < 4096 {
            self.0.insert(key, (plan, now));
        }
        None
    }
}

#[test]
fn interrupted_or_changed_placement_restarts_stability_window() {
    let mut stable = Stability::default();
    let start = std::time::Instant::now();
    let delay = Duration::from_secs(6 * 3600);
    let excess = Some(Plan {
        keepers: [1, 2],
        excess: true,
    });
    let migration = Some(Plan {
        keepers: [1, 2],
        excess: false,
    });
    assert_eq!(stable.ready([0; 16], excess, start), None);
    assert_eq!(stable.ready([0; 16], None, start + delay), None);
    assert_eq!(stable.ready([0; 16], migration, start + delay), None);
    assert_eq!(stable.ready([0; 16], excess, start + delay * 2), None);
    assert_eq!(stable.ready([0; 16], excess, start + delay * 3), excess);
}
