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
    let net = &node.net;
    if Some(slot) != net.local || net.voters.contains(&slot) || !node.eligible(slot) {
        return Err(invalid());
    }
    let dep = obj.dep()?;
    let claim = history::claim(node, slot, dep)?;
    let mut survivors = vec![];
    for &keeper in &net.voters {
        if !node.eligible(keeper) {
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
