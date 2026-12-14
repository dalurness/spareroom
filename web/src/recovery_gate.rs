//! Select authorized replicas for an object in a published snapshot.
//! This module does not authenticate browsers, commit snapshots or register routes.
use crate::download::Grant;
use spareroom_protocol::{
    envelope::MAX_ENVELOPE,
    head::{Dependency, HeadError, Scope, VerifiedHead},
    receipt::{ObjectKind, Receipt, VerifyingKey},
};
use std::collections::BTreeMap;

type Id = [u8; 16];
const GRANT_SECONDS: u64 = 30;
const MAX_CANDIDATES: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Gateway {
    pub owner: Id,
    pub device: Id,
}

/// Construct from verified server-side session state, not HTTP parameters.
#[derive(Clone, Copy)]
pub struct ReadSession {
    pub cluster: Id,
    pub account: Id,
    pub gateway: Gateway,
    pub expires: u64,
}

pub struct ReadRequest {
    pub kind: ObjectKind,
    pub id: [u8; 32],
}

pub struct Replica<'a> {
    /// Account/source scope authorized by the committed allocation record.
    pub scope: Scope,
    /// Exact current allocation from the trusted placement view.
    pub allocation: Receipt,
    pub worker_owner: Id,
    pub worker_key: &'a VerifyingKey,
    pub signed_receipt: &'a [u8],
    pub current_zone_revision: u64,
    /// False for unreachable, quarantined, revoked or pending-release workers or copies.
    pub servable: bool,
    /// Do not issue a grant beyond the lifetime of the consulted placement view.
    pub valid_until: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ReadError {
    Denied,
    Unavailable,
}

pub struct ReadView {
    head: VerifiedHead,
    inventory: BTreeMap<[u8; 32], Dependency>,
}

impl ReadView {
    /// The caller supplies a retained, published head from trusted cluster state.
    /// This function authenticates the inventory commitment, not publication itself.
    pub fn from_published(
        head: VerifiedHead,
        inventory: impl IntoIterator<Item = Dependency>,
    ) -> Result<Self, HeadError> {
        let mut entries = BTreeMap::new();
        for dep in inventory {
            if !(1..=MAX_ENVELOPE as u64).contains(&dep.bytes)
                || entries
                    .insert(dep.id, dep)
                    .is_some_and(|earlier| earlier != dep)
            {
                return Err(HeadError::InvalidDependency);
            }
        }
        head.check_inventory(entries.values().copied())?;
        Ok(Self {
            head,
            inventory: entries,
        })
    }

    /// Resolve against one coherent placement view. Read grants never authorize
    /// writes, release, or a different object. Re-evaluate on a retry from a new view.
    pub fn resolve<'a>(
        &self,
        gateway: Gateway,
        session: ReadSession,
        request: ReadRequest,
        now: u64,
        replicas: impl IntoIterator<Item = Replica<'a>>,
    ) -> Result<Vec<Grant>, ReadError> {
        let scope = self.head.head().scope;
        if session.cluster != scope.cluster
            || session.account != scope.account
            || session.gateway != gateway
            || now >= session.expires
        {
            return Err(ReadError::Denied);
        }
        // Match kind and digest, and derive length from the signed snapshot;
        // the browser does not get to choose how many bytes the peer will send.
        let object = self
            .inventory
            .get(&request.id)
            .filter(|dep| dep.kind == request.kind)
            .ok_or(ReadError::Denied)?;
        let mut candidates = BTreeMap::new();
        for replica in replicas {
            let claim = replica.allocation;
            if replica.scope != scope
                || !replica.servable
                || now >= replica.valid_until
                || claim.cluster != scope.cluster
                || claim.worker == gateway.device
                || claim.worker == scope.source
                || claim.kind != object.kind
                || claim.digest != object.id
                || claim.bytes != object.bytes
                || claim.zone_revision != replica.current_zone_revision
                || Receipt::verify(
                    replica.signed_receipt,
                    claim.cluster,
                    claim.worker,
                    replica.worker_key,
                ) != Ok(claim)
            {
                continue;
            }
            let expires = session
                .expires
                .min(replica.valid_until)
                .min(now.saturating_add(GRANT_SECONDS));
            // The placement view should identify one owner per worker. Treat
            // contradictory valid rows for the same worker as unavailable.
            match candidates.entry(claim.worker) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(Some((replica.worker_owner, expires)));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if let Some((owner, existing_expiry)) = slot.get_mut() {
                        if *owner != replica.worker_owner {
                            slot.insert(None);
                        } else {
                            *existing_expiry = (*existing_expiry).min(expires);
                        }
                    }
                }
            }
        }
        let grants: Vec<_> = candidates
            .into_iter()
            .filter_map(|(worker, details)| {
                details.map(|(worker_owner, expires)| Grant {
                    cluster: scope.cluster,
                    requester_owner: gateway.owner,
                    requester: gateway.device,
                    worker_owner,
                    worker,
                    object: *object,
                    expires,
                })
            })
            .take(MAX_CANDIDATES)
            .collect();
        if grants.is_empty() {
            return Err(ReadError::Unavailable);
        }
        Ok(grants)
    }
}

#[cfg(test)]
mod tests;
