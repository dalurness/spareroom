//! One registry per cluster. Replay the authenticated membership and pairing
//! log in commit order. Actor IDs and quorum decisions are trusted metadata,
//! never caller-supplied request fields. The TLS layer must validate the
//! certificate chain and peer possession before passing the actual leaf DER.

use crate::device_proof;
use crate::membership::{AccountId, Command, Membership, Rejected};
use crate::pairing::{Actor, Challenge, Device, Error, Outcome, Pairing};
use std::collections::BTreeMap;

struct Binding {
    device: Device,
    leaf: Box<[u8]>,
}

pub struct Registry {
    membership: Membership,
    pairing: Pairing,
    // Keep revoked certificates reserved, like device and signing identities.
    bindings: BTreeMap<[u8; 16], Binding>,
}

impl Registry {
    /// Construct during bootstrap or before replaying the pairing log.
    pub fn new(membership: Membership) -> Self {
        Self {
            pairing: Pairing::new(membership.cluster()),
            membership,
            bindings: BTreeMap::new(),
        }
    }

    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    pub fn apply(
        &mut self,
        now: u64,
        quorum_committed: bool,
        command: Command<'_>,
    ) -> Result<(), Rejected> {
        self.membership.apply(now, quorum_committed, command)
    }

    fn actor(&self, account: AccountId, quorum: bool) -> Actor {
        Actor {
            account,
            active: self.membership.account(account).is_some(),
            quorum,
        }
    }

    pub fn issue(
        &mut self,
        owner: AccountId,
        quorum: bool,
        device: Device,
        nonce: [u8; 32],
        now: u64,
    ) -> Result<Challenge, Error> {
        self.pairing
            .issue(self.actor(owner, quorum), device, nonce, now)
    }

    /// The owner must have confirmed this exact enrollment. For replicated
    /// replay, record the validated DER bytes and signature in the command.
    pub fn approve(
        &mut self,
        owner: AccountId,
        quorum: bool,
        challenge: Challenge,
        now: u64,
        leaf_der: &[u8],
        signature: &[u8; 64],
    ) -> Result<Outcome, Error> {
        self.commit_binding(
            self.actor(owner, quorum),
            challenge,
            now,
            leaf_der,
            |current| device_proof::verify(current, leaf_der, signature),
        )
    }

    fn commit_binding(
        &mut self,
        actor: Actor,
        challenge: Challenge,
        now: u64,
        leaf: &[u8],
        verify: impl FnOnce(&Challenge) -> bool,
    ) -> Result<Outcome, Error> {
        if leaf.is_empty() {
            return Err(Error::InvalidProof);
        }
        let device = challenge.device;
        if let Some(existing) = self.bindings.get(&device.id) {
            if existing.device != device || existing.leaf.as_ref() != leaf {
                return Err(Error::Conflict);
            }
        } else if self.bindings.values().any(|b| b.leaf.as_ref() == leaf) {
            return Err(Error::Conflict);
        }
        let result = self.pairing.approve(actor, challenge, now, verify)?;
        if result == Outcome::Enrolled {
            self.bindings.insert(
                device.id,
                Binding {
                    device,
                    leaf: leaf.into(),
                },
            );
        }
        Ok(result)
    }

    pub fn revoke(&mut self, owner: AccountId, quorum: bool, nonce: [u8; 32]) -> Result<(), Error> {
        self.pairing.revoke(self.actor(owner, quorum), nonce)
    }

    /// Check every peer operation, including requests on reused connections.
    /// Callers still enforce resource-specific permissions and quota separately.
    pub fn authorize(
        &self,
        cluster: [u8; 16],
        owner: AccountId,
        worker: [u8; 16],
        leaf_der: &[u8],
    ) -> Option<Device> {
        if self.membership.cluster() != cluster {
            return None;
        }
        self.membership.account(owner)?;
        let binding = self.bindings.get(&worker)?;
        (binding.leaf.as_ref() == leaf_der && self.pairing.active(owner, binding.device))
            .then_some(binding.device)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const OWNER: AccountId = [1; 16];
    const CLUSTER: [u8; 16] = [2; 16];
    const DEVICE: Device = Device {
        id: [3; 16],
        key: [4; 32],
    };
    const NONCE: [u8; 32] = [5; 32];
    const LEAF: &[u8] = b"synthetic validated leaf";

    fn fresh() -> Registry {
        Registry::new(Membership::initialize(CLUSTER, OWNER, "owner", [6; 32]).unwrap())
    }

    #[test]
    fn membership_and_a_pending_challenge_do_not_authorize_tls() {
        let mut r = fresh();
        assert_eq!(
            r.issue([9; 16], true, DEVICE, NONCE, 1),
            Err(Error::Forbidden)
        );
        assert_eq!(
            r.issue(OWNER, false, DEVICE, NONCE, 1),
            Err(Error::NoQuorum)
        );
        let c = r.issue(OWNER, true, DEVICE, NONCE, 1).unwrap();
        assert_eq!(
            r.approve(OWNER, true, c, 2, LEAF, &[0; 64]),
            Err(Error::InvalidProof)
        );
        assert_eq!(r.authorize(CLUSTER, OWNER, DEVICE.id, LEAF), None);
    }
    #[test]
    fn retries_cannot_rebind_and_revocation_blocks_existing_connections() {
        let mut r = fresh();
        let c = r.issue(OWNER, true, DEVICE, NONCE, 1).unwrap();
        let actor = r.actor(OWNER, true);
        assert_eq!(
            r.commit_binding(actor, c, 2, LEAF, |_| true),
            Ok(Outcome::Enrolled)
        );
        assert_eq!(
            r.commit_binding(actor, c, 2, LEAF, |_| true),
            Ok(Outcome::AlreadyApplied)
        );
        assert_eq!(
            r.commit_binding(actor, c, 3, b"replacement", |_| true),
            Err(Error::Conflict)
        );
        assert_eq!(r.authorize(CLUSTER, OWNER, DEVICE.id, LEAF), Some(DEVICE));
        assert_eq!(r.authorize([9; 16], OWNER, DEVICE.id, LEAF), None);
        assert_eq!(r.authorize(CLUSTER, [9; 16], DEVICE.id, LEAF), None);
        assert_eq!(r.authorize(CLUSTER, OWNER, [9; 16], LEAF), None);
        assert_eq!(r.authorize(CLUSTER, OWNER, DEVICE.id, b"replacement"), None);
        assert_eq!(r.revoke(OWNER, false, NONCE), Err(Error::NoQuorum));
        assert_eq!(r.authorize(CLUSTER, OWNER, DEVICE.id, LEAF), Some(DEVICE));
        r.revoke(OWNER, true, NONCE).unwrap();
        assert_eq!(r.authorize(CLUSTER, OWNER, DEVICE.id, LEAF), None);
        assert_eq!(
            r.commit_binding(actor, c, 4, LEAF, |_| true),
            Err(Error::Revoked)
        );
    }

    #[test]
    fn one_leaf_cannot_enroll_a_second_device_even_after_revocation() {
        let mut r = fresh();
        let actor = r.actor(OWNER, true);
        let c = r.issue(OWNER, true, DEVICE, NONCE, 1).unwrap();
        r.commit_binding(actor, c, 2, LEAF, |_| true).unwrap();
        let other = Device {
            id: [7; 16],
            key: [8; 32],
        };
        let second = r.issue(OWNER, true, other, [8; 32], 3).unwrap();
        assert_eq!(
            r.commit_binding(actor, second, 4, LEAF, |_| true),
            Err(Error::Conflict)
        );
        r.revoke(OWNER, true, NONCE).unwrap();
        assert_eq!(
            r.commit_binding(actor, second, 5, LEAF, |_| true),
            Err(Error::Conflict)
        );
        assert_eq!(
            r.commit_binding(actor, second, 6, b"new", |_| true),
            Ok(Outcome::Enrolled)
        );
    }
}
