//! Deterministic pairing transitions for the membership log. The transport
//! must authenticate the account, resolve current membership, and verify a
//! domain-separated device signature over the entire challenge. The caller
//! supplies fresh nonces, trusted Unix seconds and a quorum decision. Never
//! deserialize an Actor or a proof verdict from an untrusted request.

use std::collections::BTreeMap;

const LIFETIME_SECONDS: u64 = 300;
type Nonce = [u8; 32];
type Id = [u8; 16];

#[derive(Clone, Copy)]
pub struct Actor {
    pub account: Id,
    pub active: bool,
    pub quorum: bool,
}

impl Actor {
    fn require(self, owner: Id) -> Result<(), Error> {
        if !self.quorum {
            return Err(Error::NoQuorum);
        }
        if !self.active || self.account != owner {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: Id,
    pub key: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub cluster: Id,
    pub owner: Id,
    pub device: Device,
    pub nonce: Nonce,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    NoQuorum,
    Forbidden,
    Unknown,
    Conflict,
    InvalidTime,
    InvalidProof,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Enrolled,
    AlreadyApplied,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Status {
    Pending,
    Enrolled,
    Revoked,
}

pub struct Pairing {
    cluster: Id,
    challenges: BTreeMap<Nonce, (Challenge, Status)>,
    // Keep identity tombstones after revocation. Re-enrollment requires a
    // fresh identity and must not inherit access to retained snapshots.
    devices: BTreeMap<Id, Nonce>,
    keys: BTreeMap<[u8; 32], Id>,
}

impl Pairing {
    pub fn new(cluster: Id) -> Self {
        Self {
            cluster,
            challenges: BTreeMap::new(),
            devices: BTreeMap::new(),
            keys: BTreeMap::new(),
        }
    }

    pub fn issue(
        &mut self,
        actor: Actor,
        device: Device,
        nonce: Nonce,
        now: u64,
    ) -> Result<Challenge, Error> {
        actor.require(actor.account)?;
        if let Some(&(old, status)) = self.challenges.get(&nonce) {
            if old.owner != actor.account || old.device != device || status != Status::Pending {
                return Err(Error::Conflict);
            }
            old.check_time(now)?;
            return Ok(old);
        }
        if self.devices.contains_key(&device.id) || self.keys.contains_key(&device.key) {
            return Err(Error::Conflict);
        }
        let challenge = Challenge {
            cluster: self.cluster,
            owner: actor.account,
            device,
            nonce,
            issued_at: now,
            expires_at: now
                .checked_add(LIFETIME_SECONDS)
                .ok_or(Error::InvalidTime)?,
        };
        self.challenges.insert(nonce, (challenge, Status::Pending));
        Ok(challenge)
    }

    /// Called only on explicit account-owner confirmation. A duplicate command
    /// reports the previous result and cannot issue another enrollment.
    pub fn approve(
        &mut self,
        actor: Actor,
        request: Challenge,
        now: u64,
        verify: impl FnOnce(&Challenge) -> bool,
    ) -> Result<Outcome, Error> {
        actor.require(request.owner)?;
        let (challenge, status) = self
            .challenges
            .get_mut(&request.nonce)
            .ok_or(Error::Unknown)?;
        if *challenge != request {
            return Err(Error::Conflict);
        }
        if *status == Status::Revoked {
            return Err(Error::Revoked);
        }
        challenge.check_time(now)?;
        if !verify(challenge) {
            return Err(Error::InvalidProof);
        }
        if *status == Status::Enrolled {
            return Ok(Outcome::AlreadyApplied);
        }
        let device = challenge.device;
        // Another challenge may have committed since issuance.
        if self.devices.contains_key(&device.id) || self.keys.contains_key(&device.key) {
            return Err(Error::Conflict);
        }
        self.devices.insert(device.id, request.nonce);
        self.keys.insert(device.key, device.id);
        *status = Status::Enrolled;
        Ok(Outcome::Enrolled)
    }

    /// Cancel a pending challenge or revoke its enrolled device. A retry is
    /// harmless. Retained snapshots and their historical signatures are untouched.
    pub fn revoke(&mut self, actor: Actor, nonce: Nonce) -> Result<(), Error> {
        let (challenge, status) = self.challenges.get_mut(&nonce).ok_or(Error::Unknown)?;
        actor.require(challenge.owner)?;
        *status = Status::Revoked;
        Ok(())
    }

    /// Also require current account membership and a verified peer certificate
    /// for this cluster before authorizing a peer operation.
    pub fn active(&self, account: Id, device: Device) -> bool {
        self.devices
            .get(&device.id)
            .and_then(|nonce| self.challenges.get(nonce))
            .is_some_and(|(c, s)| {
                *s == Status::Enrolled && c.owner == account && c.device == device
            })
    }
}

impl Challenge {
    fn check_time(&self, now: u64) -> Result<(), Error> {
        if now < self.issued_at || now >= self.expires_at {
            return Err(Error::InvalidTime);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuance_does_not_authorize_peer_access() {
        let mut registry = Pairing::new([1; 16]);
        let owner = Actor {
            account: [2; 16],
            active: true,
            quorum: true,
        };
        let device = Device {
            id: [3; 16],
            key: [4; 32],
        };
        let challenge = registry.issue(owner, device, [5; 32], 100).unwrap();
        assert!(!registry.active(owner.account, device));
        assert_eq!(
            registry.approve(owner, challenge, 101, |_| false),
            Err(Error::InvalidProof)
        );
        assert!(!registry.active(owner.account, device));
        assert_eq!(
            registry.approve(owner, challenge, 102, |c| *c == challenge),
            Ok(Outcome::Enrolled)
        );
        assert!(registry.active(owner.account, device));
    }
    const OWNER: Actor = Actor {
        account: [2; 16],
        active: true,
        quorum: true,
    };
    const DEVICE: Device = Device {
        id: [3; 16],
        key: [4; 32],
    };
    const NONCE: Nonce = [5; 32];

    #[test]
    fn exact_bindings_and_deadline_are_enforced() {
        let mut r = Pairing::new([1; 16]);
        let c = r.issue(OWNER, DEVICE, NONCE, 10).unwrap();
        assert_eq!(r.issue(OWNER, DEVICE, NONCE, 20), Ok(c));
        for invalid in [
            Challenge {
                cluster: [9; 16],
                ..c
            },
            Challenge {
                owner: [9; 16],
                ..c
            },
            Challenge {
                nonce: [9; 32],
                ..c
            },
            Challenge {
                device: Device {
                    key: [9; 32],
                    ..DEVICE
                },
                ..c
            },
            Challenge {
                device: Device {
                    id: [9; 16],
                    ..DEVICE
                },
                ..c
            },
            Challenge {
                expires_at: 999,
                ..c
            },
        ] {
            assert!(r.approve(OWNER, invalid, 11, |_| true).is_err());
        }
        for now in [9, 310, u64::MAX] {
            assert_eq!(r.approve(OWNER, c, now, |_| true), Err(Error::InvalidTime));
        }
        assert!(!r.active(OWNER.account, DEVICE));
    }

    #[test]
    fn admission_requires_owner_and_quorum_at_commit() {
        let mut r = Pairing::new([1; 16]);
        let c = r.issue(OWNER, DEVICE, NONCE, 10).unwrap();
        let minority = Actor {
            quorum: false,
            ..OWNER
        };
        assert_eq!(r.issue(minority, DEVICE, [6; 32], 11), Err(Error::NoQuorum));
        for actor in [
            minority,
            Actor {
                active: false,
                ..OWNER
            },
            Actor {
                account: [8; 16],
                ..OWNER
            },
        ] {
            assert!(r.approve(actor, c, 11, |_| true).is_err());
            assert!(r.revoke(actor, NONCE).is_err());
        }
        r.revoke(OWNER, NONCE).unwrap();
        assert_eq!(r.approve(OWNER, c, 12, |_| true), Err(Error::Revoked));
    }

    #[test]
    fn only_one_enrollment_and_no_resurrection_after_revocation() {
        let mut r = Pairing::new([1; 16]);
        let c = r.issue(OWNER, DEVICE, NONCE, 10).unwrap();
        let other = Actor {
            account: [8; 16],
            ..OWNER
        };
        let collision = r
            .issue(
                other,
                Device {
                    id: [9; 16],
                    ..DEVICE
                },
                [6; 32],
                10,
            )
            .unwrap();
        assert_eq!(r.approve(OWNER, c, 11, |_| true), Ok(Outcome::Enrolled));
        assert_eq!(
            r.approve(OWNER, c, 12, |_| true),
            Ok(Outcome::AlreadyApplied)
        );
        assert!(!r.active(other.account, DEVICE));
        assert!(!r.active(
            OWNER.account,
            Device {
                key: [1; 32],
                ..DEVICE
            }
        ));
        r.revoke(OWNER, NONCE).unwrap();
        r.revoke(OWNER, NONCE).unwrap();
        assert!(!r.active(OWNER.account, DEVICE));
        assert_eq!(r.approve(OWNER, c, 13, |_| true), Err(Error::Revoked));
        assert_eq!(
            r.approve(other, collision, 13, |_| true),
            Err(Error::Conflict)
        );
        assert_eq!(
            r.issue(
                OWNER,
                Device {
                    key: [8; 32],
                    ..DEVICE
                },
                [9; 32],
                14
            ),
            Err(Error::Conflict)
        );
    }
}
