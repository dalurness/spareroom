//! Proof of possession of the account recovery key. No login routes, cookies,
//! key-bundle unlock, or account lookup are implemented here.
use crate::recovery_gate::{Gateway, ReadSession};
use spareroom_protocol::receipt::VerifyingKey;
use std::collections::BTreeMap;

type Id = [u8; 16];
pub type Nonce = [u8; 32];
const CHALLENGE_TTL: u64 = 60;
const SESSION_TTL: u64 = 600;
const MAX_PENDING: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flow {
    pub cluster: Id,
    pub account: Id,
    pub gateway: Gateway,
    /// A private, random pre-authentication flow identifier, checked by the caller.
    pub id: [u8; 32],
}

/// A current recovery-key record from trusted local account state.
#[derive(Clone, Copy)]
pub struct AccountKey {
    pub cluster: Id,
    pub account: Id,
    pub revision: u64,
    pub active: bool,
    pub public: VerifyingKey,
}

impl AccountKey {
    fn authorizes(&self, flow: Flow, revision: u64, public: VerifyingKey) -> bool {
        self.active
            && self.cluster == flow.cluster
            && self.account == flow.account
            && self.revision == revision
            && self.public == public
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub flow: Flow,
    pub revision: u64,
    pub nonce: Nonce,
    pub expires: u64,
}

impl Challenge {
    /// Exact bytes signed by the browser after validating all challenge fields.
    pub fn message(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(162);
        bytes.extend_from_slice(b"SpareRoomReadAuth");
        bytes.push(1);
        bytes.extend_from_slice(&self.flow.cluster);
        bytes.extend_from_slice(&self.flow.account);
        bytes.extend_from_slice(&self.flow.gateway.owner);
        bytes.extend_from_slice(&self.flow.gateway.device);
        bytes.extend_from_slice(&self.flow.id);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.extend_from_slice(&self.expires.to_be_bytes());
        bytes
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum LoginError {
    Denied,
    Unavailable,
}

struct Pending {
    challenge: Challenge,
    key: VerifyingKey,
    issued: u64,
}

#[derive(Default)]
pub struct ChallengeBook {
    pending: BTreeMap<Nonce, Pending>,
}

impl ChallengeBook {
    /// The caller has already established a private flow, enforced rate limits
    /// and resolved the account record. A restart invalidates all pending proofs.
    pub fn issue(
        &mut self,
        flow: Flow,
        account: AccountKey,
        now: u64,
    ) -> Result<Challenge, LoginError> {
        if !account.authorizes(flow, account.revision, account.public) || account.public.is_weak() {
            return Err(LoginError::Denied);
        }
        self.pending
            .retain(|_, p| p.issued <= now && now < p.challenge.expires);
        if self.pending.len() >= MAX_PENDING {
            return Err(LoginError::Unavailable);
        }
        let expires = now
            .checked_add(CHALLENGE_TTL)
            .ok_or(LoginError::Unavailable)?;
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| LoginError::Unavailable)?;
        let challenge = Challenge {
            flow,
            revision: account.revision,
            nonce,
            expires,
        };
        let std::collections::btree_map::Entry::Vacant(slot) = self.pending.entry(nonce) else {
            return Err(LoginError::Unavailable);
        };
        slot.insert(Pending {
            challenge,
            key: account.public,
            issued: now,
        });
        Ok(challenge)
    }

    /// Same-flow attempts consume the challenge even if invalid. Another
    /// browser flow cannot consume it. No caller-provided public key is trusted.
    pub fn finish(
        &mut self,
        nonce: Nonce,
        flow: Flow,
        current: AccountKey,
        signature: [u8; 64],
        now: u64,
    ) -> Result<AuthorizedRead, LoginError> {
        if self
            .pending
            .get(&nonce)
            .is_none_or(|p| p.challenge.flow != flow)
        {
            return Err(LoginError::Denied);
        }
        let p = self.pending.remove(&nonce).ok_or(LoginError::Denied)?;
        if now < p.issued
            || now >= p.challenge.expires
            || !current.authorizes(flow, p.challenge.revision, p.key)
        {
            return Err(LoginError::Denied);
        }
        p.key
            .verify_strict(
                &p.challenge.message(),
                &spareroom_protocol::receipt::Signature::from_bytes(&signature),
            )
            .map_err(|_| LoginError::Denied)?;
        let expires = now
            .checked_add(SESSION_TTL)
            .ok_or(LoginError::Unavailable)?;
        Ok(AuthorizedRead {
            flow,
            revision: p.challenge.revision,
            key: p.key,
            issued: now,
            expires,
        })
    }
}

/// This is server-side authorization, not a browser bearer token.
pub struct AuthorizedRead {
    flow: Flow,
    revision: u64,
    key: VerifyingKey,
    issued: u64,
    expires: u64,
}

impl AuthorizedRead {
    /// Recheck the current account key and gateway before each read.
    pub fn session(
        &self,
        gateway: Gateway,
        current: AccountKey,
        now: u64,
    ) -> Result<ReadSession, LoginError> {
        if gateway != self.flow.gateway
            || now < self.issued
            || now >= self.expires
            || !current.authorizes(self.flow, self.revision, self.key)
        {
            return Err(LoginError::Denied);
        }
        Ok(ReadSession {
            cluster: self.flow.cluster,
            account: self.flow.account,
            gateway,
            expires: self.expires,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spareroom_protocol::receipt::{Signer, SigningKey};

    const GATE: Gateway = Gateway {
        owner: [1; 16],
        device: [2; 16],
    };
    const FLOW: Flow = Flow {
        cluster: [3; 16],
        account: [4; 16],
        gateway: GATE,
        id: [5; 32],
    };

    fn keys() -> (SigningKey, AccountKey) {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = SigningKey::from_bytes(&seed);
        let record = AccountKey {
            cluster: FLOW.cluster,
            account: FLOW.account,
            revision: 9,
            active: true,
            public: key.verifying_key(),
        };
        (key, record)
    }

    #[test]
    fn canonical_v1_offsets_cover_the_entire_read_scope() {
        let challenge = Challenge {
            flow: FLOW,
            nonce: [6; 32],
            revision: 7,
            expires: 100,
        };
        let b = challenge.message();
        assert_eq!(b.len(), 162);
        assert_eq!(&b[..18], b"SpareRoomReadAuth\x01");
        assert_eq!(&b[18..34], &FLOW.cluster);
        assert_eq!(&b[34..50], &FLOW.account);
        assert_eq!(&b[50..66], &GATE.owner);
        assert_eq!(&b[66..82], &GATE.device);
        assert_eq!(&b[82..114], &FLOW.id);
        assert_eq!(&b[114..146], &challenge.nonce);
        assert_eq!(&b[146..154], &7u64.to_be_bytes());
        assert_eq!(&b[154..], &100u64.to_be_bytes());
    }

    #[test]
    fn accepts_independent_webcrypto_proof_vector() {
        fn decode<const N: usize>(input: &str) -> [u8; N] {
            assert_eq!(input.len(), N * 2);
            std::array::from_fn(|i| u8::from_str_radix(&input[2 * i..2 * i + 2], 16).unwrap())
        }
        // Generated with Node WebCrypto through recovery-proof.mjs.
        // The ephemeral browser private key was never exported.
        let key = VerifyingKey::from_bytes(&decode(
            "39d3ec9d4e7aefe4d0e8ee55286ae0022c96f44495b6e19d7df2ec0577ccc22b",
        ))
        .unwrap();
        let signature = decode(
            "fbea4ef1990a353deb540e79fbf80307518865d810bbefd6a545b25848e50bf8d51b8942ffd2a5d9508d30e9d0588973a91c3a4f28e21dac20320ec117ed330a",
        );
        let c = Challenge {
            flow: FLOW,
            revision: 7,
            nonce: [6; 32],
            expires: 100,
        };
        let current = AccountKey {
            cluster: FLOW.cluster,
            account: FLOW.account,
            revision: 7,
            active: true,
            public: key,
        };
        let mut book = ChallengeBook::default();
        book.pending.insert(
            c.nonce,
            Pending {
                challenge: c,
                key,
                issued: 40,
            },
        );
        let authorization = book.finish(c.nonce, FLOW, current, signature, 41).unwrap();
        assert_eq!(
            authorization.session(GATE, current, 42).unwrap().account,
            FLOW.account
        );
    }

    #[test]
    fn a_proof_yields_only_one_scoped_session() {
        let (signer, record) = keys();
        let mut book = ChallengeBook::default();
        let c = book.issue(FLOW, record, 20).unwrap();
        let sig = signer.sign(&c.message()).to_bytes();
        let other_flow = Flow {
            id: [9; 32],
            ..FLOW
        };
        assert!(matches!(
            book.finish(c.nonce, other_flow, record, sig, 21),
            Err(LoginError::Denied)
        ));
        let authorized = book.finish(c.nonce, FLOW, record, sig, 22).unwrap();
        assert!(matches!(
            book.finish(c.nonce, FLOW, record, sig, 22),
            Err(LoginError::Denied)
        ));
        let session = authorized.session(GATE, record, 23).unwrap();
        assert_eq!(session.account, FLOW.account);
        assert_eq!(session.cluster, FLOW.cluster);
        let other_gateway = Gateway {
            device: [9; 16],
            ..GATE
        };
        assert!(matches!(
            authorized.session(other_gateway, record, 23),
            Err(LoginError::Denied)
        ));
        assert!(matches!(
            authorized.session(GATE, record, session.expires),
            Err(LoginError::Denied)
        ));
        assert!(matches!(
            authorized.session(
                GATE,
                AccountKey {
                    revision: 10,
                    ..record
                },
                23
            ),
            Err(LoginError::Denied)
        ));
        assert!(matches!(
            authorized.session(
                GATE,
                AccountKey {
                    active: false,
                    ..record
                },
                23
            ),
            Err(LoginError::Denied)
        ));
    }

    #[test]
    fn expiration_rotation_and_tampering_fail_closed() {
        let (signer, record) = keys();
        let mut book = ChallengeBook::default();
        let expired = book.issue(FLOW, record, 20).unwrap();
        let sig = signer.sign(&expired.message()).to_bytes();
        assert!(matches!(
            book.finish(expired.nonce, FLOW, record, sig, expired.expires),
            Err(LoginError::Denied)
        ));
        let rotated = book.issue(FLOW, record, 80).unwrap();
        let sig = signer.sign(&rotated.message()).to_bytes();
        assert!(matches!(
            book.finish(
                rotated.nonce,
                FLOW,
                AccountKey {
                    revision: 10,
                    ..record
                },
                sig,
                81
            ),
            Err(LoginError::Denied)
        ));
        let c = book.issue(FLOW, record, 101).unwrap();
        let wrong = Challenge {
            expires: c.expires + 1,
            ..c
        };
        assert!(matches!(
            book.finish(
                c.nonce,
                FLOW,
                record,
                signer.sign(&wrong.message()).to_bytes(),
                102
            ),
            Err(LoginError::Denied)
        ));
        assert!(matches!(
            book.finish(
                c.nonce,
                FLOW,
                record,
                signer.sign(&c.message()).to_bytes(),
                102
            ),
            Err(LoginError::Denied)
        ));
    }
}
