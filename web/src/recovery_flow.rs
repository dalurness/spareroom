//! Recovery gateway state machine. The HTTP adapter must still enforce origin,
//! cookie, request size and per-client rate controls. No routes are installed.
use crate::{
    recovery_catalog::durable::DurableCatalog,
    recovery_gate::{Gateway, ReadSession},
    recovery_login::{AuthorizedRead, Challenge, ChallengeBook, Flow, LoginError, Nonce},
};
use std::collections::{BTreeMap, VecDeque};

type Id = [u8; 16];
/// A verified local view. The HTTP layer can overlay a quorum-certified
/// browser key change while retaining the original signed account record.
pub trait Directory {
    fn cluster(&self) -> Id;
    fn lookup(&self, login: &str) -> Option<(&[u8], crate::recovery_login::AccountKey)>;
    fn current_key(&self, account: Id) -> Option<crate::recovery_login::AccountKey>;
}
impl Directory for DurableCatalog {
    fn cluster(&self) -> Id {
        self.cluster()
    }
    fn lookup(&self, login: &str) -> Option<(&[u8], crate::recovery_login::AccountKey)> {
        self.lookup(login)
    }
    fn current_key(&self, account: Id) -> Option<crate::recovery_login::AccountKey> {
        self.current_key(account)
    }
}
const CONSENT_TTL: u64 = 120;
const IDLE_TTL: u64 = 120;
const RATE_SECONDS: u64 = 60;
// Global backstops. The HTTP adapter also limits each client separately.
const LOOKUPS_PER_WINDOW: usize = 120;
const MAX_PREFLOWS: usize = 1024;
const MAX_SESSIONS: usize = 256;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Ticket([u8; 32]);

impl Ticket {
    pub fn from_cookie_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn cookie_bytes(self) -> [u8; 32] {
        self.0
    }

    fn random() -> Result<Self, LoginError> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|_| LoginError::Unavailable)?;
        Ok(Self(bytes))
    }
}

struct Pending {
    issued: u64,
    expires: u64,
    challenge: Option<Challenge>,
}

struct Session {
    account: Id,
    proof: AuthorizedRead,
    last_use: u64,
    expires: u64,
}

pub struct Start {
    pub sealed_bundle: Vec<u8>,
    pub challenge: Challenge,
    /// Replica availability alone is not a proof of quorum freshness.
    pub freshness_verified: bool,
}

pub struct RecoveryFlow {
    cluster: Id,
    gateway: Gateway,
    pending: BTreeMap<Ticket, Pending>,
    sessions: BTreeMap<Ticket, Session>,
    lookups: VecDeque<u64>,
    book: ChallengeBook,
}

impl RecoveryFlow {
    pub fn new(cluster: Id, gateway: Gateway) -> Self {
        Self {
            cluster,
            gateway,
            pending: BTreeMap::new(),
            sessions: BTreeMap::new(),
            lookups: VecDeque::new(),
            book: ChallengeBook::default(),
        }
    }

    fn prune(&mut self, now: u64) {
        self.pending
            .retain(|_, p| p.issued <= now && now < p.expires);
        self.sessions.retain(|_, s| session_is_live(s, now));
        if self.lookups.back().is_some_and(|&last| last > now) {
            // Clock rollback invalidates sessions, but must not reset a rate
            // bucket and allow additional guesses.
            return;
        }
        while self
            .lookups
            .front()
            .is_some_and(|&t| now.saturating_sub(t) >= RATE_SECONDS)
        {
            self.lookups.pop_front();
        }
    }

    fn ticket(&self) -> Result<Ticket, LoginError> {
        let ticket = Ticket::random()?;
        if self.pending.contains_key(&ticket) || self.sessions.contains_key(&ticket) {
            return Err(LoginError::Unavailable);
        }
        Ok(ticket)
    }

    /// Call only after a same-origin POST explicitly accepting the warning.
    /// A GET that shows the warning never creates a server-side flow.
    pub fn accept_warning(&mut self, now: u64) -> Result<Ticket, LoginError> {
        self.prune(now);
        if self.pending.len() >= MAX_PREFLOWS {
            return Err(LoginError::Unavailable);
        }
        let ticket = self.ticket()?;
        let expires = now
            .checked_add(CONSENT_TTL)
            .ok_or(LoginError::Unavailable)?;
        self.pending.insert(
            ticket,
            Pending {
                issued: now,
                expires,
                challenge: None,
            },
        );
        Ok(ticket)
    }

    /// Choose the catalog from the server-side binding. Call finish/read to
    /// verify the session itself before disclosing anything.
    pub fn bound_account(&self, ticket: Ticket) -> Option<Id> {
        self.sessions
            .get(&ticket)
            .map(|session| session.account)
            .or_else(|| {
                self.pending
                    .get(&ticket)?
                    .challenge
                    .map(|challenge| challenge.flow.account)
            })
    }

    pub fn awaiting_lookup(&mut self, ticket: Ticket, now: u64) -> bool {
        self.prune(now);
        self.pending
            .get(&ticket)
            .is_some_and(|pending| pending.challenge.is_none())
    }

    pub fn start(
        &mut self,
        consent: Ticket,
        login: &str,
        catalog: &impl Directory,
        now: u64,
    ) -> Result<Start, LoginError> {
        self.prune(now);
        if self.lookups.len() >= LOOKUPS_PER_WINDOW
            || self.lookups.back().is_some_and(|&last| last > now)
        {
            return Err(LoginError::Unavailable);
        }
        // A consent ticket grants exactly one lookup, including misses.
        let pending = self.pending.remove(&consent).ok_or(LoginError::Denied)?;
        if pending.challenge.is_some() || catalog.cluster() != self.cluster {
            return Err(LoginError::Denied);
        }
        self.lookups.push_back(now);
        let (bundle, account) = catalog.lookup(login).ok_or(LoginError::Denied)?;
        // This separate ID is public in the signed challenge, unlike the
        // cookie. Do not reuse an active token as the public ID.
        let flow_id = self.ticket()?;
        if flow_id == consent {
            return Err(LoginError::Unavailable);
        }
        let flow = Flow {
            cluster: self.cluster,
            account: account.account,
            gateway: self.gateway,
            id: flow_id.0,
        };
        let challenge = self.book.issue(flow, account, now)?;
        self.pending.insert(
            consent,
            Pending {
                issued: now,
                expires: challenge.expires,
                challenge: Some(challenge),
            },
        );
        Ok(Start {
            sealed_bundle: bundle.to_vec(),
            challenge,
            freshness_verified: false,
        })
    }

    pub fn finish(
        &mut self,
        consent: Ticket,
        nonce: Nonce,
        signature: [u8; 64],
        catalog: &impl Directory,
        now: u64,
    ) -> Result<Ticket, LoginError> {
        self.prune(now);
        let challenge = self
            .pending
            .remove(&consent)
            .and_then(|p| p.challenge)
            .ok_or(LoginError::Denied)?;
        if catalog.cluster() != self.cluster || nonce != challenge.nonce {
            return Err(LoginError::Denied);
        }
        let key = catalog
            .current_key(challenge.flow.account)
            .ok_or(LoginError::Denied)?;
        let proof = self
            .book
            .finish(nonce, challenge.flow, key, signature, now)?;
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(LoginError::Unavailable);
        }
        let ticket = self.ticket()?;
        if ticket == consent {
            return Err(LoginError::Unavailable);
        }
        let session = proof.session(self.gateway, key, now)?;
        self.sessions.insert(
            ticket,
            Session {
                account: challenge.flow.account,
                proof,
                last_use: now,
                expires: session.expires,
            },
        );
        Ok(ticket)
    }

    /// Authorize only the account bound to the session, never a request-supplied
    /// account. Call again for every head or object. Do not persist the result.
    pub fn read(
        &mut self,
        ticket: Ticket,
        catalog: &impl Directory,
        now: u64,
    ) -> Result<ReadSession, LoginError> {
        self.prune(now);
        let entry = self.sessions.get_mut(&ticket).ok_or(LoginError::Denied)?;
        let allowed = catalog
            .current_key(entry.account)
            .ok_or(LoginError::Denied)
            .and_then(|key| entry.proof.session(self.gateway, key, now));
        if allowed.is_err() {
            self.sessions.remove(&ticket);
        } else {
            entry.last_use = now;
        }
        allowed
    }

    pub fn logout(&mut self, ticket: Ticket) {
        self.pending.remove(&ticket);
        self.sessions.remove(&ticket);
    }
}

fn session_is_live(session: &Session, now: u64) -> bool {
    session.last_use <= now && now < session.expires && now - session.last_use < IDLE_TTL
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_catalog::{Credential, RecoveryRecord};
    use spareroom_protocol::receipt::{Signer, SigningKey};

    const CLUSTER: Id = [1; 16];
    const ACCOUNT: Id = [2; 16];
    const GATEWAY: Gateway = Gateway {
        owner: [3; 16],
        device: [4; 16],
    };

    struct Fixture {
        _dir: tempfile::TempDir,
        catalog: DurableCatalog,
        authority: SigningKey,
        key: SigningKey,
        record: RecoveryRecord,
        flow: RecoveryFlow,
    }
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let authority = SigningKey::from_bytes(&[5; 32]);
        let key = SigningKey::from_bytes(&[6; 32]);
        let record = RecoveryRecord {
            cluster: CLUSTER,
            account: ACCOUNT,
            revision: 1,
            login: "demo".into(),
            credential: Some(Credential {
                public: key.verifying_key(),
                sealed_bundle: vec![7, 8, 9],
            }),
        };
        let mut catalog = DurableCatalog::initialize(
            &dir.path().join("catalog.sqlite"),
            CLUSTER,
            authority.verifying_key(),
        )
        .unwrap();
        catalog
            .ingest(vec![record.clone().sign(&authority).unwrap()])
            .unwrap();
        Fixture {
            _dir: dir,
            catalog,
            authority,
            key,
            record,
            flow: RecoveryFlow::new(CLUSTER, GATEWAY),
        }
    }
    impl Fixture {
        fn login(&mut self, now: u64) -> Ticket {
            let consent = self.flow.accept_warning(now).unwrap();
            let challenge = self
                .flow
                .start(consent, "demo", &self.catalog, now)
                .unwrap()
                .challenge;
            let proof = self.key.sign(&challenge.message()).to_bytes();
            self.flow
                .finish(consent, challenge.nonce, proof, &self.catalog, now)
                .unwrap()
        }
    }

    #[test]
    fn consent_lookup_and_proof_are_single_use_and_cookie_rotates() {
        let mut f = fixture();
        let consent = f.flow.accept_warning(10).unwrap();
        let other = f.flow.accept_warning(10).unwrap();
        assert!(
            f.flow
                .start(Ticket::from_cookie_bytes([0; 32]), "demo", &f.catalog, 10)
                .is_err()
        );
        let start = f.flow.start(consent, "demo", &f.catalog, 10).unwrap();
        assert!(!start.freshness_verified);
        assert_eq!(start.sealed_bundle, [7, 8, 9]);
        assert_ne!(start.challenge.flow.id, consent.cookie_bytes());
        let proof = f.key.sign(&start.challenge.message()).to_bytes();
        assert!(
            f.flow
                .finish(other, start.challenge.nonce, proof, &f.catalog, 11)
                .is_err()
        );
        let cookie = f
            .flow
            .finish(consent, start.challenge.nonce, proof, &f.catalog, 11)
            .unwrap();
        assert!(cookie != consent);
        assert!(
            f.flow
                .finish(consent, start.challenge.nonce, proof, &f.catalog, 12)
                .is_err()
        );
        assert!(f.flow.read(consent, &f.catalog, 12).is_err());
        assert_eq!(
            f.flow.read(cookie, &f.catalog, 12).unwrap().account,
            ACCOUNT
        );
        f.flow.logout(cookie);
        assert!(f.flow.read(cookie, &f.catalog, 12).is_err());
    }

    #[test]
    fn expiry_and_known_revocation_apply_to_every_read() {
        let mut f = fixture();
        let cookie = f.login(10);
        assert!(f.flow.read(cookie, &f.catalog, 129).is_ok());
        assert!(f.flow.read(cookie, &f.catalog, 249).is_err());
        let cookie = f.login(250);
        for now in [350, 450, 550, 650, 750, 849] {
            assert!(f.flow.read(cookie, &f.catalog, now).is_ok());
        }
        assert!(f.flow.read(cookie, &f.catalog, 850).is_err());
        let cookie = f.login(900);
        let revoked = RecoveryRecord {
            revision: 2,
            credential: None,
            ..f.record
        };
        f.catalog
            .ingest(vec![revoked.sign(&f.authority).unwrap()])
            .unwrap();
        assert!(f.flow.read(cookie, &f.catalog, 901).is_err());
    }

    #[test]
    fn bad_proof_and_key_rotation_invalidate_pending_flows() {
        let mut f = fixture();
        let consent = f.flow.accept_warning(10).unwrap();
        let challenge = f
            .flow
            .start(consent, "demo", &f.catalog, 10)
            .unwrap()
            .challenge;
        let proof = f.key.sign(&challenge.message()).to_bytes();
        assert!(
            f.flow
                .finish(consent, challenge.nonce, [0; 64], &f.catalog, 11)
                .is_err()
        );
        assert!(
            f.flow
                .finish(consent, challenge.nonce, proof, &f.catalog, 11)
                .is_err()
        );

        let consent = f.flow.accept_warning(12).unwrap();
        let challenge = f
            .flow
            .start(consent, "demo", &f.catalog, 12)
            .unwrap()
            .challenge;
        let proof = f.key.sign(&challenge.message()).to_bytes();
        let rotated = RecoveryRecord {
            revision: 2,
            ..f.record
        };
        f.catalog
            .ingest(vec![rotated.sign(&f.authority).unwrap()])
            .unwrap();
        assert!(
            f.flow
                .finish(consent, challenge.nonce, proof, &f.catalog, 13)
                .is_err()
        );
    }

    #[test]
    fn lookup_budget_counts_misses_and_old_warning_cannot_be_replayed() {
        let mut f = fixture();
        for _ in 0..LOOKUPS_PER_WINDOW {
            let consent = f.flow.accept_warning(1).unwrap();
            assert!(matches!(
                f.flow.start(consent, "nobody", &f.catalog, 1),
                Err(LoginError::Denied)
            ));
        }
        let next = f.flow.accept_warning(1).unwrap();
        assert!(matches!(
            f.flow.start(next, "demo", &f.catalog, 60),
            Err(LoginError::Unavailable)
        ));
        assert!(f.flow.start(next, "demo", &f.catalog, 61).is_ok());
        let old = f.flow.accept_warning(61).unwrap();
        assert!(f.flow.start(old, "demo", &f.catalog, 181).is_err());
    }
}
