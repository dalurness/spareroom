//! Local projection of authenticated, versioned recovery records.
//! Replication, durable high-water marks and quorum freshness live outside it.
use crate::recovery_login::AccountKey;
use sha2::{Digest, Sha256};
use spareroom_protocol::receipt::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;
pub mod durable;

type Id = [u8; 16];
pub const MAX_SEALED_BUNDLE: usize = 16 * 1024;
const RECORD_TAG: &[u8] = b"SpareRoomRecoveryRecord\x01";
pub const MAX_RECORD_FRAME: usize =
    RECORD_TAG.len() + 16 + 16 + 8 + 1 + 32 + 1 + 32 + 4 + 32 + MAX_SEALED_BUNDLE + 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRecord {
    pub cluster: Id,
    pub account: Id,
    pub revision: u64,
    pub login: String,
    /// An absent credential is a terminal revocation, not a missing replica.
    pub credential: Option<Credential>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Credential {
    pub public: VerifyingKey,
    pub sealed_bundle: Vec<u8>,
}

#[derive(Clone)]
pub struct SignedRecord {
    pub record: RecoveryRecord,
    pub signature: [u8; 64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogError {
    Invalid,
    Conflict,
}

impl RecoveryRecord {
    fn message(&self) -> Result<Vec<u8>, CatalogError> {
        if self.cluster == [0; 16]
            || self.account == [0; 16]
            || self.revision == 0
            || !valid_login(&self.login)
        {
            return Err(CatalogError::Invalid);
        }
        let mut bytes = RECORD_TAG.to_vec();
        bytes.extend(self.cluster);
        bytes.extend(self.account);
        bytes.extend(self.revision.to_be_bytes());
        bytes.push(self.login.len() as u8);
        bytes.extend(self.login.as_bytes());
        match &self.credential {
            None => bytes.push(0),
            Some(credential) => {
                if credential.public.is_weak()
                    || credential.sealed_bundle.is_empty()
                    || credential.sealed_bundle.len() > MAX_SEALED_BUNDLE
                {
                    return Err(CatalogError::Invalid);
                }
                bytes.push(1);
                bytes.extend(credential.public.to_bytes());
                bytes.extend((credential.sealed_bundle.len() as u32).to_be_bytes());
                bytes.extend(Sha256::digest(&credential.sealed_bundle));
            }
        }
        Ok(bytes)
    }

    /// Prototype only: caller must invoke this after an authorized state commit.
    /// An account's own signing key must not be the cluster authority.
    pub fn sign(self, authority: &SigningKey) -> Result<SignedRecord, CatalogError> {
        let signature = authority.sign(&self.message()?).to_bytes();
        Ok(SignedRecord {
            record: self,
            signature,
        })
    }
}

impl SignedRecord {
    /// Exact signed message, sealed bundle bytes (if active), then signature.
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        let mut frame = self.record.message()?;
        if let Some(credential) = &self.record.credential {
            frame.extend_from_slice(&credential.sealed_bundle);
        }
        frame.extend(self.signature);
        Ok(frame)
    }

    /// Parses a single complete frame, not its authenticity. Call ingest before
    /// using any decoded data. Transport must cap the frame before allocation.
    pub fn decode(frame: &[u8]) -> Result<Self, CatalogError> {
        fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], CatalogError> {
            let (bytes, tail) = rest.split_first_chunk().ok_or(CatalogError::Invalid)?;
            *rest = tail;
            Ok(*bytes)
        }
        if frame.len() > MAX_RECORD_FRAME {
            return Err(CatalogError::Invalid);
        }
        let mut rest = frame
            .strip_prefix(RECORD_TAG)
            .ok_or(CatalogError::Invalid)?;
        let cluster = take(&mut rest)?;
        let account = take(&mut rest)?;
        let revision = u64::from_be_bytes(take(&mut rest)?);
        let [login_size] = take(&mut rest)?;
        if !(1..=32).contains(&login_size) {
            return Err(CatalogError::Invalid);
        }
        let (login, tail) = rest
            .split_at_checked(usize::from(login_size))
            .ok_or(CatalogError::Invalid)?;
        let login = std::str::from_utf8(login)
            .map_err(|_| CatalogError::Invalid)?
            .to_owned();
        rest = tail;
        let credential = match take(&mut rest)? {
            [0] => None,
            [1] => {
                let public = VerifyingKey::from_bytes(&take(&mut rest)?)
                    .map_err(|_| CatalogError::Invalid)?;
                let size = u32::from_be_bytes(take(&mut rest)?) as usize;
                if !(1..=MAX_SEALED_BUNDLE).contains(&size) {
                    return Err(CatalogError::Invalid);
                }
                let digest: [u8; 32] = take(&mut rest)?;
                let (bundle, tail) = rest.split_at_checked(size).ok_or(CatalogError::Invalid)?;
                if digest != <[u8; 32]>::from(Sha256::digest(bundle)) {
                    return Err(CatalogError::Invalid);
                }
                rest = tail;
                Some(Credential {
                    public,
                    sealed_bundle: bundle.to_vec(),
                })
            }
            _ => return Err(CatalogError::Invalid),
        };
        let signature = take(&mut rest)?;
        if !rest.is_empty() {
            return Err(CatalogError::Invalid);
        }
        let record = RecoveryRecord {
            cluster,
            account,
            revision,
            login,
            credential,
        };
        // Reject noncanonical public keys as well as invalid scope or login.
        let canonical = record.message()?;
        if !frame.starts_with(&canonical) {
            return Err(CatalogError::Invalid);
        }
        Ok(Self { record, signature })
    }
}

fn valid_login(login: &str) -> bool {
    let bytes = login.as_bytes();
    (1..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[derive(Clone)]
pub struct Catalog {
    cluster: Id,
    authority: VerifyingKey,
    records: BTreeMap<Id, RecoveryRecord>,
    logins: BTreeMap<String, Id>,
    conflicted: bool,
}

impl Catalog {
    pub fn new(cluster: Id, authority: VerifyingKey) -> Result<Self, CatalogError> {
        if cluster == [0; 16] || authority.is_weak() {
            return Err(CatalogError::Invalid);
        }
        Ok(Self {
            cluster,
            authority,
            records: BTreeMap::new(),
            logins: BTreeMap::new(),
            conflicted: false,
        })
    }

    /// Apply a batch atomically; input need not be ordered. Signed conflicts
    /// require explicit reconciliation and disable reads from this projection.
    /// Invalid or unauthenticated inputs cannot poison an existing catalog.
    pub fn ingest(&mut self, updates: Vec<SignedRecord>) -> Result<(), CatalogError> {
        if self.conflicted {
            return Err(CatalogError::Conflict);
        }
        let mut verified = Vec::with_capacity(updates.len());
        for update in updates {
            self.verify(&update)?;
            verified.push(update.record);
        }
        verified.sort_unstable_by_key(|r| (r.account, r.revision));
        let mut next = self.records.clone();
        let mut previous: Option<&RecoveryRecord> = None;
        for record in &verified {
            if previous.is_some_and(|prev| {
                prev.account == record.account && prev.revision == record.revision && prev != record
            }) {
                return self.conflict();
            }
            previous = Some(record);
            if let Some(old) = next.get(&record.account) {
                let (earlier, later) = if old.revision <= record.revision {
                    (old, record)
                } else {
                    (record, old)
                };
                if (earlier.revision == later.revision && earlier != later)
                    || (earlier.credential.is_none()
                        && (later.credential.is_some() || earlier.login != later.login))
                {
                    return self.conflict();
                }
                if record.revision <= old.revision {
                    continue;
                }
            }
            next.insert(record.account, record.clone());
        }
        let mut logins = BTreeMap::new();
        for (account, record) in &next {
            if logins.insert(record.login.clone(), *account).is_some() {
                return self.conflict();
            }
        }
        self.records = next;
        self.logins = logins;
        Ok(())
    }

    fn verify(&self, update: &SignedRecord) -> Result<(), CatalogError> {
        if update.record.cluster != self.cluster {
            return Err(CatalogError::Invalid);
        }
        self.authority
            .verify_strict(
                &update.record.message()?,
                &Signature::from_bytes(&update.signature),
            )
            .map_err(|_| CatalogError::Invalid)
    }

    fn conflict(&mut self) -> Result<(), CatalogError> {
        self.conflicted = true;
        Err(CatalogError::Conflict)
    }

    /// Returns no bundle for revoked accounts. Freshness is not asserted.
    pub fn lookup(&self, login: &str) -> Option<(&[u8], AccountKey)> {
        let account = *self.logins.get(login)?;
        let key = self.current_key(account)?;
        Some((
            &self
                .records
                .get(&account)?
                .credential
                .as_ref()?
                .sealed_bundle,
            key,
        ))
    }

    pub fn current_key(&self, account: Id) -> Option<AccountKey> {
        if self.conflicted {
            return None;
        }
        let record = self.records.get(&account)?;
        Some(AccountKey {
            cluster: self.cluster,
            account,
            revision: record.revision,
            active: true,
            public: record.credential.as_ref()?.public,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        recovery_gate::Gateway,
        recovery_login::{ChallengeBook, Flow},
    };

    const CLUSTER: Id = [1; 16];
    const ACCOUNT: Id = [2; 16];

    fn fixtures() -> (SigningKey, SigningKey, Catalog, RecoveryRecord) {
        let authority = SigningKey::from_bytes(&[3; 32]);
        let owner = SigningKey::from_bytes(&[4; 32]);
        let catalog = Catalog::new(CLUSTER, authority.verifying_key()).unwrap();
        let record = RecoveryRecord {
            cluster: CLUSTER,
            account: ACCOUNT,
            revision: 1,
            login: "demo-owner".into(),
            credential: Some(Credential {
                public: owner.verifying_key(),
                sealed_bundle: vec![1, 2, 3],
            }),
        };
        (authority, owner, catalog, record)
    }

    #[test]
    fn account_lookup_and_proof_use_the_same_record_and_revocation_wins() {
        let (authority, owner, mut catalog, record) = fixtures();
        let active = record.clone().sign(&authority).unwrap();
        catalog.ingest(vec![active.clone()]).unwrap();
        let (bundle, key) = catalog.lookup("demo-owner").unwrap();
        assert_eq!(bundle, [1, 2, 3]);
        assert!(catalog.lookup("other-owner").is_none());
        let gateway = Gateway {
            owner: [7; 16],
            device: [8; 16],
        };
        let flow = Flow {
            cluster: CLUSTER,
            account: ACCOUNT,
            gateway,
            id: [9; 32],
        };
        let mut book = ChallengeBook::default();
        let challenge = book.issue(flow, key, 1).unwrap();
        let proof = owner.sign(&challenge.message()).to_bytes();
        assert!(
            book.finish(challenge.nonce, flow, key, proof, 2)
                .unwrap()
                .session(gateway, key, 2)
                .is_ok()
        );

        let revoked = RecoveryRecord {
            revision: 2,
            credential: None,
            ..record
        }
        .sign(&authority)
        .unwrap();
        catalog.ingest(vec![revoked, active]).unwrap();
        assert!(catalog.lookup("demo-owner").is_none());
        assert!(catalog.current_key(ACCOUNT).is_none());
    }

    #[test]
    fn unauthenticated_tampering_is_atomic_and_not_a_conflict() {
        let (authority, owner, mut catalog, record) = fixtures();
        catalog
            .ingest(vec![record.clone().sign(&authority).unwrap()])
            .unwrap();
        let next = RecoveryRecord {
            revision: 2,
            login: "renamed".into(),
            ..record.clone()
        };
        let mut tampered = next.clone().sign(&authority).unwrap();
        tampered.record.credential.as_mut().unwrap().sealed_bundle[0] ^= 1;
        assert_eq!(
            catalog.ingest(vec![next.clone().sign(&authority).unwrap(), tampered]),
            Err(CatalogError::Invalid)
        );
        assert_eq!(catalog.lookup("demo-owner").unwrap().1.revision, 1);
        assert!(catalog.lookup("renamed").is_none());
        assert_eq!(
            catalog.ingest(vec![next.clone().sign(&owner).unwrap()]),
            Err(CatalogError::Invalid)
        );
        let foreign = RecoveryRecord {
            cluster: [9; 16],
            ..next.clone()
        };
        assert_eq!(
            catalog.ingest(vec![foreign.sign(&authority).unwrap()]),
            Err(CatalogError::Invalid)
        );
        catalog
            .ingest(vec![next.sign(&authority).unwrap()])
            .unwrap();
        assert_eq!(catalog.lookup("renamed").unwrap().1.revision, 2);
        assert!(catalog.lookup("demo-owner").is_none());
    }

    #[test]
    fn conflicting_signed_versions_quarantine_even_with_a_newer_record() {
        let (authority, _, mut catalog, record) = fixtures();
        let conflicting = RecoveryRecord {
            login: "conflict".into(),
            ..record.clone()
        };
        let later = RecoveryRecord {
            revision: 2,
            ..record.clone()
        }
        .sign(&authority)
        .unwrap();
        catalog
            .ingest(vec![record.sign(&authority).unwrap()])
            .unwrap();
        assert_eq!(
            catalog.ingest(vec![later.clone(), conflicting.sign(&authority).unwrap()]),
            Err(CatalogError::Conflict)
        );
        assert!(catalog.current_key(ACCOUNT).is_none());
        assert_eq!(catalog.ingest(vec![later]), Err(CatalogError::Conflict));
    }

    #[test]
    fn accepts_independent_openssl_signature() {
        let (_, _, mut catalog, record) = fixtures();
        let hex = include_str!("../tests/fixtures/recovery-record-v1.hex").trim();
        let signature =
            std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        catalog
            .ingest(vec![SignedRecord { record, signature }])
            .unwrap();
        assert_eq!(catalog.lookup("demo-owner").unwrap().0, [1, 2, 3]);
    }

    #[test]
    fn wire_frames_are_bounded_exact_and_must_still_be_authenticated() {
        let (authority, _, mut catalog, record) = fixtures();
        let signed = record.clone().sign(&authority).unwrap();
        let frame = signed.encode().unwrap();
        assert_eq!(SignedRecord::decode(&frame).unwrap().record, record);
        for i in 0..frame.len() {
            assert!(SignedRecord::decode(&frame[..i]).is_err());
        }
        let mut tampered = frame.clone();
        tampered.push(0);
        assert!(SignedRecord::decode(&tampered).is_err());
        let mut tampered = frame.clone();
        tampered[frame.len() - 65] ^= 1;
        assert!(SignedRecord::decode(&tampered).is_err());
        let mut tampered = frame.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            catalog.ingest(vec![SignedRecord::decode(&tampered).unwrap()]),
            Err(CatalogError::Invalid)
        );
        catalog
            .ingest(vec![SignedRecord::decode(&frame).unwrap()])
            .unwrap();
        let revoke = RecoveryRecord {
            revision: 2,
            credential: None,
            ..record
        }
        .sign(&authority)
        .unwrap();
        let frame = revoke.encode().unwrap();
        catalog
            .ingest(vec![SignedRecord::decode(&frame).unwrap()])
            .unwrap();
        assert!(catalog.current_key(ACCOUNT).is_none());
    }

    #[test]
    fn duplicate_login_and_resurrection_are_signed_conflicts() {
        let (authority, _, mut catalog, record) = fixtures();
        let duplicate_login = RecoveryRecord {
            account: [6; 16],
            ..record.clone()
        };
        assert_eq!(
            catalog.ingest(vec![
                record.clone().sign(&authority).unwrap(),
                duplicate_login.sign(&authority).unwrap()
            ]),
            Err(CatalogError::Conflict)
        );

        let (_, _, mut catalog, _) = fixtures();
        let revoked = RecoveryRecord {
            credential: None,
            ..record.clone()
        };
        let renamed_tombstone = RecoveryRecord {
            revision: 2,
            login: "renamed".into(),
            ..revoked.clone()
        };
        let resurrection = RecoveryRecord {
            revision: 2,
            ..record
        };
        assert_eq!(
            catalog.ingest(vec![
                resurrection.sign(&authority).unwrap(),
                revoked.clone().sign(&authority).unwrap()
            ]),
            Err(CatalogError::Conflict)
        );

        let (_, _, mut catalog, _) = fixtures();
        assert_eq!(
            catalog.ingest(vec![
                renamed_tombstone.sign(&authority).unwrap(),
                revoked.sign(&authority).unwrap()
            ]),
            Err(CatalogError::Conflict)
        );
    }
}
