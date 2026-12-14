//! A private, single-process SQLite projection cache. This is not consensus
//! storage, does not prove freshness, and does not replace a quorum log.
use super::{Catalog, CatalogError, Id, MAX_RECORD_FRAME, SignedRecord};
use crate::recovery_login::AccountKey;
use rusqlite::{Connection, OpenFlags, params};
use spareroom_protocol::receipt::VerifyingKey;
use std::{path::Path, time::Duration};

const MAX_ACCOUNTS: usize = 4096;
const MAX_BATCH: usize = 128;

#[derive(Debug)]
pub enum Error {
    Catalog(CatalogError),
    Database(rusqlite::Error),
    MissingOrInvalidState,
    Capacity,
}
impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value)
    }
}
impl From<CatalogError> for Error {
    fn from(value: CatalogError) -> Self {
        Self::Catalog(value)
    }
}

pub struct DurableCatalog {
    connection: Connection,
    catalog: Catalog,
    unavailable: bool,
}

impl DurableCatalog {
    /// Explicit initialization of a private state path. Never used when state
    /// unexpectedly disappears from a previously initialized gateway.
    pub fn initialize(path: &Path, cluster: Id, authority: VerifyingKey) -> Result<Self, Error> {
        let catalog = Catalog::new(cluster, authority)?;
        let mut connection = connect(path, true)?;
        let tx = connection.transaction()?;
        tx.execute_batch(
            "CREATE TABLE recovery_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                schema_version INTEGER NOT NULL,
                cluster BLOB NOT NULL,
                authority BLOB NOT NULL,
                quarantined INTEGER NOT NULL CHECK (quarantined IN (0, 1))
            ) STRICT;
            CREATE TABLE recovery_record (
                account BLOB PRIMARY KEY NOT NULL CHECK (length(account) = 16),
                frame BLOB NOT NULL
            ) STRICT;",
        )?;
        tx.execute(
            "INSERT INTO recovery_meta VALUES (1, 1, ?1, ?2, 0)",
            params![cluster.as_slice(), authority.as_bytes().as_slice()],
        )?;
        tx.commit()?;
        Ok(Self {
            connection,
            catalog,
            unavailable: false,
        })
    }

    /// Opens existing state without creating a new empty projection.
    pub fn open(path: &Path, cluster: Id, authority: VerifyingKey) -> Result<Self, Error> {
        let mut catalog = Catalog::new(cluster, authority)?;
        let connection = connect(path, false)?;
        let (version, saved_cluster, saved_authority, quarantined): (i64, Vec<u8>, Vec<u8>, i64) =
            connection.query_row(
                "SELECT schema_version, cluster, authority, quarantined FROM recovery_meta WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
        if version != 1
            || saved_cluster != cluster
            || saved_authority != authority.as_bytes().as_slice()
        {
            return Err(Error::MissingOrInvalidState);
        }
        if quarantined == 1 {
            return Err(Error::Catalog(CatalogError::Conflict));
        }
        if quarantined != 0 {
            return Err(Error::MissingOrInvalidState);
        }
        {
            let mut query = connection.prepare(
                "SELECT account, CASE WHEN length(frame) <= ?1 THEN frame ELSE NULL END
                 FROM recovery_record LIMIT ?2",
            )?;
            let mut rows =
                query.query(params![MAX_RECORD_FRAME as i64, (MAX_ACCOUNTS + 1) as i64])?;
            let mut records = Vec::new();
            while let Some(row) = rows.next()? {
                if records.len() == MAX_ACCOUNTS {
                    return Err(Error::Capacity);
                }
                let account: Vec<u8> = row.get(0)?;
                let payload: Option<Vec<u8>> = row.get(1)?;
                let record = SignedRecord::decode(&payload.ok_or(Error::MissingOrInvalidState)?)?;
                if record.record.account != account.as_slice() {
                    return Err(Error::MissingOrInvalidState);
                }
                records.push(record);
            }
            catalog.ingest(records)?;
        }
        Ok(Self {
            connection,
            catalog,
            unavailable: false,
        })
    }

    pub fn ingest(&mut self, updates: Vec<SignedRecord>) -> Result<(), Error> {
        if self.unavailable {
            return Err(Error::MissingOrInvalidState);
        }
        if updates.len() > MAX_BATCH {
            return Err(Error::Capacity);
        }
        let mut next = self.catalog.clone();
        match next.ingest(updates.clone()) {
            Ok(()) => {}
            Err(CatalogError::Conflict) => {
                // Stop serving regardless of whether writing quarantine succeeds.
                self.unavailable = true;
                let changed = self
                    .connection
                    .execute("UPDATE recovery_meta SET quarantined = 1 WHERE id = 1", [])?;
                if changed != 1 {
                    return Err(Error::MissingOrInvalidState);
                }
                return Err(CatalogError::Conflict.into());
            }
            Err(error) => return Err(error.into()),
        }
        if next.records.len() > MAX_ACCOUNTS {
            return Err(Error::Capacity);
        }
        // Memory must not advance until the complete update is durable. An I/O
        // error leaves this instance stopped, even for previously valid reads.
        self.unavailable = true;
        let tx = self.connection.transaction()?;
        for update in updates {
            let record = &update.record;
            if next.records.get(&record.account) != Some(record)
                || self.catalog.records.get(&record.account) == Some(record)
            {
                continue;
            }
            tx.execute(
                "INSERT INTO recovery_record (account, frame) VALUES (?1, ?2)
                 ON CONFLICT(account) DO UPDATE SET frame = excluded.frame",
                params![record.account.as_slice(), update.encode()?],
            )?;
        }
        tx.commit()?;
        self.catalog = next;
        self.unavailable = false;
        Ok(())
    }

    pub(crate) fn replica_record(&self, account: Id) -> Result<Option<SignedRecord>, Error> {
        if self.unavailable {
            return Err(Error::MissingOrInvalidState);
        }
        let Some(expected) = self.catalog.records.get(&account) else {
            return Ok(None);
        };
        let frame: Option<Vec<u8>> = self.connection.query_row(
            "SELECT CASE WHEN length(frame) <= ?2 THEN frame ELSE NULL END
             FROM recovery_record WHERE account = ?1",
            params![account.as_slice(), MAX_RECORD_FRAME as i64],
            |row| row.get(0),
        )?;
        let signed = SignedRecord::decode(&frame.ok_or(Error::MissingOrInvalidState)?)?;
        if &signed.record != expected {
            return Err(Error::MissingOrInvalidState);
        }
        self.catalog.verify(&signed)?;
        Ok(Some(signed))
    }

    pub(crate) fn recognizes(&self, signed: &SignedRecord) -> bool {
        self.catalog.verify(signed).is_ok()
    }

    pub(crate) fn cluster(&self) -> Id {
        self.catalog.cluster
    }

    pub fn lookup(&self, login: &str) -> Option<(&[u8], AccountKey)> {
        (!self.unavailable)
            .then(|| self.catalog.lookup(login))
            .flatten()
    }

    pub fn current_key(&self, account: Id) -> Option<AccountKey> {
        (!self.unavailable)
            .then(|| self.catalog.current_key(account))
            .flatten()
    }
}

// Holding an exclusive SQLite lock for this connection's lifetime prevents a
// second gateway process from reading or overwriting stale cached revisions.
fn connect(path: &Path, create: bool) -> Result<Connection, Error> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(Duration::ZERO)?;
    connection.execute_batch(
        "PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         BEGIN EXCLUSIVE;
         COMMIT;",
    )?;
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_catalog::{Credential, RecoveryRecord};
    use spareroom_protocol::receipt::SigningKey;

    const CLUSTER: Id = [1; 16];
    const ACCOUNT: Id = [2; 16];

    fn fixtures() -> (SigningKey, RecoveryRecord) {
        let authority = SigningKey::from_bytes(&[3; 32]);
        let record = RecoveryRecord {
            cluster: CLUSTER,
            account: ACCOUNT,
            revision: 1,
            login: "demo".into(),
            credential: Some(Credential {
                public: SigningKey::from_bytes(&[4; 32]).verifying_key(),
                sealed_bundle: vec![1, 2, 3],
            }),
        };
        (authority, record)
    }

    #[test]
    fn restart_preserves_keys_rotations_and_terminal_revocations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accounts.sqlite");
        let (authority, record) = fixtures();
        let public = authority.verifying_key();
        assert!(DurableCatalog::open(&path, CLUSTER, public).is_err());
        assert!(!path.exists());
        let mut node = DurableCatalog::initialize(&path, CLUSTER, public).unwrap();
        node.ingest(vec![record.clone().sign(&authority).unwrap()])
            .unwrap();
        assert!(DurableCatalog::open(&path, CLUSTER, public).is_err());
        drop(node);
        assert!(DurableCatalog::open(&path, [9; 16], public).is_err());
        assert!(
            DurableCatalog::open(
                &path,
                CLUSTER,
                SigningKey::from_bytes(&[5; 32]).verifying_key()
            )
            .is_err()
        );
        let mut node = DurableCatalog::open(&path, CLUSTER, public).unwrap();
        assert_eq!(node.lookup("demo").unwrap().0, [1, 2, 3]);
        let renamed = RecoveryRecord {
            revision: 2,
            login: "new-name".into(),
            ..record.clone()
        };
        node.ingest(vec![
            renamed.clone().sign(&authority).unwrap(),
            record.clone().sign(&authority).unwrap(),
        ])
        .unwrap();
        drop(node);
        let mut node = DurableCatalog::open(&path, CLUSTER, public).unwrap();
        assert!(node.lookup("demo").is_none());
        assert_eq!(node.current_key(ACCOUNT).unwrap().revision, 2);
        let revoked = RecoveryRecord {
            revision: 3,
            credential: None,
            ..renamed
        };
        node.ingest(vec![revoked.sign(&authority).unwrap()])
            .unwrap();
        drop(node);
        let mut node = DurableCatalog::open(&path, CLUSTER, public).unwrap();
        node.ingest(vec![record.sign(&authority).unwrap()]).unwrap();
        assert!(node.current_key(ACCOUNT).is_none());
    }

    #[test]
    fn authenticated_conflict_quarantines_after_restart_but_bad_signature_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accounts.sqlite");
        let (authority, record) = fixtures();
        let public = authority.verifying_key();
        let mut node = DurableCatalog::initialize(&path, CLUSTER, public).unwrap();
        node.ingest(vec![record.clone().sign(&authority).unwrap()])
            .unwrap();
        let conflict = RecoveryRecord {
            login: "different".into(),
            ..record
        };
        let mut forged = conflict.clone().sign(&authority).unwrap();
        forged.signature[0] ^= 1;
        assert!(matches!(
            node.ingest(vec![forged]),
            Err(Error::Catalog(CatalogError::Invalid))
        ));
        drop(node);
        let mut node = DurableCatalog::open(&path, CLUSTER, public).unwrap();
        assert!(node.current_key(ACCOUNT).is_some());
        assert!(matches!(
            node.ingest(vec![conflict.sign(&authority).unwrap()]),
            Err(Error::Catalog(CatalogError::Conflict))
        ));
        assert!(node.current_key(ACCOUNT).is_none());
        drop(node);
        assert!(matches!(
            DurableCatalog::open(&path, CLUSTER, public),
            Err(Error::Catalog(CatalogError::Conflict))
        ));
    }

    #[test]
    fn database_error_does_not_publish_an_incomplete_batch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accounts.sqlite");
        let (authority, record) = fixtures();
        let public = authority.verifying_key();
        let mut node = DurableCatalog::initialize(&path, CLUSTER, public).unwrap();
        node.ingest(vec![record.clone().sign(&authority).unwrap()])
            .unwrap();
        node.connection.execute_batch("CREATE TRIGGER reject_insert BEFORE INSERT ON recovery_record WHEN NEW.account = x'07070707070707070707070707070707' BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END;").unwrap();
        let rename = RecoveryRecord {
            revision: 2,
            login: "renamed".into(),
            ..record.clone()
        };
        let second = RecoveryRecord {
            account: [7; 16],
            login: "second".into(),
            ..record
        };
        assert!(matches!(
            node.ingest(vec![
                rename.sign(&authority).unwrap(),
                second.sign(&authority).unwrap()
            ]),
            Err(Error::Database(_))
        ));
        assert!(node.current_key(ACCOUNT).is_none());
        drop(node);
        let node = DurableCatalog::open(&path, CLUSTER, public).unwrap();
        assert_eq!(node.current_key(ACCOUNT).unwrap().revision, 1);
        assert!(node.lookup("renamed").is_none());
        assert!(node.lookup("second").is_none());
    }
}
