//! Local transfer commit path. The caller must authenticate the sender and
//! validate the active allocation and zone revision before admission.

use crate::admission::{Admission, AdmissionError, Usage};
use crate::inventory;
use crate::{Kind, ObjectId, Store};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use spareroom_protocol::receipt::{ObjectKind, RECEIPT_LEN, Receipt, SigningKey, VerifyError};
use std::{fs, io, path::Path, time::Duration};
use thiserror::Error;

type Signed = [u8; RECEIPT_LEN];

#[derive(Debug, Error)]
pub enum ReceiveError {
    #[error("volume admission failed: {0:?}")]
    Admission(AdmissionError),
    #[error("object storage I/O: {0}")]
    Io(#[from] io::Error),
    #[error("transfer database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("receipt verification: {0}")]
    Receipt(#[from] VerifyError),
    #[error("transfer ID was already used for a different claim")]
    Conflict,
    #[error("transfer was never recorded as pending")]
    UnknownTransfer,
    #[error("journal, claim or signing key belongs to a different worker")]
    Scope,
    #[error("invalid signed receipt in transfer journal")]
    JournalMismatch,
    #[error("cannot enable durable SQLite rollback journal mode")]
    JournalMode,
    #[error("unsupported transfer journal version {0}")]
    Schema(i64),
    #[error("transfer journal and object storage must be separate directories")]
    Layout,
}

impl From<AdmissionError> for ReceiveError {
    fn from(error: AdmissionError) -> Self {
        Self::Admission(error)
    }
}

pub struct Receiver {
    // Serialize receiver processes too: a second worker must never unlink a
    // temporary name while its writer is still publishing.
    #[cfg(target_os = "linux")]
    _writer_lock: fs::File,
    pub(crate) store: Store,
    pub(crate) db: Connection,
    cluster: [u8; 16],
    worker: [u8; 16],
    key: SigningKey,
}

enum Transfer {
    Pending,
    Complete(Signed),
}

impl Receiver {
    /// State and object directories must be provisioned and writable only by the worker.
    pub fn open(
        store: Store,
        state_dir: impl AsRef<Path>,
        cluster: [u8; 16],
        worker: [u8; 16],
        key: SigningKey,
    ) -> Result<Self, ReceiveError> {
        let state = fs::canonicalize(state_dir)?;
        if state.starts_with(&store.root) || store.root.starts_with(&state) {
            return Err(ReceiveError::Layout);
        }
        let mut db = Connection::open(state.join("transfers.sqlite3"))?;
        db.busy_timeout(Duration::from_secs(5))?;
        let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(ReceiveError::JournalMode);
        }
        db.pragma_update(None, "synchronous", "EXTRA")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => {
                tx.execute_batch(
                    "CREATE TABLE identity (
                         slot INTEGER PRIMARY KEY CHECK (slot = 1),
                         cluster BLOB NOT NULL CHECK (length(cluster) = 16),
                         worker BLOB NOT NULL CHECK (length(worker) = 16),
                         public_key BLOB NOT NULL CHECK (length(public_key) = 32)
                     ) STRICT;
                     CREATE TABLE transfers (
                         transfer BLOB PRIMARY KEY CHECK (length(transfer) = 16),
                         generation BLOB NOT NULL UNIQUE CHECK (length(generation) = 8),
                         claim BLOB NOT NULL CHECK (length(claim) = 122),
                         receipt BLOB CHECK (receipt IS NULL OR length(receipt) = 186)
                     ) STRICT;
                     PRAGMA user_version = 1;",
                )?;
                tx.execute(
                    "INSERT INTO identity VALUES (1, ?1, ?2, ?3)",
                    params![&cluster, &worker, &key.verifying_key().to_bytes()],
                )?;
            }
            1 | 2 => {
                let matches: bool = tx.query_row(
                    "SELECT cluster = ?1 AND worker = ?2 AND public_key = ?3
                     FROM identity WHERE slot = 1",
                    params![&cluster, &worker, &key.verifying_key().to_bytes()],
                    |row| row.get(0),
                )?;
                if !matches {
                    return Err(ReceiveError::Scope);
                }
            }
            _ => return Err(ReceiveError::Schema(version)),
        }
        #[cfg(target_os = "linux")]
        let writer_lock = {
            let directory = fs::File::open(&store.root)?;
            directory.try_lock().map_err(io::Error::from)?;
            directory
        };
        if version < 2 {
            tx.execute_batch(
                "CREATE TABLE released (
                transfer BLOB PRIMARY KEY REFERENCES transfers(transfer)
            ) STRICT; PRAGMA user_version=2;",
            )?;
        }
        // Receipt v1 stores kind and digest contiguously at offset 65.
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS transfers_object
             ON transfers(substr(claim,66,33));
             CREATE TABLE IF NOT EXISTS pending_unlink_v1 (
               transfer BLOB PRIMARY KEY REFERENCES released(transfer)
             ) STRICT;",
        )?;
        tx.commit()?;
        // Persist the new SQLite database directory entry on first creation.
        crate::sync_dir(&state)?;
        Ok(Self {
            #[cfg(target_os = "linux")]
            _writer_lock: writer_lock,
            store,
            db,
            cluster,
            worker,
            key,
        })
    }

    /// Run before starting writers, against a stable, validated worker mount.
    /// Pending rows only identify candidates for a later authorized resume.
    /// This audit never signs a receipt or changes the journal or volume.
    pub fn inventory(&self) -> Result<inventory::Report, ReceiveError> {
        let mut statement = self
            .db
            .prepare("SELECT transfer, generation, claim, receipt FROM transfers WHERE transfer NOT IN (SELECT transfer FROM released)")?;
        let mut rows = statement.query([])?;
        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let (claim, receipted) = self.audit_row(row)?;
            let (kind, id) = object(claim);
            records.push(inventory::Record {
                kind,
                id,
                bytes: claim.bytes,
                receipted,
            });
        }
        Ok(inventory::inspect(
            &self.store.root,
            records,
            |kind, id, bytes| self.store.verify(kind, id, bytes),
        )?)
    }

    pub(crate) fn audit_row(
        &self,
        row: &rusqlite::Row<'_>,
    ) -> Result<(Receipt, bool), ReceiveError> {
        let transfer: Vec<u8> = row.get(0)?;
        let generation: Vec<u8> = row.get(1)?;
        let body: Vec<u8> = row.get(2)?;
        let signed: Option<Vec<u8>> = row.get(3)?;
        let claim = Receipt::decode_claim(&body, self.cluster, self.worker)?;
        if transfer != claim.transfer || generation != claim.allocation_generation.to_be_bytes() {
            return Err(ReceiveError::JournalMismatch);
        }
        if let Some(bytes) = &signed {
            let verified =
                Receipt::verify(bytes, self.cluster, self.worker, &self.key.verifying_key())?;
            if verified != claim {
                return Err(ReceiveError::JournalMismatch);
            }
        }
        Ok((claim, signed.is_some()))
    }

    /// Share one gate across all writers on a volume. Include a conservative
    /// upper bound for additional metadata and filesystem allocation overhead.
    /// A completed transfer requires no new bytes, even while draining.
    pub fn receive_admitted(
        &self,
        claim: Receipt,
        source: impl io::Read,
        gate: &Admission,
        overhead: u64,
        sample: impl FnOnce() -> io::Result<Usage>,
    ) -> Result<Signed, ReceiveError> {
        self.check_scope(claim)?;
        let repair_pending = match self.lookup(claim) {
            Ok(Transfer::Complete(signed)) => {
                let (kind, id) = object(claim);
                self.store.verify(kind, id, claim.bytes)?;
                return Ok(signed);
            }
            Ok(Transfer::Pending) => match self.resume(claim) {
                Ok(signed) => return Ok(signed),
                Err(ReceiveError::Io(e)) if e.kind() == io::ErrorKind::NotFound => false,
                Err(ReceiveError::Io(e)) if crate::object_corruption(&e) => true,
                Err(e) => return Err(e),
            },
            Err(ReceiveError::UnknownTransfer) => false,
            Err(error) => return Err(error),
        };
        let bytes = claim
            .bytes
            .checked_add(overhead)
            .ok_or(AdmissionError::Invalid)?;
        let _permit = gate.reserve(claim.transfer, bytes, sample)?;
        if repair_pending {
            let (kind, id) = object(claim);
            self.store.repair_corrupt(kind, id, claim.bytes, source)?;
            return self.complete(claim);
        }
        self.receive(claim, source)
    }

    /// Called only for a published dependency with a separately verified
    /// donor. The same worker/claim keeps its receipt only after its exact
    /// bytes are durable again. This is not a release or a new generation.
    pub fn repair_admitted(
        &self,
        claim: Receipt,
        source: impl io::Read,
        gate: &Admission,
        overhead: u64,
        sample: impl FnOnce() -> io::Result<Usage>,
    ) -> Result<Signed, ReceiveError> {
        self.check_scope(claim)?;
        let signed = match self.lookup(claim) {
            Ok(Transfer::Complete(signed)) => signed,
            Ok(Transfer::Pending) | Err(ReceiveError::UnknownTransfer) => {
                return self.receive_admitted(claim, source, gate, overhead, sample);
            }
            Err(error) => return Err(error),
        };
        let (kind, id) = object(claim);
        match self.store.verify(kind, id, claim.bytes) {
            Ok(()) => return Ok(signed),
            Err(error)
                if error.kind() == io::ErrorKind::NotFound || crate::object_corruption(&error) => {}
            Err(error) => return Err(error.into()),
        }
        let bytes = claim
            .bytes
            .checked_add(overhead)
            .ok_or(AdmissionError::Invalid)?;
        let _permit = gate.reserve(claim.transfer, bytes, sample)?;
        self.store.repair_corrupt(kind, id, claim.bytes, source)?;
        Ok(signed)
    }

    /// Record an authorized transfer before reading bytes. An existing matching
    /// receipt is replayed only if its object still verifies.
    fn receive(&self, claim: Receipt, source: impl io::Read) -> Result<Signed, ReceiveError> {
        self.check_scope(claim)?;
        self.db.execute(
            "INSERT INTO transfers (transfer, generation, claim)
             VALUES (?1, ?2, ?3) ON CONFLICT(transfer) DO NOTHING",
            params![
                &claim.transfer,
                &claim.allocation_generation.to_be_bytes(),
                &claim.claim_bytes()
            ],
        )?;
        match self.lookup(claim)? {
            Transfer::Pending => {
                let (kind, id) = object(claim);
                self.store.install(kind, id, claim.bytes, source)?;
                self.complete(claim)
            }
            Transfer::Complete(signed) => {
                let (kind, id) = object(claim);
                self.store.verify(kind, id, claim.bytes)?;
                Ok(signed)
            }
        }
    }

    /// Recover a previously authorized transfer after object publication but
    /// before the acknowledgment. Missing/invalid bytes leave it pending.
    pub fn resume(&self, claim: Receipt) -> Result<Signed, ReceiveError> {
        self.check_scope(claim)?;
        let (kind, id) = object(claim);
        match self.lookup(claim)? {
            Transfer::Pending => {
                self.store.confirm(kind, id, claim.bytes)?;
                self.complete(claim)
            }
            Transfer::Complete(signed) => {
                self.store.verify(kind, id, claim.bytes)?;
                Ok(signed)
            }
        }
    }

    /// The caller resolves both worker epochs from the certified roster.
    /// Rebind an installed allocation without unlinking or rewriting its bytes.
    pub fn relocate(&mut self, old: Receipt, next: Receipt) -> Result<Signed, ReceiveError> {
        self.check_scope(next)?;
        if old.zone_revision >= next.zone_revision
            || old.transfer == next.transfer
            || old.digest != next.digest
            || old.kind != next.kind
            || old.bytes != next.bytes
        {
            return Err(ReceiveError::Conflict);
        }
        self.resume(old)?;
        let signed = next.sign(&self.key);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO transfers (transfer,generation,claim,receipt) VALUES (?1,?2,?3,?4)",
            params![
                &next.transfer,
                &next.allocation_generation.to_be_bytes(),
                &next.claim_bytes(),
                &signed
            ],
        )?;
        tx.execute(
            "INSERT INTO released(transfer) VALUES (?1)",
            [&old.transfer],
        )?;
        tx.commit()?;
        Ok(signed)
    }

    fn check_scope(&self, claim: Receipt) -> Result<(), ReceiveError> {
        if claim.cluster == self.cluster && claim.worker == self.worker {
            Ok(())
        } else {
            Err(ReceiveError::Scope)
        }
    }

    /// Requires a committed authorization. Recheck both survivors for a
    /// move, or prove the absence of retained and in-flight references for
    /// an owner-authorized expiration. Writers share this exclusive receiver.
    pub fn release(&self, claim: Receipt) -> Result<(), ReceiveError> {
        self.fence_unlink(claim)?;
        let (kind, id) = object(claim);
        let path = self.store.object_path(kind, id);
        fs::remove_file(&path)?;
        crate::sync_dir(path.parent().ok_or(ReceiveError::Layout)?)?;
        self.db.execute(
            "DELETE FROM pending_unlink_v1 WHERE transfer=?1",
            [&claim.transfer],
        )?;
        Ok(())
    }

    fn fence_unlink(&self, claim: Receipt) -> Result<(), ReceiveError> {
        self.check_scope(claim)?;
        if !matches!(self.lookup(claim)?, Transfer::Complete(_)) {
            return Err(ReceiveError::Conflict);
        }
        let (kind, id) = object(claim);
        self.store.verify(kind, id, claim.bytes)?;
        // v1 receipt offsets 66..98. A second claim for these bytes, even a
        // pending one, is a reason to retain the physical file.
        let tx = self.db.unchecked_transaction()?;
        let stored = tx.execute(
            "INSERT INTO released(transfer) SELECT ?1
          WHERE NOT EXISTS(SELECT 1 FROM transfers WHERE transfer<>?1 AND transfer NOT IN (SELECT transfer FROM released) AND substr(claim,67,32)=?2)",
            params![&claim.transfer, &claim.digest],
        )?;
        if stored != 1 {
            return Err(ReceiveError::Conflict);
        }
        // Relocation also writes a fence but never this unlink intent.
        tx.execute(
            "INSERT INTO pending_unlink_v1 VALUES (?1)",
            [&claim.transfer],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn lookup(&self, claim: Receipt) -> Result<Transfer, ReceiveError> {
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM released WHERE transfer=?1)",
            [&claim.transfer],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(ReceiveError::Conflict);
        }
        let row = self
            .db
            .query_row(
                "SELECT claim, receipt FROM transfers WHERE transfer = ?1",
                [&claim.transfer],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .optional()?
            .ok_or(ReceiveError::UnknownTransfer)?;
        if row.0 != claim.claim_bytes() {
            return Err(ReceiveError::Conflict);
        }
        let Some(bytes) = row.1 else {
            return Ok(Transfer::Pending);
        };
        let verified =
            Receipt::verify(&bytes, self.cluster, self.worker, &self.key.verifying_key())?;
        if verified != claim {
            return Err(ReceiveError::JournalMismatch);
        }
        Ok(Transfer::Complete(
            bytes
                .try_into()
                .map_err(|_| ReceiveError::JournalMismatch)?,
        ))
    }

    fn complete(&self, claim: Receipt) -> Result<Signed, ReceiveError> {
        let signed = claim.sign(&self.key);
        self.db.execute(
            "UPDATE transfers SET receipt = ?1
             WHERE transfer = ?2 AND claim = ?3 AND receipt IS NULL",
            params![&signed, &claim.transfer, &claim.claim_bytes()],
        )?;
        // Read the committed row, including if a competing retry completed it first.
        match self.lookup(claim)? {
            Transfer::Complete(stored) => Ok(stored),
            Transfer::Pending => Err(ReceiveError::JournalMismatch),
        }
    }
}

pub(crate) fn object(claim: Receipt) -> (Kind, ObjectId) {
    let kind = match claim.kind {
        ObjectKind::Chunk => Kind::Chunk,
        ObjectKind::Metadata => Kind::Metadata,
    };
    (kind, ObjectId::from_digest(claim.digest))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    const DATA: &[u8] = b"synthetic ciphertext";

    struct Rig {
        _dir: tempfile::TempDir,
        objects: PathBuf,
        state: PathBuf,
        key: SigningKey,
        claim: Receipt,
    }

    impl Rig {
        fn new() -> Result<Self, ReceiveError> {
            let dir = tempfile::tempdir()?;
            let objects = dir.path().join("objects");
            let state = dir.path().join("state");
            fs::create_dir(&objects)?;
            fs::create_dir(&state)?;
            let mut seed = [0; 32];
            getrandom::fill(&mut seed).expect("system randomness");
            let key = SigningKey::from_bytes(&seed);
            let claim = Receipt {
                cluster: [1; 16],
                worker: [2; 16],
                transfer: [3; 16],
                kind: ObjectKind::Metadata,
                digest: Sha256::digest(DATA).into(),
                bytes: DATA.len() as u64,
                zone_revision: 7,
                allocation_generation: 8,
            };
            Ok(Self {
                _dir: dir,
                objects,
                state,
                key,
                claim,
            })
        }

        fn reopen(&self) -> Result<Receiver, ReceiveError> {
            Receiver::open(
                Store::open(&self.objects)?,
                &self.state,
                self.claim.cluster,
                self.claim.worker,
                self.key.clone(),
            )
        }
    }

    #[test]
    fn relocation_fences_the_old_receipt_without_deleting_shared_bytes() -> Result<(), ReceiveError>
    {
        let rig = Rig::new()?;
        let mut worker = rig.reopen()?;
        worker.receive(rig.claim, DATA)?;
        let next = Receipt {
            transfer: [9; 16],
            zone_revision: 8,
            allocation_generation: 10,
            ..rig.claim
        };
        let signed = worker.relocate(rig.claim, next)?;
        drop(worker);
        let worker = rig.reopen()?;
        assert_eq!(worker.resume(next)?, signed);
        assert!(worker.resume(rig.claim).is_err());
        assert!(worker.release(rig.claim).is_err());
        worker.release(next)?;
        Ok(())
    }

    #[test]
    fn v1_receipt_survives_journal_upgrade() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        let receipt = receiver.receive(rig.claim, DATA)?;
        receiver
            .db
            .execute_batch("DROP TABLE released; PRAGMA user_version=1;")?;
        drop(receiver);
        let upgraded = rig.reopen()?;
        assert_eq!(upgraded.resume(rig.claim)?, receipt);
        upgraded.release(rig.claim)?;
        Ok(())
    }
    #[test]
    fn release_fences_the_exact_generation_across_restart() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        receiver.receive(rig.claim, DATA)?;
        let wrong = Receipt {
            allocation_generation: 9,
            ..rig.claim
        };
        assert!(receiver.release(wrong).is_err());
        receiver.resume(rig.claim)?;
        receiver.release(rig.claim)?;
        drop(receiver);
        let receiver = rig.reopen()?;
        assert!(receiver.resume(rig.claim).is_err());
        assert!(receiver.receive(rig.claim, Unread).is_err());
        assert!(receiver.release(rig.claim).is_err());
        assert!(receiver.inventory()?.files.is_empty());

        // Reinstall identical ciphertext under a fresh transfer and generation.
        // A retained old decision must not unlink this newly committed copy.
        let next = Receipt {
            transfer: [4; 16],
            allocation_generation: 9,
            ..rig.claim
        };
        let signed = receiver.receive(next, DATA)?;
        drop(receiver);
        let receiver = rig.reopen()?;
        assert!(matches!(
            receiver.release(rig.claim),
            Err(ReceiveError::Conflict)
        ));
        assert_eq!(receiver.resume(next)?, signed);
        let (kind, id) = object(next);
        assert_eq!(fs::read(receiver.store.object_path(kind, id))?, DATA);
        Ok(())
    }

    #[test]
    fn pending_repair_requires_verified_replacement_and_preserves_evidence()
    -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        assert!(receiver.receive(rig.claim, &b"short"[..]).is_err());
        let (kind, id) = object(rig.claim);
        let path = receiver.store.object_path(kind, id);
        fs::write(&path, b"damaged")?;
        let gate = Admission::new(10_000);
        let usage = || {
            Ok(Usage {
                occupied: 7,
                temporary: 0,
                free: 10_000,
                capacity: 10_000,
            })
        };
        assert!(
            receiver
                .receive_admitted(rig.claim, &b"wrong"[..], &gate, 0, usage)
                .is_err()
        );
        assert_eq!(fs::read(&path)?, b"damaged");
        let signed = receiver.receive_admitted(rig.claim, DATA, &gate, 0, usage)?;
        assert_eq!(receiver.resume(rig.claim)?, signed);
        assert_eq!(receiver.inventory()?.quarantined, 7);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn second_worker_cannot_clean_an_active_writers_staging() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let first = rig.reopen()?;
        assert!(
            matches!(rig.reopen(), Err(ReceiveError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(first);
        rig.reopen()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_publish_reconciles_without_quota_or_orphan_promotion() -> Result<(), ReceiveError>
    {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        assert!(receiver.receive(rig.claim, &b"short"[..]).is_err());
        let (kind, id) = object(rig.claim);
        receiver.store.install(kind, id, rig.claim.bytes, DATA)?;
        let shard = receiver
            .store
            .object_path(kind, id)
            .parent()
            .unwrap()
            .to_owned();
        let staged = crate::staging_file(&shard)?
            .into_temp_path()
            .keep()
            .unwrap();
        let orphan = shard.join(format!("{}{}", &id.hex()[..2], "0".repeat(62)));
        fs::write(&orphan, DATA)?;
        let unknown = shard.join(".tmp-operator");
        fs::write(&unknown, b"unknown")?;
        drop(receiver);
        let mut restarted = rig.reopen()?;
        let volume = crate::volume::Volume::open(&rig.objects)?;
        let mut sweep = crate::reconcile::Sweep::default();
        let mut totals = crate::reconcile::Totals::default();
        while !restarted.reconcile_step(&volume, &mut sweep, &mut totals, 1)? {}
        assert_eq!(totals.pending, 1);
        assert_eq!(totals.removed_staging, 1);
        assert_eq!(totals.unexpected, 1);
        assert_eq!(totals.orphans, 1);
        assert_eq!(totals.corrupt, 1);
        assert!(!staged.exists());
        assert!(orphan.exists() && unknown.exists());
        let signed =
            restarted.receive_admitted(rig.claim, Unread, &Admission::new(0), 0, || {
                panic!("durable pending object needs no new space")
            })?;
        assert_eq!(restarted.resume(rig.claim)?, signed);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn new_generation_blocks_interrupted_unlink() -> Result<(), ReceiveError> {
        use crate::reconcile::{Sweep, Totals};
        let rig = Rig::new()?;
        let mut receiver = rig.reopen()?;
        let volume = crate::volume::Volume::open(&rig.objects)?;
        receiver.receive(rig.claim, DATA)?;
        receiver.fence_unlink(rig.claim)?;
        let next = Receipt {
            transfer: [4; 16],
            allocation_generation: 9,
            ..rig.claim
        };
        let signed = receiver.receive(next, DATA)?;
        let mut sweep = Sweep::default();
        let mut totals = Totals::default();
        while !receiver.reconcile_step(&volume, &mut sweep, &mut totals, 8)? {}
        assert_eq!(totals.removed_released, 0);
        assert_eq!(receiver.resume(next)?, signed);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sweep_finishes_only_interrupted_unlinks() -> Result<(), ReceiveError> {
        use crate::reconcile::{Sweep, Totals};
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        let volume = crate::volume::Volume::open(&rig.objects)?;
        receiver.receive(rig.claim, DATA)?;
        receiver.fence_unlink(rig.claim)?;
        drop(receiver);
        let mut receiver = rig.reopen()?;
        let mut sweep = Sweep::default();
        let mut totals = Totals::default();
        while !receiver.reconcile_step(&volume, &mut sweep, &mut totals, 8)? {}
        assert_eq!(totals.removed_released, 1);
        let (kind, id) = object(rig.claim);
        assert!(!receiver.store.object_path(kind, id).exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restarted_sweep_keeps_a_fenced_object_and_validates_active_claims()
    -> Result<(), ReceiveError> {
        use crate::reconcile::{Sweep, Totals};
        let rig = Rig::new()?;
        let mut receiver = rig.reopen()?;
        let volume = crate::volume::Volume::open(&rig.objects)?;
        receiver.receive(rig.claim, DATA)?;
        // A durable release fence can survive a crash before the unlink.
        receiver
            .db
            .execute("INSERT INTO released VALUES (?1)", [&rig.claim.transfer])?;
        let data = b"another ciphertext";
        let active = Receipt {
            transfer: [4; 16],
            allocation_generation: 9,
            digest: Sha256::digest(data).into(),
            bytes: data.len() as u64,
            ..rig.claim
        };
        receiver.receive(active, data.as_slice())?;
        let (kind, id) = object(active);
        fs::remove_file(receiver.store.object_path(kind, id))?;
        assert!(!receiver.reconcile_step(
            &volume,
            &mut Sweep::default(),
            &mut Totals::default(),
            1
        )?);
        drop(receiver);

        let mut receiver = rig.reopen()?;
        let mut sweep = Sweep::default();
        let mut totals = Totals::default();
        // Freeze the journal high-water mark before adding another claim.
        assert!(!receiver.reconcile_step(&volume, &mut sweep, &mut totals, 1)?);
        let new_data = b"a later write";
        let later = Receipt {
            transfer: [5; 16],
            allocation_generation: 10,
            digest: Sha256::digest(new_data).into(),
            bytes: new_data.len() as u64,
            ..rig.claim
        };
        receiver.receive(later, new_data.as_slice())?;
        while !receiver.reconcile_step(&volume, &mut sweep, &mut totals, 16)? {}
        assert_eq!(
            (
                totals.verified,
                totals.missing,
                totals.orphans,
                totals.corrupt
            ),
            (0, 1, 1, 0)
        );
        assert!(matches!(
            receiver.resume(rig.claim),
            Err(ReceiveError::Conflict)
        ));
        let (kind, id) = object(rig.claim);
        receiver.store.verify(kind, id, rig.claim.bytes)?;
        let mut next = Sweep::default();
        let mut totals = Totals::default();
        while !receiver.reconcile_step(&volume, &mut next, &mut totals, 16)? {}
        assert_eq!((totals.verified, totals.missing, totals.orphans), (1, 1, 1));
        Ok(())
    }

    struct Unread;
    impl io::Read for Unread {
        fn read(&mut self, _out: &mut [u8]) -> io::Result<usize> {
            panic!("completed or rejected transfer must not read upload data");
        }
    }

    #[test]
    fn inventory_audits_restart_without_completing_pending_claims() -> Result<(), ReceiveError> {
        use crate::inventory::Status;
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        let (kind, id) = object(rig.claim);
        let path = receiver.store.object_path(kind, id);
        let rel = path.strip_prefix(&receiver.store.root).unwrap();
        assert!(receiver.receive(rig.claim, &b"short"[..]).is_err());
        assert_eq!(receiver.inventory()?.files[rel], Status::Missing);
        receiver.store.install(kind, id, rig.claim.bytes, DATA)?;
        drop(receiver);

        let restarted = rig.reopen()?;
        assert_eq!(restarted.inventory()?.files[rel], Status::Pending);
        assert!(matches!(restarted.lookup(rig.claim)?, Transfer::Pending));
        restarted.resume(rig.claim)?;
        assert_eq!(restarted.inventory()?.files[rel], Status::Receipted);
        fs::write(&path, vec![0; DATA.len()])?;
        assert_eq!(restarted.inventory()?.files[rel], Status::Corrupt);
        Ok(())
    }

    #[test]
    fn inventory_rejects_rebound_or_forged_rows() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        receiver.receive(rig.claim, DATA)?;
        receiver
            .db
            .execute("UPDATE transfers SET generation = zeroblob(8)", [])?;
        assert!(matches!(
            receiver.inventory(),
            Err(ReceiveError::JournalMismatch)
        ));
        receiver.db.execute(
            "UPDATE transfers SET generation = ?1, receipt = zeroblob(186)",
            [&rig.claim.allocation_generation.to_be_bytes()],
        )?;
        assert!(matches!(
            receiver.inventory(),
            Err(ReceiveError::Receipt(_))
        ));
        receiver.db.execute(
            "UPDATE transfers SET receipt = NULL, claim = zeroblob(122)",
            [],
        )?;
        assert!(matches!(
            receiver.inventory(),
            Err(ReceiveError::Receipt(_))
        ));
        Ok(())
    }

    #[test]
    fn quota_precedes_journaling_but_allows_verified_replay() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        let gate = Admission::new(rig.claim.bytes);
        let sample = || {
            Ok(Usage {
                occupied: 0,
                temporary: 0,
                free: 1000,
                capacity: 1000,
            })
        };
        assert!(matches!(
            receiver.receive_admitted(rig.claim, Unread, &gate, 1, sample),
            Err(ReceiveError::Admission(AdmissionError::Full))
        ));
        assert!(matches!(
            receiver.lookup(rig.claim),
            Err(ReceiveError::UnknownTransfer)
        ));
        gate.set_quota(rig.claim.bytes + 1)?;
        let signed = receiver.receive_admitted(rig.claim, DATA, &gate, 1, sample)?;
        gate.set_quota(0)?;
        assert_eq!(
            receiver.receive_admitted(rig.claim, Unread, &gate, 1, sample)?,
            signed
        );
        Ok(())
    }

    #[test]
    fn receiver_reports_overhead_while_writing_and_clears_on_abort() -> Result<(), ReceiveError> {
        struct Interrupt<'a>(&'a Admission, u64);

        impl io::Read for Interrupt<'_> {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                assert_eq!(self.0.reserved_bytes(), Some(self.1));
                Err(io::Error::other("disposable transfer interrupted"))
            }
        }

        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        let overhead = 32;
        let total = rig.claim.bytes + overhead;
        let gate = Admission::new(total);
        let sample = || {
            Ok(Usage {
                occupied: 0,
                temporary: 0,
                free: 1000,
                capacity: 1000,
            })
        };
        assert_eq!(gate.reserved_bytes(), Some(0));
        assert!(matches!(
            receiver.receive_admitted(rig.claim, Interrupt(&gate, total), &gate, overhead, sample),
            Err(ReceiveError::Io(e)) if e.to_string() == "disposable transfer interrupted"
        ));
        assert_eq!(gate.reserved_bytes(), Some(0));
        receiver.receive_admitted(rig.claim, DATA, &gate, overhead, sample)?;
        assert_eq!(gate.reserved_bytes(), Some(0));
        Ok(())
    }

    #[test]
    fn replays_the_same_verified_receipt_after_lost_acknowledgment() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        let signed = receiver.receive(rig.claim, DATA)?;
        drop(receiver);
        let reopened = rig.reopen()?;
        assert_eq!(reopened.receive(rig.claim, Unread)?, signed);
        assert_eq!(reopened.resume(rig.claim)?, signed);
        assert_eq!(
            Receipt::verify(
                &signed,
                rig.claim.cluster,
                rig.claim.worker,
                &rig.key.verifying_key()
            )?,
            rig.claim
        );
        Ok(())
    }

    #[test]
    fn resumes_only_a_known_transfer_with_durable_verified_bytes() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        assert!(matches!(
            receiver.resume(rig.claim),
            Err(ReceiveError::UnknownTransfer)
        ));
        assert!(matches!(
            receiver.receive(rig.claim, &b"short"[..]),
            Err(ReceiveError::Io(_))
        ));
        assert!(matches!(receiver.lookup(rig.claim)?, Transfer::Pending));
        drop(receiver);

        let restarted = rig.reopen()?;
        assert!(matches!(
            restarted.resume(rig.claim),
            Err(ReceiveError::Io(_))
        ));
        // Simulate the interruption after object publication but before journal completion.
        let (kind, id) = object(rig.claim);
        restarted.store.install(kind, id, rig.claim.bytes, DATA)?;
        drop(restarted);
        let completed = rig.reopen()?.resume(rig.claim)?;
        assert_eq!(rig.reopen()?.resume(rig.claim)?, completed);
        Ok(())
    }

    #[test]
    fn rejects_rebinding_a_transfer_or_allocation_before_reading_bytes() -> Result<(), ReceiveError>
    {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        receiver.receive(rig.claim, DATA)?;
        let other_claim = Receipt {
            zone_revision: 99,
            ..rig.claim
        };
        assert!(matches!(
            receiver.receive(other_claim, Unread),
            Err(ReceiveError::Conflict)
        ));
        let other_transfer = Receipt {
            transfer: [4; 16],
            ..rig.claim
        };
        assert!(matches!(
            receiver.receive(other_transfer, Unread),
            Err(ReceiveError::Database(_))
        ));
        let wrong_worker = Receipt {
            worker: [4; 16],
            ..rig.claim
        };
        assert!(matches!(
            receiver.receive(wrong_worker, Unread),
            Err(ReceiveError::Scope)
        ));
        let other_key = Rig::new()?.key;
        let wrong_key = Receiver::open(
            Store::open(&rig.objects)?,
            &rig.state,
            rig.claim.cluster,
            rig.claim.worker,
            other_key,
        );
        assert!(matches!(wrong_key, Err(ReceiveError::Scope)));
        Ok(())
    }

    #[test]
    fn completed_receipt_does_not_hide_corruption() -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        receiver.receive(rig.claim, DATA)?;
        let (kind, id) = object(rig.claim);
        fs::write(receiver.store.object_path(kind, id), vec![0; DATA.len()])?;
        assert!(matches!(
            receiver.receive(rig.claim, Unread),
            Err(ReceiveError::Io(_))
        ));
        assert!(matches!(
            receiver.resume(rig.claim),
            Err(ReceiveError::Io(_))
        ));
        Ok(())
    }
    #[test]
    fn published_repair_quarantines_corruption_and_reuses_only_a_verified_receipt()
    -> Result<(), ReceiveError> {
        let rig = Rig::new()?;
        let receiver = rig.reopen()?;
        let original = receiver.receive(rig.claim, DATA)?;
        let (kind, id) = object(rig.claim);
        let path = receiver.store.object_path(kind, id);
        fs::write(&path, b"truncated")?;
        let usage = || {
            Ok(Usage {
                occupied: 10,
                temporary: 0,
                free: 900_000,
                capacity: 1_000_000,
            })
        };
        assert!(matches!(
            receiver.repair_admitted(rig.claim, Unread, &Admission::new(10), 0, usage),
            Err(ReceiveError::Admission(AdmissionError::Full))
        ));
        let gate = Admission::new(900_000);
        assert!(matches!(
            receiver.repair_admitted(rig.claim, &b"not donor bytes"[..], &gate, 0, usage),
            Err(ReceiveError::Io(_))
        ));
        assert_eq!(fs::read(&path)?, b"truncated");
        assert!(!rig.objects.join("quarantine").exists());
        assert_eq!(
            receiver.repair_admitted(rig.claim, DATA, &gate, 0, usage)?,
            original
        );
        let evidence = fs::read_dir(rig.objects.join("quarantine"))?
            .next()
            .unwrap()?
            .path();
        assert_eq!(fs::read(evidence.join(id.hex()))?, b"truncated");
        drop(receiver);
        let reopened = rig.reopen()?;
        // Worker startup runs this audit before binding the peer listener.
        let report = reopened.inventory()?;
        assert_eq!(report.files.len(), 2);
        assert_eq!(report.quarantined, b"truncated".len() as u64);
        assert_eq!(report.occupied, rig.claim.bytes + report.quarantined);
        assert_eq!(
            report.files[evidence.join(id.hex()).strip_prefix(&rig.objects).unwrap()],
            inventory::Status::Quarantined
        );
        assert_eq!(reopened.resume(rig.claim)?, original);
        assert_eq!(
            reopened.repair_admitted(rig.claim, Unread, &Admission::new(0), 0, usage)?,
            original
        );
        Ok(())
    }
}
