//! Linux component test with three real on-disk workers. Routing and free
//! space are synthetic. Coverage here includes the candidate's object graph
//! and signed head, before the account recovery record or quorum publication.
#![cfg(target_os = "linux")]

use spareroom_protocol::coverage::{Object, Snapshot, State, Worker};
use spareroom_protocol::head::{Dependency, Head, Scope};
use spareroom_protocol::receipt::{ObjectKind, RECEIPT_LEN, Receipt, SigningKey};
use spareroom_storage::Store;
use spareroom_storage::admission::{Admission, Usage};
use spareroom_storage::inventory::Status;
use spareroom_storage::receiver::{ReceiveError, Receiver};
use spareroom_web::snapshot::capture;
use std::{collections::BTreeMap, fs, io};
use tempfile::TempDir;

const SCOPE: Scope = Scope {
    cluster: [1; 16],
    account: [2; 16],
    source: [3; 16],
};
const QUOTA: u64 = 1024 * 1024;

fn key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    SigningKey::from_bytes(&seed)
}

struct Peer {
    dir: TempDir,
    id: [u8; 16],
    signer: SigningKey,
    gate: Admission,
    receipts: Vec<(Receipt, [u8; RECEIPT_LEN])>,
}

impl Peer {
    fn new(id: u8) -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        fs::create_dir(dir.path().join("objects"))?;
        fs::create_dir(dir.path().join("state"))?;
        Ok(Self {
            dir,
            id: [id; 16],
            signer: key(),
            gate: Admission::new(QUOTA),
            receipts: Vec::new(),
        })
    }

    fn open(&self) -> Result<Receiver, ReceiveError> {
        Receiver::open(
            Store::open(self.dir.path().join("objects"))?,
            self.dir.path().join("state"),
            SCOPE.cluster,
            self.id,
            self.signer.clone(),
        )
    }

    fn upload(&mut self, index: u64, dep: Dependency, bytes: &[u8]) -> Result<(), ReceiveError> {
        let receiver = self.open()?;
        let claim = Receipt {
            cluster: SCOPE.cluster,
            worker: self.id,
            transfer: (u128::from(index) << 8 | u128::from(self.id[0])).to_be_bytes(),
            kind: dep.kind,
            digest: dep.id,
            bytes: dep.bytes,
            zone_revision: 1,
            allocation_generation: index,
        };
        let report = receiver.inventory()?;
        let sample = || {
            Ok(Usage {
                occupied: report.occupied,
                temporary: report.temporary,
                free: QUOTA - report.occupied - report.temporary,
                capacity: QUOTA,
            })
        };
        let signed = receiver.receive_admitted(claim, bytes, &self.gate, 4096, sample)?;
        self.receipts.push((claim, signed));
        Ok(())
    }
}

#[test]
fn split_snapshot_survives_offline_source() -> Result<(), Box<dyn std::error::Error>> {
    let source = tempfile::tempdir()?;
    for i in 0..3 {
        fs::write(source.path().join(format!("file-{i}")), vec![i; 4096])?;
    }
    let mut peers = [Peer::new(4)?, Peer::new(5)?, Peer::new(6)?];
    let signing = key();
    let mut index = 0;
    let mut distribute = |dep: Dependency, bytes: &[u8]| -> io::Result<()> {
        index += 1;
        for (slot, peer) in peers.iter_mut().enumerate() {
            if index % 3 != slot as u64 {
                peer.upload(index, dep, bytes).map_err(io::Error::other)?;
            }
        }
        Ok(())
    };
    let candidate = capture(source.path(), SCOPE, None, &signing, &mut distribute)?;
    let verified = Head::verify(
        &candidate.signed,
        SCOPE,
        &signing.verifying_key(),
        candidate.dependencies.iter().copied(),
    )?;
    verified.check_after(None)?;
    assert_eq!(candidate.root.id, verified.head().root);
    let head = Dependency {
        id: verified.id(),
        kind: ObjectKind::Metadata,
        bytes: candidate.signed.len() as u64,
    };
    distribute(head, &candidate.signed)?;
    let required: Vec<_> = candidate
        .dependencies
        .iter()
        .chain([&head])
        .map(|dep| match dep.kind {
            ObjectKind::Chunk => Object::Chunk(dep.id, dep.bytes),
            ObjectKind::Metadata => Object::Metadata(dep.id, dep.bytes),
        })
        .collect();
    assert_eq!(required.len(), 8);
    drop(candidate);
    drop(signing);
    source.close()?;

    let mut workers = BTreeMap::new();
    let mut receipts = Vec::new();
    for peer in &peers {
        let receiver = peer.open()?;
        let audit = receiver.inventory()?;
        assert_eq!(audit.files.len(), peer.receipts.len());
        assert!(!audit.files.is_empty() && audit.files.len() < required.len());
        assert!(audit.files.values().all(|s| *s == Status::Receipted));
        assert!(audit.occupied <= QUOTA);
        assert_eq!(audit.temporary, 0);
        for (claim, signed) in peer.receipts.iter().copied() {
            let replay = receiver.resume(claim)?;
            assert_eq!(replay, signed);
            let checked = Receipt::verify(
                &replay,
                SCOPE.cluster,
                peer.id,
                &peer.signer.verifying_key(),
            )?;
            assert_eq!(checked, claim);
            receipts.push(checked);
        }
        workers.insert(
            peer.id,
            Worker {
                zone: peer.id,
                revision: 1,
                reachable: true,
            },
        );
    }
    let snapshot = Snapshot {
        cluster: SCOPE.cluster,
        source: SCOPE.source,
        source_zone: SCOPE.source,
    };
    let report = snapshot.evaluate(required.iter().copied(), &workers, receipts.iter().copied());
    assert_eq!(report.reachable, State::Protected);
    assert_eq!(report.objects.len(), required.len());
    for copies in report.objects.values() {
        assert_eq!(copies.verified_zones.len(), 2);
        assert_eq!(copies.reachable_zones.len(), 2);
    }
    for peer in &peers {
        let id = peer.id;
        workers.get_mut(&id).unwrap().reachable = false;
        let degraded =
            snapshot.evaluate(required.iter().copied(), &workers, receipts.iter().copied());
        assert!(degraded.readable);
        assert_eq!(degraded.reachable, State::Recoverable);
        workers.get_mut(&id).unwrap().reachable = true;
    }
    Ok(())
}
