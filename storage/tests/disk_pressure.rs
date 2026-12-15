#![cfg(target_os = "linux")]

use rustix::fs::statfs;
use sha2::{Digest, Sha256};
use spareroom_protocol::receipt::{ObjectKind, Receipt, SigningKey};
use spareroom_storage::{
    Store,
    admission::{Admission, AdmissionError},
    inventory::Status,
    receiver::{ReceiveError, Receiver},
    volume::Volume,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::PathBuf,
};

const MIB: usize = 1024 * 1024;

struct FillAfterAdmission<'a> {
    filler: Option<PathBuf>,
    body: &'a [u8],
}
impl Read for FillAfterAdmission<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if let Some(path) = self.filler.take() {
            let mut file = File::create(path)?;
            for _ in 0..(6 * 16) {
                // Real allocated pages, not truncate-created sparse space.
                file.write_all(&[0x55; 64 * 1024])?;
            }
            file.sync_all()?;
        }
        self.body.read(output)
    }
}

struct Unread;
impl Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("refused or already committed transfer read its body");
    }
}

#[test]
#[ignore = "requires an isolated, empty 8 MiB tmpfs; run tests/disk-pressure.sh"]
fn full_disk_does_not_acknowledge_or_damage_an_existing_object() -> Result<(), ReceiveError> {
    let parent = PathBuf::from(std::env::var_os("SPAREROOM_TEST_DISK").expect("isolated tmpfs"));
    assert_eq!(
        statfs(&parent).map_err(io::Error::from)?.f_type,
        0x0102_1994 // TMPFS_MAGIC in <linux/magic.h>
    );
    assert!(fs::read_dir(&parent)?.next().is_none(), "must be empty");
    let mount = Volume::open(&parent)?.sample()?;
    assert_eq!(mount.capacity, 8 * MIB as u64);
    assert_eq!(mount.free, mount.capacity);

    let fixture = tempfile::tempdir_in(&parent)?;
    let state = tempfile::tempdir()?;
    let objects = fixture.path().join("objects");
    let filler = fixture.path().join("filler");
    fs::create_dir(&objects)?;
    let key = SigningKey::from_bytes(&[0x45; 32]); // Test-only identity.
    let old_bytes = b"previously committed ciphertext";
    let incoming = vec![0x90; 3 * MIB];
    let old = Receipt {
        cluster: [1; 16],
        worker: [2; 16],
        transfer: [3; 16],
        kind: ObjectKind::Chunk,
        digest: Sha256::digest(old_bytes).into(),
        bytes: old_bytes.len() as u64,
        zone_revision: 1,
        allocation_generation: 1,
    };
    let new = Receipt {
        transfer: [4; 16],
        digest: Sha256::digest(&incoming).into(),
        bytes: incoming.len() as u64,
        allocation_generation: 2,
        ..old
    };
    let open = || {
        Receiver::open(
            Store::open(&objects)?,
            state.path(),
            old.cluster,
            old.worker,
            key.clone(),
        )
    };
    let receiver = open()?;
    let gate = Admission::new(u64::MAX);
    let volume = Volume::open(&objects)?;
    let overhead = 8192;
    let prior =
        receiver.receive_admitted(old, &old_bytes[..], &gate, overhead, || volume.sample())?;

    let error = receiver
        .receive_admitted(
            new,
            FillAfterAdmission {
                filler: Some(filler.clone()),
                body: &incoming,
            },
            &gate,
            overhead,
            || volume.sample(),
        )
        .expect_err("partial write must not be acknowledged");
    assert!(matches!(
        error,
        ReceiveError::Io(error) if error.kind() == io::ErrorKind::StorageFull
    ));
    assert_eq!(fs::metadata(&filler)?.len(), 6 * MIB as u64);
    assert_eq!(volume.sample()?.temporary, 0, "partial staging was removed");
    drop(receiver);

    let receiver = open()?;
    let report = receiver.inventory()?;
    assert_eq!(report.files.len(), 2);
    assert_eq!(
        report
            .files
            .values()
            .filter(|s| **s == Status::Missing)
            .count(),
        1
    );
    assert_eq!(
        report
            .files
            .values()
            .filter(|s| **s == Status::Receipted)
            .count(),
        1
    );
    assert!(matches!(
        receiver.resume(new),
        Err(ReceiveError::Io(error)) if error.kind() == io::ErrorKind::NotFound
    ));
    // A fresh sample refuses new bytes even though the quota has room. A
    // completed receipt can replay only after checking its existing bytes.
    let refused = Receipt {
        transfer: [5; 16],
        allocation_generation: 3,
        ..new
    };
    assert!(matches!(
        receiver.receive_admitted(refused, Unread, &gate, overhead, || volume.sample()),
        Err(ReceiveError::Admission(AdmissionError::Full))
    ));
    assert!(matches!(
        receiver.resume(refused),
        Err(ReceiveError::UnknownTransfer)
    ));
    assert_eq!(
        receiver.receive_admitted(old, Unread, &gate, overhead, || volume.sample())?,
        prior
    );
    fs::remove_file(&filler)?;
    let recovered = receiver.receive_admitted(new, incoming.as_slice(), &gate, overhead, || {
        volume.sample()
    })?;
    drop(receiver);
    let receiver = open()?;
    assert_eq!(receiver.resume(new)?, recovered);
    assert_eq!(receiver.resume(old)?, prior);
    assert!(
        receiver
            .inventory()?
            .files
            .values()
            .all(|s| *s == Status::Receipted)
    );
    Ok(())
}
