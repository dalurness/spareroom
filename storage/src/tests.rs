use super::*;

const KIND: Kind = Kind::Chunk;
const PAYLOAD: &[u8] = b"abc";
const SIZE: u64 = PAYLOAD.len() as u64;

fn id() -> ObjectId {
    // SHA-256 of abc, fixed independently of the implementation under test.
    ObjectId::from_digest([
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ])
}

#[test]
fn publishes_verified_bytes_and_reopens_after_restart() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    assert_eq!(
        store.install(KIND, id(), SIZE, PAYLOAD)?,
        Install::Published
    );
    drop(store);

    let reopened = Store::open(dir.path())?;
    reopened.verify(KIND, id(), SIZE)?;
    let path = reopened.object_path(KIND, id());
    assert_eq!(fs::read(&path)?, PAYLOAD);
    assert_eq!(
        path.strip_prefix(dir.path().canonicalize()?).unwrap(),
        Path::new("chunks/ba/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        reopened.install(KIND, id(), SIZE, PAYLOAD)?,
        Install::AlreadyPresent
    );
    assert_eq!(fs::read_dir(path.parent().unwrap())?.count(), 1);
    assert_eq!(
        reopened
            .verify(Kind::Metadata, id(), SIZE)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    Ok(())
}

#[test]
fn short_long_or_wrong_digest_uploads_leave_no_object_or_staging_file() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let path = store.object_path(KIND, id());
    for (body, error) in [
        (b"ab".as_slice(), io::ErrorKind::UnexpectedEof),
        (b"abcd".as_slice(), io::ErrorKind::InvalidData),
        (b"xyz".as_slice(), io::ErrorKind::InvalidData),
    ] {
        assert_eq!(
            store.install(KIND, id(), SIZE, body).unwrap_err().kind(),
            error
        );
        assert!(!path.exists());
        assert_eq!(fs::read_dir(path.parent().unwrap())?.count(), 0);
    }
    Ok(())
}

#[test]
fn racing_writers_never_replace_the_winning_inode() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let barrier = std::sync::Barrier::new(2);
    let [a, b] = std::thread::scope(|writers| {
        let launch = || {
            barrier.wait();
            store.install(KIND, id(), SIZE, PAYLOAD)
        };
        let first = writers.spawn(launch);
        let second = writers.spawn(launch);
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert!(matches!(
        (a?, b?),
        (Install::Published, Install::AlreadyPresent)
            | (Install::AlreadyPresent, Install::Published)
    ));
    store.verify(KIND, id(), SIZE)
}

#[test]
fn corruption_is_reported_without_silently_replacing_existing_bytes() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    store.install(KIND, id(), SIZE, PAYLOAD)?;
    let path = store.object_path(KIND, id());
    fs::write(&path, b"xyz")?;
    assert_eq!(
        store.verify(KIND, id(), SIZE).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        store.install(KIND, id(), SIZE, PAYLOAD).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(path)?, b"xyz");
    Ok(())
}

#[test]
fn interrupted_stream_cleans_up_after_writing_multiple_blocks() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let first_blocks = 3 * 64 * 1024;
    let body = io::repeat(0).take(first_blocks);
    let err = store
        .install(KIND, id(), first_blocks + 1, body)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    let path = store.object_path(KIND, id());
    assert!(!path.exists());
    assert_eq!(fs::read_dir(path.parent().unwrap())?.count(), 0);
    Ok(())
}

#[test]
fn transport_error_after_payload_is_not_a_clean_end_of_stream() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let missing_terminator = |_: &mut [u8]| -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated transport framing",
        ))
    };
    struct BrokenEnd<F>(F);
    impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for BrokenEnd<F> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            (self.0)(buf)
        }
    }
    let body = PAYLOAD.chain(BrokenEnd(missing_terminator));
    assert_eq!(
        store.install(KIND, id(), SIZE, body).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert!(!store.object_path(KIND, id()).exists());
    Ok(())
}

#[test]
fn read_verified_rejects_wrong_size_missing_kind_and_corruption() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    store.install(KIND, id(), SIZE, PAYLOAD)?;
    assert_eq!(store.read_verified(KIND, id(), SIZE)?, PAYLOAD);
    assert_eq!(
        store
            .read_verified(Kind::Metadata, id(), SIZE)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    assert!(store.read_verified(KIND, id(), SIZE - 1).is_err());
    assert!(store.read_verified(KIND, id(), SIZE + 1).is_err());
    assert_eq!(
        store
            .read_verified(KIND, id(), u64::MAX)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    fs::write(store.object_path(KIND, id()), b"xyz")?;
    assert_eq!(
        store.read_verified(KIND, id(), SIZE).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}
