//! Linux worker storage. Input is an opaque, already encrypted envelope.
//! The configured volume root must already exist and be writable only by this worker.
//! Quota grants, signed receipts, and reconciliation are separate from publication.

pub mod admission;
pub mod inventory;
mod read;
pub mod receiver;
#[cfg(target_os = "linux")]
pub mod reconcile;
#[cfg(target_os = "linux")]
pub mod volume;

use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const QUARANTINE_DIR: &str = "quarantine";
const EVIDENCE_PREFIX: &str = ".tmp";
const STAGING_PREFIX: &str = ".tmp";
const STAGING_RANDOM_LEN: usize = 6;

fn staging_name(name: &str) -> bool {
    name.strip_prefix(STAGING_PREFIX).is_some_and(|suffix| {
        suffix.len() == STAGING_RANDOM_LEN && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
    })
}

fn staging_file(shard: &Path) -> io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix(STAGING_PREFIX)
        .rand_bytes(STAGING_RANDOM_LEN)
        .tempfile_in(shard)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Chunk,
    Metadata,
}

impl Kind {
    fn dir(self) -> &'static str {
        match self {
            Self::Chunk => "chunks",
            Self::Metadata => "metadata",
        }
    }
}

/// SHA-256 over the complete ciphertext envelope, not the plaintext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectId([u8; 32]);

impl ObjectId {
    pub const fn from_digest(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
        out
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Install {
    Published,
    AlreadyPresent,
}

/// Local immutable store. A successful install is not a quota grant or a signed receipt.
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotADirectory, "storage root"));
        }
        Ok(Self { root })
    }

    /// Reads at most expected_size + 1 bytes, verifies the envelope, and publishes
    /// without replacing an existing object. Callers must enforce an active quota
    /// reservation before supplying the expected size.
    pub fn install(
        &self,
        kind: Kind,
        id: ObjectId,
        expected_size: u64,
        source: impl Read,
    ) -> io::Result<Install> {
        let path = self.object_path(kind, id);
        let shard = path.parent().expect("object has a shard");
        let group = self.root.join(kind.dir());

        // Keep the staging inode on the same volume as its final link.
        fs::create_dir_all(shard)?;
        sync_dir(&self.root)?;
        sync_dir(&group)?;
        let mut staged = staging_file(shard)?;
        verify_stream(source, expected_size, id, staged.as_file_mut())?;
        staged.as_file().sync_all()?;

        let outcome = match fs::hard_link(staged.path(), &path) {
            Ok(()) => Install::Published,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // An interrupted or racing writer may have installed the link first.
                // Do not confirm a duplicate without checking its bytes.
                let mut existing = File::open(&path)?;
                verify_stream(&mut existing, expected_size, id, io::sink())?;
                existing.sync_all()?;
                Install::AlreadyPresent
            }
            Err(error) => return Err(error),
        };
        staged.close()?;
        sync_dir(shard)?;
        Ok(outcome)
    }

    /// Recheck a stored envelope without loading it into memory.
    pub fn verify(&self, kind: Kind, id: ObjectId, expected_size: u64) -> io::Result<()> {
        verify_stream(
            File::open(self.object_path(kind, id))?,
            expected_size,
            id,
            io::sink(),
        )
    }

    /// Rebuild an already receipted corrupt object. The worker must serialize
    /// all object writers and reserve quota before calling this method.
    fn repair_corrupt(
        &self,
        kind: Kind,
        id: ObjectId,
        size: u64,
        source: impl Read,
    ) -> io::Result<()> {
        match self.verify(kind, id, size) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return self.install(kind, id, size, source).map(|_| ());
            }
            Err(error) if object_corruption(&error) => {}
            Err(error) => return Err(error),
        }
        let path = self.object_path(kind, id);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(io::Error::other("corrupt object is not a regular file"));
        }
        let shard = path.parent().expect("object has a shard");
        let mut replacement = staging_file(shard)?;
        verify_stream(source, size, id, replacement.as_file_mut())?;
        replacement.as_file().sync_all()?;

        // Preserve the old inode before replacing its serving name. A crash
        // before publication leaves it where it was; a crash after leaves
        // the verified new object and an unreadable-by-API evidence copy.
        let quarantine = self.root.join(QUARANTINE_DIR);
        fs::create_dir_all(&quarantine)?;
        sync_dir(&self.root)?;
        let evidence = tempfile::Builder::new()
            .prefix(EVIDENCE_PREFIX)
            .tempdir_in(&quarantine)?;
        fs::hard_link(&path, evidence.path().join(id.hex()))?;
        sync_dir(evidence.path())?;
        let _ = evidence.keep();
        sync_dir(&quarantine)?;
        replacement
            .persist(&path)
            .map_err(|failure| failure.error)?;
        sync_dir(shard)?;
        self.confirm(kind, id, size)
    }

    fn confirm(&self, kind: Kind, id: ObjectId, size: u64) -> io::Result<()> {
        let path = self.object_path(kind, id);
        let mut file = File::open(&path)?;
        verify_stream(&mut file, size, id, io::sink())?;
        file.sync_all()?;
        sync_dir(path.parent().expect("object has a shard"))?;
        sync_dir(&self.root.join(kind.dir()))?;
        sync_dir(&self.root)
    }

    fn object_path(&self, kind: Kind, id: ObjectId) -> PathBuf {
        let name = id.hex();
        self.root.join(kind.dir()).join(&name[..2]).join(&name)
    }
}

fn object_corruption(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    )
}

fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn verify_stream(
    mut input: impl Read,
    mut remaining: u64,
    id: ObjectId,
    mut output: impl Write,
) -> io::Result<()> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        let block = &mut buffer[..count];
        input.read_exact(block)?;
        hash.update(&*block);
        output.write_all(block)?;
        remaining -= count as u64;
    }
    loop {
        match input.read(&mut buffer[..1]) {
            Ok(0) => break,
            Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "extra bytes")),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    let actual: [u8; 32] = hash.finalize().into();
    if actual != id.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "digest mismatch",
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
