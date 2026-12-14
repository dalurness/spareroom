//! Capture a stable, preflighted source into an unpublished candidate.
//! The sink gets only opaque bytes. It must tolerate orphan objects after
//! failure. Protect the root key in the recovery bundle before publication.
use crate::source::{Entry, scan};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spareroom_protocol::{
    envelope::{Context, MAX_PLAINTEXT, seal},
    head::{Dependency, HEAD_LEN, Head, Scope, VerifiedHead},
    receipt::{ObjectKind, SigningKey},
};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

pub struct Reference {
    pub id: [u8; 32],
    pub key: [u8; 32],
}

pub struct Candidate {
    pub root: Reference,
    pub signed: [u8; HEAD_LEN],
    pub dependencies: Vec<Dependency>,
    pub skipped: usize,
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

impl Reference {
    fn json(&self) -> Value {
        json!({"id":hex(&self.id),"key":hex(&self.key)})
    }
}

/// Implementations must revalidate existing allocations before reusing an
/// object. The private plaintext digest and reference never go to workers.
pub trait Target {
    fn reuse(&mut self, _digest: [u8; 32], _size: u64) -> io::Result<Option<Reference>> {
        Ok(None)
    }
    fn write(
        &mut self,
        dep: Dependency,
        bytes: &[u8],
        cache: Option<([u8; 32], &Reference)>,
    ) -> io::Result<()>;
}

impl<F: FnMut(Dependency, &[u8]) -> io::Result<()>> Target for F {
    fn write(
        &mut self,
        dep: Dependency,
        bytes: &[u8],
        _: Option<([u8; 32], &Reference)>,
    ) -> io::Result<()> {
        self(dep, bytes)
    }
}

struct Writer<F> {
    scope: Scope,
    dependencies: Vec<Dependency>,
    sink: F,
}

impl<F: Target> Writer<F> {
    fn put(&mut self, kind: ObjectKind, data: &[u8]) -> io::Result<Reference> {
        let digest = (kind == ObjectKind::Chunk).then(|| Sha256::digest(data).into());
        if let Some(hash) = digest
            && let Some(reference) = self.sink.reuse(hash, data.len() as u64)?
        {
            self.dependencies.push(Dependency {
                id: reference.id,
                kind,
                bytes: data.len() as u64 + 32,
            });
            return Ok(reference);
        }
        let context = Context {
            cluster: self.scope.cluster,
            owner: self.scope.account,
            source: self.scope.source,
            kind,
        };
        let object = seal(context, data)
            .map_err(|_| io::Error::other("sealing failed or page exceeds 4 MiB"))?;
        let dep = Dependency {
            id: object.id,
            kind,
            bytes: object.bytes.len() as u64,
        };
        let reference = Reference {
            id: object.id,
            key: object.key,
        };
        self.sink
            .write(dep, &object.bytes, digest.map(|hash| (hash, &reference)))?;
        self.dependencies.push(dep);
        Ok(reference)
    }

    fn metadata(&mut self, value: Value) -> io::Result<Reference> {
        self.put(ObjectKind::Metadata, &serde_json::to_vec(&value)?)
    }

    fn file(&mut self, path: &Path, size: u64) -> io::Result<Reference> {
        let changed = || io::Error::other("source changed during capture");
        let before = fs::symlink_metadata(path)?;
        if !before.is_file() || before.len() != size {
            return Err(changed());
        }
        let mtime = before.modified()?;
        let modified = mtime
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let mut file = File::open(path)?;
        let mut remaining = size;
        let mut chunks = Vec::new();
        let mut hash = Sha256::new();
        let mut buf = vec![0; size.min(MAX_PLAINTEXT as u64) as usize];
        while remaining > 0 {
            let n = remaining.min(MAX_PLAINTEXT as u64) as usize;
            file.read_exact(&mut buf[..n])?;
            hash.update(&buf[..n]);
            chunks.push(self.put(ObjectKind::Chunk, &buf[..n])?.json());
            remaining -= n as u64;
            if chunks.len() > MAX_PLAINTEXT / 128 {
                return Err(io::Error::other("file needs paged metadata"));
            }
        }
        let after = fs::symlink_metadata(path)?;
        if file.read(&mut [0])? != 0
            || !after.is_file()
            || after.len() != size
            || after.modified()? != mtime
            || file.metadata()?.modified()? != mtime
        {
            return Err(changed());
        }
        self.metadata(json!({"v":1,"type":"file","size":size,"modified":modified,"chunks":chunks,"sha256":hex(&hash.finalize())}))
    }
}

pub fn capture(
    root: &Path,
    scope: Scope,
    previous: Option<&VerifiedHead>,
    signing: &SigningKey,
    sink: impl FnMut(Dependency, &[u8]) -> io::Result<()>,
) -> io::Result<Candidate> {
    capture_to(root, scope, previous, signing, sink)
}

pub fn capture_to(
    root: &Path,
    scope: Scope,
    previous: Option<&VerifiedHead>,
    signing: &SigningKey,
    sink: impl Target,
) -> io::Result<Candidate> {
    let inventory = scan(root).map_err(|_| io::Error::other("source unavailable or empty"))?;
    let mut writer = Writer {
        scope,
        dependencies: Vec::new(),
        sink,
    };
    let mut children = BTreeMap::<PathBuf, Vec<Value>>::new();
    // Reverse path order visits descendants before their parent, including
    // empty directories, without recursing on attacker-controlled depth.
    for (path, entry) in inventory.entries.into_iter().rev() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.contains('\\') && !n.chars().any(|c| c < ' '))
            .ok_or_else(|| io::Error::other("unsupported filename"))?;
        let (kind, reference) = match entry {
            Entry::File { bytes } => ("file", writer.file(&root.join(&path), bytes)?),
            Entry::Directory => {
                let mut entries = children.remove(&path).unwrap_or_default();
                entries.reverse();
                (
                    "directory",
                    writer.metadata(json!({"v":1,"type":"directory","entries":entries}))?,
                )
            }
        };
        let siblings = children
            .entry(path.parent().unwrap().to_owned())
            .or_default();
        if siblings.len() >= MAX_PLAINTEXT / 128 {
            return Err(io::Error::other("directory needs paged metadata"));
        }
        siblings.push(json!({"type":kind,"name":name,"ref":reference.json()}));
    }
    let mut entries = children
        .remove(Path::new(""))
        .ok_or_else(|| io::Error::other("missing root"))?;
    entries.reverse();
    let root = writer.metadata(json!({"v":1,"type":"directory","entries":entries}))?;
    let signed = Head::next(
        scope,
        previous,
        root.id,
        writer.dependencies.iter().copied(),
    )
    .map_err(io::Error::other)?
    .sign(signing);
    Ok(Candidate {
        root,
        signed,
        dependencies: writer.dependencies,
        skipped: inventory.skipped.len(),
    })
}
