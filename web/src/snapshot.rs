//! Capture a stable, preflighted source into an unpublished candidate.
//! The sink gets only opaque bytes. It must tolerate orphan objects after
//! failure. Protect the root key in the recovery bundle before publication.
use crate::source::{Entry, Source};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spareroom_protocol::{
    envelope::{Context, MAX_PLAINTEXT, seal},
    head::{Dependency, HEAD_LEN, Head, Scope, VerifiedHead},
    receipt::{ObjectKind, SigningKey},
};
use std::{
    collections::BTreeMap,
    fs::Metadata,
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

const PAGE_ROWS: usize = 1024;
const MAX_PAGES: usize = 4096;

struct Manifest {
    kind: &'static str,
    field: &'static str,
    rows: Vec<Value>,
    pages: Vec<Value>,
    offset: usize,
}

impl Manifest {
    fn new(kind: &'static str, field: &'static str) -> Self {
        Self {
            kind,
            field,
            rows: Vec::new(),
            pages: Vec::new(),
            offset: 0,
        }
    }

    fn push(&mut self, writer: &mut Writer<impl Target>, row: Value) -> io::Result<()> {
        if self.rows.len() == PAGE_ROWS {
            self.flush(writer)?;
            if self.pages.len() == MAX_PAGES {
                return Err(io::Error::other("manifest page limit exceeded"));
            }
        }
        self.rows.push(row);
        Ok(())
    }

    fn flush(&mut self, writer: &mut Writer<impl Target>) -> io::Result<()> {
        let count = self.rows.len();
        let mut page = json!({
            "v":2, "type":format!("{}-page", self.kind), "offset":self.offset
        });
        page[self.field] = Value::Array(std::mem::take(&mut self.rows));
        let reference = writer.metadata(page)?;
        self.pages
            .push(json!({"ref":reference.json(),"count":count}));
        self.offset += count;
        Ok(())
    }

    fn finish(
        mut self,
        writer: &mut Writer<impl Target>,
        mut index: Value,
    ) -> io::Result<Reference> {
        index["type"] = json!(self.kind);
        if self.pages.is_empty() {
            index["v"] = json!(1);
            index[self.field] = Value::Array(self.rows);
        } else {
            self.flush(writer)?;
            index["v"] = json!(2);
            index["pages"] = Value::Array(self.pages);
        }
        writer.metadata(index)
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

    fn directory(&mut self, entries: Vec<Value>) -> io::Result<Reference> {
        let mut manifest = Manifest::new("directory", "entries");
        for entry in entries.into_iter().rev() {
            manifest.push(self, entry)?;
        }
        manifest.finish(self, json!({}))
    }

    fn file(&mut self, source: &Source, path: &Path, size: u64) -> io::Result<Reference> {
        let changed = || io::Error::other("source changed during capture");
        let mut file = source.open_file(path)?;
        let before = file.metadata()?;
        if !before.is_file() || before.len() != size {
            return Err(changed());
        }
        let mtime = before.modified()?;
        let modified = mtime
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let mut remaining = size;
        let mut chunks = Manifest::new("file", "chunks");
        let mut hash = Sha256::new();
        let mut buf = vec![0; size.min(MAX_PLAINTEXT as u64) as usize];
        while remaining > 0 {
            let n = remaining.min(MAX_PLAINTEXT as u64) as usize;
            file.read_exact(&mut buf[..n])?;
            hash.update(&buf[..n]);
            let reference = self.put(ObjectKind::Chunk, &buf[..n])?;
            chunks.push(self, reference.json())?;
            remaining -= n as u64;
        }
        let after = source.metadata(path)?;
        if file.read(&mut [0])? != 0
            || !unchanged(&before, &after)?
            || !unchanged(&before, &file.metadata()?)?
        {
            return Err(changed());
        }
        chunks.finish(
            self,
            json!({"size":size,"modified":modified,"sha256":hex(&hash.finalize())}),
        )
    }
}

fn unchanged(before: &Metadata, after: &Metadata) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (
            before.dev(),
            before.ino(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (after.dev(), after.ino(), after.ctime(), after.ctime_nsec())
        {
            return Ok(false);
        }
    }
    Ok(after.is_file() && before.len() == after.len() && before.modified()? == after.modified()?)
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
    let source = Source::open(root).map_err(|_| io::Error::other("source unavailable"))?;
    let inventory = source
        .inventory()
        .map_err(|_| io::Error::other("source unavailable or empty"))?;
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
            Entry::File { bytes } => ("file", writer.file(&source, &path, bytes)?),
            Entry::Directory => (
                "directory",
                writer.directory(children.remove(&path).unwrap_or_default())?,
            ),
        };
        let siblings = children
            .entry(path.parent().unwrap().to_owned())
            .or_default();
        if siblings.len() >= PAGE_ROWS * MAX_PAGES {
            return Err(io::Error::other("manifest page limit exceeded"));
        }
        siblings.push(json!({"type":kind,"name":name,"ref":reference.json()}));
    }
    let entries = children
        .remove(Path::new(""))
        .ok_or_else(|| io::Error::other("missing root"))?;
    let root = writer.directory(entries)?;
    source.verify_root()?;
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope {
            cluster: [1; 16],
            account: [2; 16],
            source: [3; 16],
        }
    }

    #[test]
    fn paged_indexes_preserve_order_and_publish_every_dependency() {
        use spareroom_protocol::envelope::open;
        for (kind, field) in [("directory", "entries"), ("file", "chunks")] {
            let mut objects = BTreeMap::new();
            let mut writer = Writer {
                scope: scope(),
                dependencies: vec![],
                sink: |dep: Dependency, bytes: &[u8]| {
                    assert_eq!(dep.kind, ObjectKind::Metadata);
                    assert!(bytes.len() <= MAX_PLAINTEXT + 32);
                    objects.insert(dep.id, bytes.to_vec());
                    Ok(())
                },
            };
            let mut manifest = Manifest::new(kind, field);
            for i in 0..=PAGE_ROWS {
                manifest.push(&mut writer, json!(i)).unwrap();
            }
            let index = manifest.finish(&mut writer, json!({})).unwrap();
            assert_eq!(writer.dependencies.len(), 3);
            let context = Context {
                cluster: scope().cluster,
                owner: scope().account,
                source: scope().source,
                kind: ObjectKind::Metadata,
            };
            let decrypt = |id, key| -> Value {
                let bytes = open(context, id, &key, &objects[&id]).unwrap();
                serde_json::from_slice(&bytes).unwrap()
            };
            let root = decrypt(index.id, index.key);
            assert_eq!(root["v"], 2);
            assert_eq!(root["type"], kind);
            assert_eq!(root["pages"].as_array().unwrap().len(), 2);
            for (i, count) in [PAGE_ROWS, 1].into_iter().enumerate() {
                let page = &root["pages"][i];
                assert_eq!(page["count"], count);
                let decode = |field: &str| {
                    let s = page["ref"][field].as_str().unwrap();
                    std::array::from_fn(|j| u8::from_str_radix(&s[j * 2..j * 2 + 2], 16).unwrap())
                };
                let data = decrypt(decode("id"), decode("key"));
                assert_eq!(data["type"], format!("{kind}-page"));
                assert_eq!(data["v"], 2);
                assert_eq!(data["offset"], i * PAGE_ROWS);
                assert_eq!(data[field].as_array().unwrap().len(), count);
                assert_eq!(data[field][0], i * PAGE_ROWS);
            }
        }
    }

    #[test]
    fn never_reads_a_directory_symlink_swapped_in_after_inventory() {
        use std::{fs, os::unix::fs::symlink};
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("source");
        let outside = fixture.path().join("outside");
        fs::create_dir_all(root.join("a")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(root.join("z"), b"first").unwrap();
        fs::write(root.join("a/file"), b"inside!").unwrap();
        fs::write(outside.join("file"), b"outside").unwrap();
        let mut chunks = 0;
        let result = capture(
            &root,
            scope(),
            None,
            &SigningKey::from_bytes(&[8; 32]),
            |dep, _| {
                if dep.kind == ObjectKind::Chunk {
                    chunks += 1;
                    if chunks == 1 {
                        fs::rename(root.join("a"), fixture.path().join("old")).unwrap();
                        symlink(&outside, root.join("a")).unwrap();
                    }
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(chunks, 1, "no bytes from outside the pinned source");
    }

    #[test]
    fn rejects_a_same_size_file_replacement_during_streaming() {
        use std::fs;
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("a");
        let replacement = root.path().join("replacement");
        fs::write(&file, b"first").unwrap();
        let result = capture(
            root.path(),
            scope(),
            None,
            &SigningKey::from_bytes(&[8; 32]),
            |dep, _| {
                if dep.kind == ObjectKind::Chunk {
                    fs::write(&replacement, b"other").unwrap();
                    fs::rename(&replacement, &file).unwrap();
                }
                Ok(())
            },
        );
        assert!(result.is_err());
    }
}
