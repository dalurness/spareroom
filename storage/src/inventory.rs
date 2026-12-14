//! Read-only audit of a stable, private worker volume before admitting streams.
//! The caller supplies verified journal records and the store's digest verifier.
//! Results never authorize deletion or replace a signed receipt.

use crate::{Kind, ObjectId};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug)]
pub struct Record {
    pub kind: Kind,
    pub id: ObjectId,
    pub bytes: u64,
    pub receipted: bool,
}

impl Record {
    fn path(self) -> PathBuf {
        let hex = self.id.hex();
        Path::new(self.kind.dir()).join(&hex[..2]).join(hex)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Receipted,
    /// Installed and valid but still requires an authorized journal resume.
    Pending,
    Orphan,
    Missing,
    Corrupt,
    Staging,
    Unexpected,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Relative paths. Never use this report to serve objects by filename.
    pub files: BTreeMap<PathBuf, Status>,
    /// Logical file lengths, including corrupt and unexpected regular files.
    /// Hard-linked staging bytes count twice. Add filesystem overhead separately.
    pub occupied: u64,
    pub temporary: u64,
}

fn lower_hex(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse(name: &str, shard: &str) -> Option<ObjectId> {
    if name.len() != 64 || !name.starts_with(shard) || !lower_hex(name) {
        return None;
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&name[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(ObjectId::from_digest(digest))
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unsafe volume layout or inconsistent inventory",
    )
}

fn directory(path: &Path) -> io::Result<bool> {
    let m = fs::symlink_metadata(path)?;
    if m.is_symlink() {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err(invalid());
        }
    }
    if !m.is_dir() && !m.is_file() {
        return Err(invalid());
    }
    Ok(m.is_dir())
}

/// Run with all writers stopped and an independently validated mount.
/// Fail closed on unexpected directories, links, special files or I/O errors.
/// A verified receipt for any allocation takes precedence over a pending retry.
pub fn inspect(
    root: &Path,
    records: impl IntoIterator<Item = Record>,
    mut verify: impl FnMut(Kind, ObjectId, u64) -> io::Result<()>,
) -> io::Result<Report> {
    if !directory(root)? {
        return Err(invalid());
    }
    let mut expected = BTreeMap::new();
    for record in records {
        let entry = expected.entry(record.path()).or_insert(record);
        if entry.bytes != record.bytes {
            return Err(invalid());
        }
        entry.receipted |= record.receipted;
    }
    let mut report = Report::default();
    let mut dirs = vec![(PathBuf::new(), None, None::<String>)];
    while let Some((parent, group, shard)) = dirs.pop() {
        for entry in fs::read_dir(root.join(&parent))? {
            let entry = entry?;
            let path = parent.join(entry.file_name());
            let filename = entry.file_name();
            let name = filename.to_str().unwrap_or("");
            if directory(&entry.path())? {
                match (group, shard.as_ref()) {
                    (None, None) => {
                        let kind = [Kind::Chunk, Kind::Metadata]
                            .into_iter()
                            .find(|kind| kind.dir() == name)
                            .ok_or_else(invalid)?;
                        dirs.push((path, Some(kind), None));
                    }
                    (Some(kind), None) if name.len() == 2 && lower_hex(name) => {
                        dirs.push((path, Some(kind), Some(name.to_owned())));
                    }
                    _ => return Err(invalid()),
                }
                continue;
            }
            let len = entry.metadata()?.len();
            let staging = shard.is_some() && name.starts_with(".tmp");
            let total = if staging {
                &mut report.temporary
            } else {
                &mut report.occupied
            };
            *total = total.checked_add(len).ok_or_else(invalid)?;
            let status = if staging {
                Status::Staging
            } else if let Some((kind, id)) =
                group.zip(shard.as_deref().and_then(|s| parse(name, s)))
            {
                let record = expected.remove(&path);
                if record.is_some_and(|r| r.bytes != len) {
                    Status::Corrupt
                } else {
                    match verify(kind, id, len) {
                        Ok(()) => match record {
                            Some(r) if r.receipted => Status::Receipted,
                            Some(_) => Status::Pending,
                            None => Status::Orphan,
                        },
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                            ) =>
                        {
                            Status::Corrupt
                        }
                        Err(e) => return Err(e),
                    }
                }
            } else {
                Status::Unexpected
            };
            report.files.insert(path, status);
        }
    }
    for path in expected.into_keys() {
        report.files.insert(path, Status::Missing);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str, run: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
        let root =
            std::env::temp_dir().join(format!("spareroom-audit-{}-{name}", std::process::id()));
        fs::create_dir(&root)?;
        let result = run(&root);
        fs::remove_dir_all(root)?;
        result
    }

    #[test]
    fn staging_and_orphans_survive_restart() -> io::Result<()> {
        fixture("staged", |root| {
            let shard = root.join("chunks/ab");
            fs::create_dir_all(&shard)?;
            let staged = shard.join(".tmpupload");
            fs::write(&staged, b"123")?;
            let final_path = shard.join("ab".repeat(32));
            fs::write(&final_path, b"4567")?;
            let report = inspect(root, [], |kind, id, bytes| {
                assert_eq!(kind, Kind::Chunk);
                assert_eq!(id, ObjectId::from_digest([0xab; 32]));
                assert_eq!(bytes, 4);
                Ok(())
            })?;
            assert_eq!(report.occupied, 4);
            assert_eq!(report.temporary, 3);
            assert_eq!(
                report.files[Path::new("chunks/ab/.tmpupload")],
                Status::Staging
            );
            assert_eq!(
                report.files[final_path.strip_prefix(root).unwrap()],
                Status::Orphan
            );
            assert_eq!(fs::read(staged)?, b"123");
            assert_eq!(fs::read(final_path)?, b"4567");
            Ok(())
        })
    }

    fn record(byte: u8) -> Record {
        Record {
            kind: Kind::Metadata,
            id: ObjectId::from_digest([byte; 32]),
            bytes: 4,
            receipted: true,
        }
    }

    #[test]
    fn audits_known_objects_and_duplicate_claims() -> io::Result<()> {
        fixture("claims", |root| {
            let pending = Record {
                receipted: false,
                ..record(1)
            };
            let records = [
                pending,
                record(2),
                record(3),
                record(4),
                record(5),
                Record {
                    receipted: false,
                    ..record(2)
                },
            ];
            for r in &records[..4] {
                let path = root.join(r.path());
                fs::create_dir_all(path.parent().unwrap())?;
                fs::write(path, b"test")?;
            }
            fs::write(root.join(record(4).path()), b"bad")?;
            fs::write(root.join("metadata/01").join("ff".repeat(32)), b"abc")?;
            let report = inspect(root, records, |kind, id, len| {
                assert_eq!(kind, Kind::Metadata);
                assert_eq!(len, 4);
                if id == record(3).id {
                    return Err(invalid());
                }
                Ok(())
            })?;
            assert_eq!(report.files[&pending.path()], Status::Pending);
            assert_eq!(report.files[&record(2).path()], Status::Receipted);
            assert_eq!(report.files[&record(3).path()], Status::Corrupt);
            assert_eq!(report.files[&record(4).path()], Status::Corrupt);
            assert_eq!(report.files[&record(5).path()], Status::Missing);
            assert_eq!(
                report.files[&Path::new("metadata/01").join("ff".repeat(32))],
                Status::Unexpected
            );
            assert_eq!(report.occupied, 18);
            Ok(())
        })
    }

    #[test]
    fn inconsistent_records_and_io_errors_abort_inventory() -> io::Result<()> {
        fixture("abort", |root| {
            let r = record(6);
            let conflict = Record { bytes: 5, ..r };
            assert!(inspect(root, [r, conflict], |_, _, _| unreachable!()).is_err());
            let path = root.join(r.path());
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, b"test")?;
            let err = inspect(root, [r], |_, _, _| {
                Err(io::ErrorKind::PermissionDenied.into())
            })
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            fs::create_dir(root.join("extra"))?;
            assert!(inspect(root, [], |_, _, _| Ok(())).is_err());
            Ok(())
        })
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_group_is_never_followed() -> io::Result<()> {
        fixture("links", |root| {
            std::os::unix::fs::symlink(root, root.join("chunks"))?;
            assert!(inspect(root, [], |_, _, _| unreachable!()).is_err());
            Ok(())
        })
    }
}
