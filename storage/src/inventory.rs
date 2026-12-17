//! Read-only audit of a stable, private worker volume before admitting streams.
//! The caller supplies verified journal records and the store's digest verifier.
//! Results never authorize deletion or replace a signed receipt.

use crate::{EVIDENCE_PREFIX, Kind, ObjectId, QUARANTINE_DIR};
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
    Quarantined,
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
    /// Evidence bytes, already included in occupied.
    pub quarantined: u64,
}

/// Counts by local audit outcome, without paths or object IDs.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub receipted: usize,
    pub pending: usize,
    pub orphan: usize,
    pub missing: usize,
    pub corrupt: usize,
    pub staging: usize,
    pub quarantined: usize,
    pub unexpected: usize,
}

impl Report {
    pub fn counts(&self) -> Counts {
        let mut counts = Counts::default();
        for status in self.files.values() {
            *match status {
                Status::Receipted => &mut counts.receipted,
                Status::Pending => &mut counts.pending,
                Status::Orphan => &mut counts.orphan,
                Status::Missing => &mut counts.missing,
                Status::Corrupt => &mut counts.corrupt,
                Status::Staging => &mut counts.staging,
                Status::Quarantined => &mut counts.quarantined,
                Status::Unexpected => &mut counts.unexpected,
            } += 1;
        }
        counts
    }
}

pub(crate) fn lower_hex(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn parse(name: &str, shard: &str) -> Option<ObjectId> {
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

// The repair writer creates one private directory per damaged inode.
// An empty directory is a valid crash remnant. Evidence never participates
// in verification, never satisfies an expected receipt, and is not deleted.
fn audit_quarantine(root: &Path, path: &Path, report: &mut Report) -> io::Result<()> {
    let absolute = root.join(path);
    if !directory(&absolute)? {
        return Err(invalid());
    }
    for entry in fs::read_dir(absolute)? {
        let entry = entry?;
        let tag = entry.file_name();
        let suffix = tag
            .to_str()
            .and_then(|name| name.strip_prefix(EVIDENCE_PREFIX))
            .ok_or_else(invalid)?;
        if suffix.is_empty()
            || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            || !directory(&entry.path())?
        {
            return Err(invalid());
        }
        let mut evidence = fs::read_dir(entry.path())?;
        if let Some(file) = evidence.next().transpose()? {
            let name = file.file_name();
            if !name.to_str().is_some_and(|s| s.len() == 64 && lower_hex(s))
                || directory(&file.path())?
                || evidence.next().transpose()?.is_some()
            {
                return Err(invalid());
            }
            let len = file.metadata()?.len();
            report.occupied = report.occupied.checked_add(len).ok_or_else(invalid)?;
            report.quarantined = report.quarantined.checked_add(len).ok_or_else(invalid)?;
            report
                .files
                .insert(path.join(tag).join(name), Status::Quarantined);
        }
    }
    Ok(())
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
            if parent.as_os_str().is_empty() && name == QUARANTINE_DIR {
                audit_quarantine(root, &path, &mut report)?;
                continue;
            }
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
            let staging = shard.is_some() && crate::staging_name(name);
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
            let unexpected = shard.join(".tmp-operator");
            fs::write(&unexpected, b"retained")?;
            let final_path = shard.join("ab".repeat(32));
            fs::write(&final_path, b"4567")?;
            let report = inspect(root, [], |kind, id, bytes| {
                assert_eq!(kind, Kind::Chunk);
                assert_eq!(id, ObjectId::from_digest([0xab; 32]));
                assert_eq!(bytes, 4);
                Ok(())
            })?;
            assert_eq!(report.occupied, 12);
            assert_eq!(report.temporary, 3);
            assert_eq!(
                report.counts(),
                Counts {
                    orphan: 1,
                    staging: 1,
                    unexpected: 1,
                    ..Counts::default()
                }
            );
            assert_eq!(
                report.files[Path::new("chunks/ab/.tmpupload")],
                Status::Staging
            );
            assert_eq!(
                report.files[final_path.strip_prefix(root).unwrap()],
                Status::Orphan
            );
            assert_eq!(
                report.files[Path::new("chunks/ab/.tmp-operator")],
                Status::Unexpected
            );
            assert_eq!(fs::read(unexpected)?, b"retained");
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
            assert_eq!(
                report.counts(),
                Counts {
                    receipted: 1,
                    pending: 1,
                    missing: 1,
                    corrupt: 2,
                    unexpected: 1,
                    ..Counts::default()
                }
            );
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

    #[test]
    fn evidence_is_charged_but_cannot_satisfy_a_receipt() -> io::Result<()> {
        fixture("evidence", |root| {
            let r = record(7);
            let quarantine = root.join("quarantine");
            fs::create_dir(&quarantine)?;
            // Older workers used tempfile's default directory prefix.
            let directory = tempfile::tempdir_in(&quarantine)?.keep();
            fs::create_dir(quarantine.join(".tmpEmpty"))?;
            let file = directory.join(r.id.hex());
            fs::write(&file, b"test")?;
            let report = inspect(root, [r], |_, _, _| unreachable!())?;
            assert_eq!(report.files[&r.path()], Status::Missing);
            assert_eq!(
                report.files[file.strip_prefix(root).unwrap()],
                Status::Quarantined
            );
            assert_eq!(report.occupied, 4);
            assert_eq!(report.quarantined, 4);
            assert_eq!(report.temporary, 0);
            assert_eq!(fs::read(file)?, b"test");
            fs::create_dir(directory.join("ab".repeat(32)))?;
            assert!(inspect(root, [r], |_, _, _| unreachable!()).is_err());
            Ok(())
        })
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_links_are_never_followed() -> io::Result<()> {
        fixture("evidence-links", |root| {
            use std::os::unix::fs::symlink;
            let quarantine = root.join("quarantine");
            symlink(root, &quarantine)?;
            assert!(inspect(root, [], |_, _, _| unreachable!()).is_err());
            fs::remove_file(&quarantine)?;
            fs::create_dir(&quarantine)?;
            let entry = quarantine.join(".tmpLink");
            symlink(root, &entry)?;
            assert!(inspect(root, [], |_, _, _| unreachable!()).is_err());
            fs::remove_file(&entry)?;
            fs::create_dir(&entry)?;
            symlink(root, entry.join("ab".repeat(32)))?;
            assert!(inspect(root, [], |_, _, _| unreachable!()).is_err());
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
