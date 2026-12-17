//! Linux volume sampling for the admission callback. Open only after mount
//! validation and startup reconciliation. The worker must be the sole writer.
//! A full traversal is intentional until a durable accounting index exists.

use crate::{Kind, admission::Usage};
use rustix::fs::{StatVfsMountFlags, fstatvfs};
use std::{
    fs::{self, File},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid worker volume or filesystem statistics",
    )
}

fn charge(length: u64, blocks: u64) -> io::Result<u64> {
    // Linux st_blocks is always measured in 512-byte units. Do not let
    // sparse or compressed files escape their logical quota.
    Ok(length.max(blocks.checked_mul(512).ok_or_else(invalid)?))
}

fn space(blocks: u64, available: u64, unit: u64) -> io::Result<(u64, u64)> {
    if unit == 0 || blocks == 0 || available > blocks {
        return Err(invalid());
    }
    Ok((
        blocks.checked_mul(unit).ok_or_else(invalid)?,
        available.checked_mul(unit).ok_or_else(invalid)?,
    ))
}

fn mount_id(file: &File) -> io::Result<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    info.lines()
        .find_map(|s| s.strip_prefix("mnt_id:"))
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(invalid)
}

fn is_staging(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut parts = relative.components();
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (
            Some(Component::Normal(kind)),
            Some(Component::Normal(shard)),
            Some(Component::Normal(name)),
            None,
        ) => {
            (kind == Kind::Chunk.dir() || kind == Kind::Metadata.dir())
                && shard
                    .to_str()
                    .is_some_and(|s| s.len() == 2 && crate::inventory::lower_hex(s))
                && name.to_str().is_some_and(crate::staging_name)
        }
        _ => false,
    }
}

pub struct Volume {
    root: PathBuf,
    anchor: File,
    mount: u64,
    invalidated: AtomicBool,
}

impl Volume {
    /// Pin the initially validated directory so inode reuse cannot mask
    /// replacement. Reopening after invalidation requires fresh preflight.
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(invalid());
        }
        let root = fs::canonicalize(root)?;
        let anchor = File::open(&root)?;
        let mount = mount_id(&anchor)?;
        Ok(Self {
            root,
            anchor,
            mount,
            invalidated: AtomicBool::new(false),
        })
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Release);
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.invalidated.load(Ordering::Acquire) {
            return Err(invalid());
        }
        let check = || -> io::Result<()> {
            let original = self.anchor.metadata()?;
            let current = fs::symlink_metadata(&self.root)?;
            if !current.is_dir()
                || original.dev() != current.dev()
                || original.ino() != current.ino()
                || mount_id(&File::open(&self.root)?)? != self.mount
            {
                return Err(invalid());
            }
            Ok(())
        };
        check().inspect_err(|_| self.invalidate())
    }

    /// Follow only private, same-mount directory entries from the pinned root.
    pub(crate) fn shard(&self, root: &Path, kind: crate::Kind, prefix: &str) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags, openat};
        if self.root != root {
            return Err(invalid());
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let group = File::from(openat(&self.anchor, kind.dir(), flags, Mode::empty())?);
        if mount_id(&group)? != self.mount {
            return Err(invalid());
        }
        let shard = File::from(openat(&group, prefix, flags, Mode::empty())?);
        if mount_id(&shard)? != self.mount {
            return Err(invalid());
        }
        Ok(shard)
    }

    pub(crate) fn check_file(&self, file: &File) -> io::Result<()> {
        if !file.metadata()?.is_file() || mount_id(file)? != self.mount {
            return Err(invalid());
        }
        Ok(())
    }

    /// Sample under Admission's reservation lock. Files are counted by name,
    /// so a staging link and its installed hard link conservatively count
    /// twice. Include all directory blocks and regular files, even orphans.
    /// Filesystem-wide overhead is reflected by available space. Reserve
    /// additional allocation overhead on each incoming upload separately.
    pub fn sample(&self) -> io::Result<Usage> {
        self.check()?;
        let device = self.anchor.metadata()?.dev();
        let mut occupied = 0u64;
        let mut temporary = 0u64;
        let mut pending = vec![self.root.clone()];
        while let Some(path) = pending.pop() {
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.dev() != device || !(metadata.is_dir() || metadata.is_file()) {
                return Err(invalid());
            }
            if metadata.is_dir() {
                if mount_id(&File::open(&path)?)? != self.mount {
                    return Err(invalid());
                }
                for entry in fs::read_dir(&path)? {
                    pending.push(entry?.path());
                }
            }
            let staging = metadata.is_file() && is_staging(&self.root, &path);
            let counter = if staging {
                &mut temporary
            } else {
                &mut occupied
            };
            *counter = counter
                .checked_add(charge(metadata.len(), metadata.blocks())?)
                .ok_or_else(invalid)?;
        }
        let stats = fstatvfs(&self.anchor)?;
        if stats.f_flag.contains(StatVfsMountFlags::RDONLY) {
            return Err(invalid());
        }
        let (capacity, free) = space(stats.f_blocks, stats.f_bavail, stats.f_frsize)?;
        self.check()?;
        Ok(Usage {
            occupied,
            temporary,
            free,
            capacity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_and_impossible_stats_fail_closed() {
        assert_eq!(space(10, 3, 4096).unwrap(), (40960, 12288));
        for (blocks, free, size) in [(1, 2, 1), (0, 0, 1), (4, 2, 0), (u64::MAX, 1, 2)] {
            assert!(space(blocks, free, size).is_err());
        }
        assert_eq!(charge(1, 8).unwrap(), 4096);
        assert_eq!(charge(8192, 0).unwrap(), 8192);
        assert!(charge(1, u64::MAX).is_err());
    }

    #[test]
    fn accounts_for_directory_metadata_staging_and_abandoned_links() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let volume = Volume::open(root.path())?;
        let initial = volume.sample()?;
        assert!(initial.capacity > 0 && initial.free <= initial.capacity);
        let shard = root.path().join("metadata/ab");
        fs::create_dir_all(&shard)?;
        let temp = shard.join(".tmpworker");
        fs::write(&temp, b"unfinished")?;
        let staged = volume.sample()?;
        let measures = fs::metadata(&temp)?;
        let allocation = charge(measures.len(), measures.blocks())?;
        assert_eq!(staged.temporary, allocation);
        let object = shard.join("ab".repeat(32));
        fs::hard_link(&temp, &object)?;
        let shared = volume.sample()?;
        assert!(shared.occupied >= initial.occupied + allocation);
        assert_eq!(shared.temporary, allocation);
        fs::remove_file(temp)?;
        let finished = volume.sample()?;
        assert_eq!(finished.temporary, 0);
        assert!(finished.occupied >= allocation);
        let lookalike = shard.join(".tmp-operator");
        fs::write(&lookalike, b"retained")?;
        let usage = volume.sample()?;
        let metadata = fs::metadata(lookalike)?;
        assert_eq!(usage.temporary, 0);
        assert!(usage.occupied >= finished.occupied + charge(metadata.len(), metadata.blocks())?);
        // Even a valid staging basename outside a data shard is not a writer temporary.
        fs::write(root.path().join(".tmpABC123"), b"not-staged")?;
        assert_eq!(volume.sample()?.temporary, 0);
        Ok(())
    }

    #[test]
    fn changed_root_stays_invalid_after_restore() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("storage");
        let old = dir.path().join("old");
        fs::create_dir(&root)?;
        let volume = Volume::open(&root)?;
        fs::rename(&root, &old)?;
        fs::create_dir(&root)?;
        assert!(volume.sample().is_err());
        fs::remove_dir(&root)?;
        fs::rename(old, &root)?;
        assert!(volume.sample().is_err());
        let fresh = Volume::open(&root)?;
        fresh.sample()?;
        fresh.invalidate();
        assert!(fresh.sample().is_err());
        Ok(())
    }

    #[test]
    fn refuses_links_in_private_volume() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let volume = Volume::open(dir.path())?;
        std::os::unix::fs::symlink(dir.path(), dir.path().join("chunks"))?;
        assert!(volume.sample().is_err());
        Ok(())
    }
}
