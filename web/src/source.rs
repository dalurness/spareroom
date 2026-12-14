//! Metadata inventory for a stable, read-only source tree.
//! Linux capture anchors both traversal and reads to one source descriptor.
//! This is not a filesystem snapshot: use immutable views for transactional exports.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Entry {
    Directory,
    File { bytes: u64 },
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Skipped {
    Link,
    Special,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Inventory {
    pub entries: BTreeMap<PathBuf, Entry>,
    pub skipped: BTreeMap<PathBuf, Skipped>,
}

#[derive(Debug)]
pub enum ScanError {
    Io(io::Error),
    InvalidDirectory(PathBuf),
    Empty { skipped: BTreeMap<PathBuf, Skipped> },
}

impl From<io::Error> for ScanError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Exclude all reparse points, including directory junctions.
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

pub(crate) struct Source {
    #[cfg(target_os = "linux")]
    handle: fs::File,
    root: PathBuf,
}

#[cfg(target_os = "linux")]
fn linux_open_root(path: &Path) -> io::Result<fs::File> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    Ok(openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?
    .into())
}

#[cfg(target_os = "linux")]
fn descriptor_path(file: &fs::File) -> PathBuf {
    use std::os::fd::AsRawFd;
    Path::new("/proc/self/fd").join(file.as_raw_fd().to_string())
}

impl Source {
    pub(crate) fn open(root: &Path) -> Result<Self, ScanError> {
        #[cfg(target_os = "linux")]
        let handle = linux_open_root(root).map_err(|error| {
            if fs::symlink_metadata(root).is_ok_and(|m| link(&m)) {
                ScanError::InvalidDirectory(root.to_owned())
            } else {
                ScanError::Io(error)
            }
        })?;
        #[cfg(target_os = "linux")]
        let metadata = handle.metadata()?;
        #[cfg(not(target_os = "linux"))]
        let metadata = fs::symlink_metadata(root)?;
        if link(&metadata) || !metadata.is_dir() {
            return Err(ScanError::InvalidDirectory(root.to_owned()));
        }
        Ok(Self {
            #[cfg(target_os = "linux")]
            handle,
            root: root.to_owned(),
        })
    }

    #[cfg(target_os = "linux")]
    fn pin(&self, relative: &Path) -> io::Result<fs::File> {
        use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
        let relative = if relative.as_os_str().is_empty() {
            Path::new(".")
        } else {
            relative
        };
        Ok(openat2(
            &self.handle,
            relative,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?
        .into())
    }

    pub(crate) fn metadata(&self, relative: &Path) -> io::Result<fs::Metadata> {
        #[cfg(target_os = "linux")]
        {
            self.pin(relative)?.metadata()
        }
        #[cfg(not(target_os = "linux"))]
        fs::symlink_metadata(self.root.join(relative))
    }

    fn children(&self, relative: &Path) -> io::Result<fs::ReadDir> {
        #[cfg(target_os = "linux")]
        {
            let directory = self.pin(relative)?;
            if !directory.metadata()?.is_dir() {
                return Err(io::Error::other("source directory changed"));
            }
            fs::read_dir(descriptor_path(&directory))
        }
        #[cfg(not(target_os = "linux"))]
        fs::read_dir(self.root.join(relative))
    }

    pub(crate) fn open_file(&self, relative: &Path) -> io::Result<fs::File> {
        #[cfg(target_os = "linux")]
        {
            let pinned = self.pin(relative)?;
            // O_PATH does not open FIFOs or device drivers for I/O. Open
            // for reading only after proving the pinned inode is a file.
            if !pinned.metadata()?.is_file() {
                return Err(io::Error::other("source is no longer a regular file"));
            }
            fs::File::open(descriptor_path(&pinned))
        }
        #[cfg(not(target_os = "linux"))]
        fs::File::open(self.root.join(relative))
    }

    pub(crate) fn verify_root(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let before = self.handle.metadata()?;
            let now = linux_open_root(&self.root)?.metadata()?;
            if (before.dev(), before.ino()) != (now.dev(), now.ino()) {
                return Err(io::Error::other("source root changed during capture"));
            }
        }
        Ok(())
    }

    /// Preserve relative names and empty directories. Do not read file
    /// contents or return a partial inventory after an I/O failure.
    pub(crate) fn inventory(&self) -> Result<Inventory, ScanError> {
        let mut pending = vec![PathBuf::new()];
        let mut inventory = Inventory::default();
        while let Some(relative) = pending.pop() {
            let metadata = self.metadata(&relative)?;
            if link(&metadata) || !metadata.is_dir() {
                return Err(ScanError::InvalidDirectory(self.root.join(&relative)));
            }
            for child in self.children(&relative)? {
                let child = child?;
                let path = relative.join(child.file_name());
                let metadata = self.metadata(&path)?;
                if link(&metadata) {
                    inventory.skipped.insert(path, Skipped::Link);
                } else if metadata.is_dir() {
                    pending.push(path.clone());
                    inventory.entries.insert(path, Entry::Directory);
                } else if metadata.is_file() {
                    inventory.entries.insert(
                        path,
                        Entry::File {
                            bytes: metadata.len(),
                        },
                    );
                } else {
                    inventory.skipped.insert(path, Skipped::Special);
                }
            }
        }
        if inventory.entries.is_empty() {
            return Err(ScanError::Empty {
                skipped: inventory.skipped,
            });
        }
        self.verify_root()?;
        Ok(inventory)
    }
}

pub fn scan(root: impl AsRef<Path>) -> Result<Inventory, ScanError> {
    Source::open(root.as_ref())?.inventory()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str, run: impl FnOnce(&Path)) {
        let root =
            std::env::temp_dir().join(format!("spareroom-scan-{}-{name}", std::process::id()));
        fs::create_dir(&root).unwrap();
        run(&root);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_empty_or_wrong_source_fails() {
        fixture("fault", |root| {
            assert!(matches!(scan(root.join("missing")), Err(ScanError::Io(_))));
            assert!(matches!(scan(root), Err(ScanError::Empty { .. })));
            let file = root.join("file");
            fs::write(&file, []).unwrap();
            assert!(matches!(scan(file), Err(ScanError::InvalidDirectory(_))));
        });
    }

    #[test]
    fn inventory_preserves_empty_directories_relative_paths_and_sizes() {
        fixture("tree", |root| {
            fs::create_dir_all(root.join("folder/empty")).unwrap();
            fs::write(root.join("folder/file"), b"sample").unwrap();
            fs::write(root.join("zero"), []).unwrap();
            let inventory = scan(root).unwrap();
            assert_eq!(
                inventory.entries,
                BTreeMap::from([
                    (PathBuf::from("folder"), Entry::Directory),
                    (PathBuf::from("folder/empty"), Entry::Directory),
                    (PathBuf::from("folder/file"), Entry::File { bytes: 6 }),
                    (PathBuf::from("zero"), Entry::File { bytes: 0 }),
                ])
            );
            assert!(inventory.skipped.is_empty());
            assert_eq!(scan(root).unwrap(), inventory);
            assert_eq!(fs::read(root.join("folder/file")).unwrap(), b"sample");
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_root_does_not_switch_to_a_replacement_directory() {
        fixture("replacement", |root| {
            let active = root.join("source");
            fs::create_dir(&active).unwrap();
            fs::write(active.join("file"), b"original").unwrap();
            let source = Source::open(&active).unwrap();
            fs::rename(&active, root.join("old")).unwrap();
            fs::create_dir(&active).unwrap();
            fs::write(active.join("file"), b"replacement").unwrap();
            let mut file = source.open_file(Path::new("file")).unwrap();
            let mut text = String::new();
            std::io::Read::read_to_string(&mut file, &mut text).unwrap();
            assert_eq!(text, "original");
            assert!(source.verify_root().is_err());
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn anchored_lookup_does_not_cross_the_proc_mount() {
        let root = Source::open(Path::new("/")).unwrap();
        let err = root.pin(Path::new("proc")).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::XDEV.raw_os_error())
        );
    }

    #[cfg(unix)]
    #[test]
    fn skip_links_and_sockets_even_when_no_files_remain() {
        use std::os::unix::{fs::symlink, net::UnixListener};
        fixture("skip", |root| {
            symlink(root, root.join("loop")).unwrap();
            let _socket = UnixListener::bind(root.join("socket")).unwrap();
            let expected = BTreeMap::from([
                (PathBuf::from("loop"), Skipped::Link),
                (PathBuf::from("socket"), Skipped::Special),
            ]);
            assert!(matches!(scan(root), Err(ScanError::Empty { skipped }) if skipped == expected));
            fs::create_dir(root.join("empty")).unwrap();
            assert_eq!(scan(root).unwrap().skipped, expected);
        });
    }
}
