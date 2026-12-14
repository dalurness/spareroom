//! Metadata inventory for a stable, read-only source tree.
//! Validate mount identity before calling. Path checks do not protect against
//! a concurrent host replacing ancestors with links. Use an immutable source
//! view or descriptor-relative traversal before scanning untrusted live trees.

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

/// Preserve native relative paths and empty subdirectories. Never read file
/// contents or return a partial inventory after an I/O failure.
pub fn scan(root: impl AsRef<Path>) -> Result<Inventory, ScanError> {
    let root = root.as_ref();
    let mut pending = vec![PathBuf::new()];
    let mut inventory = Inventory::default();
    while let Some(relative) = pending.pop() {
        let directory = if relative.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(&relative)
        };
        let metadata = fs::symlink_metadata(&directory)?;
        if link(&metadata) || !metadata.is_dir() {
            return Err(ScanError::InvalidDirectory(directory));
        }
        for child in fs::read_dir(directory)? {
            let child = child?;
            let path = relative.join(child.file_name());
            let metadata = fs::symlink_metadata(child.path())?;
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
    Ok(inventory)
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
