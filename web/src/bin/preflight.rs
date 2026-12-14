use std::{fs, io, path::Path};

const PATHS: [&str; 3] = ["/backup", "/storage", "/state"];

fn validate(table: &str) -> Result<(), String> {
    let mut found = Vec::new();
    for line in table.lines() {
        // Linux escapes whitespace and backslashes in mountinfo fields. Compare
        // encoded root components directly, including path boundaries.
        let mut fields = line.split_ascii_whitespace().skip(2);
        let (Some(device), Some(root), Some(target), Some(options)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err("invalid mountinfo".into());
        };
        let Some(base) = PATHS.into_iter().find(|base| {
            target == *base
                || target
                    .strip_prefix(*base)
                    .is_some_and(|rest| rest.starts_with('/'))
        }) else {
            continue;
        };
        if target != base {
            return Err(format!("unexpected nested mount at {target}"));
        }
        let mode = if target == "/backup" { "ro" } else { "rw" };
        if !options.split(',').any(|opt| opt == mode) {
            return Err(format!("{target} requires {mode}"));
        }
        for &(previous, d, r) in &found {
            if target == previous || (device == d && (contains(root, r) || contains(r, root))) {
                return Err(format!("overlapping mounts at {target} and {previous}"));
            }
        }
        found.push((target, device, root));
    }
    for required in PATHS {
        if !found.iter().any(|&(target, _, _)| target == required) {
            return Err(format!("missing required mount {required}"));
        }
    }
    Ok(())
}

fn contains(parent: &str, child: &str) -> bool {
    parent == "/"
        || parent == child
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn main() -> io::Result<()> {
    let table = fs::read("/proc/self/mountinfo")?;
    validate(&String::from_utf8_lossy(&table)).map_err(io::Error::other)?;
    for dir in PATHS {
        let path = Path::new(dir);
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err(io::Error::other(format!("expected directory {dir}")));
        }
        let first = fs::read_dir(path)?.next().transpose()?;
        if dir == "/backup" && first.is_none() {
            return Err(io::Error::other("unexpectedly empty source"));
        }
    }
    let inventory = spareroom_web::source::scan("/backup")
        .map_err(|_| io::Error::other("source inventory unavailable or empty"))?;
    eprintln!(
        "Source inventory: {} entries, {} skipped links or special files",
        inventory.entries.len(),
        inventory.skipped.len()
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const OK: &str = "1 0 8:1 /src /backup ro,nosuid - ext4 /dev/a rw\n2 0 8:1 /store /storage rw - ext4 /dev/a rw\n3 0 8:1 /state /state rw - ext4 /dev/a rw\n";
    #[test]
    fn required_mounts_and_modes() {
        assert!(validate(OK).is_ok());
        for (old, new) in [
            ("/backup ro", "/backup rw"),
            ("/storage rw", "/storage ro"),
            ("/state rw", "/state ro"),
            ("/backup ro", "/missing ro"),
            ("/storage rw", "/other rw"),
            ("/state rw", "/other rw"),
        ] {
            assert!(validate(&OK.replace(old, new)).is_err());
        }
    }

    #[test]
    fn reject_aliases_overlaps_and_shadow_mounts() {
        for root in ["/src", "/src/nested", "/state", "/"] {
            assert!(validate(&OK.replace("/store ", &format!("{root} "))).is_err());
        }
        assert!(validate(&OK.replace("/store ", "/src-other ")).is_ok());
        assert!(validate(&format!("{OK}{OK}")).is_err());
        assert!(validate(&format!("{OK}4 1 8:2 / /backup/extra rw - ext4 /dev/b rw")).is_err());
    }
}
