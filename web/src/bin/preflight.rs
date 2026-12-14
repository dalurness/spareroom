use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

const PATHS: [&str; 3] = ["/backup", "/storage", "/state"];

fn validate_for<'a>(table: &'a str, paths: &[&str]) -> Result<Vec<&'a str>, String> {
    let mut found = Vec::new();
    let mut identities = Vec::new();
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
        identities.push(line);
    }
    for &required in paths {
        if !found.iter().any(|&(target, _, _)| target == required) {
            return Err(format!("missing required mount {required}"));
        }
    }
    identities.sort_unstable();
    Ok(identities)
}

fn fingerprint(identities: &[&str]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for line in identities {
        hash.update(line.as_bytes());
        hash.update(b"\n");
    }
    hash.finalize().into()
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
    let bootstrap = std::env::args().nth(1).as_deref() == Some("--bootstrap");
    let role = if bootstrap {
        "host".to_owned()
    } else {
        fs::read_to_string("/state/role")?
    };
    let paths: &[&str] = match role.as_str() {
        "host" => &PATHS,
        "source" => &["/backup", "/state"],
        "recovery" => &["/state"],
        "worker1" | "worker2" | "worker3" => &["/storage", "/state"],
        _ => return Err(io::Error::other("unrecognized node role")),
    };
    let table = String::from_utf8_lossy(&table);
    let mounts = validate_for(&table, paths).map_err(io::Error::other)?;
    let option = std::env::args().nth(1);
    let startup = bootstrap || option.as_deref() == Some("--startup");
    for &dir in paths {
        let path = Path::new(dir);
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err(io::Error::other(format!("expected directory {dir}")));
        }
        let first = fs::read_dir(path)?.next().transpose()?;
        if !startup && dir == "/backup" && first.is_none() {
            return Err(io::Error::other("unexpectedly empty source"));
        }
    }
    if startup || !matches!(role.as_str(), "source" | "host") {
        return Ok(());
    }
    let inventory = spareroom_web::source::scan("/backup")
        .map_err(|_| io::Error::other("source inventory unavailable or empty"))?;
    eprintln!(
        "Source inventory: {} entries, {} skipped links or special files",
        inventory.entries.len(),
        inventory.skipped.len()
    );
    if option.as_deref() == Some("--mount-token") {
        // The caller captures stdout, so paths and device identifiers do not
        // appear in logs. Keep the token relative to this mount namespace.
        println!("{}", spareroom_web::snapshot::hex(&fingerprint(&mounts)));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn validate(table: &str) -> Result<(), String> {
        validate_for(table, &PATHS).map(|_| ())
    }
    const OK: &str = "1 0 8:1 /src /backup ro,nosuid - ext4 /dev/a rw\n2 0 8:1 /store /storage rw - ext4 /dev/a rw\n3 0 8:1 /state /state rw - ext4 /dev/a rw\n";
    #[test]
    fn check_only_role_specific_mounts_and_never_accept_lost_sources() {
        let no_source = OK.replace("/backup ro", "/gone ro");
        assert!(validate_for(&no_source, &["/state", "/storage"]).is_ok());
        assert!(validate_for(&no_source, &["/state", "/backup"]).is_err());
        assert!(validate_for(&OK.replace("/state rw", "/lost rw"), &["/state"]).is_err());
    }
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
    fn fingerprint_binds_mount_identity_and_ignores_table_order() {
        let token = |table: &str| fingerprint(&validate_for(table, &PATHS).unwrap());
        let reversed: String = OK.lines().rev().map(|line| format!("{line}\n")).collect();
        assert_eq!(token(OK), token(&reversed));
        // Remounting the same device and directory still changes the mount ID.
        assert_ne!(
            token(OK),
            token(&OK.replacen("1 0 8:1 /src", "8 0 8:1 /src", 1))
        );
        assert_ne!(token(OK), token(&OK.replacen("8:1 /src", "8:2 /src", 1)));
        assert_ne!(
            token(OK),
            token(&OK.replacen("/src /backup", "/replacement /backup", 1))
        );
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
