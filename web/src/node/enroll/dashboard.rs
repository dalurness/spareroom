//! Redacted local operator view. Never enumerate secret key files or
//! persist invitation secrets for display.
use super::*;
use serde_json::{Value, json};
pub(crate) fn check(name: &str, address: &str, zone: &str) -> io::Result<()> {
    require(
        label(name) && endpoint(address) && (zone.is_empty() || label(zone)),
        "Invalid login, address or zone",
    )
}
fn summary(m: &Member) -> Value {
    json!({"name":m.name,"zone":m.zone,"device":hex(&m.device),"address":m.address})
}
pub(crate) fn describe() -> io::Result<Value> {
    if !Path::new(ME).try_exists()? {
        return Ok(json!({"phase":"new"}));
    }
    let me: Member = load(ME)?;
    let mut view = json!({"phase":"ready","me":summary(&me),"pin":fingerprint(&me)?});
    if !Path::new(ROOT).try_exists()? {
        return Ok(view);
    }
    let root: Root = load(ROOT)?;
    let founder = root.issuer == me.signing;
    let active = Path::new(ACTIVE).try_exists()?;
    view["phase"] = json!(if active {
        "active"
    } else if founder {
        "founder"
    } else {
        "claimed"
    });
    view["root"] = json!(fingerprint(&root)?);
    let local_key = me.signing;
    let mut members = vec![me];
    if active {
        let group = roster()?;
        view["local"] = json!(group.local);
        view["revision"] = json!(group.revision);
        view["retired"] = json!(group.retired);
        view["prior"] = json!(group.prior);
        view["voters"] = json!(group.voters);
        view["pending"] = json!(Path::new("/state/next-edit").try_exists()?);
        members = group.members;
        view["me"] = summary(&members[group.local]);
        view["pin"] = json!(fingerprint(&members[group.local])?);
    }
    view["founder"] = json!(founder);
    if founder || active {
        let mut tickets = vec![];
        for item in fs::read_dir("/state/invites")? {
            let path = item?.path();
            let Some(id) = path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| fixed::<32>(n).is_ok())
            else {
                continue;
            };
            if path.with_extension("revoked").try_exists()? {
                continue;
            }
            let ticket: Signed<Invite> = load(path.to_str().ok_or_else(invalid)?)?;
            verify(&ticket, local_key)?;
            let approved = path.with_extension("approved");
            let accepted = approved.try_exists()?;
            if !active && accepted {
                members.push(load(approved.to_str().ok_or_else(invalid)?)?);
            }
            if active && (accepted || members.iter().any(|m| m.name == ticket.data.name)) {
                continue;
            }
            if !accepted && ticket.data.expires <= now()? {
                continue;
            }
            tickets.push(json!({"name":ticket.data.name,"id":id,"expires":ticket.data.expires,"approved":accepted}));
        }
        view["tickets"] = json!(tickets);
        if !active {
            members[1..].sort_by(|a, b| a.name.cmp(&b.name));
        }
    }
    view["members"] = Value::Array(members.iter().map(summary).collect());
    Ok(view)
}
pub(crate) fn export() -> io::Result<Vec<u8>> {
    roster()?;
    fs::read(ACTIVE)
}
pub(crate) fn receive(bytes: &[u8]) -> io::Result<u64> {
    if bytes.len() > MAX {
        return Err(invalid());
    }
    apply_package(serde_json::from_slice(bytes)?)
}

pub(super) fn apply_package(next: Package) -> io::Result<u64> {
    let lock = fs::File::open("/state")?;
    lock.try_lock().map_err(io::Error::other)?;
    let current: Package = load(ACTIVE)?;
    let root = load(ROOT)?;
    let me = load(ME)?;
    let before = current.local(&root, &me)?;
    check_start(before.prior.len())?;
    let after = next.local(&root, &me)?;
    require(
        before.recovery == after.recovery,
        "install the recovery checkpoint offline",
    )?;
    let revision = before.revision;
    let updated = after.revision;
    require(
        updated >= revision && fingerprint(&next.genesis)? == fingerprint(&current.genesis)?,
        "roster rollback",
    )?;
    for (a, b) in current.edits.iter().zip(&next.edits) {
        require(
            fingerprint(&a.change)? == fingerprint(&b.change)?,
            "roster conflict",
        )?;
    }
    if updated > revision {
        // Original clients staged founder edits without a parent hash.
        // Bind those to the old tip before atomically installing a winner.
        if Path::new(PENDING).try_exists()?
            && let Pending::Legacy(change) = load(PENDING)?
        {
            let parent = current.project(&root)?.1;
            let path = Path::new(PENDING);
            let mut tmp = tempfile::NamedTempFile::new_in("/state")?;
            serde_json::to_writer(&mut tmp, &Pending::Bound { parent, change })?;
            tmp.as_file().sync_all()?;
            tmp.persist(path).map_err(|e| e.error)?;
            fs::File::open("/state")?.sync_all()?;
        }
        next.replace()?;
    }
    Ok(updated)
}

pub(crate) fn move_pin(raw: &str) -> io::Result<String> {
    fingerprint(&serde_json::from_str::<Signed<Relocation>>(raw)?)
}

/// Poll only identities present in our own signed roster. TLS pins and
/// the recovery transport epoch are verified by the ordinary peer RPC.
pub(in crate::node) fn follow(home: Arc<Node>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(20));
            for slot in home
                .workers()
                .filter(|&i| i != home.namespace && !home.net.retired.contains(&i))
            {
                let response = home.rpc(slot, peer::Request::RosterSince(home.net.revision), &[]);
                if let Ok(bytes) = response
                    && !bytes.is_empty()
                    && admin::receive_roster(&bytes, home.net.revision).is_ok()
                {
                    break;
                }
            }
        }
    });
}
