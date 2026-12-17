//! Private node administration. All live calls require an authenticated
//! local owner. Before enrollment the installer uses an explicit local secret.
use super::*;
use enroll::dashboard;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
static CONTROL: Mutex<()> = Mutex::new(());
static RELOADING: AtomicBool = AtomicBool::new(false);
static DRAIN: Mutex<Option<String>> = Mutex::new(None);
const CONFIG: &str = "/state/preferences-v1";
static PREFS: OnceLock<Mutex<Preferences>> = OnceLock::new();
#[derive(Serialize, Deserialize, Default, Clone, Copy)]
struct Preferences {
    quota: Option<u64>,
    interval: Option<u64>,
    #[serde(default)]
    balance: bool,
    #[serde(default)]
    smooth: bool,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
}
fn env_number(key: &str) -> io::Result<u64> {
    std::env::var(key)
        .map_err(|_| invalid())?
        .parse()
        .map_err(|_| invalid())
}
pub fn load_preferences() -> io::Result<()> {
    let prefs = if Path::new(CONFIG).try_exists()? {
        serde_json::from_slice(&fs::read(CONFIG)?)?
    } else {
        Preferences::default()
    };
    PREFS.set(Mutex::new(prefs)).map_err(|_| invalid())
}
pub fn interval() -> io::Result<u64> {
    let seconds = PREFS
        .get()
        .and_then(|p| p.lock().ok()?.interval)
        .unwrap_or(env_number("BACKUP_INTERVAL")?);
    Ok(if seconds == 0 { 0 } else { seconds.max(60) })
}
pub fn quota() -> io::Result<u64> {
    let max = env_number("QUOTA_BYTES")?;
    Ok(PREFS
        .get()
        .and_then(|p| p.lock().ok()?.quota)
        .unwrap_or(max)
        .min(max))
}
#[test]
fn quota_opt_in_does_not_authorize_healthy_moves() {
    let old: Preferences =
        serde_json::from_str(r#"{"quota":12,"interval":60,"balance":true}"#).unwrap();
    assert!(old.balance && !old.smooth);
    let healthy = Preferences {
        smooth: true,
        ..Preferences::default()
    };
    let saved: Preferences =
        serde_json::from_slice(&serde_json::to_vec(&healthy).unwrap()).unwrap();
    assert!(saved.smooth && !saved.balance);
}
pub fn balancing(healthy: bool) -> bool {
    PREFS.get().is_some_and(|p| {
        p.lock()
            .is_ok_and(|c| if healthy { c.smooth } else { c.balance })
    }) && DRAIN.lock().is_ok_and(|d| d.as_deref() != Some("Running"))
        && !reloading()
}
pub fn bandwidth(upload: bool) -> u64 {
    PREFS
        .get()
        .and_then(|p| {
            p.lock()
                .ok()
                .map(|p| if upload { p.upload } else { p.download })
        })
        .unwrap_or_default()
}
fn rate(v: &Value) -> io::Result<u64> {
    match v.as_u64() {
        Some(rate @ (0 | 128..=1_048_576)) => Ok(rate),
        _ if v.is_null() => Ok(0),
        _ => Err(io::Error::other("Choose 0 or 128–1048576 KiB/s.")),
    }
}
fn configure(v: &Value) -> io::Result<()> {
    let next = if v["defaults"] == true {
        Preferences::default()
    } else {
        let quota = v["quota"].as_u64().ok_or_else(invalid)?;
        let interval = v["interval"].as_u64().ok_or_else(invalid)?;
        if quota > env_number("QUOTA_BYTES")?
            || interval != 0 && !(60..=31_536_000).contains(&interval)
        {
            return Err(invalid());
        }
        Preferences {
            quota: Some(quota),
            interval: Some(interval),
            balance: v["balance"] == true,
            smooth: v["smooth"] == true,
            upload: rate(&v["upload"])?,
            download: rate(&v["download"])?,
        }
    };
    let mut current = PREFS
        .get()
        .ok_or_else(invalid)?
        .lock()
        .map_err(|_| invalid())?;
    let mut tmp = tempfile::NamedTempFile::new_in("/state")?;
    serde_json::to_writer(&mut tmp, &next)?;
    tmp.as_file().sync_all()?;
    tmp.persist(CONFIG).map_err(|e| e.error)?;
    *current = next;
    peer::set_quota(next.quota.unwrap_or(env_number("QUOTA_BYTES")?))?;
    fs::File::open("/state")?.sync_all()
}
pub fn reloading() -> bool {
    RELOADING.load(Ordering::Acquire)
}
// Serialize edits, credential changes and peer-initiated restarts. Never
// wait on a peer while it holds a connection awaiting this same lock.
pub fn exclusive() -> io::Result<std::sync::MutexGuard<'static, ()>> {
    let guard = CONTROL
        .try_lock()
        .map_err(|_| io::Error::other("Another management action is running."))?;
    if reloading() {
        return Err(io::Error::other("This host is restarting."));
    }
    Ok(guard)
}
pub fn receive_roster(data: &[u8], loaded: u64) -> io::Result<()> {
    let _guard = exclusive()?;
    if dashboard::receive(data)? > loaded {
        reload()?;
    }
    Ok(())
}
pub(super) fn reload() -> io::Result<()> {
    RELOADING.store(true, Ordering::Release);
    if DRAIN.lock().map_err(|_| invalid())?.as_deref() == Some("Running") || !http::idle() {
        RELOADING.store(false, Ordering::Release);
        return Err(io::Error::other(
            "Host busy. Wait for the current operation.",
        ));
    }
    std::thread::spawn(|| {
        use std::os::unix::process::CommandExt;
        std::thread::sleep(Duration::from_millis(800));
        let error = Command::new("/bin/sh").arg("/app/host.sh").exec();
        eprintln!("Cannot reload node: {error}");
        RELOADING.store(false, Ordering::Release);
    });
    Ok(())
}
// No shell command text, user-controlled program or arbitrary flags.
// Secrets travel through stdin, never through arguments or server logs.
fn invoke(args: &[&str], payload: Option<&str>) -> io::Result<String> {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("/app/host.sh")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if args.first() == Some(&"init") {
        cmd.env("SR_WIZARD_INIT", "1");
    }
    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(invalid)?;
    let sent = stdin.write_all(payload.unwrap_or_default().as_bytes());
    drop(stdin);
    let result = child.wait_with_output()?;
    if !result.status.success() {
        let message = String::from_utf8_lossy(&result.stderr);
        let reason = if message.contains("majority") {
            "Waiting for a voting majority. Check that the voters have the latest roster."
        } else if message.contains("fingerprint") {
            "Fingerprint mismatch. Verify the fingerprint independently."
        } else if message.contains("drain incomplete") {
            "Drain incomplete. Check voter capacity and preview again."
        } else if message.contains("duplicate") {
            "Duplicate login, key or endpoint."
        } else if message.contains("invitation lifetime") {
            "Choose an invitation lifetime from 1 to 1440 minutes."
        } else if message.contains("invitation") {
            "This invitation is invalid, expired, used or revoked."
        } else {
            "Request rejected. Check the signed file, stage and host logs."
        };
        return Err(io::Error::other(reason));
    }
    sent?;
    String::from_utf8(result.stdout).map_err(|_| invalid())
}
fn detail(node: Option<&Node>) -> io::Result<Value> {
    let mut info = dashboard::describe()?;
    if let Some(node) = node {
        let net = &node.net;
        let prefs = *PREFS
            .get()
            .ok_or_else(invalid)?
            .lock()
            .map_err(|_| invalid())?;
        let workers: Vec<_> = node.workers().map(|i| node.status(i).ok()).collect();
        info["workers"] = json!(workers);
        info["localReserved"] = json!(peer::reserved_storage());
        info["localStorageObservation"] = json!(peer::storage_observation());
        info["zones"] = json!(node.workers().map(|i| node.zone(i)).collect::<Vec<_>>());
        info["eligible"] = json!(node.workers().map(|i| node.eligible(i)).collect::<Vec<_>>());
        info["local"] = json!(net.local);
        info["loaded"] = json!(net.revision);
        info["retention"] = retention::detail(node)?;
        info["quota"] = json!(quota()?);
        info["maximum"] = json!(env_number("QUOTA_BYTES")?);
        info["interval"] = json!(interval()?);
        info["upload"] = json!(prefs.upload);
        info["download"] = json!(prefs.download);
        info["balance"] = json!(prefs.balance);
        info["smooth"] = json!(prefs.smooth);
        info["balanceStatus"] = peer::balance_status()?;
        info["custom"] = json!(prefs.interval.is_some());
        info["drain"] = json!(*DRAIN.lock().map_err(|_| invalid())?);
    }
    Ok(info)
}
#[derive(Default, Serialize)]
struct ZoneLoss {
    none: usize,
    one: usize,
    two_or_more: usize,
    newly_unverified: usize,
}

fn preview_zone_loss(lost: &str, observed: &[BTreeSet<String>]) -> ZoneLoss {
    let mut counts = ZoneLoss::default();
    for zones in observed {
        let remaining = zones.len() - usize::from(zones.contains(lost));
        match remaining {
            0 => {
                counts.none += 1;
                counts.newly_unverified += usize::from(!zones.is_empty());
            }
            1 => counts.one += 1,
            _ => counts.two_or_more += 1,
        }
    }
    counts
}

#[test]
fn zone_loss_counts_distinct_verified_zones_without_assuming_other_copies() {
    let observed = [
        BTreeSet::new(),
        ["a", "a"].map(String::from).into(),
        ["a", "b"].map(String::from).into(),
        ["b", "c"].map(String::from).into(),
    ];
    let losses = preview_zone_loss("a", &observed);
    assert_eq!(
        (
            losses.none,
            losses.one,
            losses.two_or_more,
            losses.newly_unverified
        ),
        (2, 1, 1, 1)
    );
    let other = preview_zone_loss("d", &observed);
    assert_eq!(
        (
            other.none,
            other.one,
            other.two_or_more,
            other.newly_unverified
        ),
        (1, 1, 2, 0)
    );
}

// A page yields only objects for which every eligible peer was attempted.
fn probe_coverage<T, R>(
    workers: &[T],
    mut time_remains: impl FnMut() -> bool,
    mut verified: impl FnMut(&T) -> Option<R>,
) -> Option<Vec<R>> {
    let mut hits = Vec::new();
    for worker in workers {
        if !time_remains() {
            return None;
        }
        hits.extend(verified(worker));
    }
    Some(hits)
}

#[test]
fn coverage_budget_stops_new_probes_without_certifying_a_partial_object() {
    use std::cell::Cell;

    let attempts = Cell::new(0);
    assert_eq!(
        probe_coverage(
            &[1, 2, 3],
            || attempts.get() < 2,
            |&i| {
                attempts.set(attempts.get() + 1);
                Some(i)
            }
        ),
        None
    );
    assert_eq!(attempts.get(), 2);
    assert_eq!(
        probe_coverage(&[1, 2, 3], || true, |&i| (i != 2).then_some(i)),
        Some(vec![1, 3])
    );
}

fn coverage(node: &Node, v: &Value) -> io::Result<Value> {
    let seq = v["sequence"].as_u64().ok_or_else(invalid)?;
    if seq <= retention::expired(node) || seq > node.visible_count() as u64 {
        return Err(invalid());
    }
    let page = node.page(seq)?;
    let offset =
        usize::try_from(v["offset"].as_u64().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let started = now()?;
    let total = page.index.dependencies.len();
    let view = format!("{}:{}", node.net.revision, page.signature);
    if offset >= total || (offset != 0 && v["view"].as_str() != Some(view.as_str())) {
        return Err(invalid());
    }
    let mut checks = vec![];
    let mut observed = vec![];
    let mut by_zone = BTreeMap::<_, Vec<_>>::new();
    let workers: Vec<_> = node
        .workers()
        .filter(|&i| node.eligible(i))
        .map(|i| {
            let zone = node.zone(i);
            let member = &node.net.members[i];
            by_zone.entry(zone.clone()).or_default().push(&member.name);
            (i, zone, &member.name)
        })
        .collect();
    // Stop scheduling new peer RPCs after the soft budget. An RPC already
    // started can extend the response; this is not a socket or DNS deadline.
    let start = Instant::now();
    let limit = Duration::from_secs(12);
    let page_len = (total - offset).min(16);
    for object in page.index.dependencies.iter().skip(offset).take(page_len) {
        let dep = object.dep()?;
        let Some(hits) = probe_coverage(
            &workers,
            || start.elapsed() < limit,
            |(i, zone, member)| {
                let receipt = node
                    .rpc(*i, peer::Request::Check(seq, object.id.clone()), &[])
                    .ok()?;
                history::verify_receipt(node, *i, dep, &receipt).ok()?;
                Some((zone.clone(), *member))
            },
        ) else {
            break;
        };
        let (zones, copies): (BTreeSet<_>, Vec<_>) = hits.into_iter().unzip();
        checks.push(json!({"id":object.id,"bytes":dep.bytes,"kind":object.kind,"copies":copies,"zones":zones.len(),"zoneIds":zones}));
        observed.push(zones);
    }
    if checks.is_empty() {
        return Err(io::Error::other(
            "The copy check ran out of time before finishing one object. Check peer connectivity and try again.",
        ));
    }
    let short_page = checks.len() < page_len;
    let loss: Vec<_> = by_zone
        .into_iter()
        .map(|(zone, members)| json!({"members":members,"counts":preview_zone_loss(&zone, &observed)}))
        .collect();
    Ok(
        json!({"view":view,"total":total,"objects":checks,"zone_loss":loss,"short_page":short_page,"started":started,"checked":now()?}),
    )
}
pub(super) fn send_roster(node: &Node) -> io::Result<Value> {
    let data = dashboard::export()?;
    let group = enroll::roster()?;
    let mut failed = vec![];
    for i in node
        .workers()
        .filter(|&i| i != node.namespace && !group.retired.contains(&i))
    {
        if !node
            .rpc(i, peer::Request::Update, &data)
            .is_ok_and(|r| r == b"ok")
        {
            failed.push(node.net.members[i].name.clone())
        }
    }
    Ok(json!({"failed":failed}))
}
pub fn operate(node: Option<&Node>, v: &Value) -> io::Result<Value> {
    let _guard = exclusive()?;
    let text = |field: &str| v[field].as_str().ok_or_else(invalid);
    let action = text("action")?;
    if action == "info" {
        return detail(node);
    }
    let phase = dashboard::describe()?;
    let live = node.is_some();
    let founder = phase["founder"] == true;
    let sealed = phase["phase"] == "active";
    let building = !live && !sealed;
    if live
        && phase["revision"] != json!(node.ok_or_else(invalid)?.net.revision)
        && !matches!(action, "send" | "export" | "activate" | "update")
    {
        return Err(io::Error::other(
            "Distribute the saved roster and reload this host first.",
        ));
    }
    if DRAIN.lock().map_err(|_| invalid())?.as_deref() == Some("Running")
        && !matches!(action, "coverage" | "export")
    {
        return Err(io::Error::other(
            "Wait for the storage operation to finish.",
        ));
    }
    let name = || -> io::Result<&str> {
        let s = text("name")?;
        if !enroll::label(s) {
            return Err(invalid());
        }
        Ok(s)
    };
    let pin = || -> io::Result<&str> {
        let s = text("pin")?;
        fixed::<32>(s)?;
        Ok(s)
    };
    let data = || -> io::Result<&str> {
        let s = text("payload")?;
        if s.len() > 1024 * 1024 {
            return Err(invalid());
        }
        Ok(s)
    };
    let result = match action {
        "init" if building && phase["phase"] == "new" => {
            let address = text("address")?;
            let zone = text("zone")?;
            dashboard::check(name()?, address, zone)?;
            invoke(&["init", name()?, address, zone], None)?
        }
        "found" if building && phase["phase"] == "ready" => invoke(&["found"], None)?,
        "claim" if building && !founder => invoke(&["claim", pin()?], Some(data()?))?,
        "install" if building && phase["phase"] == "claimed" => {
            invoke(&["install"], Some(data()?))?
        }
        "invite" if live || (founder && building) => match v.get("minutes") {
            Some(_) => invoke(&["invite", name()?, text("minutes")?], None)?,
            None => invoke(&["invite", name()?], None)?,
        },
        "revoke" if live || (founder && building) => invoke(&["revoke", pin()?], None)?,
        "approve" if live || (founder && building) => invoke(&["approve", pin()?], Some(data()?))?,
        "seal" if building && founder => {
            let voters = v["voters"].as_array().ok_or_else(invalid)?;
            let mut args = vec!["seal"];
            for voter in voters {
                args.push(
                    voter
                        .as_str()
                        .filter(|s| enroll::label(s))
                        .ok_or_else(invalid)?,
                )
            }
            if args.len() != 4 {
                return Err(io::Error::other("Choose three voters."));
            }
            invoke(&args, None)?
        }
        "export" if sealed => invoke(&["export"], None)?,
        "activate" if sealed => {
            enroll::roster()?;
            reload()?;
            String::new()
        }
        _ => {
            let home = node.ok_or_else(invalid)?;
            match action {
                "send" => return send_roster(home),
                "update" => {
                    dashboard::receive(data()?.as_bytes())?;
                    String::new()
                }
                "retire" if text("confirm")? == name()? => invoke(&["retire", name()?], None)?,
                "replace" if text("confirm")? == name()? => {
                    let incoming = text("incoming")?;
                    if !enroll::label(incoming) {
                        return Err(invalid());
                    }
                    invoke(&["replace-voter", name()?, incoming], None)?
                }
                "retry" => invoke(&["retry"], None)?,
                "zone" if text("confirm")? == home.net.me.name => {
                    let zone = text("zone")?;
                    if !zone.is_empty() && !enroll::label(zone) {
                        return Err(invalid());
                    }
                    invoke(&["change-zone", zone], None)?
                }
                "move" => invoke(&["move", pin()?], Some(data()?))?,
                "prepare" => {
                    let me = &home.net.me;
                    dashboard::check(&me.name, text("address")?, &me.zone)?;
                    let raw = invoke(&["prepare-move", text("address")?, &me.name], None)?;
                    return Ok(json!({"pin":dashboard::move_pin(&raw)?,"output":raw}));
                }
                "save" => {
                    configure(v)?;
                    String::new()
                }
                "retention" => return retention::preview(home, v),
                "cancel" => {
                    retention::cancel()?;
                    String::new()
                }
                "coverage" => return coverage(home, v),
                "preview" | "drain" if !home.net.voters.contains(&home.namespace) => {
                    let apply = action == "drain";
                    if apply && (quota()? != 0 || text("confirm")? != home.source.name) {
                        return Err(invalid());
                    }
                    let mut state = DRAIN.lock().map_err(|_| invalid())?;
                    if state.as_deref() == Some("Running") {
                        return Err(invalid());
                    }
                    *state = Some("Running".into());
                    std::thread::spawn(move || {
                        let result =
                            invoke(&["drain", if apply { "apply" } else { "preview" }], None)
                                .unwrap_or_else(|e| e.to_string());
                        *DRAIN.lock().unwrap() = Some(result);
                    });
                    String::new()
                }
                _ => return Err(invalid()),
            }
        }
    };
    Ok(json!({"output":result}))
}
