//! Backup health for monitoring. `/healthz/backup` answers 503 when backups
//! have stopped succeeding, so any uptime checker can alert on it, and
//! `/metrics` exposes the same facts in the Prometheus text format. Both are
//! read-only, carry no file names or error text and are served only on the
//! private listener, which Compose binds to loopback.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static LAST_SUCCESS: AtomicU64 = AtomicU64::new(0);
static LAST_FAILURE: AtomicU64 = AtomicU64::new(0);
static SUCCESSES: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
static CONSECUTIVE: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicU64 = AtomicU64::new(0);

/// Allow a run to be late by this much before reporting it as missed.
const GRACE: u64 = 3600;

pub(super) fn record(ok: bool, now: u64) {
    if ok {
        LAST_SUCCESS.store(now, Relaxed);
        SUCCESSES.fetch_add(1, Relaxed);
        CONSECUTIVE.store(0, Relaxed);
    } else {
        LAST_FAILURE.store(now, Relaxed);
        FAILURES.fetch_add(1, Relaxed);
        CONSECUTIVE.fetch_add(1, Relaxed);
    }
}

/// Count the schedule from process start as well as from the last success,
/// so a restart or a brand new host is not reported as a missed backup.
pub(super) fn started(now: u64) {
    STARTED.store(now, Relaxed);
}

pub(super) struct Facts {
    pub now: u64,
    pub source: bool,
    pub account: bool,
    pub running: bool,
    pub interval: u64,
    pub snapshots: u64,
    pub latest_snapshot: u64,
}

struct Counters {
    started: u64,
    last_success: u64,
    last_failure: u64,
    successes: u64,
    failures: u64,
    consecutive: u64,
}

fn counters() -> Counters {
    Counters {
        started: STARTED.load(Relaxed),
        last_success: LAST_SUCCESS.load(Relaxed),
        last_failure: LAST_FAILURE.load(Relaxed),
        successes: SUCCESSES.load(Relaxed),
        failures: FAILURES.load(Relaxed),
        consecutive: CONSECUTIVE.load(Relaxed),
    }
}

/// Returns a problem description, or None when healthy or not applicable.
fn problem(f: &Facts, c: &Counters) -> Option<&'static str> {
    if !f.source || !f.account {
        return None;
    }
    if c.consecutive > 0 && !f.running {
        return Some("last backup failed");
    }
    if f.interval == 0 {
        return None;
    }
    let deadline = c
        .last_success
        .max(c.started)
        .saturating_add(f.interval.saturating_mul(2))
        .saturating_add(GRACE);
    (f.now > deadline).then_some("no successful backup within two intervals")
}

pub(super) fn check(f: &Facts) -> Result<&'static str, &'static str> {
    match problem(f, &counters()) {
        Some(reason) => Err(reason),
        None if !f.source => Ok("no source on this host"),
        None if !f.account => Ok("waiting for account setup"),
        None => Ok("ok"),
    }
}

pub(super) fn metrics(f: &Facts) -> String {
    render(f, &counters())
}

fn render(f: &Facts, c: &Counters) -> String {
    let healthy = u64::from(problem(f, c).is_none());
    let rows: [(&str, &str, &str, u64); 11] = [
        (
            "spareroom_backup_healthy",
            "gauge",
            "1 unless backups failed or are overdue",
            healthy,
        ),
        (
            "spareroom_backup_source",
            "gauge",
            "1 if this host backs up a source",
            f.source.into(),
        ),
        (
            "spareroom_backup_running",
            "gauge",
            "1 while a backup runs",
            f.running.into(),
        ),
        (
            "spareroom_backup_interval_seconds",
            "gauge",
            "Scheduled interval, 0 for manual",
            f.interval,
        ),
        (
            "spareroom_backup_last_success_timestamp_seconds",
            "gauge",
            "Last successful run since start",
            c.last_success,
        ),
        (
            "spareroom_backup_last_failure_timestamp_seconds",
            "gauge",
            "Last failed run since start",
            c.last_failure,
        ),
        (
            "spareroom_backup_success_total",
            "counter",
            "Successful runs since start",
            c.successes,
        ),
        (
            "spareroom_backup_failure_total",
            "counter",
            "Failed or paused runs since start",
            c.failures,
        ),
        (
            "spareroom_backup_consecutive_failures",
            "gauge",
            "Failed runs since the last success",
            c.consecutive,
        ),
        (
            "spareroom_snapshots_visible",
            "gauge",
            "Published snapshots of this host's source",
            f.snapshots,
        ),
        (
            "spareroom_snapshot_latest_timestamp_seconds",
            "gauge",
            "Creation time of the newest snapshot",
            f.latest_snapshot,
        ),
    ];
    let mut out = String::new();
    for (name, kind, help, value) in rows {
        out.push_str(&format!(
            "# HELP {name} {help}.\n# TYPE {name} {kind}\n{name} {value}\n"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(now: u64) -> Facts {
        Facts {
            now,
            source: true,
            account: true,
            running: false,
            interval: 3600,
            snapshots: 3,
            latest_snapshot: 1000,
        }
    }
    fn counters(last_success: u64, consecutive: u64) -> Counters {
        Counters {
            started: 0,
            last_success,
            last_failure: 0,
            successes: 1,
            failures: consecutive,
            consecutive,
        }
    }

    #[test]
    fn healthy_until_two_intervals_and_grace_pass() {
        let c = counters(1000, 0);
        assert_eq!(problem(&facts(1000 + 3 * 3600), &c), None);
        assert!(problem(&facts(1001 + 3 * 3600), &c).is_some());
        let restarted = Counters { started: 5000, ..c };
        assert_eq!(problem(&facts(1001 + 3 * 3600), &restarted), None);
    }

    #[test]
    fn a_failed_run_is_unhealthy_until_a_retry_is_running_or_succeeds() {
        assert_eq!(
            problem(&facts(2000), &counters(1000, 1)),
            Some("last backup failed")
        );
        let mut running = facts(2000);
        running.running = true;
        assert_eq!(problem(&running, &counters(1000, 1)), None);
    }

    #[test]
    fn manual_schedules_and_hosts_without_a_source_are_not_overdue() {
        let mut manual = facts(10_000_000);
        manual.interval = 0;
        assert_eq!(problem(&manual, &counters(1000, 0)), None);
        let mut storage_only = facts(10_000_000);
        storage_only.source = false;
        assert_eq!(problem(&storage_only, &counters(0, 5)), None);
    }

    #[test]
    fn renders_prometheus_text() {
        let text = render(&facts(2000), &counters(1000, 0));
        assert!(text.contains("# TYPE spareroom_backup_success_total counter\n"));
        assert!(text.contains("\nspareroom_backup_healthy 1\n"));
        assert!(text.contains("\nspareroom_snapshots_visible 3\n"));
        assert!(text.ends_with('\n'));
    }
}
