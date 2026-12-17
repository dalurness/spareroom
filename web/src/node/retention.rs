//! Owner-approved prefix expiration. Keep signed indexes for chain verification.
//! A majority must still confirm the same fence before local reclamation.
use super::*;
use quorum::Decision;
use serde_json::{Value, json};
use spareroom_protocol::receipt::Signature;
use std::collections::{BTreeMap, BTreeSet};

const ROLLING: &str = "/state/rolling-policy-v1";
const PLAN: &str = "/state/expiration-plan-v1";
const COMMIT: &str = "/state/expiration-committing-v1";
pub static CAPTURE: Mutex<()> = Mutex::new(());
static STATUS: Mutex<String> = Mutex::new(String::new());

#[derive(Serialize, Deserialize, Clone)]
struct Policy {
    keep: u64,
    start: u64,
    authorized: u64,
}
impl Policy {
    fn cutoff(&self, tip: u64, expired: u64) -> Option<u64> {
        let through = tip.saturating_sub(self.keep);
        (self.keep > 0 && tip >= self.start && through > expired).then_some(through)
    }
    fn permits(&self, through: u64, tip: u64, created: u64) -> bool {
        self.keep > 0
            && tip >= self.start
            && created >= self.authorized
            && through == tip.saturating_sub(self.keep)
    }
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Plan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    pub through: u64,
    pub preview_tip: u64,
    pub revision: u64,
    pub created: u64,
    pub grace: u64,
    pub proof: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<Policy>,
}
#[derive(Serialize, Deserialize)]
pub struct Fence {
    pub plan: Plan,
    pub tip: u64,
    pub head: String,
}
#[derive(Serialize, Deserialize)]
struct Certificate {
    decision: Decision,
    votes: BTreeMap<usize, String>,
}
fn limits(through: u64, tip: u64, grace: u64) -> io::Result<()> {
    if through == 0 || through >= tip || !(60..=31_536_000).contains(&grace) {
        return Err(io::Error::other(
            "Keep at least one snapshot and allow 1 minute to 365 days of grace.",
        ));
    }
    Ok(())
}
fn exclusive<T: Ord>(old: Vec<T>, keep: Vec<T>) -> BTreeSet<T> {
    let mut ids: BTreeSet<_> = old.into_iter().collect();
    for id in keep {
        ids.remove(&id);
    }
    ids
}
pub fn unused(node: &Node, through: u64) -> io::Result<BTreeMap<String, (u64, Dependency)>> {
    let mut old = BTreeMap::new();
    let mut live = vec![];
    let count = node.count();
    if through >= count as u64 {
        return Err(invalid());
    }
    for index in 0..count {
        let page = node.page(index as u64 + 1)?;
        for o in &page.index.dependencies {
            if index < through as usize {
                old.insert(o.id.clone(), (index as u64 + 1, o.dep()?));
            } else {
                live.push(o.id.clone());
            }
        }
    }
    if node.count() != count {
        return Err(invalid());
    }
    let ids = exclusive(old.keys().cloned().collect(), live);
    old.retain(|id, _| ids.contains(id));
    Ok(old)
}
impl Plan {
    pub fn verify(&self, node: &Node, key: VerifyingKey) -> io::Result<()> {
        let mut message = if let Some(policy) = &self.policy {
            if !policy.permits(self.through, self.preview_tip, self.created)
                || !(60..=31_536_000).contains(&self.grace)
                || (self.preview_tip > 0
                    && node.page(self.preview_tip)?.index.created > self.created)
            {
                return Err(invalid());
            }
            format!(
                "SpareRoomRolling1:{}{}:{}:{}:{}:{}:{}",
                hex(&node.scope.cluster),
                hex(&node.scope.account),
                self.revision,
                policy.keep,
                policy.start,
                policy.authorized,
                self.grace
            )
        } else {
            limits(self.through, self.preview_tip, self.grace)?;
            format!(
                "SpareRoomExpire1:{}{}:{}:{}:{}:{}:{}",
                hex(&node.scope.cluster),
                hex(&node.scope.account),
                self.revision,
                self.through,
                self.preview_tip,
                self.created,
                self.grace
            )
        };
        if let Some(device) = &self.device {
            if *device != hex(&node.scope.source) {
                return Err(invalid());
            }
            message.push(':');
            message.push_str(device);
        } else if node.owner_slot() != node.namespace {
            return Err(invalid());
        }
        key.verify_strict(
            message.as_bytes(),
            &Signature::from_bytes(&fixed(&self.proof)?),
        )
        .map_err(|_| invalid())
    }
    pub fn ready(&self) -> io::Result<bool> {
        Ok(now()? >= self.created.checked_add(self.grace).ok_or_else(invalid)?)
    }
}
fn decision(node: &Node, f: &Fence) -> io::Result<Decision> {
    Decision::administrative(
        node.net.cluster,
        99 + node.namespace,
        f.plan.through,
        [0; 32],
        f,
    )
}
pub fn scheduled() -> bool {
    Path::new(ROLLING).exists() || Path::new(PLAN).exists() || Path::new(COMMIT).exists()
}
pub fn detail(node: &Node) -> io::Result<Value> {
    let plan: Option<Plan> = if Path::new(PLAN).try_exists()? {
        Some(serde_json::from_slice(&fs::read(PLAN)?)?)
    } else {
        None
    };
    let rolling = if Path::new(ROLLING).try_exists()? {
        let p: Plan = serde_json::from_slice(&fs::read(ROLLING)?)?;
        Some(json!({"keep":p.policy.ok_or_else(invalid)?.keep,"grace":p.grace}))
    } else {
        None
    };
    Ok(
        json!({"rolling":rolling,"expired":expired(node),"count":node.visible_count(),
        "scheduled":plan.map(|p|json!({"through":p.through,"due":p.created+p.grace})),
        "committing":Path::new(COMMIT).exists(),"status":*STATUS.lock().map_err(|_|invalid())?}),
    )
}
pub fn preview(node: &Node, v: &Value) -> io::Result<Value> {
    let tip = node.visible_count() as u64;
    let keep = v["keep"].as_u64().ok_or_else(invalid)?;
    let through = tip.saturating_sub(keep);
    let grace = v["grace"].as_u64().ok_or_else(invalid)?;
    let created = now()?;
    let policy = if v["recurring"] == true {
        if keep == 0 || !(60..=31_536_000).contains(&grace) {
            return Err(invalid());
        }
        Some(Policy {
            keep,
            start: tip,
            authorized: created,
        })
    } else {
        limits(through, tip, grace)?;
        None
    };
    let previous = expired(node);
    if (through <= previous && policy.is_none()) || scheduled() {
        return Err(io::Error::other(
            "No new snapshots to expire or a plan is already scheduled.",
        ));
    }
    let dead = if through > previous {
        unused(node, through)?
    } else {
        BTreeMap::new()
    };
    let mut seen = BTreeSet::new();
    let mut bytes = 0u64;
    for seq in previous + 1..=through {
        for d in &node.page(seq)?.index.dependencies {
            if dead.contains_key(&d.id) && seen.insert(d.id.clone()) {
                bytes += d.bytes;
            }
        }
    }
    Ok(
        json!({"through":through,"preview_tip":tip,"grace":grace,"created":created,"policy":policy,"bytes":bytes,"first":previous+1,"objects":seen.len()}),
    )
}
pub fn schedule(
    node: &Node,
    v: &Value,
    key: spareroom_web::recovery_login::AccountKey,
) -> io::Result<()> {
    let p: Plan = serde_json::from_value(v.clone())?;
    p.verify(node, key.public)?;
    let time = now()?;
    if p.revision != key.revision
        || p.created > time
        || time - p.created > 30
        || p.preview_tip != node.visible_count() as u64
        || p.policy
            .as_ref()
            .is_some_and(|r| r.start != p.preview_tip || r.authorized != p.created)
        || (p.through <= expired(node) && p.policy.is_none())
        || scheduled()
        || v["confirm"] != node.source.name
    {
        return Err(io::Error::other("Preview again and confirm your username."));
    }
    if p.policy.is_some() {
        install(Path::new(ROLLING), &serde_json::to_vec(&p)?)?;
    }
    if p.through > expired(node) {
        install(Path::new(PLAN), &serde_json::to_vec(&p)?)?;
    }
    STATUS.lock().map_err(|_| invalid())?.clear();
    Ok(())
}
fn remove(path: &str) -> io::Result<()> {
    if Path::new(path).try_exists()? {
        fs::remove_file(path)?;
        fs::File::open("/state")?.sync_all()?;
    }
    Ok(())
}
pub fn cancel() -> io::Result<()> {
    if Path::new(COMMIT).try_exists()? {
        return Err(io::Error::other(
            "The commit has started and cannot be cancelled.",
        ));
    }
    remove(ROLLING)?;
    remove(PLAN)?;
    STATUS.lock().map_err(|_| invalid())?.clear();
    Ok(())
}
fn cache(node: &Node, cert: &Certificate) -> io::Result<u64> {
    let f: Fence = serde_json::from_str(cert.decision.data.as_deref().ok_or_else(invalid)?)?;
    let req = decision(node, &f)?;
    if req != cert.decision
        || f.plan.preview_tip > f.tip
        || !f.plan.ready()?
        || head(node, f.tip)? != f.head
    {
        return Err(invalid());
    }
    req.verify_certificate(&node.net, &cert.votes)?;
    let seq = f.plan.through;
    let path = node.dir.join(format!("expire-{seq:020}.cert"));
    if !path.try_exists()? {
        let bytes = serde_json::to_vec(cert)?;
        if let Err(e) = install(&path, &bytes)
            && !path.try_exists()?
        {
            return Err(e);
        }
    }
    node.expired
        .fetch_max(seq, std::sync::atomic::Ordering::AcqRel);
    Ok(seq)
}
fn head(node: &Node, seq: u64) -> io::Result<String> {
    Ok(hex(&node.page(seq)?.verified.ok_or_else(invalid)?.id()))
}
pub fn expired(node: &Node) -> u64 {
    node.expired.load(std::sync::atomic::Ordering::Acquire)
}
pub(super) fn certified_history(node: &Node) -> io::Result<Option<Decision>> {
    let seq = expired(node);
    if seq == 0 {
        return Ok(None);
    }
    let cert: Certificate =
        serde_json::from_slice(&fs::read(node.dir.join(format!("expire-{seq:020}.cert")))?)?;
    Ok(Some(cert.decision))
}
pub fn restore(node: &Node) -> io::Result<u64> {
    if node.net.local.is_none() {
        return Ok(0);
    }
    let latest = fs::read_dir(&node.dir)?
        .map(|e| e.map(|f| f.path()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("expire-") && s.ends_with(".cert"))
        })
        .max();
    if let Some(path) = latest {
        return cache(node, &serde_json::from_slice(&fs::read(path)?)?);
    }
    Ok(0)
}
// An isolated host can read previously certified history but cannot reclaim.
pub fn refresh(node: &Node) -> io::Result<Option<u64>> {
    if node.net.local.is_none() {
        return Ok(None);
    }
    let mut groups: BTreeMap<[u8; 32], BTreeMap<usize, String>> = BTreeMap::new();
    for &slot in &node.net.voters {
        let Ok(bytes) = node.rpc(slot, peer::Request::Expiration, &[]) else {
            continue;
        };
        let Ok((decision, sig)) = serde_json::from_slice::<(Decision, String)>(&bytes) else {
            continue;
        };
        if decision.verify_vote(&node.net, slot, &sig).is_err() {
            continue;
        }
        let votes = groups.entry(decision.hash()).or_default();
        votes.insert(slot, sig);
        if votes.len() >= 2 {
            let fence: Fence = serde_json::from_str(decision.data.as_deref().ok_or_else(invalid)?)?;
            // The background history cursor must reach this certified tip
            // before expiration can be installed or any chunk considered.
            if fence.tip > node.count() as u64 {
                return Ok(None);
            }
            let through = cache(
                node,
                &Certificate {
                    decision,
                    votes: votes.clone(),
                },
            )?;
            return Ok(Some(through));
        }
    }
    Ok(None)
}
pub fn blocked() -> bool {
    Path::new(COMMIT).exists()
}
fn commit(node: &Node) -> io::Result<()> {
    let _guard = admin::exclusive()?;
    let _capture = CAPTURE
        .try_lock()
        .map_err(|_| io::Error::other("Waiting for backup"))?;
    if !blocked() && !Path::new(PLAN).try_exists()? {
        if !Path::new(ROLLING).try_exists()? {
            return Ok(());
        }
        let mut p: Plan = serde_json::from_slice(&fs::read(ROLLING)?)?;
        let tip = node.visible_count() as u64;
        let Some(through) = p
            .policy
            .as_ref()
            .ok_or_else(invalid)?
            .cutoff(tip, expired(node))
        else {
            return Ok(());
        };
        p.preview_tip = tip;
        p.through = through;
        p.created = now()?;
        install(Path::new(PLAN), &serde_json::to_vec(&p)?)?;
    }
    let fence: Fence = if blocked() {
        serde_json::from_slice(&fs::read(COMMIT)?)?
    } else {
        let plan: Plan = serde_json::from_slice(&fs::read(PLAN)?)?;
        // A crash between removing the policy and cancelling its last
        // uncommitted batch must leave the owner's cancellation in effect.
        if plan.policy.is_some() && !Path::new(ROLLING).try_exists()? {
            return remove(PLAN);
        }
        if !plan.ready()? {
            return Ok(());
        }
        let tip = node.count() as u64;
        if node.dir.join("pending").try_exists()?
            || tip != node.visible_count() as u64
            || tip < plan.preview_tip
        {
            return Err(io::Error::other("Finish the pending backup first."));
        }
        // A future capture of removed content must encrypt it afresh.
        // Invalidate reuse before submitting, even if the response is lost.
        let mut db =
            rusqlite::Connection::open("/state/chunks-v1.sqlite").map_err(io::Error::other)?;
        let tx = db.transaction().map_err(io::Error::other)?;
        for (_, dep) in unused(node, plan.through)?.values() {
            tx.execute("DELETE FROM chunks WHERE id=?1", [dep.id])
                .map_err(io::Error::other)?;
        }
        tx.commit().map_err(io::Error::other)?;
        let f = Fence {
            plan,
            tip,
            head: head(node, tip)?,
        };
        install(Path::new(COMMIT), &serde_json::to_vec(&f)?)?;
        f
    };
    let request = decision(node, &fence)?;
    let votes = request.certify(node)?;
    cache(
        node,
        &Certificate {
            decision: request,
            votes,
        },
    )?;
    remove(PLAN)?;
    remove(COMMIT)
}
pub fn process(node: &Node) {
    if !scheduled() {
        return;
    }
    let result = commit(node);
    *STATUS.lock().unwrap() = match result {
        Ok(()) => String::new(),
        Err(e) => e.to_string(),
    };
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recurring_cutoff_respects_previous_expiration_and_new_grace() {
        let policy = Policy {
            keep: 3,
            start: 4,
            authorized: 100,
        };
        assert_eq!(policy.cutoff(5, 2), None);
        assert_eq!(policy.cutoff(6, 2), Some(3));
        assert!(!policy.permits(4, 6, 120));
        assert!(!policy.permits(3, 6, 99));
        assert!(policy.permits(3, 6, 120));
        let legacy =
            r#"{"through":1,"preview_tip":2,"revision":1,"created":1,"grace":60,"proof":""}"#;
        assert_eq!(
            serde_json::to_string(&serde_json::from_str::<Plan>(legacy).unwrap()).unwrap(),
            legacy
        );
    }
    #[test]
    fn retirement_keeps_shared_and_newer_objects() {
        let old = vec!["a", "b", "c", "a"];
        let keep = vec!["c", "b", "d"];
        assert_eq!(exclusive(old, keep).into_iter().collect::<Vec<_>>(), ["a"]);
    }
    #[test]
    fn always_keep_one_and_observe_grace() {
        assert!(limits(2, 2, 60).is_err());
        assert!(limits(0, 2, 60).is_err());
        assert!(limits(1, 2, 59).is_err());
        assert!(limits(1, 2, 60).is_ok());
    }
}
