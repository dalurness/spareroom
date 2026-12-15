//! Owner-approved prefix expiration. Keep signed indexes for chain verification.
//! A majority must still confirm the same fence before local reclamation.
use super::*;
use quorum::Decision;
use serde_json::{Value, json};
use spareroom_protocol::receipt::Signature;
use std::collections::{BTreeMap, BTreeSet};

const PLAN: &str = "/state/expiration-plan-v1";
const COMMIT: &str = "/state/expiration-committing-v1";
pub static CAPTURE: Mutex<()> = Mutex::new(());
static STATUS: Mutex<String> = Mutex::new(String::new());

#[derive(Serialize, Deserialize, Clone)]
pub struct Plan {
    pub through: u64,
    pub preview_tip: u64,
    pub revision: u64,
    pub created: u64,
    pub grace: u64,
    pub proof: String,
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
    let pages = node.history.lock().map_err(|_| invalid())?;
    if through >= pages.len() as u64 {
        return Err(invalid());
    }
    for (index, page) in pages.iter().enumerate() {
        for o in &page.index.dependencies {
            if index < through as usize {
                old.insert(o.id.clone(), (index as u64 + 1, o.dep()?));
            } else {
                live.push(o.id.clone());
            }
        }
    }
    let ids = exclusive(old.keys().cloned().collect(), live);
    old.retain(|id, _| ids.contains(id));
    Ok(old)
}
impl Plan {
    pub fn verify(&self, node: &Node, key: VerifyingKey) -> io::Result<()> {
        limits(self.through, self.preview_tip, self.grace)?;
        let message = format!(
            "SpareRoomExpire1:{}{}:{}:{}:{}:{}:{}",
            hex(&node.scope.cluster),
            hex(&node.scope.account),
            self.revision,
            self.through,
            self.preview_tip,
            self.created,
            self.grace
        );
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
    Path::new(PLAN).exists() || Path::new(COMMIT).exists()
}
pub fn detail(node: &Node) -> io::Result<Value> {
    let plan: Option<Plan> = if Path::new(PLAN).try_exists()? {
        Some(serde_json::from_slice(&fs::read(PLAN)?)?)
    } else {
        None
    };
    Ok(json!({"expired":expired(node),"count":node.visible_count(),
        "scheduled":plan.map(|p|json!({"through":p.through,"due":p.created+p.grace})),
        "committing":Path::new(COMMIT).exists(),"status":*STATUS.lock().map_err(|_|invalid())?}))
}
pub fn preview(node: &Node, v: &Value) -> io::Result<Value> {
    let tip = node.visible_count() as u64;
    let keep = v["keep"].as_u64().ok_or_else(invalid)?;
    let through = tip.saturating_sub(keep);
    let grace = v["grace"].as_u64().ok_or_else(invalid)?;
    limits(through, tip, grace)?;
    let previous = expired(node);
    if through <= previous || scheduled() {
        return Err(io::Error::other(
            "No new snapshots to expire or a plan is already scheduled.",
        ));
    }
    let dead = unused(node, through)?;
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
        json!({"through":through,"preview_tip":tip,"grace":grace,"created":now()?,"bytes":bytes,"first":previous+1,"objects":seen.len()}),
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
        || p.through <= expired(node)
        || scheduled()
        || v["confirm"] != node.source.name
    {
        return Err(io::Error::other("Preview again and confirm your username."));
    }
    install(Path::new(PLAN), &serde_json::to_vec(&p)?)?;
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
    let fence: Fence = if blocked() {
        serde_json::from_slice(&fs::read(COMMIT)?)?
    } else {
        let plan: Plan = serde_json::from_slice(&fs::read(PLAN)?)?;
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
