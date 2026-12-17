//! Each new login key is endorsed by its predecessor in the browser.
//! Cache only majority-certified links, in order. Historical snapshots retain
//! their original signed bootstrap record, never a mutable password field.
use super::*;
use peer::Request;
use quorum::Decision;
use spareroom_protocol::receipt::Signature;
use spareroom_web::{
    recovery_catalog::durable::DurableCatalog, recovery_flow::Directory, recovery_login::AccountKey,
};
use std::collections::BTreeMap;
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(super) struct Change {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writer: Option<usize>,
    revision: u64,
    public_key: String,
    bundle: String,
    proof: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrapping_key: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Certified {
    change: Change,
    votes: BTreeMap<usize, String>,
}
pub(super) struct View<'a> {
    catalog: &'a DurableCatalog,
    key: Option<AccountKey>,
    bundle: Vec<u8>,
    previous: [u8; 32],
}
impl Directory for View<'_> {
    fn cluster(&self) -> [u8; 16] {
        Directory::cluster(self.catalog)
    }
    fn lookup(&self, login: &str) -> Option<(&[u8], AccountKey)> {
        let (original, base) = self.catalog.lookup(login)?;
        let key = self.current_key(base.account)?;
        Some((
            if key.revision == base.revision {
                original
            } else {
                &self.bundle
            },
            key,
        ))
    }
    fn current_key(&self, account: [u8; 16]) -> Option<AccountKey> {
        self.catalog.current_key(account)?;
        self.key.filter(|key| key.account == account)
    }
}
fn path(node: &Node, seq: u64) -> PathBuf {
    let name = format!("login-{seq:020}.cert");
    if node.owner_slot() == node.namespace {
        node.dir.join(name)
    } else {
        PathBuf::from("/state/history")
            .join(hex(&node.owner().device))
            .join(name)
    }
}
pub fn cached(node: &Node, seq: u64) -> io::Result<Vec<u8>> {
    match fs::read(path(node, seq)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
        result => result,
    }
}
fn decision(node: &Node, change: &Change, previous: [u8; 32]) -> io::Result<Decision> {
    Decision::administrative(
        node.scope.cluster,
        33 + node.owner_slot(),
        change.revision.checked_sub(1).ok_or_else(invalid)?,
        previous,
        change,
    )
}
pub(super) fn verify(change: &Change, mut key: AccountKey) -> io::Result<(AccountKey, Vec<u8>)> {
    if key.revision.checked_add(1) != Some(change.revision) || change.bundle.len() > 32768 {
        return Err(invalid());
    }
    let bundle = decode(&change.bundle)?;
    let public = VerifyingKey::from_bytes(&fixed(&change.public_key)?).map_err(|_| invalid())?;
    if bundle.len() < 46 || bundle[0] != 1 || public.is_weak() || public == key.public {
        return Err(invalid());
    }
    let (domain, suffix) = if let Some(wrapping) = &change.wrapping_key {
        history::wrap(&fixed::<65>(wrapping)?, &[0; 32], &[0; 32])?;
        ("SpareRoomRekey1", format!(":{wrapping}"))
    } else {
        ("SpareRoomRotate1", String::new())
    };
    let message = format!(
        "{domain}:{}{}:{}:{}:{}{suffix}",
        hex(&key.cluster),
        hex(&key.account),
        change.revision,
        change.public_key,
        change.bundle
    );
    key.public
        .verify_strict(
            message.as_bytes(),
            &Signature::from_bytes(&fixed(&change.proof)?),
        )
        .map_err(|_| invalid())?;
    key.public = public;
    key.revision = change.revision;
    Ok((key, bundle))
}
fn save(node: &Node, cert: &Certified, previous: [u8; 32]) -> io::Result<()> {
    let req = decision(node, &cert.change, previous)?;
    req.verify_certificate(&node.net, &cert.votes)?;
    let dest = path(node, cert.change.revision - 1);
    if install(&dest, &serde_json::to_vec(cert)?).is_err() {
        // Different pairs of witnesses may certify the same revision.
        let existing: Certified = serde_json::from_slice(&fs::read(dest)?)?;
        if decision(node, &existing.change, previous)? != req {
            return Err(invalid());
        }
        req.verify_certificate(&node.net, &existing.votes)?;
    }
    Ok(())
}
pub fn cache(node: &Node, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let cert: Certified = serde_json::from_slice(bytes)?;
    let seq = cert.change.revision.checked_sub(1).ok_or_else(invalid)?;
    if seq == 0 || seq > 1 && !path(node, seq - 1).try_exists()? {
        return Err(invalid());
    }
    let mut previous = [0; 32];
    for i in 1..seq {
        let old: Certified = serde_json::from_slice(&cached(node, i)?)?;
        previous = decision(node, &old.change, previous)?.hash();
    }
    save(node, &cert, previous)?;
    Ok(b"ok".to_vec())
}
fn pull(node: &Node, seq: u64, previous: [u8; 32], capture: bool) -> io::Result<Option<Certified>> {
    let mut votes = BTreeMap::new();
    let mut current = 0;
    for &slot in &node.net.voters {
        let Ok(data) = node.rpc(slot, Request::Credential(seq), &[]) else {
            continue;
        };
        if data.is_empty() {
            current += 1;
            continue;
        }
        let Ok((value, sig)) = serde_json::from_slice::<(Decision, String)>(&data) else {
            continue;
        };
        let Some(raw) = &value.data else { continue };
        let change: Change = serde_json::from_str(raw)?;
        if change.revision != seq + 1 || decision(node, &change, previous)? != value {
            continue;
        }
        if value.verify_vote(&node.net, slot, &sig).is_err() {
            continue;
        }
        votes.insert(slot, sig);
        if votes.len() >= 2 {
            value.verify_certificate(&node.net, &votes)?;
            return Ok(Some(Certified { change, votes }));
        }
    }
    for slot in node.workers() {
        if Some(slot) == node.net.local {
            continue;
        }
        if let Ok(data) = node.rpc(slot, Request::Cached(seq), &[])
            && let Ok(cert) = serde_json::from_slice::<Certified>(&data)
            && cert.change.revision == seq + 1
            && decision(node, &cert.change, previous)?
                .verify_certificate(&node.net, &cert.votes)
                .is_ok()
        {
            return Ok(Some(cert));
        }
    }
    // A voter has evidence that our key is stale. Never use it.
    if !votes.is_empty() {
        return Err(invalid());
    }
    if capture && current < 2 {
        return Err(io::Error::other(
            "Waiting for a voter majority to check the shared account key.",
        ));
    }
    Ok(None)
}
// Do not hold the shared authentication lock across network I/O.
// The directory view validates every cached owner endorsement before use.
pub fn refresh(node: &Node) -> io::Result<()> {
    refresh_chain(node, false)
}
pub(super) fn refresh_chain(node: &Node, capture: bool) -> io::Result<()> {
    if node.net.local.is_none() {
        return Ok(());
    }
    let mut previous = [0; 32];
    for seq in 1u64.. {
        let data = cached(node, seq)?;
        let cert: Certified = if !data.is_empty() {
            serde_json::from_slice(&data)?
        } else if let Some(cert) = pull(node, seq, previous, capture)? {
            save(node, &cert, previous)?;
            cert
        } else {
            break;
        };
        if cert.change.revision != seq + 1 {
            return Err(invalid());
        }
        previous = decision(node, &cert.change, previous)?.hash();
    }
    Ok(())
}
pub fn view<'a>(node: &Node, catalog: &'a DurableCatalog) -> io::Result<View<'a>> {
    let mut view = View {
        catalog,
        key: catalog.current_key(node.scope.account),
        bundle: vec![],
        previous: [0; 32],
    };
    if node.net.local.is_none() {
        return Ok(view);
    }
    while let Some(key) = view.key {
        let data = cached(node, key.revision)?;
        if data.is_empty() {
            break;
        }
        let cert: Certified = serde_json::from_slice(&data)?;
        let (next, bundle) = verify(&cert.change, key)?;
        let req = decision(node, &cert.change, view.previous)?;
        req.verify_certificate(&node.net, &cert.votes)?;
        view.previous = req.hash();
        view.key = Some(next);
        view.bundle = bundle;
    }
    Ok(view)
}
impl View<'_> {
    pub fn owner_key(&self) -> io::Result<AccountKey> {
        self.key.ok_or_else(invalid)
    }
    pub fn prepare(&self, node: &Node, mut change: Change) -> io::Result<Prepared> {
        change.writer = (node.namespace != node.owner_slot()).then_some(node.namespace);
        verify(&change, self.key.ok_or_else(invalid)?)?;
        Ok(Prepared {
            request: decision(node, &change, self.previous)?,
            previous: self.previous,
            change,
        })
    }
}
pub struct Prepared {
    request: Decision,
    previous: [u8; 32],
    change: Change,
}
impl Prepared {
    pub fn commit(self, node: &Node) -> io::Result<usize> {
        let _capture = retention::CAPTURE.lock().map_err(|_| invalid())?;
        let intent = node.dir.join("pending-rekey");
        if self.change.wrapping_key.is_some() {
            if node.dir.join("pending").try_exists()? {
                return Err(io::Error::other(
                    "Finish the pending snapshot before changing backup keys.",
                ));
            }
            // Persist the owner-endorsed request before sending it to voters. After
            // an uncertain response, capture must finish this change first.
            install(
                &intent,
                &serde_json::to_vec(&(&self.change, self.previous))?,
            )?;
        } else if intent.try_exists()? {
            return Err(io::Error::other(
                "Run a backup to finish the pending key change.",
            ));
        }
        let copies = self.certify(node)?;
        if intent.try_exists()? {
            fs::remove_file(intent)?;
            fs::File::open(&node.dir)?.sync_all()?;
        }
        Ok(copies)
    }
    fn certify(self, node: &Node) -> io::Result<usize> {
        let votes = self.request.certify(node)?;
        let cert = Certified {
            change: self.change,
            votes,
        };
        save(node, &cert, self.previous)?;
        let mut copies = 0;
        for slot in node.workers() {
            if Some(slot) == node.net.local {
                continue;
            }
            if (1..cert.change.revision).all(|seq| {
                cached(node, seq)
                    .and_then(|b| node.rpc(slot, Request::Cache, &b))
                    .is_ok_and(|r| r == b"ok")
            }) {
                copies += 1;
            }
        }
        Ok(copies)
    }
}

/// Called under the capture lock before selecting any keys or reuse cache.
pub(super) fn capture_recipient(
    node: &Node,
    account: &history::Account,
) -> io::Result<(String, u64)> {
    let intent = node.dir.join("pending-rekey");
    if intent.try_exists()? {
        let (change, previous): (Change, [u8; 32]) = serde_json::from_slice(&fs::read(&intent)?)?;
        let request = decision(node, &change, previous)?;
        let existing = cached(node, change.revision.checked_sub(1).ok_or_else(invalid)?)?;
        if existing.is_empty() {
            Prepared {
                request,
                previous,
                change,
            }
            .certify(node)?;
        } else {
            let cert: Certified = serde_json::from_slice(&existing)?;
            // Another linked device may have won this revision. Follow only
            // the certified change. The loop below checks owner signatures.
            let winner = decision(node, &cert.change, previous)?;
            winner.verify_certificate(&node.net, &cert.votes)?;
            if winner != request {
                install(
                    &node
                        .dir
                        .join(format!("superseded-rekey-{}", change.revision)),
                    &fs::read(&intent)?,
                )?;
            }
        }
        fs::remove_file(intent)?;
        fs::File::open(&node.dir)?.sync_all()?;
    }
    let base = account.signed()?.record;
    let mut key = AccountKey {
        cluster: base.cluster,
        account: base.account,
        revision: base.revision,
        active: true,
        public: base.credential.ok_or_else(invalid)?.public,
    };
    let mut recipient = (account.wrapping.clone(), 0);
    let mut previous = [0; 32];
    loop {
        let bytes = cached(node, key.revision)?;
        if bytes.is_empty() {
            break;
        }
        let cert: Certified = serde_json::from_slice(&bytes)?;
        let request = decision(node, &cert.change, previous)?;
        request.verify_certificate(&node.net, &cert.votes)?;
        key = verify(&cert.change, key)?.0;
        previous = request.hash();
        if let Some(public) = cert.change.wrapping_key {
            recipient = (public, key.revision);
        }
    }
    Ok(recipient)
}

pub(super) fn certified_history(node: &Node) -> io::Result<Vec<Decision>> {
    let mut history = vec![];
    let mut previous = [0; 32];
    for seq in 1.. {
        let bytes = cached(node, seq)?;
        if bytes.is_empty() {
            break;
        }
        let cert: Certified = serde_json::from_slice(&bytes)?;
        let d = decision(node, &cert.change, previous)?;
        if cert.change.revision != seq + 1 {
            return Err(invalid());
        }
        d.verify_certificate(&node.net, &cert.votes)?;
        previous = d.hash();
        history.push(d);
    }
    Ok(history)
}
