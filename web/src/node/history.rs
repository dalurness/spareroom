use super::*;
use peer::Request;
use ring::{aead, agreement, hkdf, rand::SystemRandom};
use sha2::{Digest, Sha256};
use spareroom_protocol::receipt::{Signature, Signer};
use spareroom_web::{
    recovery_catalog::{Catalog, SignedRecord},
    snapshot::{Reference, Target, capture_to},
};
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Account {
    pub record: String,
    pub wrapping: String,
}
impl Account {
    pub fn open() -> io::Result<Self> {
        Ok(serde_json::from_slice(&fs::read("/state/account.json")?)?)
    }
    pub fn signed(&self) -> io::Result<SignedRecord> {
        SignedRecord::decode(&decode(&self.record)?).map_err(|_| invalid())
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Object {
    pub id: String,
    pub kind: u8,
    pub bytes: u64,
    pub receipts: BTreeMap<usize, String>,
}
pub(super) fn kind(n: u8) -> io::Result<ObjectKind> {
    match n {
        1 => Ok(ObjectKind::Chunk),
        2 => Ok(ObjectKind::Metadata),
        _ => Err(invalid()),
    }
}
impl Object {
    pub fn dep(&self) -> io::Result<Dependency> {
        Ok(Dependency {
            id: fixed(&self.id)?,
            kind: kind(self.kind)?,
            bytes: self.bytes,
        })
    }
}

// An immutable object is allocated at most once per worker in this append-only
// deployment. Journal uniqueness checks reject truncated digest collisions.
pub(super) fn claim(node: &Node, worker: usize, dep: Dependency) -> io::Result<Receipt> {
    claim_at(node, worker, dep, node.net.zones.latest())
}
pub(super) fn claim_at(
    node: &Node,
    worker: usize,
    dep: Dependency,
    revision: Option<u64>,
) -> io::Result<Receipt> {
    let zone_revision = node.net.zones.receipt_revision(worker, revision);
    // Keep the pilot format intact. Multi-host transfers are owner-scoped,
    // so a digest observed on another account cannot resume its allocation.
    let allocation: [u8; 32] = if node.net.local.is_some() {
        Sha256::new()
            .chain_update(b"SpareRoomAllocation\x01")
            .chain_update(node.scope.account)
            .chain_update(node.scope.source)
            .chain_update(dep.id)
            .finalize()
            .into()
    } else {
        dep.id
    };
    let allocation = if zone_revision == 1 {
        allocation
    } else {
        Sha256::new()
            .chain_update(b"SpareRoomRelocatedAllocation1")
            .chain_update(allocation)
            .chain_update(zone_revision.to_be_bytes())
            .finalize()
            .into()
    };
    Ok(Receipt {
        cluster: node.scope.cluster,
        worker: node.net.members[worker].device,
        transfer: allocation[..16].try_into().unwrap(),
        kind: dep.kind,
        digest: dep.id,
        bytes: dep.bytes,
        zone_revision,
        allocation_generation: u64::from_be_bytes(allocation[16..24].try_into().unwrap()),
    })
}
pub(super) fn verify_receipt(
    node: &Node,
    slot: usize,
    dep: Dependency,
    bytes: &[u8],
) -> io::Result<()> {
    verify_at(node, slot, dep, bytes, node.net.zones.latest())
}
fn verify_at(
    node: &Node,
    slot: usize,
    dep: Dependency,
    bytes: &[u8],
    revision: Option<u64>,
) -> io::Result<()> {
    let role = node.net.members.get(slot).ok_or_else(invalid)?;
    if !node.eligible_at(slot, revision) {
        return Err(invalid());
    }
    let expected = claim_at(node, slot, dep, revision)?;
    if Receipt::verify(bytes, node.scope.cluster, expected.worker, &role.key()?)
        .map_err(io::Error::other)?
        != expected
    {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub(super) struct Index {
    version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<u64>,
    pub created: u64,
    pub skipped: usize,
    pub logical: u64,
    pub account: Account,
    pub head: String,
    pub wrapped: String,
    pub dependencies: Vec<Object>,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Page {
    pub index: Index,
    pub(super) signature: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    witnesses: BTreeMap<usize, String>,
    #[serde(skip)]
    pub verified: Option<VerifiedHead>,
}
// Keep the signed head chain and one hot index per source. A cold read
// must match the exact bytes verified on append or during startup replay.
pub(super) struct Summary {
    pub signature: String,
    pub verified: VerifiedHead,
    pub head: String,
    pub created: u64,
    pub logical: u64,
    pub skipped: usize,
    digest: [u8; 32],
    hot: Option<Arc<Page>>,
}
impl Page {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
    pub(super) fn message(&self) -> io::Result<Vec<u8>> {
        let mut data = b"SpareRoomIndex\x01".to_vec();
        serde_json::to_writer(&mut data, &self.index)?;
        Ok(data)
    }
    pub fn object(&self, id: &str) -> io::Result<&Object> {
        self.index
            .dependencies
            .iter()
            .find(|object| object.id == id)
            .ok_or_else(invalid)
    }
    fn verify(&mut self, node: &Node) -> io::Result<VerifiedHead> {
        let signer = node.source.key()?;
        signer
            .verify_strict(
                &self.message()?,
                &Signature::from_bytes(&fixed(&self.signature)?),
            )
            .map_err(|_| invalid())?;
        let record = self.index.account.signed()?;
        if !node.net.zones.contains(self.index.placement)
            || self.index.version != 1
            || record.record.account != node.scope.account
            || record.record.credential.is_none()
            || (node.net.local.is_some() && record.record.login != node.owner().name)
        {
            return Err(invalid());
        }
        let mut catalog = Catalog::new(
            node.scope.cluster,
            VerifyingKey::from_bytes(&node.owner().authority).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        catalog.ingest(vec![record]).map_err(|_| invalid())?;
        let mut deps = Vec::new();
        for obj in &self.index.dependencies {
            let dep = obj.dep()?;
            if obj.receipts.len() < 2
                || dep.bytes > spareroom_protocol::envelope::MAX_ENVELOPE as u64
            {
                return Err(invalid());
            }
            for (&slot, signed) in &obj.receipts {
                verify_at(node, slot, dep, &decode(signed)?, self.index.placement)?;
            }
            if obj
                .receipts
                .keys()
                .map(|&i| node.zone_at(i, self.index.placement))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                < 2
            {
                return Err(invalid());
            }
            deps.push(dep);
        }
        let head = Head::verify(&decode(&self.index.head)?, node.scope, &signer, deps)
            .map_err(io::Error::other)?;
        self.verified = Some(head);
        Ok(head)
    }
}

pub(super) fn wrap(public_key: &[u8], head: &[u8; 32], root: &[u8; 32]) -> io::Result<Vec<u8>> {
    let algorithm = &agreement::ECDH_P256;
    let private = agreement::EphemeralPrivateKey::generate(algorithm, &SystemRandom::new())
        .map_err(|_| invalid())?;
    let mut wrapped = vec![1];
    wrapped.extend(
        private
            .compute_public_key()
            .map_err(|_| invalid())?
            .as_ref(),
    );
    let mut iv = [0; 12];
    getrandom::fill(&mut iv).map_err(|_| invalid())?;
    wrapped.extend(iv);
    let peer = agreement::UnparsedPublicKey::new(algorithm, public_key);
    let key = agreement::agree_ephemeral(private, &peer, |secret| {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, head).extract(secret);
        let okm = prk
            .expand(&[b"SpareRoomRoot1"], &aead::AES_256_GCM)
            .map_err(|_| invalid())?;
        Ok::<_, io::Error>(aead::LessSafeKey::new(okm.into()))
    })
    .map_err(|_| invalid())??;
    let mut data = root.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(iv),
        aead::Aad::from(head),
        &mut data,
    )
    .map_err(|_| invalid())?;
    wrapped.extend(data);
    Ok(wrapped)
}

// Source-only reuse index. Never send the plaintext digest or keys to the
// network. Even after a crash, require fresh signed receipts for every reuse.
struct Uploads<'a> {
    node: &'a Node,
    cache: rusqlite::Connection,
    objects: BTreeMap<[u8; 32], Object>,
    logical: u64,
    ordinal: usize,
    available: Vec<u64>,
}
impl<'a> Uploads<'a> {
    fn open(node: &'a Node, key_revision: u64) -> io::Result<Self> {
        let cache_path = if key_revision == 0 {
            PathBuf::from("/state/chunks-v1.sqlite")
        } else {
            node.dir.join(format!("chunks-key-{key_revision}.sqlite"))
        };
        let cache = rusqlite::Connection::open(cache_path).map_err(io::Error::other)?;
        cache
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS chunks(
            digest BLOB PRIMARY KEY, id BLOB NOT NULL, key BLOB NOT NULL, mac BLOB NOT NULL
        ) STRICT;",
            )
            .map_err(io::Error::other)?;
        // Sample headroom once per capture and debit successful writes.
        // Worker admission still enforces real disk and reservation limits.
        let available = node
            .workers()
            .map(|i| {
                if node.net.local.is_none() || !node.eligible(i) {
                    return 0;
                }
                node.status(i)
                    .map(|s| {
                        s.quota
                            .saturating_sub(s.occupied.saturating_add(s.temporary))
                            .min(s.free)
                    })
                    .unwrap_or(0)
            })
            .collect();
        Ok(Self {
            node,
            available,
            cache,
            objects: BTreeMap::new(),
            logical: 0,
            ordinal: 0,
        })
    }
    fn cache_key(&self) -> io::Result<ring::hmac::Key> {
        Ok(ring::hmac::Key::new(
            ring::hmac::HMAC_SHA256,
            &read::<32>("/state/cache-key")?,
        ))
    }
    fn place(&mut self, dep: Dependency, body: Option<&[u8]>) -> io::Result<bool> {
        if self.objects.contains_key(&dep.id) {
            return Ok(true);
        }
        let mut receipts = BTreeMap::new();
        let mut zones = std::collections::BTreeSet::new();
        let count = self.node.net.members.len();
        let mut order: Vec<_> = self
            .node
            .workers()
            .map(|n| (self.ordinal + n) % count)
            .collect();
        if body.is_some() && self.node.net.local.is_some() {
            order.sort_by_key(|&i| std::cmp::Reverse(self.available[i]));
        }
        for slot in order {
            if !self.node.eligible(slot) || zones.contains(&self.node.zone(slot)) {
                continue;
            }
            let request = if body.is_some() {
                Request::Put(dep.kind as u8)
            } else {
                Request::Resume(hex(&dep.id), dep.bytes)
            };
            if let Ok(signed) = self.node.rpc(slot, request, body.unwrap_or_default())
                && verify_receipt(self.node, slot, dep, &signed).is_ok()
            {
                zones.insert(self.node.zone(slot));
                if body.is_some() {
                    self.available[slot] = self.available[slot].saturating_sub(dep.bytes);
                }
                receipts.insert(slot, hex(&signed));
            }
            if receipts.len() == 3 || (dep.kind == ObjectKind::Chunk && receipts.len() == 2) {
                break;
            }
        }
        if receipts.len() < 2 {
            return Ok(false);
        }
        self.objects.insert(
            dep.id,
            Object {
                id: hex(&dep.id),
                kind: dep.kind as u8,
                bytes: dep.bytes,
                receipts,
            },
        );
        Ok(true)
    }
}
impl Target for &mut Uploads<'_> {
    fn reuse(&mut self, digest: [u8; 32], size: u64) -> io::Result<Option<Reference>> {
        use rusqlite::OptionalExtension;
        self.logical = self.logical.checked_add(size).ok_or_else(invalid)?;
        self.ordinal += 1;
        let cached = self
            .cache
            .query_row(
                "SELECT id,key,mac FROM chunks WHERE digest=?1",
                [&digest],
                |row| {
                    Ok((
                        Reference {
                            id: row.get(0)?,
                            key: row.get(1)?,
                        },
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(io::Error::other)?;
        if let Some((r, tag)) = cached {
            let data = [digest, r.id, r.key].concat();
            ring::hmac::verify(&self.cache_key()?, &data, &tag).map_err(|_| invalid())?;
            if self.place(
                Dependency {
                    id: r.id,
                    bytes: size + 32,
                    kind: ObjectKind::Chunk,
                },
                None,
            )? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }
    fn write(
        &mut self,
        dep: Dependency,
        bytes: &[u8],
        cache: Option<([u8; 32], &Reference)>,
    ) -> io::Result<()> {
        if !self.place(dep, Some(bytes))? {
            return Err(io::Error::other(
                "fewer than two verified writes, check workers and quota",
            ));
        }
        if let Some((digest, r)) = cache {
            let tag = ring::hmac::sign(&self.cache_key()?, &[digest, r.id, r.key].concat());
            self.cache
                .execute(
                    "INSERT OR REPLACE INTO chunks VALUES(?1,?2,?3,?4)",
                    rusqlite::params![digest, r.id, r.key, tag.as_ref()],
                )
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

// Charge attempted page fetches, including an unavailable peer. A later
// peer starts at the persisted prefix, not at the failed request's successor.
fn pull_missing_pages(
    local_count: usize,
    remote_count: usize,
    remaining: &mut usize,
    mut fetch_and_append: impl FnMut(usize) -> io::Result<bool>,
) -> io::Result<()> {
    if local_count >= remote_count {
        return Ok(());
    }
    for n in (local_count + 1)..=remote_count {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        if !fetch_and_append(n)? {
            break;
        }
    }
    Ok(())
}

impl Node {
    pub fn count(&self) -> usize {
        self.history.lock().unwrap().len()
    }
    pub fn page(&self, seq: u64) -> io::Result<Arc<Page>> {
        let (digest, verified) = {
            let history = self.history.lock().map_err(|_| invalid())?;
            let item = history
                .get(seq.checked_sub(1).ok_or_else(invalid)? as usize)
                .ok_or_else(invalid)?;
            if let Some(page) = &item.hot {
                return Ok(page.clone());
            }
            (item.digest, item.verified)
        };
        let mut bytes = Vec::new();
        fs::File::open(self.dir.join(format!("{seq:020}.json")))?
            .take(MAX_INDEX as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_INDEX || <[u8; 32]>::from(Sha256::digest(&bytes)) != digest {
            return Err(io::Error::other("stored snapshot index changed"));
        }
        let mut page: Page = serde_json::from_slice(&bytes)?;
        page.verified = Some(verified);
        Ok(Arc::new(page))
    }
    pub(super) fn has_pending_capture(&self) -> Option<bool> {
        self.dir.join("pending").try_exists().ok()
    }
    pub fn visible_count(&self) -> usize {
        let count = self.count();
        // Until the source has two acknowledgments, keep its pending tip
        // out of the browser. A subsequent run republishes it before capture.
        if self.home() && count > 0 && !self.dir.join(format!("{count:020}.ready")).exists() {
            count - 1
        } else {
            count
        }
    }
    pub fn load(&self) -> io::Result<()> {
        let mut files = fs::read_dir(&self.dir)?.collect::<io::Result<Vec<_>>>()?;
        files.sort_by_key(|f| f.file_name());
        for file in files {
            if file.path().extension().is_some_and(|s| s == "json") {
                if file.file_name().to_str() != Some(&format!("{:020}.json", self.count() + 1)) {
                    return Err(invalid());
                }
                self.append(&fs::read(file.path())?)?;
            }
        }
        Ok(())
    }
    pub fn append(&self, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_INDEX {
            return Err(io::Error::other("snapshot index exceeds 32 MiB"));
        }
        let mut page: Page = serde_json::from_slice(data)?;
        let head = page.verify(self)?;
        if self.net.local.is_some() {
            let decision = quorum::Decision::new(self, &page, head)?;
            decision.verify_certificate(&self.net, &page.witnesses)?;
        }
        let seq = head.head().sequence;
        let mut history = self.history.lock().unwrap();
        if seq <= history.len() as u64 {
            if seq != 0 && history[seq as usize - 1].signature == page.signature {
                return Ok(());
            }
            return Err(invalid());
        }
        head.check_after(history.last().map(|p| &p.verified))
            .map_err(io::Error::other)?;
        let path = self.dir.join(format!("{seq:020}.json"));
        install(Path::new(&path), data)?;
        if let Some(last) = history.last_mut() {
            last.hot = None;
        }
        history.push(Summary {
            signature: page.signature.clone(),
            verified: head,
            head: page.index.head.clone(),
            created: page.index.created,
            logical: page.index.logical,
            skipped: page.index.skipped,
            digest: Sha256::digest(data).into(),
            hot: Some(Arc::new(page)),
        });
        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        self.sync_with_budget(usize::MAX)
    }

    pub(super) fn sync_with_budget(&self, mut remaining: usize) -> io::Result<()> {
        for worker in self.workers() {
            if Some(worker) == self.net.slot()
                || (self.net.local.is_some() && worker == self.namespace)
            {
                continue;
            }
            let Ok(status) = self.status(worker) else {
                continue;
            };
            self.check_tip(&status)?;
            // Each new page must extend the locally verified predecessor.
            pull_missing_pages(self.count(), status.count, &mut remaining, |n| {
                let Ok(data) = self.rpc(worker, Request::Page(n as u64), &[]) else {
                    return Ok(false);
                };
                self.append(&data)?;
                Ok(true)
            })?;
        }
        Ok(())
    }

    fn check_tip(&self, status: &peer::Status) -> io::Result<()> {
        if status.count > 0
            && status.count <= self.count()
            && self.page(status.count as u64)?.signature != status.tip
        {
            return Err(io::Error::other("conflicting snapshot histories"));
        }
        Ok(())
    }

    fn publish(&self) -> io::Result<()> {
        let mut confirmed = std::collections::BTreeSet::new();
        for worker in self.workers() {
            if !self.eligible(worker) {
                continue;
            }
            let status = match self.status(worker) {
                Ok(status) => status,
                Err(error) => {
                    eprintln!("Cannot confirm history at worker slot {worker}: {error}");
                    continue;
                }
            };
            if status.count > self.count() {
                return Err(invalid());
            }
            self.check_tip(&status)?;
            let mut complete = true;
            for n in status.count + 1..=self.count() {
                let body = self.page(n as u64)?.encode()?;
                match self.rpc(worker, Request::Publish, &body) {
                    Ok(b) if b == b"ok" => {}
                    result => {
                        let reason = result
                            .err()
                            .unwrap_or_else(|| io::Error::other("unexpected acknowledgement"));
                        eprintln!("Cannot replicate history at worker slot {worker}: {reason}");
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                confirmed.insert(self.zone(worker));
            }
        }
        if confirmed.len() < 2 {
            return Err(io::Error::other(
                "waiting for two workers to replicate history",
            ));
        }
        let count = self.count();
        if count > 0 {
            install(&self.dir.join(format!("{count:020}.ready")), b"1")?;
        }
        Ok(())
    }
    pub fn backup(&self) -> io::Result<()> {
        let _capture = retention::CAPTURE.lock().map_err(|_| invalid())?;
        if retention::blocked() {
            return Err(io::Error::other("Waiting for the expiration commit."));
        }
        if !self.home() {
            return Err(invalid());
        }
        let account = Account::open()?;
        if self.shared_account() {
            rotation::refresh_chain(self, true)?;
        }
        let (wrapping, key_revision) = rotation::capture_recipient(self, &account)?;
        let source_mount = source_mount_token()?;
        if self.net.local.is_some() && self.dir.join("pending").try_exists()? {
            let mut page: Page = serde_json::from_slice(&fs::read(self.dir.join("pending"))?)?;
            require_same_mount(&source_mount, &source_mount_token()?)?;
            if page.index.placement == self.net.zones.latest() {
                return self.commit(page);
            }
            let head = page.verify(self)?;
            let decision = quorum::Decision::new(self, &page, head)?;
            if !decision.obsolete(self)? {
                return self.commit(page);
            }
            // Preserve the rejected candidate. A new capture can now reuse
            // this sequence without competing with an older committed head.
            fs::rename(
                self.dir.join("pending"),
                self.dir.join(format!("obsolete-{}", hex(&head.id()))),
            )?;
            fs::File::open(&self.dir)?.sync_all()?;
        }
        self.publish()?;
        let last = self
            .history
            .lock()
            .unwrap()
            .last()
            .map(|page| page.verified);
        let mut uploads = Uploads::open(self, key_revision)?;
        let candidate = capture_to(
            Path::new("/backup"),
            self.scope,
            last.as_ref(),
            &self.net.signing,
            &mut uploads,
        )?;
        let logical = uploads.logical;
        let dependencies = uploads.objects.into_values().collect();
        require_same_mount(&source_mount, &source_mount_token()?)?;
        let head = Head::verify(
            &candidate.signed,
            self.scope,
            &self.net.signing.verifying_key(),
            candidate.dependencies,
        )
        .map_err(io::Error::other)?;
        let wrapped = hex(&wrap(&decode(&wrapping)?, &head.id(), &candidate.root.key)?);
        let mut page = Page {
            index: Index {
                version: 1,
                placement: self.net.zones.latest(),
                created: now()?,
                skipped: candidate.skipped,
                logical,
                account,
                head: hex(&candidate.signed),
                wrapped,
                dependencies,
            },
            signature: String::new(),
            verified: None,
            witnesses: BTreeMap::new(),
        };
        page.signature = hex(&self.net.signing.sign(&page.message()?).to_bytes());
        let data = page.encode()?;
        if data.len() + 1024 > MAX_INDEX {
            return Err(io::Error::other("snapshot index too large"));
        }
        if self.net.local.is_some() {
            install(&self.dir.join("pending"), &data)?;
        }
        self.commit(page)
    }

    fn commit(&self, mut page: Page) -> io::Result<()> {
        if self.net.local.is_some() {
            let head = page.verify(self)?;
            let decision = quorum::Decision::new(self, &page, head)?;
            page.witnesses = decision.certify(self)?;
        }
        self.append(&page.encode()?)?;
        self.publish()?;
        if self.net.local.is_some() {
            fs::remove_file(self.dir.join("pending"))?;
            fs::File::open(&self.dir)?.sync_all()?;
        }
        Ok(())
    }
}

fn source_mount_token() -> io::Result<String> {
    let result = std::process::Command::new("preflight")
        .arg("--mount-token")
        .stderr(std::process::Stdio::inherit())
        .output()?;
    let token = std::str::from_utf8(&result.stdout)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .filter(|text| fixed::<32>(text).is_ok());
    match token {
        Some(token) if result.status.success() => Ok(token.to_owned()),
        _ => Err(io::Error::other("source check failed")),
    }
}

fn require_same_mount(before: &str, after: &str) -> io::Result<()> {
    if before == after {
        Ok(())
    } else {
        Err(io::Error::other(
            "source or state mount changed during capture",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catch_up_spends_one_shared_budget_without_skipping_a_failed_page() {
        let mut budget = 3;
        let mut attempted = vec![];
        let mut durable = 10;
        pull_missing_pages(durable, 100, &mut budget, |page| {
            attempted.push(page);
            if page == 12 {
                return Ok(false);
            }
            durable = page;
            Ok(true)
        })
        .unwrap();
        assert_eq!((durable, budget), (11, 1));

        pull_missing_pages(durable, 100, &mut budget, |page| {
            attempted.push(page);
            durable = page;
            Ok(true)
        })
        .unwrap();
        assert_eq!((durable, budget), (12, 0));
        assert_eq!(attempted, [11, 12, 12]);

        pull_missing_pages(durable, 100, &mut budget, |_| {
            panic!("exhausted budget must not fetch from a later peer")
        })
        .unwrap();
        let mut next_tick_budget = 3;
        pull_missing_pages(durable, 14, &mut next_tick_budget, |page| {
            attempted.push(page);
            durable = page;
            Ok(true)
        })
        .unwrap();
        assert_eq!((durable, next_tick_budget), (14, 1));
        assert_eq!(attempted, [11, 12, 12, 13, 14]);
    }

    #[test]
    fn catch_up_stops_on_a_rejected_page() {
        let mut budget = 8;
        let error = pull_missing_pages(3, 10, &mut budget, |page| {
            assert_eq!(page, 4);
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad signed index",
            ))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(budget, 7);
    }

    #[test]
    fn mount_change_aborts_publication() {
        assert!(require_same_mount("old", "new").is_err());
        assert!(require_same_mount("same", "same").is_ok());
    }

    #[test]
    fn root_wrap_requires_a_valid_recipient_and_an_ephemeral_key() {
        let private =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
                .unwrap();
        let key = private.compute_public_key().unwrap();
        let a = wrap(key.as_ref(), &[2; 32], &[3; 32]).unwrap();
        let b = wrap(key.as_ref(), &[2; 32], &[3; 32]).unwrap();
        assert_eq!(a.len(), 126);
        assert_eq!(a[0], 1);
        assert_ne!(a[1..66], b[1..66]);
        assert!(wrap(&[0; 65], &[2; 32], &[3; 32]).is_err());
    }

    #[test]
    fn history_publication_is_immutable_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page");
        install(&path, b"first").unwrap();
        install(&path, b"first").unwrap();
        assert!(install(&path, b"fork").is_err());
        assert_eq!(fs::read(path).unwrap(), b"first");
    }
}
