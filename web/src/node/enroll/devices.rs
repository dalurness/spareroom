use super::*;

#[derive(Clone, Serialize, Deserialize)]
pub(in crate::node) struct Pair {
    pub owner: usize,
    pub revision: u64,
    pub replace: Option<usize>,
    pub public: [u8; 32],
    proof: String,
}

impl Group {
    pub(super) fn pair(&mut self, author: usize, link: &Pair) -> io::Result<()> {
        let account = self.members.get(link.owner).ok_or_else(invalid)?.account;
        let device = self.members.get(author).ok_or_else(invalid)?;
        require(
            link.owner != author
                && !self.links.contains_key(&link.owner)
                && !self.links.contains_key(&author)
                && !self.links.values().any(|p| p.owner == author)
                && !self.retired.contains(&author),
            "device already assigned",
        )?;
        let replacement = match link.replace {
            Some(i) => self.members.get(i).ok_or_else(invalid)?.name.as_str(),
            None => "-",
        };
        let message = format!(
            "SpareRoomPair1:{}:{}:{}:{}:{}:{}",
            hex(&self.cluster),
            hex(&account),
            hex(&device.device),
            self.revision,
            link.revision,
            replacement
        );
        key(link.public)?
            .verify_strict(
                message.as_bytes(),
                &Signature::from_bytes(&fixed(&link.proof)?),
            )
            .map_err(|_| invalid())?;
        if let Some(old) = link.replace {
            require(
                (old == link.owner || self.links.get(&old).is_some_and(|p| p.owner == link.owner))
                    && !self.voters.contains(&old)
                    && self.retired.insert(old),
                "choose a non-voting device belonging to this owner",
            )?;
        }
        let device = &mut self.members[author];
        let before = device.zone_id();
        device.paired_owner = Some(account);
        select_voters(
            &self.members.iter().map(Member::zone_id).collect::<Vec<_>>(),
            Some(self.voters.clone().try_into().map_err(|_| invalid())?),
        )?;
        self.revision += 1;
        self.zones.changed(self.revision, author, before);
        self.links.insert(author, link.clone());
        Ok(())
    }
}

pub(in crate::node) fn pair(
    home: &Node,
    owner: &Node,
    input: &serde_json::Value,
    credential: spareroom_web::recovery_login::AccountKey,
) -> io::Result<()> {
    let _guard = admin::exclusive()?;
    let lock = fs::File::open("/state")?;
    lock.try_lock().map_err(io::Error::other)?;
    let mut package: Package = load(ACTIVE)?;
    let group = package.local(&load(ROOT)?, &load(ME)?)?;
    require(
        group.revision == home.net.revision
            && home.count() == 0
            && !Path::new("/state/account.json").try_exists()?
            && input["code"].as_str() == Some(fs::read_to_string("/state/setup")?.trim())
            && credential.account == owner.scope.account,
        "invalid device setup",
    )?;
    let replace = match input["replace"].as_str().ok_or_else(invalid)? {
        "" => None,
        name => Some(
            group
                .members
                .iter()
                .position(|m| m.name == name)
                .ok_or_else(invalid)?,
        ),
    };
    let link = Pair {
        owner: owner.namespace,
        replace,
        revision: credential.revision,
        public: credential.public.to_bytes(),
        proof: input["proof"].as_str().ok_or_else(invalid)?.to_owned(),
    };
    let account = owner.page(1)?;
    let edit = Edit::Pair(Box::new(link));
    group.clone().edit(home.namespace, &edit)?;
    // Restart can finish setup even if the owner disappears after certification.
    let stage = home.dir.join(format!("pair-{}.record", owner.namespace));
    install(&stage, &serde_json::to_vec(&account.index.account)?)?;
    package.extend(edit)?;
    drop(lock);
    let _ = admin::send_roster(home);
    admin::reload()
}

pub(in crate::node) fn resume(home: &Node) -> io::Result<()> {
    let Some(link) = home.net.links.get(&home.namespace) else {
        return Ok(());
    };
    let stage = home.dir.join(format!("pair-{}.record", link.owner));
    let account: history::Account = serde_json::from_slice(&fs::read(stage)?)?;
    let record = account.signed()?.record;
    require(
        record.account == home.scope.account && record.cluster == home.scope.cluster,
        "paired account mismatch",
    )?;
    install(
        Path::new("/state/account.json"),
        &serde_json::to_vec(&account)?,
    )?;
    for path in ["/state/setup", "/state/authority"] {
        if Path::new(path).try_exists()? {
            fs::remove_file(path)?;
        }
    }
    fs::File::open("/state")?.sync_all()
}
