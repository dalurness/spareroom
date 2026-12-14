//! Deterministic invitation policy for one cluster. Only feed authenticated,
//! cluster-bound commands from the membership log. The caller verifies key
//! possession, issuer identity and out-of-band fingerprint confirmation.
//! No token plaintext, randomness, network activity or wall clock lives here.
//! Persist the committed command stream (including timestamps) for replay.

use std::collections::BTreeMap;

pub type AccountId = [u8; 16];
pub type AccountKey = [u8; 32];
/// Digest of a fresh random invitation secret, computed outside the log.
pub type Digest = [u8; 32];
pub const INVITE_SECONDS: u64 = 24 * 60 * 60;

#[derive(Debug, Eq, PartialEq)]
pub struct Rejected;

pub struct Account {
    pub login: String,
    pub key: AccountKey,
    pub can_invite: bool,
}

enum Status {
    Open,
    Pending { login: String, key: AccountKey },
    Consumed(AccountId),
    Revoked,
}

struct Invitation {
    issuer: AccountId,
    expires: u64,
    status: Status,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    Grant {
        administrator: AccountId,
        member: AccountId,
        enabled: bool,
    },
    Issue {
        issuer: AccountId,
        digest: Digest,
    },
    Claim {
        digest: Digest,
        login: &'a str,
        key: AccountKey,
    },
    Approve {
        issuer: AccountId,
        digest: Digest,
        key: AccountKey,
        member: AccountId,
    },
    Revoke {
        actor: AccountId,
        digest: Digest,
    },
}

pub struct Membership {
    cluster: [u8; 16],
    founder: AccountId,
    accounts: BTreeMap<AccountId, Account>,
    invitations: BTreeMap<Digest, Invitation>,
    last_time: u64,
}

pub(crate) fn valid_login(login: &str) -> bool {
    (1..=32).contains(&login.len())
        && login
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

impl Membership {
    /// Explicit local bootstrap only. Never call as a missing-state fallback.
    pub fn initialize(
        cluster: [u8; 16],
        founder: AccountId,
        login: &str,
        key: AccountKey,
    ) -> Result<Self, Rejected> {
        if !valid_login(login) {
            return Err(Rejected);
        }
        Ok(Self {
            cluster,
            founder,
            accounts: BTreeMap::from([(
                founder,
                Account {
                    login: login.into(),
                    key,
                    can_invite: true,
                },
            )]),
            invitations: BTreeMap::new(),
            last_time: 0,
        })
    }

    pub fn cluster(&self) -> [u8; 16] {
        self.cluster
    }

    pub fn account(&self, id: AccountId) -> Option<&Account> {
        self.accounts.get(&id)
    }

    fn require_issuer(&self, id: AccountId) -> Result<(), Rejected> {
        self.account(id)
            .filter(|a| a.can_invite)
            .map(|_| ())
            .ok_or(Rejected)
    }

    fn available(&self, login: &str, key: AccountKey) -> bool {
        valid_login(login)
            && !self
                .accounts
                .values()
                .any(|a| a.login == login || a.key == key)
    }

    /// Inputs are trusted log metadata, never request parameters. Apply in
    /// committed order. A partition cannot authorize a local transition.
    pub fn apply(
        &mut self,
        now: u64,
        quorum_committed: bool,
        command: Command<'_>,
    ) -> Result<(), Rejected> {
        if !quorum_committed || now < self.last_time {
            return Err(Rejected);
        }
        self.last_time = now;
        match command {
            Command::Grant {
                administrator,
                member,
                enabled,
            } => {
                if administrator != self.founder || member == self.founder {
                    return Err(Rejected);
                }
                self.accounts.get_mut(&member).ok_or(Rejected)?.can_invite = enabled;
                if !enabled {
                    for invitation in self.invitations.values_mut() {
                        if invitation.issuer == member
                            && !matches!(invitation.status, Status::Consumed(_))
                        {
                            invitation.status = Status::Revoked;
                        }
                    }
                }
            }
            Command::Issue { issuer, digest } => {
                self.require_issuer(issuer)?;
                if let Some(existing) = self.invitations.get(&digest) {
                    return if existing.issuer == issuer
                        && now < existing.expires
                        && matches!(existing.status, Status::Open | Status::Pending { .. })
                    {
                        Ok(())
                    } else {
                        Err(Rejected)
                    };
                }
                let expires = now.checked_add(INVITE_SECONDS).ok_or(Rejected)?;
                self.invitations.insert(
                    digest,
                    Invitation {
                        issuer,
                        expires,
                        status: Status::Open,
                    },
                );
            }
            Command::Claim { digest, login, key } => {
                if !self.available(login, key) {
                    return Err(Rejected);
                }
                let invite = self.invitations.get_mut(&digest).ok_or(Rejected)?;
                if now >= invite.expires {
                    return Err(Rejected);
                }
                match &invite.status {
                    Status::Open => {
                        invite.status = Status::Pending {
                            login: login.into(),
                            key,
                        }
                    }
                    Status::Pending {
                        login: prior,
                        key: original,
                    } if prior == login && *original == key => {}
                    _ => return Err(Rejected),
                }
            }
            Command::Approve {
                issuer,
                digest,
                key,
                member,
            } => {
                self.require_issuer(issuer)?;
                let invite = self.invitations.get(&digest).ok_or(Rejected)?;
                if issuer != invite.issuer {
                    return Err(Rejected);
                }
                let login = match &invite.status {
                    Status::Consumed(id)
                        if *id == member && self.account(member).is_some_and(|a| a.key == key) =>
                    {
                        return Ok(());
                    }
                    Status::Pending {
                        login,
                        key: claimed,
                    } if *claimed == key && now < invite.expires => login,
                    _ => return Err(Rejected),
                };
                if self.accounts.contains_key(&member) || !self.available(login, key) {
                    return Err(Rejected);
                }
                self.accounts.insert(
                    member,
                    Account {
                        login: login.clone(),
                        key,
                        can_invite: false,
                    },
                );
                self.invitations
                    .get_mut(&digest)
                    .expect("checked invitation")
                    .status = Status::Consumed(member);
            }
            Command::Revoke { actor, digest } => {
                let invite = self.invitations.get_mut(&digest).ok_or(Rejected)?;
                if (actor != self.founder && actor != invite.issuer)
                    || matches!(invite.status, Status::Consumed(_))
                {
                    return Err(Rejected);
                }
                invite.status = Status::Revoked;
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: AccountId = [1; 16];
    const GUEST: AccountId = [2; 16];
    const TOKEN: Digest = [3; 32];
    const KEY: AccountKey = [4; 32];

    fn fresh() -> Membership {
        Membership::initialize([7; 16], ROOT, "founder", [1; 32]).unwrap()
    }

    #[test]
    fn claimant_has_no_access_before_approval() {
        let mut m = fresh();
        let claim = Command::Claim {
            digest: TOKEN,
            login: "alice",
            key: KEY,
        };
        assert_eq!(m.apply(1, true, claim), Err(Rejected));
        m.apply(
            2,
            true,
            Command::Issue {
                issuer: ROOT,
                digest: TOKEN,
            },
        )
        .unwrap();
        m.apply(3, true, claim).unwrap();
        m.apply(4, true, claim).unwrap();
        assert!(m.account(GUEST).is_none());
        assert_eq!(
            m.apply(
                4,
                true,
                Command::Claim {
                    digest: TOKEN,
                    login: "alice",
                    key: [9; 32]
                }
            ),
            Err(Rejected)
        );
    }
    const ISSUE: Command<'static> = Command::Issue {
        issuer: ROOT,
        digest: TOKEN,
    };
    const CLAIM: Command<'static> = Command::Claim {
        digest: TOKEN,
        login: "alice",
        key: KEY,
    };
    const APPROVE: Command<'static> = Command::Approve {
        issuer: ROOT,
        digest: TOKEN,
        key: KEY,
        member: GUEST,
    };

    #[test]
    fn quorum_and_expiry_cover_every_transition() {
        let mut m = fresh();
        for op in [ISSUE, CLAIM, APPROVE] {
            assert_eq!(m.apply(1, false, op), Err(Rejected));
        }
        assert_eq!(m.apply(1, true, CLAIM), Err(Rejected));
        m.apply(1, true, ISSUE).unwrap();
        assert_eq!(m.apply(1, false, CLAIM), Err(Rejected));
        assert_eq!(m.apply(1, true, APPROVE), Err(Rejected));
        m.apply(2, true, CLAIM).unwrap();
        assert_eq!(m.apply(3, false, APPROVE), Err(Rejected));
        m.apply(4, true, ISSUE).unwrap();
        assert_eq!(m.apply(1 + INVITE_SECONDS, true, APPROVE), Err(Rejected));
        assert_eq!(m.apply(2, true, APPROVE), Err(Rejected));
        assert!(m.account(GUEST).is_none());
    }

    #[test]
    fn approval_requires_original_issuer_and_confirmed_key() {
        let mut m = fresh();
        m.apply(1, true, ISSUE).unwrap();
        m.apply(2, true, CLAIM).unwrap();
        for (issuer, key) in [(GUEST, KEY), (ROOT, [5; 32])] {
            assert_eq!(
                m.apply(
                    3,
                    true,
                    Command::Approve {
                        issuer,
                        digest: TOKEN,
                        key,
                        member: GUEST
                    }
                ),
                Err(Rejected)
            );
        }
        m.apply(4, true, APPROVE).unwrap();
        m.apply(5, true, APPROVE).unwrap();
        assert!(!m.account(GUEST).unwrap().can_invite);
        assert_eq!(m.apply(5, true, CLAIM), Err(Rejected));
        assert_eq!(
            m.apply(
                6,
                true,
                Command::Approve {
                    issuer: ROOT,
                    digest: TOKEN,
                    key: KEY,
                    member: [9; 16]
                }
            ),
            Err(Rejected)
        );
        assert!(m.account([9; 16]).is_none());
    }

    #[test]
    fn withdrawing_permission_permanently_cancels_pending_invitations() {
        let mut m = fresh();
        for op in [ISSUE, CLAIM, APPROVE] {
            m.apply(1, true, op).unwrap();
        }
        let digest = [8; 32];
        let issue = Command::Issue {
            issuer: GUEST,
            digest,
        };
        assert_eq!(m.apply(1, true, issue), Err(Rejected));
        let grant = |enabled| Command::Grant {
            administrator: ROOT,
            member: GUEST,
            enabled,
        };
        m.apply(2, true, grant(true)).unwrap();
        m.apply(3, true, issue).unwrap();
        m.apply(
            3,
            true,
            Command::Claim {
                digest,
                login: "bob",
                key: [9; 32],
            },
        )
        .unwrap();
        m.apply(4, true, grant(false)).unwrap();
        m.apply(5, true, grant(true)).unwrap();
        assert_eq!(
            m.apply(
                6,
                true,
                Command::Approve {
                    issuer: GUEST,
                    digest,
                    key: [9; 32],
                    member: [9; 16]
                }
            ),
            Err(Rejected)
        );
        assert_eq!(m.apply(6, true, issue), Err(Rejected));
    }

    #[test]
    fn login_race_and_revocation_fail_closed() {
        let mut m = fresh();
        let digest = [9; 32];
        let second = Command::Approve {
            issuer: ROOT,
            digest,
            key: [8; 32],
            member: [9; 16],
        };
        for op in [
            ISSUE,
            CLAIM,
            Command::Issue {
                issuer: ROOT,
                digest,
            },
            Command::Claim {
                digest,
                login: "alice",
                key: [8; 32],
            },
            APPROVE,
        ] {
            m.apply(1, true, op).unwrap();
        }
        assert_eq!(m.apply(2, true, second), Err(Rejected));
        assert!(m.account([9; 16]).is_none());
        let mut m = fresh();
        m.apply(1, true, ISSUE).unwrap();
        m.apply(1, true, CLAIM).unwrap();
        m.apply(
            2,
            true,
            Command::Revoke {
                actor: ROOT,
                digest: TOKEN,
            },
        )
        .unwrap();
        assert_eq!(m.apply(3, true, APPROVE), Err(Rejected));
        assert_eq!(m.apply(4, true, ISSUE), Err(Rejected));
    }
}
