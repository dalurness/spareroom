//! Canonical snapshot head v1. A valid signature authenticates a candidate.
//! Before publication check the current enrollment, complete remote coverage
//! and check_after against the committed tip in the same quorum transaction.

use crate::receipt::ObjectKind;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const DOMAIN: &[u8; 16] = b"SpareRoomSnpHead";
const BODY_LEN: usize = 169;
pub const HEAD_LEN: usize = BODY_LEN + 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub cluster: [u8; 16],
    pub account: [u8; 16],
    pub source: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dependency {
    pub id: [u8; 32],
    pub kind: ObjectKind,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    Length,
    Format,
    Scope,
    Signature,
    Sequence,
    Fork,
    MissingRoot,
    InvalidDependency,
    InventoryMismatch,
}

impl std::fmt::Display for HeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "snapshot head validation failed ({self:?})")
    }
}

impl std::error::Error for HeadError {}

fn inventory(
    root: [u8; 32],
    dependencies: impl IntoIterator<Item = Dependency>,
) -> Result<[u8; 32], HeadError> {
    let mut objects = BTreeMap::new();
    for dep in dependencies {
        if dep.bytes == 0
            || objects
                .insert(dep.id, dep)
                .is_some_and(|other| other != dep)
        {
            return Err(HeadError::InvalidDependency);
        }
    }
    if !matches!(
        objects.get(&root),
        Some(Dependency {
            kind: ObjectKind::Metadata,
            ..
        })
    ) {
        return Err(HeadError::MissingRoot);
    }
    let mut hash = Sha256::new();
    for dep in objects.into_values() {
        hash.update(dep.id);
        hash.update([dep.kind as u8]);
        hash.update(dep.bytes.to_be_bytes());
    }
    Ok(hash.finalize().into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub scope: Scope,
    pub sequence: u64,
    pub previous: [u8; 32],
    pub root: [u8; 32],
    pub inventory_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedHead {
    head: Head,
    id: [u8; 32],
}

fn successor(scope: Scope, previous: Option<&VerifiedHead>) -> Result<(u64, [u8; 32]), HeadError> {
    let Some(tip) = previous else {
        return Ok((1, [0; 32]));
    };
    if tip.head.scope != scope {
        return Err(HeadError::Scope);
    }
    Ok((
        tip.head
            .sequence
            .checked_add(1)
            .ok_or(HeadError::Sequence)?,
        tip.id,
    ))
}

impl VerifiedHead {
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
    pub fn head(&self) -> &Head {
        &self.head
    }

    /// Bind a subsequently supplied inventory to this already verified head.
    pub fn check_inventory(
        &self,
        dependencies: impl IntoIterator<Item = Dependency>,
    ) -> Result<(), HeadError> {
        if inventory(self.head.root, dependencies)? != self.head.inventory_digest {
            return Err(HeadError::InventoryMismatch);
        }
        Ok(())
    }

    /// Exact retries of the current tip are no-ops. A second child of a
    /// committed predecessor must never replace its sibling.
    pub fn check_after(&self, previous: Option<&Self>) -> Result<(), HeadError> {
        if let Some(tip) = previous {
            if self.id == tip.id {
                return Ok(());
            }
            if self.head.scope == tip.head.scope && self.head.sequence == tip.head.sequence {
                return Err(HeadError::Fork);
            }
        }
        let (sequence, id) = successor(self.head.scope, previous)?;
        if self.head.sequence != sequence {
            return Err(HeadError::Sequence);
        }
        if self.head.previous != id {
            return Err(HeadError::Fork);
        }
        Ok(())
    }
}

impl Head {
    pub fn next(
        scope: Scope,
        previous: Option<&VerifiedHead>,
        root: [u8; 32],
        dependencies: impl IntoIterator<Item = Dependency>,
    ) -> Result<Self, HeadError> {
        let (sequence, previous) = successor(scope, previous)?;
        Ok(Self {
            scope,
            sequence,
            previous,
            root,
            inventory_digest: inventory(root, dependencies)?,
        })
    }

    pub fn sign(&self, key: &SigningKey) -> [u8; HEAD_LEN] {
        let mut out = [0; HEAD_LEN];
        out[..16].copy_from_slice(DOMAIN);
        out[16] = 1;
        out[17..33].copy_from_slice(&self.scope.cluster);
        out[33..49].copy_from_slice(&self.scope.account);
        out[49..65].copy_from_slice(&self.scope.source);
        out[65..73].copy_from_slice(&self.sequence.to_be_bytes());
        out[73..105].copy_from_slice(&self.previous);
        out[105..137].copy_from_slice(&self.root);
        out[137..BODY_LEN].copy_from_slice(&self.inventory_digest);
        let signature = key.sign(&out[..BODY_LEN]);
        out[BODY_LEN..].copy_from_slice(&signature.to_bytes());
        out
    }

    /// Derive the scope and key from trusted enrollment state. This validates
    /// the inventory commitment, not object presence or manifest completeness.
    pub fn verify(
        input: &[u8],
        scope: Scope,
        key: &VerifyingKey,
        dependencies: impl IntoIterator<Item = Dependency>,
    ) -> Result<VerifiedHead, HeadError> {
        let data: &[u8; HEAD_LEN] = input.try_into().map_err(|_| HeadError::Length)?;
        if &data[..16] != DOMAIN || data[16] != 1 {
            return Err(HeadError::Format);
        }
        if data[17..33] != scope.cluster
            || data[33..49] != scope.account
            || data[49..65] != scope.source
        {
            return Err(HeadError::Scope);
        }
        let signature = Signature::from_bytes(&field(data, BODY_LEN));
        key.verify_strict(&data[..BODY_LEN], &signature)
            .map_err(|_| HeadError::Signature)?;
        let head = Self {
            scope,
            sequence: u64::from_be_bytes(field(data, 65)),
            previous: field(data, 73),
            root: field(data, 105),
            inventory_digest: field(data, 137),
        };
        if head.sequence == 0 || (head.sequence == 1) != (head.previous == [0; 32]) {
            return Err(HeadError::Sequence);
        }
        if head.inventory_digest != inventory(head.root, dependencies)? {
            return Err(HeadError::InventoryMismatch);
        }
        Ok(VerifiedHead {
            head,
            id: Sha256::digest(data).into(),
        })
    }
}

fn field<const N: usize>(input: &[u8; HEAD_LEN], offset: usize) -> [u8; N] {
    input[offset..offset + N]
        .try_into()
        .expect("fixed snapshot field")
}
#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        cluster: [1; 16],
        account: [2; 16],
        source: [3; 16],
    };
    const ROOT: Dependency = Dependency {
        id: [4; 32],
        kind: ObjectKind::Metadata,
        bytes: 256,
    };
    const CHUNK: Dependency = Dependency {
        id: [5; 32],
        kind: ObjectKind::Chunk,
        bytes: 1000,
    };

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), 2 * N);
        std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn independent_node_ed25519_vector() {
        let key = VerifyingKey::from_bytes(&hex(
            "dde0885a7a5cb42a8c74451cc94b57cd53e24c2ae59919e36a4a496769dadc16",
        ))
        .unwrap();
        let mut data: [u8; HEAD_LEN] = hex(
            "5370617265526f6f6d536e704865616401010101010101010101010101010101010202020202020202020202020202020203030303030303030303030303030303000000000000000100000000000000000000000000000000000000000000000000000000000000000404040404040404040404040404040404040404040404040404040404040404b6d19f7c26110d338e802c2302b7c51ec34555fad6d280c2f67ffe7df1535cf23d1b12bb48249725d89b52b2bbc9651d3361958a4d4d2cd2ac66eb802bfb29a2c96f4c1399e58ca42e3e4d786247f1940184bdf14ce7976845b90d7c5b417f04",
        );
        let tip = Head::verify(&data, SCOPE, &key, [CHUNK, ROOT, ROOT]).unwrap();
        assert_eq!(
            tip.id(),
            hex("96fd5ced9a16c0cd427ad48f3e714a0eedc7b01eeb433c01e16b81ed79d8e1e9")
        );
        assert_eq!(
            tip.head(),
            &Head::next(SCOPE, None, ROOT.id, [ROOT, CHUNK]).unwrap()
        );
        tip.check_after(None).unwrap();
        assert_eq!(
            Head::verify(&data, SCOPE, &key, [ROOT]),
            Err(HeadError::InventoryMismatch)
        );
        assert_eq!(
            Head::verify(
                &data,
                Scope {
                    account: [9; 16],
                    ..SCOPE
                },
                &key,
                [ROOT, CHUNK]
            ),
            Err(HeadError::Scope)
        );
        assert_eq!(
            Head::verify(&data[1..], SCOPE, &key, [ROOT, CHUNK]),
            Err(HeadError::Length)
        );
        data[105] ^= 1;
        assert_eq!(
            Head::verify(&data, SCOPE, &key, [ROOT, CHUNK]),
            Err(HeadError::Signature)
        );
    }

    #[test]
    fn rejects_missing_or_ambiguous_dependencies() {
        assert_eq!(
            Head::next(SCOPE, None, ROOT.id, [CHUNK]),
            Err(HeadError::MissingRoot)
        );
        assert_eq!(
            Head::next(SCOPE, None, CHUNK.id, [CHUNK]),
            Err(HeadError::MissingRoot)
        );
        assert_eq!(
            Head::next(
                SCOPE,
                None,
                ROOT.id,
                [ROOT, Dependency { bytes: 1, ..ROOT }]
            ),
            Err(HeadError::InvalidDependency)
        );
    }

    #[test]
    fn reject_forks_rollbacks_and_skipped_versions() {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = SigningKey::from_bytes(&seed);
        let signed =
            |h: Head| Head::verify(&h.sign(&key), SCOPE, &key.verifying_key(), [ROOT]).unwrap();
        let first = signed(Head::next(SCOPE, None, ROOT.id, [ROOT]).unwrap());
        let next = Head::next(SCOPE, Some(&first), ROOT.id, [ROOT]).unwrap();
        let second = signed(next);
        second.check_after(Some(&first)).unwrap();
        second.check_after(Some(&second)).unwrap();
        assert_eq!(first.check_after(Some(&second)), Err(HeadError::Sequence));
        assert_eq!(second.check_after(None), Err(HeadError::Sequence));
        let fork = signed(Head {
            previous: [7; 32],
            ..next
        });
        assert_eq!(fork.check_after(Some(&first)), Err(HeadError::Fork));
        assert_eq!(fork.check_after(Some(&second)), Err(HeadError::Fork));
        let gap = signed(Head {
            sequence: 3,
            ..next
        });
        assert_eq!(gap.check_after(Some(&first)), Err(HeadError::Sequence));
        let last = signed(Head {
            sequence: u64::MAX,
            ..next
        });
        assert_eq!(
            Head::next(SCOPE, Some(&last), ROOT.id, [ROOT]),
            Err(HeadError::Sequence)
        );
    }
}
