//! Snapshot coverage over one consistent placement view. Feed the complete
//! dependency list from the verified snapshot head, including recovery records,
//! head and manifests. Never infer required objects from available receipts.
//! Coverage is not authorization to delete, commit a head or replace history.

use crate::receipt::{ObjectKind, Receipt};
use std::collections::{BTreeMap, BTreeSet};

type Id = [u8; 16];

pub struct Snapshot {
    pub cluster: Id,
    pub source: Id,
    /// Effective zone, or last known zone for a removed source.
    pub source_zone: Id,
}

pub struct Worker {
    pub zone: Id,
    pub revision: u64,
    pub reachable: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Object {
    Metadata([u8; 32], u64),
    Chunk([u8; 32], u64),
}

impl From<Receipt> for Object {
    fn from(r: Receipt) -> Self {
        match r.kind {
            ObjectKind::Metadata => Self::Metadata(r.digest, r.bytes),
            ObjectKind::Chunk => Self::Chunk(r.digest, r.bytes),
        }
    }
}

#[derive(Default)]
pub struct Copies {
    pub verified_zones: BTreeSet<Id>,
    pub reachable_zones: BTreeSet<Id>,
    /// A reachable worker in the source zone may still serve a read.
    pub readable: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum State {
    Pending,
    Recoverable,
    Protected,
}

pub struct Report {
    pub objects: BTreeMap<Object, Copies>,
    pub last_verified: State,
    pub reachable: State,
    pub readable: bool,
}

fn classify(minimum: Option<usize>, has_metadata: bool) -> State {
    match minimum {
        None | Some(0) => State::Pending,
        _ if !has_metadata => State::Pending,
        Some(1) => State::Recoverable,
        _ => State::Protected,
    }
}

impl Snapshot {
    /// Supply only enrolled, allowed workers and signature-verified, durable,
    /// current allocations. Exclude quarantined and pending-release generations.
    /// Unknown workers and stale zone revisions do not provide evidence.
    pub fn evaluate(
        &self,
        required: impl IntoIterator<Item = Object>,
        workers: &BTreeMap<Id, Worker>,
        verified: impl IntoIterator<Item = Receipt>,
    ) -> Report {
        let mut objects: BTreeMap<_, _> = required
            .into_iter()
            .map(|o| (o, Copies::default()))
            .collect();
        for receipt in verified {
            if receipt.cluster != self.cluster || receipt.worker == self.source {
                continue;
            }
            let Some(worker) = workers.get(&receipt.worker) else {
                continue;
            };
            if worker.revision != receipt.zone_revision {
                continue;
            }
            let Some(copies) = objects.get_mut(&Object::from(receipt)) else {
                continue;
            };
            copies.readable |= worker.reachable;
            if worker.zone != self.source_zone {
                copies.verified_zones.insert(worker.zone);
                if worker.reachable {
                    copies.reachable_zones.insert(worker.zone);
                }
            }
        }
        let metadata = objects.keys().any(|o| matches!(o, Object::Metadata(..)));
        Report {
            last_verified: classify(
                objects.values().map(|c| c.verified_zones.len()).min(),
                metadata,
            ),
            reachable: classify(
                objects.values().map(|c| c.reachable_zones.len()).min(),
                metadata,
            ),
            readable: metadata && objects.values().all(|c| c.readable),
            objects,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_chunk_only_inventory_never_publishes() {
        let snapshot = Snapshot {
            cluster: [1; 16],
            source: [0; 16],
            source_zone: [0; 16],
        };
        let report = snapshot.evaluate([], &BTreeMap::new(), []);
        assert_eq!(report.reachable, State::Pending);
        assert!(!report.readable);
        let report = snapshot.evaluate([CHUNK], &peers(), [r(1, CHUNK), r(2, CHUNK)]);
        assert_eq!(report.reachable, State::Pending);
        assert!(!report.readable);
    }

    const SNAPSHOT: Snapshot = Snapshot {
        cluster: [1; 16],
        source: [0; 16],
        source_zone: [0; 16],
    };
    const META: Object = Object::Metadata([8; 32], 42);
    const CHUNK: Object = Object::Chunk([8; 32], 42);
    const SECOND: Object = Object::Chunk([9; 32], 100);

    fn peers() -> BTreeMap<Id, Worker> {
        (0..=3)
            .map(|id| {
                (
                    [id; 16],
                    Worker {
                        zone: [id; 16],
                        revision: 1,
                        reachable: true,
                    },
                )
            })
            .collect()
    }

    fn r(id: u8, object: Object) -> Receipt {
        let (kind, digest, bytes) = match object {
            Object::Metadata(d, b) => (ObjectKind::Metadata, d, b),
            Object::Chunk(d, b) => (ObjectKind::Chunk, d, b),
        };
        Receipt {
            cluster: [1; 16],
            transfer: [id; 16],
            worker: [id; 16],
            zone_revision: 1,
            allocation_generation: 1,
            kind,
            digest,
            bytes,
        }
    }

    #[test]
    fn split_dependencies_and_offline_workers() {
        let required = [META, CHUNK, SECOND, CHUNK];
        let receipts = [
            r(1, META),
            r(2, META),
            r(2, CHUNK),
            r(3, CHUNK),
            r(1, SECOND),
            r(3, SECOND),
        ];
        let mut workers = peers();
        let full = SNAPSHOT.evaluate(required, &workers, receipts);
        assert_eq!(full.objects.len(), 3);
        assert_eq!(full.reachable, State::Protected);
        workers.get_mut(&[1; 16]).unwrap().reachable = false;
        let one_down = SNAPSHOT.evaluate(required, &workers, receipts);
        assert_eq!(one_down.reachable, State::Recoverable);
        assert_eq!(one_down.last_verified, State::Protected);
        assert!(one_down.readable);
        workers.get_mut(&[2; 16]).unwrap().reachable = false;
        let two_down = SNAPSHOT.evaluate(required, &workers, receipts);
        assert_eq!(two_down.reachable, State::Pending);
        assert!(!two_down.readable);
    }

    #[test]
    fn source_and_shared_zones_never_inflate_protection() {
        let mut workers = peers();
        workers.get_mut(&[0; 16]).unwrap().zone = [9; 16];
        let source = SNAPSHOT.evaluate([META], &workers, [r(0, META)]);
        assert!(!source.readable);
        workers.get_mut(&[1; 16]).unwrap().zone = [0; 16];
        let local = SNAPSHOT.evaluate([META], &workers, [r(1, META)]);
        assert_eq!(local.reachable, State::Pending);
        assert!(local.readable);
        workers.get_mut(&[3; 16]).unwrap().zone = [2; 16];
        let shared = SNAPSHOT.evaluate(
            [META],
            &workers,
            [r(0, META), r(1, META), r(2, META), r(3, META), r(2, META)],
        );
        assert_eq!(shared.reachable, State::Recoverable);
    }

    #[test]
    fn missing_metadata_or_mismatched_claims_block_publication() {
        let report = SNAPSHOT.evaluate(
            [META, CHUNK],
            &peers(),
            [
                r(1, CHUNK),
                r(2, CHUNK),
                Receipt {
                    cluster: [2; 16],
                    ..r(1, META)
                },
                Receipt {
                    zone_revision: 0,
                    ..r(1, META)
                },
                Receipt {
                    bytes: 41,
                    ..r(1, META)
                },
                r(8, META),
            ],
        );
        assert_eq!(report.last_verified, State::Pending);
        assert!(report.objects[&META].verified_zones.is_empty());
        assert!(!report.readable);
    }
}
