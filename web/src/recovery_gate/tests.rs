use super::*;
use spareroom_protocol::{head::Head, receipt::SigningKey};

const SCOPE: Scope = Scope {
    cluster: [1; 16],
    account: [2; 16],
    source: [3; 16],
};
const GATE: Gateway = Gateway {
    owner: [4; 16],
    device: [5; 16],
};
const SESSION: ReadSession = ReadSession {
    cluster: SCOPE.cluster,
    account: SCOPE.account,
    gateway: GATE,
    expires: 50,
};
const ROOT: Dependency = Dependency {
    id: [6; 32],
    kind: ObjectKind::Metadata,
    bytes: 600,
};
const CHUNK: Dependency = Dependency {
    id: [7; 32],
    kind: ObjectKind::Chunk,
    bytes: 1024,
};

fn key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}

fn head() -> VerifiedHead {
    let signer = key();
    let head = Head::next(SCOPE, None, ROOT.id, [ROOT, CHUNK]).unwrap();
    Head::verify(
        &head.sign(&signer),
        SCOPE,
        &signer.verifying_key(),
        [ROOT, CHUNK],
    )
    .unwrap()
}

fn request(dep: Dependency) -> ReadRequest {
    ReadRequest {
        kind: dep.kind,
        id: dep.id,
    }
}

fn view() -> ReadView {
    ReadView::from_published(head(), [ROOT, CHUNK]).unwrap()
}

fn claim(worker: u8, dep: Dependency) -> Receipt {
    Receipt {
        cluster: SCOPE.cluster,
        worker: [worker; 16],
        transfer: [worker; 16],
        kind: dep.kind,
        digest: dep.id,
        bytes: dep.bytes,
        zone_revision: 4,
        allocation_generation: 18,
    }
}

fn replica<'a>(claim: Receipt, bytes: &'a [u8], key: &'a VerifyingKey) -> Replica<'a> {
    Replica {
        scope: SCOPE,
        allocation: claim,
        worker_owner: [9; 16],
        worker_key: key,
        signed_receipt: bytes,
        current_zone_revision: claim.zone_revision,
        servable: true,
        valid_until: 100,
    }
}

#[test]
fn authorizes_only_an_exact_object_of_this_account_and_gateway() {
    let view = view();
    let no_replicas = || std::iter::empty();
    let bad = [
        (
            GATE,
            ReadSession {
                account: [99; 16],
                ..SESSION
            },
            request(ROOT),
            10,
        ),
        (
            GATE,
            ReadSession {
                cluster: [99; 16],
                ..SESSION
            },
            request(ROOT),
            10,
        ),
        (
            Gateway {
                device: [99; 16],
                ..GATE
            },
            SESSION,
            request(ROOT),
            10,
        ),
        (GATE, SESSION, request(ROOT), SESSION.expires),
        (
            GATE,
            SESSION,
            request(Dependency {
                kind: ObjectKind::Chunk,
                ..ROOT
            }),
            10,
        ),
        (
            GATE,
            SESSION,
            request(Dependency {
                id: [99; 32],
                ..ROOT
            }),
            10,
        ),
    ];
    for (gateway, session, req, now) in bad {
        assert!(matches!(
            view.resolve(gateway, session, req, now, no_replicas()),
            Err(ReadError::Denied)
        ));
    }
    assert!(matches!(
        view.resolve(GATE, SESSION, request(ROOT), 10, no_replicas()),
        Err(ReadError::Unavailable)
    ));
}

#[test]
fn rejects_inventories_not_matching_the_published_head() {
    assert!(matches!(
        ReadView::from_published(head(), [ROOT]),
        Err(HeadError::InventoryMismatch)
    ));
    assert!(matches!(
        ReadView::from_published(
            head(),
            [
                ROOT,
                CHUNK,
                Dependency {
                    bytes: 513,
                    ..CHUNK
                }
            ]
        ),
        Err(HeadError::InvalidDependency)
    ));
}

#[test]
fn grants_distinct_retries_and_never_outlives_authorization() {
    let view = view();
    let signer = key();
    let vk = signer.verifying_key();
    let inputs: Vec<_> = [11, 10, 12, 13]
        .map(|w| claim(w, CHUNK))
        .into_iter()
        .map(|claim| (claim, claim.sign(&signer)))
        .collect();
    let mut replicas: Vec<_> = inputs
        .iter()
        .map(|(claim, signed)| replica(*claim, signed, &vk))
        .collect();
    let (c, signed) = &inputs[1];
    replicas.push(Replica {
        valid_until: 25,
        ..replica(*c, signed, &vk)
    });
    let grants = view
        .resolve(GATE, SESSION, request(CHUNK), 20, replicas)
        .unwrap();
    assert_eq!(
        grants.iter().map(|g| g.worker[0]).collect::<Vec<_>>(),
        [10, 11, 12]
    );
    assert_eq!(grants[0].expires, 25);
    assert_eq!(grants[1].expires, 50);
    assert!(
        grants
            .iter()
            .all(|g| g.object == CHUNK && g.requester == GATE.device)
    );
}

#[test]
fn skips_unavailable_stale_or_bad_receipts() {
    let signer = key();
    let vk = signer.verifying_key();
    let c = claim(8, ROOT);
    let signed = c.sign(&signer);
    let wrong_allocation = Receipt {
        allocation_generation: 42,
        ..c
    };
    let wrong_kind = claim(10, CHUNK);
    let wrong_signed = wrong_kind.sign(&signer);
    let self_claim = claim(GATE.device[0], ROOT);
    let self_signed = self_claim.sign(&signer);
    let inputs = [
        Replica {
            servable: false,
            ..replica(c, &signed, &vk)
        },
        Replica {
            current_zone_revision: 1,
            ..replica(c, &signed, &vk)
        },
        Replica {
            valid_until: 20,
            ..replica(c, &signed, &vk)
        },
        replica(c, &signed[1..], &vk),
        replica(wrong_allocation, &signed, &vk),
        Replica {
            scope: Scope {
                account: [99; 16],
                ..SCOPE
            },
            ..replica(c, &signed, &vk)
        },
        Replica {
            scope: Scope {
                source: [99; 16],
                ..SCOPE
            },
            ..replica(c, &signed, &vk)
        },
        replica(wrong_kind, &wrong_signed, &vk),
        replica(self_claim, &self_signed, &vk),
    ];
    assert!(matches!(
        view().resolve(GATE, SESSION, request(ROOT), 20, inputs),
        Err(ReadError::Unavailable)
    ));
}
