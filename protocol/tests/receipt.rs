use spareroom_protocol::receipt::{
    ObjectKind, RECEIPT_LEN, Receipt, SigningKey, VerifyError, VerifyingKey,
};

const BYTES: &[u8; RECEIPT_LEN] = include_bytes!("fixtures/worker-receipt-v1.bin");
const PUBLIC: &[u8; 32] = include_bytes!("fixtures/worker-receipt-v1.pub");
const CLAIM: Receipt = Receipt {
    cluster: [0x10; 16],
    worker: [0x20; 16],
    transfer: [0x30; 16],
    kind: ObjectKind::Chunk,
    digest: [0x40; 32],
    bytes: 0x0123_4567_89ab_cdef,
    zone_revision: 0x0fed_cba9_8765_4321,
    allocation_generation: 42,
};

fn synthetic_key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).expect("system randomness available");
    SigningKey::from_bytes(&seed)
}

#[test]
fn verifies_independent_openssl_fixture() {
    let key = VerifyingKey::from_bytes(PUBLIC).unwrap();
    assert_eq!(
        Receipt::verify(BYTES, CLAIM.cluster, CLAIM.worker, &key),
        Ok(CLAIM)
    );
}

#[test]
fn signs_and_recovers_metadata_selection_with_no_implicit_normalization() {
    let key = synthetic_key();
    let claim = Receipt {
        kind: ObjectKind::Metadata,
        bytes: u64::MAX,
        ..CLAIM
    };
    let signed = claim.sign(&key);
    assert_eq!(claim.sign(&key), signed);
    assert_eq!(
        Receipt::verify(&signed, claim.cluster, claim.worker, &key.verifying_key()),
        Ok(claim)
    );
}

#[test]
fn rejects_modified_receipt_at_every_byte() {
    let key = VerifyingKey::from_bytes(PUBLIC).unwrap();
    for index in 0..RECEIPT_LEN {
        let mut changed = *BYTES;
        changed[index] ^= 0x80;
        assert!(Receipt::verify(&changed, CLAIM.cluster, CLAIM.worker, &key).is_err());
    }
}

#[test]
fn rejects_wrong_trust_scope_key_and_message_length() {
    let key = VerifyingKey::from_bytes(PUBLIC).unwrap();
    let verify = |bytes| Receipt::verify(bytes, CLAIM.cluster, CLAIM.worker, &key);
    assert_eq!(
        verify(&BYTES[..RECEIPT_LEN - 1]),
        Err(VerifyError::InvalidLength)
    );
    assert_eq!(
        verify(&[BYTES.as_slice(), &[0]].concat()),
        Err(VerifyError::InvalidLength)
    );
    assert_eq!(
        Receipt::verify(BYTES, [0; 16], CLAIM.worker, &key),
        Err(VerifyError::WrongCluster)
    );
    assert_eq!(
        Receipt::verify(BYTES, CLAIM.cluster, [0; 16], &key),
        Err(VerifyError::WrongWorker)
    );
    let other_key = synthetic_key().verifying_key();
    assert_eq!(
        Receipt::verify(BYTES, CLAIM.cluster, CLAIM.worker, &other_key),
        Err(VerifyError::InvalidSignature)
    );
}
