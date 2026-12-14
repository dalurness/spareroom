//! Storage receipt v1. A verified signature attests to the worker's claim,
//! not current availability or permission to delete another allocation.

use ed25519_dalek::{Signature, Signer};
use std::{error::Error, fmt};

pub use ed25519_dalek::{SigningKey, VerifyingKey};

const DOMAIN: &[u8; 16] = b"SpareRoomReceipt";
const VERSION: u8 = 1;
pub const BODY_LEN: usize = 122;
pub const RECEIPT_LEN: usize = BODY_LEN + 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ObjectKind {
    Chunk = 1,
    Metadata = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub cluster: [u8; 16],
    pub worker: [u8; 16],
    pub transfer: [u8; 16],
    pub kind: ObjectKind,
    pub digest: [u8; 32],
    pub bytes: u64,
    pub zone_revision: u64,
    pub allocation_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyError {
    InvalidLength,
    InvalidDomain,
    UnsupportedVersion,
    InvalidObjectKind,
    WrongCluster,
    WrongWorker,
    InvalidSignature,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidLength => "invalid receipt length",
            Self::InvalidDomain => "invalid receipt domain",
            Self::UnsupportedVersion => "unsupported receipt version",
            Self::InvalidObjectKind => "invalid receipt object kind",
            Self::WrongCluster => "receipt belongs to a different cluster",
            Self::WrongWorker => "receipt belongs to a different storage worker",
            Self::InvalidSignature => "invalid receipt signature",
        })
    }
}

impl Error for VerifyError {}

impl Receipt {
    /// Canonical unsigned claim for internal journaling, not proof of storage.
    pub fn claim_bytes(self) -> [u8; BODY_LEN] {
        let mut out = [0; BODY_LEN];
        out[..16].copy_from_slice(DOMAIN);
        out[16] = VERSION;
        out[17..33].copy_from_slice(&self.cluster);
        out[33..49].copy_from_slice(&self.worker);
        out[49..65].copy_from_slice(&self.transfer);
        out[65] = self.kind as u8;
        out[66..98].copy_from_slice(&self.digest);
        out[98..106].copy_from_slice(&self.bytes.to_be_bytes());
        out[106..114].copy_from_slice(&self.zone_revision.to_be_bytes());
        out[114..122].copy_from_slice(&self.allocation_generation.to_be_bytes());
        out
    }

    /// Use only after the worker verifies and durably publishes the object.
    /// The signed bytes must themselves be persisted before acknowledging.
    pub fn sign(self, key: &SigningKey) -> [u8; RECEIPT_LEN] {
        let body = self.claim_bytes();
        let signature = key.sign(&body);
        let mut out = [0; RECEIPT_LEN];
        out[..BODY_LEN].copy_from_slice(&body);
        out[BODY_LEN..].copy_from_slice(&signature.to_bytes());
        out
    }

    /// The worker and key must come from trusted enrollment state, not the receipt.
    /// Request matching, revocation, freshness and release policy are separate checks.
    pub fn verify(
        input: &[u8],
        cluster: [u8; 16],
        worker: [u8; 16],
        key: &VerifyingKey,
    ) -> Result<Self, VerifyError> {
        let input: &[u8; RECEIPT_LEN] = input.try_into().map_err(|_| VerifyError::InvalidLength)?;
        let claim = Self::decode_claim(&input[..BODY_LEN], cluster, worker)?;
        let signature = Signature::from_bytes(&field(input, BODY_LEN));
        key.verify_strict(&input[..BODY_LEN], &signature)
            .map_err(|_| VerifyError::InvalidSignature)?;
        Ok(claim)
    }

    /// Decode a local pending journal entry. This checks format and scope ONLY.
    /// Never accept unsigned claims as proof of authorization or durable storage.
    pub fn decode_claim(
        input: &[u8],
        cluster: [u8; 16],
        worker: [u8; 16],
    ) -> Result<Self, VerifyError> {
        let input: &[u8; BODY_LEN] = input.try_into().map_err(|_| VerifyError::InvalidLength)?;
        if &input[..16] != DOMAIN {
            return Err(VerifyError::InvalidDomain);
        }
        if input[16] != VERSION {
            return Err(VerifyError::UnsupportedVersion);
        }
        if input[17..33] != cluster {
            return Err(VerifyError::WrongCluster);
        }
        if input[33..49] != worker {
            return Err(VerifyError::WrongWorker);
        }
        let kind = match input[65] {
            1 => ObjectKind::Chunk,
            2 => ObjectKind::Metadata,
            _ => return Err(VerifyError::InvalidObjectKind),
        };
        Ok(Self {
            cluster,
            worker,
            transfer: field(input, 49),
            kind,
            digest: field(input, 66),
            bytes: u64::from_be_bytes(field(input, 98)),
            zone_revision: u64::from_be_bytes(field(input, 106)),
            allocation_generation: u64::from_be_bytes(field(input, 114)),
        })
    }
}

fn field<const N: usize>(input: &[u8], offset: usize) -> [u8; N] {
    // All ranges are fixed by the format and the input length has been validated.
    input[offset..offset + N]
        .try_into()
        .expect("fixed receipt field")
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_claim_round_trip_checks_scope_and_length() {
        let claim = Receipt {
            cluster: [1; 16],
            worker: [2; 16],
            transfer: [3; 16],
            kind: ObjectKind::Chunk,
            digest: [4; 32],
            bytes: u64::MAX,
            zone_revision: 7,
            allocation_generation: 99,
        };
        let body = claim.claim_bytes();
        let decode = |input: &[u8]| Receipt::decode_claim(input, claim.cluster, claim.worker);
        assert_eq!(decode(&body), Ok(claim));
        assert_eq!(decode(&body[..121]), Err(VerifyError::InvalidLength));
        assert_eq!(
            Receipt::decode_claim(&body, claim.cluster, [5; 16]),
            Err(VerifyError::WrongWorker)
        );
    }
}
