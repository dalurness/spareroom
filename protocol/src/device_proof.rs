//! Device proof v1. Pairing checks authorization, nonce, expiry and replay.
//! The TLS layer must supply the exact verified DER leaf, enforce certificate
//! policy and persist its binding on enrollment. Never trust a request-supplied
//! fingerprint. The signature by itself grants no membership or peer access.

use crate::pairing::{Challenge, Error};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

fn message(challenge: &Challenge, leaf_der: &[u8]) -> [u8; 181] {
    let mut body = [0; 181];
    body[..20].copy_from_slice(b"SpareRoomDeviceProof");
    body[20] = 1;
    body[21..37].copy_from_slice(&challenge.cluster);
    body[37..53].copy_from_slice(&challenge.owner);
    body[53..69].copy_from_slice(&challenge.device.id);
    body[69..101].copy_from_slice(&challenge.device.key);
    body[101..133].copy_from_slice(&challenge.nonce);
    body[133..141].copy_from_slice(&challenge.issued_at.to_be_bytes());
    body[141..149].copy_from_slice(&challenge.expires_at.to_be_bytes());
    body[149..].copy_from_slice(&Sha256::digest(leaf_der));
    body
}

/// Sign only after confirming cluster, owner, device ID and local TLS identity.
pub fn sign(challenge: &Challenge, leaf_der: &[u8], key: &SigningKey) -> Result<[u8; 64], Error> {
    if leaf_der.is_empty() || key.verifying_key().to_bytes() != challenge.device.key {
        return Err(Error::InvalidProof);
    }
    Ok(key.sign(&message(challenge, leaf_der)).to_bytes())
}

/// Supply this check to Pairing::approve using the authenticated peer leaf.
pub fn verify(challenge: &Challenge, leaf_der: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&challenge.device.key) else {
        return false;
    };
    !leaf_der.is_empty()
        && key
            .verify_strict(
                &message(challenge, leaf_der),
                &Signature::from_bytes(signature),
            )
            .is_ok()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::Device;
    fn decode<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
    }

    // Public Node crypto.sign fixture, synthetic OpenSSL leaf. The signing
    // identity and the TLS certificate intentionally use different keys.
    fn fixture() -> (Challenge, [u8; 340], [u8; 64]) {
        let leaf = decode(concat!(
            "3082015030820102a003020102021417141937788dc634dd237240c26a2681241d2d87300506",
            "032b6570301f311d301b06035504030c14706169722e6578616d706c652e696e76616c696430",
            "1e170d3236313231343031353632385a170d3236313231353031353632385a301f311d301b06",
            "035504030c14706169722e6578616d706c652e696e76616c6964302a300506032b6570032100",
            "aa92b15d25a080fbdd1239943af2f8b696ce1b07510998ea1025b53a6a43e34da350304e301d",
            "0603551d0e04160414ec050e140511497b5d1143bbf204d30e256a201a301f0603551d230418",
            "30168014ec050e140511497b5d1143bbf204d30e256a201a300c0603551d130101ff04023000",
            "300506032b65700341008d49f9284412942d5e364f6ae7cc8047e16f13a3dd3d80cfc95191bb",
            "bee50c1ed9c7e157c9adc59b0eeb94c7dbde7263399c0068a4646e97b0285981480eaf0a",
        ));
        let signature = decode(concat!(
            "53cda12431a8c411ae9a9fde2e4ed97d43bf4a0dc6207a5edacf6b4d343dbfd8",
            "bf7abad449031ea82123a6a07437570f45e1fe149956f57bac3ae6540ba7d407"
        ));
        let challenge = Challenge {
            cluster: [1; 16],
            owner: [2; 16],
            device: Device {
                id: [3; 16],
                key: decode("6115b98cc398a372fc67e56eb412a0e1be06eb7ac4536a879cf42cd630d83c6c"),
            },
            nonce: [4; 32],
            issued_at: 1_670_000_000,
            expires_at: 1_670_000_300,
        };
        (challenge, leaf, signature)
    }

    #[test]
    fn node_fixture_binds_entire_challenge_and_leaf() {
        let (c, mut leaf, sig) = fixture();
        assert!(verify(&c, &leaf, &sig));
        for changed in [
            Challenge {
                cluster: [9; 16],
                ..c
            },
            Challenge {
                owner: [9; 16],
                ..c
            },
            Challenge {
                device: Device {
                    id: [9; 16],
                    ..c.device
                },
                ..c
            },
            Challenge {
                device: Device {
                    key: [9; 32],
                    ..c.device
                },
                ..c
            },
            Challenge {
                nonce: [9; 32],
                ..c
            },
            Challenge {
                issued_at: c.issued_at + 1,
                ..c
            },
            Challenge {
                expires_at: c.expires_at + 1,
                ..c
            },
        ] {
            assert!(!verify(&changed, &leaf, &sig));
        }
        leaf[0] ^= 1;
        assert!(!verify(&c, &leaf, &sig));
    }

    #[test]
    fn sign_only_for_own_identity() {
        let (mut c, leaf, _) = fixture();
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = SigningKey::from_bytes(&seed);
        assert_eq!(sign(&c, &leaf, &key), Err(Error::InvalidProof));
        c.device.key = key.verifying_key().to_bytes();
        assert_eq!(sign(&c, &[], &key), Err(Error::InvalidProof));
        let proof = sign(&c, &leaf, &key).unwrap();
        assert!(verify(&c, &leaf, &proof));
    }
}
