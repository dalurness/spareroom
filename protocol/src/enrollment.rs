//! Enrollment v1. Decode fixed-size fields from lowercase hex at the HTTPS
//! boundary. Never log the request. A verified claim still needs a committed
//! invitation transition and separate approval. Keep one gateway challenge
//! cache per issuing endpoint. Restart discards all outstanding challenges.

use crate::membership::{AccountKey, Command, Rejected};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const LIFETIME: u64 = 120;
const MAX_PENDING: usize = 4096;

pub struct Challenge {
    pub nonce: [u8; 32],
    pub signature: [u8; 64],
}

pub struct Claim<'a> {
    pub version: u8,
    pub cluster: [u8; 16],
    pub nonce: [u8; 32],
    pub secret: [u8; 32],
    pub login: &'a str,
    pub key: AccountKey,
    pub signature: [u8; 64],
}

pub struct Gateway {
    cluster: [u8; 16],
    identity: SigningKey,
    pending: BTreeMap<[u8; 32], u64>,
    last_time: u64,
}

impl Gateway {
    pub fn new(cluster: [u8; 16], identity: SigningKey) -> Self {
        Self {
            cluster,
            identity,
            pending: BTreeMap::new(),
            last_time: 0,
        }
    }

    fn advance(&mut self, now: u64) -> Result<(), Rejected> {
        if now < self.last_time {
            return Err(Rejected);
        }
        if now != self.last_time {
            self.pending.retain(|_, expires| *expires > now);
            self.last_time = now;
        }
        Ok(())
    }

    /// Trusted monotonic seconds. Apply per-client rate limiting separately.
    pub fn challenge(&mut self, now: u64) -> Result<Challenge, Rejected> {
        self.advance(now)?;
        let expires = now.checked_add(LIFETIME).ok_or(Rejected)?;
        if self.pending.len() >= MAX_PENDING {
            return Err(Rejected);
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| Rejected)?;
        if self.pending.contains_key(&nonce) {
            return Err(Rejected);
        }
        let text = challenge_text(&self.cluster, &nonce);
        let signature = self.identity.sign(text.as_bytes()).to_bytes();
        self.pending.insert(nonce, expires);
        Ok(Challenge { nonce, signature })
    }

    /// One attempt per challenge. Retry with a fresh nonce and the same
    /// account key after a lost response or a failed membership commit.
    pub fn verify<'a>(&mut self, now: u64, claim: Claim<'a>) -> Result<Command<'a>, Rejected> {
        self.advance(now)?;
        self.pending.remove(&claim.nonce).ok_or(Rejected)?;
        if claim.version != 1
            || claim.cluster != self.cluster
            || !crate::membership::valid_login(claim.login)
        {
            return Err(Rejected);
        }
        let digest: [u8; 32] = Sha256::digest(claim.secret).into();
        let message = claim_text(
            &self.cluster,
            &self.identity.verifying_key().to_bytes(),
            &claim.nonce,
            &digest,
            claim.login,
            &claim.key,
        );
        check(&claim.key, &message, &claim.signature)?;
        Ok(Command::Claim {
            digest,
            login: claim.login,
            key: claim.key,
        })
    }
}

fn check(key: &[u8; 32], message: &str, signature: &[u8; 64]) -> Result<(), Rejected> {
    VerifyingKey::from_bytes(key)
        .map_err(|_| Rejected)?
        .verify_strict(message.as_bytes(), &Signature::from_bytes(signature))
        .map_err(|_| Rejected)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(2 * bytes.len());
    for &byte in bytes {
        result.push(DIGITS[usize::from(byte >> 4)] as char);
        result.push(DIGITS[usize::from(byte & 15)] as char);
    }
    result
}

fn challenge_text(cluster: &[u8; 16], nonce: &[u8; 32]) -> String {
    format!("SpareRoomJoinChallenge1.{}.{}", hex(cluster), hex(nonce))
}

fn claim_text(
    cluster: &[u8; 16],
    pin: &[u8; 32],
    nonce: &[u8; 32],
    digest: &[u8; 32],
    login: &str,
    key: &AccountKey,
) -> String {
    format!(
        "SpareRoomJoinClaim1.{}.{}.{}.{}.{login}.{}",
        hex(cluster),
        hex(pin),
        hex(nonce),
        hex(digest),
        hex(key)
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    fn decode<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), 2 * N);
        std::array::from_fn(|i| u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).unwrap())
    }

    // Node WebCrypto via invite.mjs confirm(). Only public data retained.
    #[test]
    fn node_webcrypto_vector() {
        let cluster = [1; 16];
        let nonce = [2; 32];
        let pin = decode("3c55962fbc269b33752afa10c56a4b49574f36f64e253aea79affb524da003ec");
        let key = decode("7470d07a081958a24473d8653d2f4c3c2578ae7f6d522801d187ba3c66d899e3");
        let digest = decode("318737e9b52ea1eee3c8fc117c672cc43469a2a963694a18801b5a312fbd431a");
        let signature = decode(
            "7e529f45be7aea196bb0863d5b185a766fbc3407e6e828292515b2c9885b4c0d75aaeebe48005b65bf97bc4947943b68045ad7352b3b8a252045054c8be3600a",
        );
        let proof = decode(
            "596f77a1aaa3fcb78de25228ff96e0a19aff7d0db3cccf381af87a64f6f7d8cfe766ee433bb7fc736dfe9abd861e1eb2aa9d481903d73f4a5a9bd303fceada05",
        );
        check(&pin, &challenge_text(&cluster, &nonce), &signature).unwrap();
        let message = claim_text(&cluster, &pin, &nonce, &digest, "alice", &key);
        check(&key, &message, &proof).unwrap();
        assert!(check(&key, &message.replace("alice", "bob"), &proof).is_err());
    }

    #[test]
    fn one_attempt_per_nonce_and_strict_expiry() {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let mut gateway = Gateway::new([1; 16], SigningKey::from_bytes(&seed));
        let pin = gateway.identity.verifying_key().to_bytes();
        getrandom::fill(&mut seed).unwrap();
        let signer = SigningKey::from_bytes(&seed);
        let key = signer.verifying_key().to_bytes();
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).unwrap();
        let digest: [u8; 32] = Sha256::digest(secret).into();
        let sign = |nonce| {
            let text = claim_text(&[1; 16], &pin, &nonce, &digest, "alice", &key);
            Claim {
                version: 1,
                cluster: [1; 16],
                nonce,
                secret,
                login: "alice",
                key,
                signature: signer.sign(text.as_bytes()).to_bytes(),
            }
        };
        let first = gateway.challenge(1).unwrap();
        check(
            &pin,
            &challenge_text(&[1; 16], &first.nonce),
            &first.signature,
        )
        .unwrap();
        assert!(
            matches!(gateway.verify(1,sign(first.nonce)), Ok(Command::Claim{digest:d,..}) if d==digest)
        );
        assert!(gateway.verify(1, sign(first.nonce)).is_err());
        let second = gateway.challenge(2).unwrap();
        let mut changed = sign(second.nonce);
        changed.secret[0] ^= 1;
        assert!(gateway.verify(3, changed).is_err());
        assert!(gateway.verify(3, sign(second.nonce)).is_err());
        let last = gateway.challenge(4).unwrap();
        assert!(gateway.verify(4 + LIFETIME, sign(last.nonce)).is_err());
        assert!(gateway.verify(5, sign(last.nonce)).is_err());
    }
}
