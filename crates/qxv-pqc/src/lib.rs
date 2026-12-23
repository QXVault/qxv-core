//! qxv-pqc — post-quantum signatures for QXV.
//!
//! ML-DSA-65 (FIPS 204, NIST category 3) via the RustCrypto `ml-dsa` crate.
//! Domain separation: chain_id + nonce + deadline are signed with the body
//! (cross-chain / cross-fork replay protection).
//!
//! Honest note (assumption A3): upstream `ml-dsa` is not independently audited.

use ml_dsa::{
    EncodedVerifyingKey, Generate, KeyExport, KeyInit, Keypair, MlDsa65, Signature,
    SignatureEncoding, Signer, SigningKey, Verifier, VerifyingKey,
};
use sha3::{Digest, Sha3_256};

/// ML-DSA-65 encoded verifying (public) key size, bytes.
pub const VERIFYING_KEY_BYTES: usize = 1952;
/// ML-DSA-65 encoded signature size, bytes.
pub const SIGNATURE_BYTES: usize = 3309;
/// ML-DSA seed (preferred private-key serialization), bytes.
pub const SEED_BYTES: usize = 32;

/// Domain separator for QXV transaction payloads (versioned).
pub const TX_DOMAIN: &[u8] = b"QXV-TX-v1";

/// ML-DSA-65 keypair.
pub struct QxvKeyPair {
    inner: SigningKey<MlDsa65>,
}

impl QxvKeyPair {
    /// Generate a fresh keypair from OS entropy.
    pub fn generate() -> Self {
        Self {
            inner: SigningKey::<MlDsa65>::generate(),
        }
    }

    /// Deterministically restore a keypair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        Self {
            inner: SigningKey::<MlDsa65>::new(&ml_dsa::Seed::from(*seed)),
        }
    }

    /// Encoded verifying key (1952 bytes).
    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        self.inner.verifying_key().to_bytes().to_vec()
    }

    /// Sign raw bytes; returns an encoded signature (3309 bytes).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.inner.sign(msg).to_bytes().to_vec()
    }
}

impl Default for QxvKeyPair {
    fn default() -> Self {
        Self::generate()
    }
}

/// Hash of an encoded verifying key (address identifier).
pub fn vk_hash(verifying_key_bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha3_256::digest(verifying_key_bytes));
    out
}

/// Verify an ML-DSA-65 signature. Returns false on any malformed input.
pub fn verify(verifying_key_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(vk_enc) = EncodedVerifyingKey::<MlDsa65>::try_from(verifying_key_bytes) else {
        return false;
    };
    let Ok(sig) = Signature::<MlDsa65>::try_from(sig_bytes) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::new(&vk_enc);
    vk.verify(msg, &sig).is_ok()
}

/// Transaction payload with explicit domain separation.
pub struct TxPayload<'a> {
    pub chain_id: u64,
    pub from_vk_hash: [u8; 32],
    pub to: [u8; 32],
    pub amount: u128,
    pub nonce: u64,
    pub deadline: u64,
    pub body: &'a [u8],
}

impl TxPayload<'_> {
    /// Canonical bytes to be signed. Length-prefixed body prevents ambiguity.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TX_DOMAIN.len() + 96 + self.body.len());
        out.extend_from_slice(TX_DOMAIN);
        out.extend_from_slice(&self.chain_id.to_le_bytes());
        out.extend_from_slice(&self.from_vk_hash);
        out.extend_from_slice(&self.to);
        out.extend_from_slice(&self.amount.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.deadline.to_le_bytes());
        out.extend_from_slice(&(self.body.len() as u64).to_le_bytes());
        out.extend_from_slice(self.body);
        out
    }
}
