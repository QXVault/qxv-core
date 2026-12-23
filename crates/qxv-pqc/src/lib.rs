//! qxv-pqc — post-quantum + hybrid signatures for QXV.
//!
//! v0.2: ML-DSA-65 (FIPS 204) + hybrid Ed25519+ML-DSA from a single 32-byte seed.
//! Domain separation: chain_id + nonce + deadline are signed with the body
//! (cross-chain / cross-fork replay protection).
//!
//! Honest note (assumption A3): upstream `ml-dsa` is not independently audited.
//! Hybrid rationale: Ed25519 guards against ML-DSA implementation bugs today;
//! ML-DSA guards against quantum adversaries tomorrow. BOTH must verify.

use ed25519_dalek::Signer as EdSigner;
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
/// Ed25519 verifying key size, bytes.
pub const ED_VERIFYING_KEY_BYTES: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;
/// Ed25519 signature size, bytes.
pub const ED_SIGNATURE_BYTES: usize = ed25519_dalek::SIGNATURE_LENGTH;

/// Domain separator for QXV transaction payloads (versioned).
pub const TX_DOMAIN: &[u8] = b"QXV-TX-v1";
/// Domain tag for deriving the Ed25519 seed from the master seed.
const HYBRID_ED_TAG: &[u8] = b"QXV-HYBRID-ED25519-v1";

/// Fresh 32-byte seed from OS entropy.
pub fn random_seed() -> [u8; SEED_BYTES] {
    let mut seed = [0u8; SEED_BYTES];
    getrandom::fill(&mut seed).expect("OS entropy unavailable");
    seed
}

/// ML-DSA-65 keypair.
pub struct QxvKeyPair {
    inner: SigningKey<MlDsa65>,
}

impl QxvKeyPair {
    /// Generate a fresh keypair from OS entropy.
    pub fn generate() -> Self {
        Self::from_seed(&random_seed())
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

/// Hybrid signature: both components must verify.
#[derive(Clone, Debug)]
pub struct HybridSignature {
    /// ML-DSA-65 encoded signature (3309 bytes).
    pub pq: Vec<u8>,
    /// Ed25519 signature (64 bytes).
    pub ed: [u8; ED_SIGNATURE_BYTES],
}

/// Hybrid Ed25519 + ML-DSA-65 keypair, derived from one 32-byte seed.
pub struct HybridKeyPair {
    pq: QxvKeyPair,
    ed: ed25519_dalek::SigningKey,
}

impl HybridKeyPair {
    /// Generate from OS entropy.
    pub fn generate() -> Self {
        Self::from_seed(&random_seed())
    }

    /// Deterministic derivation: ML-DSA from the seed directly,
    /// Ed25519 from SHA3-256(domain_tag || seed).
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let mut h = Sha3_256::new();
        h.update(HYBRID_ED_TAG);
        h.update(seed);
        let mut ed_seed = [0u8; 32];
        ed_seed.copy_from_slice(&h.finalize());
        Self {
            pq: QxvKeyPair::from_seed(seed),
            ed: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
        }
    }

    /// ML-DSA-65 verifying key bytes (1952).
    pub fn pq_verifying_key_bytes(&self) -> Vec<u8> {
        self.pq.verifying_key_bytes()
    }

    /// Ed25519 verifying key bytes (32).
    pub fn ed_verifying_key_bytes(&self) -> [u8; ED_VERIFYING_KEY_BYTES] {
        self.ed.verifying_key().to_bytes()
    }

    /// Sign the same message with both schemes.
    pub fn sign(&self, msg: &[u8]) -> HybridSignature {
        HybridSignature {
            pq: self.pq.sign(msg),
            ed: self.ed.sign(msg).to_bytes(),
        }
    }
}

impl Default for HybridKeyPair {
    fn default() -> Self {
        Self::generate()
    }
}

/// Verify a hybrid signature. BOTH schemes must pass; malformed input -> false.
pub fn hybrid_verify(
    pq_verifying_key_bytes: &[u8],
    ed_verifying_key_bytes: &[u8],
    msg: &[u8],
    sig: &HybridSignature,
) -> bool {
    if !verify(pq_verifying_key_bytes, msg, &sig.pq) {
        return false;
    }
    let Ok(ed_vk_arr) = <[u8; ED_VERIFYING_KEY_BYTES]>::try_from(ed_verifying_key_bytes) else {
        return false;
    };
    let Ok(ed_vk) = ed25519_dalek::VerifyingKey::from_bytes(&ed_vk_arr) else {
        return false;
    };
    let ed_sig = ed25519_dalek::Signature::from_bytes(&sig.ed);
    // verify_strict: rejects small-order / malleable signatures (consensus-safe).
    ed_vk.verify_strict(msg, &ed_sig).is_ok()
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
