//! qxv-keystore — encrypted seed storage for the QXV wallet (L2).
//!
//! Format v1 ("QXVKS1"): Argon2id KDF + XChaCha20Poly1305 AEAD.
//! The header (magic, KDF params, salt, nonce) is authenticated as AAD,
//! so parameters cannot be silently downgraded.
//!
//! Layout (106 bytes for a 32-byte seed):
//!   magic[6] | m_cost u32 LE | t_cost u32 LE | p_cost u32 LE | salt[16] | nonce[24] | ct[48]

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use qxv_pqc::SEED_BYTES;
use zeroize::Zeroize;

const MAGIC: &[u8; 6] = b"QXVKS1";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const HEADER_BYTES: usize = 6 + 12 + SALT_BYTES + NONCE_BYTES;
/// Total keystore file size for a 32-byte seed.
pub const FILE_BYTES: usize = HEADER_BYTES + SEED_BYTES + TAG_BYTES;

/// Argon2id: 64 MiB memory, 3 passes, 1 lane (RFC 9106-style hardening).
const M_COST: u32 = 65_536;
const T_COST: u32 = 3;
const P_COST: u32 = 1;

/// Keystore errors.
#[derive(Debug, PartialEq, Eq)]
pub enum KeystoreError {
    /// Malformed file: bad size, magic, or absurd KDF params.
    Format,
    /// Wrong password or tampered data (AEAD authentication failed).
    Decrypt,
}

fn derive_key(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> [u8; 32] {
    let params = Params::new(m, t, p, Some(32)).expect("valid argon2 params");
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .expect("argon2 hash");
    key
}

/// Encrypt a 32-byte seed into the versioned keystore format.
pub fn encrypt_seed(seed: &[u8; SEED_BYTES], password: &str) -> Vec<u8> {
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut salt).expect("OS entropy unavailable");
    getrandom::fill(&mut nonce).expect("OS entropy unavailable");

    let mut file = Vec::with_capacity(FILE_BYTES);
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&M_COST.to_le_bytes());
    file.extend_from_slice(&T_COST.to_le_bytes());
    file.extend_from_slice(&P_COST.to_le_bytes());
    file.extend_from_slice(&salt);
    file.extend_from_slice(&nonce);

    let mut key = derive_key(password, &salt, M_COST, T_COST, P_COST);
    let cipher = XChaCha20Poly1305::new(&key.into());
    key.zeroize();
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: seed,
                aad: &file,
            },
        )
        .expect("encryption");
    file.extend_from_slice(&ct);
    file
}

/// Decrypt a keystore file back into the 32-byte seed.
pub fn decrypt_seed(file: &[u8], password: &str) -> Result<[u8; SEED_BYTES], KeystoreError> {
    if file.len() != FILE_BYTES || !file.starts_with(MAGIC) {
        return Err(KeystoreError::Format);
    }
    let m = u32::from_le_bytes(file[6..10].try_into().map_err(|_| KeystoreError::Format)?);
    let t = u32::from_le_bytes(file[10..14].try_into().map_err(|_| KeystoreError::Format)?);
    let p = u32::from_le_bytes(file[14..18].try_into().map_err(|_| KeystoreError::Format)?);
    // Reject absurd KDF params (DoS / downgrade); v1 supports p = 1 only.
    if !(8..=262_144).contains(&m) || !(1..=10).contains(&t) || p != 1 {
        return Err(KeystoreError::Format);
    }
    let salt = &file[18..18 + SALT_BYTES];
    let nonce = &file[18 + SALT_BYTES..HEADER_BYTES];
    let ct = &file[HEADER_BYTES..];

    let mut key = derive_key(password, salt, m, t, p);
    let cipher = XChaCha20Poly1305::new(&key.into());
    key.zeroize();
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &file[..HEADER_BYTES],
            },
        )
        .map_err(|_| KeystoreError::Decrypt)?;
    let mut seed = [0u8; SEED_BYTES];
    seed.copy_from_slice(&pt);
    Ok(seed)
}
