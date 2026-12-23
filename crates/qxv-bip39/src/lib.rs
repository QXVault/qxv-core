//! qxv-bip39 — BIP39 mnemonic encoding/decoding for QXV.
//!
//! Converts between 32-byte seeds and 24-word mnemonics (256-bit entropy).
//! Also supports 12-word mnemonics (128-bit entropy) for compatibility.

use bip39::{Language, Mnemonic};
use sha2::{Sha256, Digest};

/// Convert 32-byte seed to 24-word mnemonic (256-bit entropy).
pub fn seed_to_mnemonic_24(seed: &[u8; 32]) -> Result<String, String> {
    let mnemonic = Mnemonic::from_entropy_in(Language::English, seed)
        .map_err(|e| format!("invalid entropy: {}", e))?;
    Ok(mnemonic.to_string())
}

/// Convert 24-word mnemonic back to 32-byte seed.
pub fn mnemonic_24_to_seed(mnemonic: &str) -> Result<[u8; 32], String> {
    let m = Mnemonic::parse_in(Language::English, mnemonic)
        .map_err(|e| format!("invalid mnemonic: {}", e))?;
    let entropy = m.to_entropy();
    if entropy.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", entropy.len()));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&entropy);
    Ok(seed)
}

/// Convert 16-byte seed to 12-word mnemonic (128-bit entropy).
pub fn seed_to_mnemonic_12(seed: &[u8; 16]) -> Result<String, String> {
    let mnemonic = Mnemonic::from_entropy_in(Language::English, seed)
        .map_err(|e| format!("invalid entropy: {}", e))?;
    Ok(mnemonic.to_string())
}

/// Convert 12-word mnemonic back to 16-byte seed.
pub fn mnemonic_12_to_seed(mnemonic: &str) -> Result<[u8; 16], String> {
    let m = Mnemonic::parse_in(Language::English, mnemonic)
        .map_err(|e| format!("invalid mnemonic: {}", e))?;
    let entropy = m.to_entropy();
    if entropy.len() != 16 {
        return Err(format!("expected 16 bytes, got {}", entropy.len()));
    }
    let mut seed = [0u8; 16];
    seed.copy_from_slice(&entropy);
    Ok(seed)
}

/// Derive 32-byte seed from 12-word mnemonic using SHA256 extension.
pub fn mnemonic_12_to_seed_32(mnemonic: &str) -> Result<[u8; 32], String> {
    let seed_16 = mnemonic_12_to_seed(mnemonic)?;
    let mut hasher = Sha256::new();
    hasher.update(&seed_16);
    hasher.update(b"QXV-BIP39-EXTEND");
    let result = hasher.finalize();
    let mut seed_32 = [0u8; 32];
    seed_32.copy_from_slice(&result);
    Ok(seed_32)
}
