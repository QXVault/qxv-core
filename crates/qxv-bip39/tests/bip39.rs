use qxv_bip39::{seed_to_mnemonic_24, mnemonic_24_to_seed, seed_to_mnemonic_12, mnemonic_12_to_seed, mnemonic_12_to_seed_32};

#[test]
fn roundtrip_24_words() {
    let seed = [42u8; 32];
    let mnemonic = seed_to_mnemonic_24(&seed).unwrap();
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    assert_eq!(words.len(), 24);
    let recovered = mnemonic_24_to_seed(&mnemonic).unwrap();
    assert_eq!(seed, recovered);
}

#[test]
fn roundtrip_12_words() {
    let seed = [7u8; 16];
    let mnemonic = seed_to_mnemonic_12(&seed).unwrap();
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    assert_eq!(words.len(), 12);
    let recovered = mnemonic_12_to_seed(&mnemonic).unwrap();
    assert_eq!(seed, recovered);
}

#[test]
fn known_24_word_vector() {
    // BIP39 test vector: all zeros entropy → 24 words
    let seed = [0u8; 32];
    let mnemonic = seed_to_mnemonic_24(&seed).unwrap();
    assert!(mnemonic.contains("abandon"));
    let recovered = mnemonic_24_to_seed(&mnemonic).unwrap();
    assert_eq!(seed, recovered);
}

#[test]
fn invalid_mnemonic_fails() {
    assert!(mnemonic_24_to_seed("invalid words here").is_err());
}

#[test]
fn mnemonic_12_to_seed_32_derivation() {
    let seed_16 = [1u8; 16];
    let mnemonic = seed_to_mnemonic_12(&seed_16).unwrap();
    let seed_32 = mnemonic_12_to_seed_32(&mnemonic).unwrap();
    assert_eq!(seed_32.len(), 32);
    // Different from original 16-byte seed
    assert_ne!(&seed_32[..16], &seed_16[..]);
}
