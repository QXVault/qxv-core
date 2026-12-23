use qxv_keystore::{decrypt_seed, encrypt_seed, KeystoreError, FILE_BYTES};
use qxv_pqc::{hybrid_verify, random_seed, HybridKeyPair, QxvKeyPair};

const PW: &str = "correct horse battery staple";

#[test]
fn roundtrip() {
    let seed = random_seed();
    let file = encrypt_seed(&seed, PW);
    assert_eq!(decrypt_seed(&file, PW).unwrap(), seed);
}

#[test]
fn file_size_is_stable() {
    assert_eq!(encrypt_seed(&random_seed(), PW).len(), FILE_BYTES);
}

#[test]
fn wrong_password_fails() {
    let file = encrypt_seed(&random_seed(), PW);
    assert_eq!(
        decrypt_seed(&file, "wrong password"),
        Err(KeystoreError::Decrypt)
    );
}

#[test]
fn tampered_ciphertext_fails() {
    let mut file = encrypt_seed(&random_seed(), PW);
    let last = file.len() - 1;
    file[last] ^= 0xFF;
    assert_eq!(decrypt_seed(&file, PW), Err(KeystoreError::Decrypt));
}

#[test]
fn tampered_kdf_params_fail() {
    let mut file = encrypt_seed(&random_seed(), PW);
    file[10] ^= 0x01; // t_cost 3 -> 2: valid params, but AAD + derived key mismatch
    assert_eq!(decrypt_seed(&file, PW), Err(KeystoreError::Decrypt));
}

#[test]
fn absurd_params_rejected() {
    let mut file = encrypt_seed(&random_seed(), PW);
    file[6..10].copy_from_slice(&u32::MAX.to_le_bytes()); // m_cost = MAX -> Format, no hashing
    assert_eq!(decrypt_seed(&file, PW), Err(KeystoreError::Format));
}

#[test]
fn truncated_and_garbage_fail() {
    let file = encrypt_seed(&random_seed(), PW);
    assert_eq!(
        decrypt_seed(&file[..FILE_BYTES - 1], PW),
        Err(KeystoreError::Format)
    );
    assert_eq!(decrypt_seed(b"short", PW), Err(KeystoreError::Format));
}

#[test]
fn bad_magic_fails() {
    let mut file = encrypt_seed(&random_seed(), PW);
    file[0] = b'X';
    assert_eq!(decrypt_seed(&file, PW), Err(KeystoreError::Format));
}

#[test]
fn fresh_salt_and_nonce_each_time() {
    let seed = random_seed();
    let a = encrypt_seed(&seed, PW);
    let b = encrypt_seed(&seed, PW);
    assert_ne!(a, b);
    assert_eq!(decrypt_seed(&a, PW).unwrap(), decrypt_seed(&b, PW).unwrap());
}

#[test]
fn full_wallet_path_seed_to_hybrid_signature() {
    let seed = random_seed();
    let file = encrypt_seed(&seed, PW);
    let restored = decrypt_seed(&file, PW).unwrap();
    assert_eq!(
        QxvKeyPair::from_seed(&restored).verifying_key_bytes(),
        QxvKeyPair::from_seed(&seed).verifying_key_bytes()
    );
    let kp = HybridKeyPair::from_seed(&restored);
    let msg = b"send 500 to @mama";
    let sig = kp.sign(msg);
    assert!(hybrid_verify(
        &kp.pq_verifying_key_bytes(),
        &kp.ed_verifying_key_bytes(),
        msg,
        &sig
    ));
}
