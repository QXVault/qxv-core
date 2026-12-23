use qxv_pqc::{
    hybrid_verify, random_seed, verify, vk_hash, HybridKeyPair, QxvKeyPair, TxPayload,
    ED_SIGNATURE_BYTES, ED_VERIFYING_KEY_BYTES, SIGNATURE_BYTES, TX_DOMAIN, VERIFYING_KEY_BYTES,
};

fn payload(chain_id: u64, nonce: u64, body: &[u8]) -> TxPayload<'_> {
    TxPayload {
        chain_id,
        from_vk_hash: [1u8; 32],
        to: [2u8; 32],
        amount: 500,
        nonce,
        deadline: 1_900_000_000,
        body,
    }
}

#[test]
fn sign_verify_roundtrip() {
    let kp = QxvKeyPair::generate();
    let msg = b"hello qxv";
    let sig = kp.sign(msg);
    assert!(verify(&kp.verifying_key_bytes(), msg, &sig));
}

#[test]
fn sizes_match_fips204() {
    let kp = QxvKeyPair::generate();
    assert_eq!(kp.verifying_key_bytes().len(), VERIFYING_KEY_BYTES);
    assert_eq!(kp.sign(b"x").len(), SIGNATURE_BYTES);
}

#[test]
fn wrong_message_fails() {
    let kp = QxvKeyPair::generate();
    let sig = kp.sign(b"pay 500");
    assert!(!verify(&kp.verifying_key_bytes(), b"pay 900", &sig));
}

#[test]
fn wrong_key_fails() {
    let a = QxvKeyPair::generate();
    let b = QxvKeyPair::generate();
    let sig = a.sign(b"m");
    assert!(!verify(&b.verifying_key_bytes(), b"m", &sig));
}

#[test]
fn malformed_inputs_rejected() {
    let kp = QxvKeyPair::generate();
    let sig = kp.sign(b"m");
    assert!(!verify(b"short", b"m", &sig));
    assert!(!verify(&kp.verifying_key_bytes(), b"m", b"short"));
    let mut bad = sig.clone();
    bad[0] ^= 0xFF;
    assert!(!verify(&kp.verifying_key_bytes(), b"m", &bad));
}

#[test]
fn seed_is_deterministic() {
    let a = QxvKeyPair::from_seed(&[7u8; 32]);
    let b = QxvKeyPair::from_seed(&[7u8; 32]);
    let c = QxvKeyPair::from_seed(&[8u8; 32]);
    assert_eq!(a.verifying_key_bytes(), b.verifying_key_bytes());
    assert_ne!(a.verifying_key_bytes(), c.verifying_key_bytes());
}

#[test]
fn cross_chain_replay_fails() {
    let kp = QxvKeyPair::generate();
    let p1 = payload(1, 0, b"send 500");
    let p2 = payload(2, 0, b"send 500");
    let sig = kp.sign(&p1.signing_bytes());
    assert!(verify(&kp.verifying_key_bytes(), &p1.signing_bytes(), &sig));
    assert!(!verify(
        &kp.verifying_key_bytes(),
        &p2.signing_bytes(),
        &sig
    ));
}

#[test]
fn nonce_and_deadline_are_bound() {
    let kp = QxvKeyPair::generate();
    let p = payload(1, 5, b"body");
    let sig = kp.sign(&p.signing_bytes());
    let mut p2 = payload(1, 6, b"body");
    assert!(!verify(
        &kp.verifying_key_bytes(),
        &p2.signing_bytes(),
        &sig
    ));
    p2.nonce = 5;
    p2.deadline += 1;
    assert!(!verify(
        &kp.verifying_key_bytes(),
        &p2.signing_bytes(),
        &sig
    ));
}

#[test]
fn domain_prefix_present() {
    let p = payload(1, 0, b"");
    assert!(p.signing_bytes().starts_with(TX_DOMAIN));
}

#[test]
fn vk_hash_is_stable_and_distinct() {
    let a = QxvKeyPair::from_seed(&[1u8; 32]);
    let b = QxvKeyPair::from_seed(&[2u8; 32]);
    assert_eq!(
        vk_hash(&a.verifying_key_bytes()),
        vk_hash(&a.verifying_key_bytes())
    );
    assert_ne!(
        vk_hash(&a.verifying_key_bytes()),
        vk_hash(&b.verifying_key_bytes())
    );
}

#[test]
fn hybrid_roundtrip() {
    let kp = HybridKeyPair::generate();
    let msg = b"hybrid hello";
    let sig = kp.sign(msg);
    assert!(hybrid_verify(
        &kp.pq_verifying_key_bytes(),
        &kp.ed_verifying_key_bytes(),
        msg,
        &sig
    ));
}

#[test]
fn hybrid_sizes() {
    let kp = HybridKeyPair::generate();
    let sig = kp.sign(b"x");
    assert_eq!(kp.ed_verifying_key_bytes().len(), ED_VERIFYING_KEY_BYTES);
    assert_eq!(sig.ed.len(), ED_SIGNATURE_BYTES);
    assert_eq!(sig.pq.len(), SIGNATURE_BYTES);
    assert_eq!(kp.pq_verifying_key_bytes().len(), VERIFYING_KEY_BYTES);
}

#[test]
fn hybrid_requires_pq_component() {
    let kp = HybridKeyPair::generate();
    let msg = b"m";
    let mut sig = kp.sign(msg);
    sig.pq[0] ^= 0xFF;
    assert!(!hybrid_verify(
        &kp.pq_verifying_key_bytes(),
        &kp.ed_verifying_key_bytes(),
        msg,
        &sig
    ));
}

#[test]
fn hybrid_requires_ed_component() {
    let kp = HybridKeyPair::generate();
    let msg = b"m";
    let mut sig = kp.sign(msg);
    sig.ed[0] ^= 0xFF;
    assert!(!hybrid_verify(
        &kp.pq_verifying_key_bytes(),
        &kp.ed_verifying_key_bytes(),
        msg,
        &sig
    ));
}

#[test]
fn hybrid_wrong_ed_key_fails() {
    let a = HybridKeyPair::from_seed(&[3u8; 32]);
    let b = HybridKeyPair::from_seed(&[4u8; 32]);
    let sig = a.sign(b"m");
    assert!(!hybrid_verify(
        &a.pq_verifying_key_bytes(),
        &b.ed_verifying_key_bytes(),
        b"m",
        &sig
    ));
}

#[test]
fn hybrid_seed_determinism() {
    let a = HybridKeyPair::from_seed(&[9u8; 32]);
    let b = HybridKeyPair::from_seed(&[9u8; 32]);
    assert_eq!(a.pq_verifying_key_bytes(), b.pq_verifying_key_bytes());
    assert_eq!(a.ed_verifying_key_bytes(), b.ed_verifying_key_bytes());
}

#[test]
fn hybrid_cross_chain_replay_fails() {
    let kp = HybridKeyPair::generate();
    let p1 = payload(1, 0, b"send 500");
    let p2 = payload(2, 0, b"send 500");
    let sig = kp.sign(&p1.signing_bytes());
    assert!(hybrid_verify(
        &kp.pq_verifying_key_bytes(),
        &kp.ed_verifying_key_bytes(),
        &p1.signing_bytes(),
        &sig
    ));
    assert!(!hybrid_verify(
        &kp.pq_verifying_key_bytes(),
        &kp.ed_verifying_key_bytes(),
        &p2.signing_bytes(),
        &sig
    ));
}

#[test]
fn random_seeds_differ() {
    assert_ne!(random_seed(), random_seed());
}
