use std::path::PathBuf;
use std::process::Command;

fn tmpfile(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("qxv-cli-test-{tag}-{}.qxv", std::process::id()));
    p
}

fn qxv() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_qxv"));
    c.env("QXV_PASSWORD", "test password 123");
    c
}

#[test]
fn create_address_sign_flow() {
    let f = tmpfile("flow");
    let out = qxv().arg("create").arg(&f).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::metadata(&f).unwrap().len(), 106);
    let addr = qxv().arg("address").arg(&f).output().unwrap();
    assert!(addr.status.success());
    assert!(String::from_utf8_lossy(&addr.stdout).contains("address: "));
    let to = "ab".repeat(32);
    let sign = qxv()
        .arg("sign")
        .arg(&f)
        .arg("--to")
        .arg(&to)
        .arg("--amount")
        .arg("500")
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "{}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let s = String::from_utf8_lossy(&sign.stdout);
    assert!(s.contains("\"pq_sig\""));
    assert!(s.contains("\"ed_sig\""));
    std::fs::remove_file(&f).ok();
}

#[test]
fn sign_then_verify_valid() {
    let f = tmpfile("sv-wallet");
    let tx = tmpfile("sv-tx");
    assert!(qxv()
        .arg("create")
        .arg(&f)
        .output()
        .unwrap()
        .status
        .success());
    let to = "ab".repeat(32);
    let sign = qxv()
        .arg("sign")
        .arg(&f)
        .arg("--to")
        .arg(&to)
        .arg("--amount")
        .arg("500")
        .arg("--out")
        .arg(&tx)
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "{}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let ver = qxv().arg("verify").arg(&tx).output().unwrap();
    assert!(ver.status.success());
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), "VALID");
    std::fs::remove_file(&f).ok();
    std::fs::remove_file(&tx).ok();
}

#[test]
fn verify_tampered_amount_invalid() {
    let f = tmpfile("tam-wallet");
    let tx = tmpfile("tam-tx");
    assert!(qxv()
        .arg("create")
        .arg(&f)
        .output()
        .unwrap()
        .status
        .success());
    let to = "ab".repeat(32);
    assert!(qxv()
        .arg("sign")
        .arg(&f)
        .arg("--to")
        .arg(&to)
        .arg("--amount")
        .arg("500")
        .arg("--out")
        .arg(&tx)
        .output()
        .unwrap()
        .status
        .success());
    let s = std::fs::read_to_string(&tx).unwrap();
    std::fs::write(&tx, s.replace("\"amount\":\"500\"", "\"amount\":\"900\"")).unwrap();
    let ver = qxv().arg("verify").arg(&tx).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), "INVALID");
    std::fs::remove_file(&f).ok();
    std::fs::remove_file(&tx).ok();
}

#[test]
fn wrong_password_fails() {
    let f = tmpfile("wrongpw");
    assert!(qxv()
        .arg("create")
        .arg(&f)
        .output()
        .unwrap()
        .status
        .success());
    let bad = Command::new(env!("CARGO_BIN_EXE_qxv"))
        .env("QXV_PASSWORD", "wrong password")
        .arg("address")
        .arg(&f)
        .output()
        .unwrap();
    assert!(!bad.status.success());
    std::fs::remove_file(&f).ok();
}

#[test]
fn missing_password_fails() {
    let f = tmpfile("nopw");
    let out = Command::new(env!("CARGO_BIN_EXE_qxv"))
        .env_remove("QXV_PASSWORD")
        .arg("create")
        .arg(&f)
        .output()
        .unwrap();
    assert!(!out.status.success());
    std::fs::remove_file(&f).ok();
}

#[test]
fn bad_recipient_fails() {
    let f = tmpfile("badto");
    assert!(qxv()
        .arg("create")
        .arg(&f)
        .output()
        .unwrap()
        .status
        .success());
    let out = qxv()
        .arg("sign")
        .arg(&f)
        .arg("--to")
        .arg("zz")
        .arg("--amount")
        .arg("1")
        .output()
        .unwrap();
    assert!(!out.status.success());
    std::fs::remove_file(&f).ok();
}
