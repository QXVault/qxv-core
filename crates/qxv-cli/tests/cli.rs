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
    assert!(s.contains("\"amount\":\"500\""));

    std::fs::remove_file(&f).ok();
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
