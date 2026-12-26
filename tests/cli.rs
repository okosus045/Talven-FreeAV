use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, process::Command, sync::atomic::AtomicBool};
use talven_freeav::*;
fn temp() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let p = if cfg!(windows) {
        t.path().into()
    } else {
        t.path().canonicalize().unwrap()
    };
    (t, p)
}
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
#[test]
fn cli_signatures_and_indicators() {
    let (_t, p) = temp();
    let s = p.join("scan");
    fs::create_dir(&s).unwrap();
    let f = s.join("foo.pdf.exe");
    fs::write(&f, b"synthetic harmless").unwrap();
    fs::write(s.join("image.jpg"), b"MZ synthetic not an executable").unwrap();
    let h = p.join("hashes.json");
    fs::write(
        &h,
        serde_json::json!({hash(b"synthetic harmless"):"Synthetic rule"}).to_string(),
    )
    .unwrap();
    let c = Command::new(env!("CARGO_BIN_EXE_talven-freeav"))
        .arg("scan")
        .arg(&s)
        .args(["--no-clam", "--json", "--hashes"])
        .arg(&h)
        .output()
        .unwrap();
    assert_eq!(c.status.code(), Some(1));
    let r: serde_json::Value = serde_json::from_slice(&c.stdout).unwrap();
    assert_eq!(r["inspected"], 2);
    assert_eq!(r["findings"].as_array().unwrap().len(), 3);
    assert_eq!(fs::read(&f).unwrap(), b"synthetic harmless");
}
#[test]
fn missing_engine_partial() {
    let (_t, p) = temp();
    let f = p.join("ok.txt");
    fs::write(&f, "ok").unwrap();
    let c = Command::new(env!("CARGO_BIN_EXE_talven-freeav"))
        .arg("scan")
        .arg(&f)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(c.status.code(), Some(2));
    let r: serde_json::Value = serde_json::from_slice(&c.stdout).unwrap();
    assert_eq!(r["partial"], true);
}
#[test]
fn bounded_scan() {
    let (_t, p) = temp();
    let f = p.join("large");
    fs::File::create(&f).unwrap().set_len(MAX + 1).unwrap();
    let r = scan(
        &Options {
            root: p,
            use_clam: false,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.skipped, 1);
    assert!(r.partial);
}
#[test]
fn cancelled() {
    let (_t, p) = temp();
    fs::write(p.join("x"), "x").unwrap();
    let r = scan(
        &Options {
            root: p,
            use_clam: false,
            ..Default::default()
        },
        &AtomicBool::new(true),
        |_| {},
    )
    .unwrap();
    assert!(r.cancelled && r.partial);
    assert_eq!(r.inspected, 0);
}
#[test]
fn invalid_hashes_and_engine() {
    let (_t, p) = temp();
    let f = p.join("hashes.json");
    fs::write(&f, r#"{"oops":"synthetic"}"#).unwrap();
    let c = AtomicBool::new(false);
    assert!(scan(
        &Options {
            root: p.clone(),
            hashes: Some(f),
            use_clam: false,
            ..Default::default()
        },
        &c,
        |_| {}
    )
    .is_err());
    assert!(scan(
        &Options {
            root: p,
            engine: Some("relative-engine".into()),
            ..Default::default()
        },
        &c,
        |_| {}
    )
    .is_err());
}
#[test]
fn hardlink_skipped() {
    let (_t, p) = temp();
    fs::write(p.join("a"), "x").unwrap();
    fs::hard_link(p.join("a"), p.join("b")).unwrap();
    let r = scan(
        &Options {
            root: p,
            use_clam: false,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.skipped, 2);
}
#[cfg(unix)]
#[test]
fn symlink_skipped() {
    let (_t, p) = temp();
    fs::write(p.join("a"), "x").unwrap();
    std::os::unix::fs::symlink(p.join("a"), p.join("b")).unwrap();
    let r = scan(
        &Options {
            root: p,
            use_clam: false,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.skipped, 1);
}
#[test]
fn quarantine_wrong_hash_refused() {
    let (_t, p) = temp();
    let f = p.join("a");
    fs::write(&f, "test").unwrap();
    let store = p.join("store");
    assert!(quarantine(&f, &hash(b"wrong"), Some(&store)).is_err());
    assert!(f.exists());
    assert!(!store.exists());
}
#[cfg(any(target_os = "linux", windows))]
#[test]
fn quarantine_restore_cli() {
    let (_t, p) = temp();
    let f = p.join("a");
    fs::write(&f, "synthetic").unwrap();
    let store = p.join("store");
    let c = Command::new(env!("CARGO_BIN_EXE_talven-freeav"))
        .arg("quarantine")
        .arg(&f)
        .args(["--sha256", &hash(b"synthetic"), "--store"])
        .arg(&store)
        .output()
        .unwrap();
    assert!(c.status.success(), "{:?}", c);
    let id = String::from_utf8(c.stdout).unwrap().trim().to_owned();
    assert!(!f.exists());
    assert_eq!(list(Some(&store)).unwrap().len(), 1);
    let out = p.join("restored");
    restore(&id, &out, Some(&store)).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"synthetic");
    assert!(restore(&id, &out, Some(&store)).is_err());
    assert!(restore("../bad", &p.join("x"), Some(&store)).is_err());
    assert!(store.join(&id).join("payload.bin").exists());
}
#[cfg(unix)]
#[test]
fn explicit_synthetic_engine_subprocess() {
    use std::os::unix::fs::PermissionsExt;
    let (_t, p) = temp();
    let f = p.join("sample.txt");
    fs::write(&f, "harmless synthetic bytes").unwrap();
    let engine = p.join("mock-clam");
    // Harmless synthetic scanner: emits one static verdict for the explicit manifest path.
    fs::write(&engine,"#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in --file-list=*) list=${a#*=};; esac; done\nwhile IFS= read -r line; do printf '%s: Synthetic.Test FOUND\\n' \"$line\"; done < \"$list\"\nexit 1\n").unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let r = scan(
        &Options {
            root: f,
            engine: Some(engine),
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].source, "ClamAV");
    assert_eq!(r.findings[0].message, "Synthetic.Test");
    assert!(!r.partial);
}
