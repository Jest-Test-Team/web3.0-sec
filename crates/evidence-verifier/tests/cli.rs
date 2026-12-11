#![cfg(feature = "cli")]
use ceg_evidence::testing::{sample_bundle, sample_key};
use std::process::Command;

#[test]
fn cli_verify_exit_codes_and_json() {
    let dir = tempfile::tempdir().unwrap();
    let (b, fx) = sample_bundle();
    let bundle = dir.path().join("b.json");
    std::fs::write(&bundle, serde_json::to_string(&b).unwrap()).unwrap();
    let pubkey = dir.path().join("analyst.pub.json");
    std::fs::write(&pubkey, serde_json::to_string(&sample_key().verifying_key().to_key_file()).unwrap()).unwrap();
    let notes = dir.path().join("notes.txt");
    std::fs::write(&notes, "examiner notes").unwrap();
    let anchor = format!("31337:{}:test", fx["block"]["hash"].as_str().unwrap());
    let exe = env!("CARGO_BIN_EXE_ceg-evidence");
    let run = |args: &[&str]| Command::new(exe).args(args).output().unwrap();

    let out = run(&[
        "verify",
        bundle.to_str().unwrap(),
        "--anchor",
        &anchor,
        "--trust-key",
        pubkey.to_str().unwrap(),
        "--file",
        &format!("notes.txt={}", notes.display()),
        "--require-anchor",
        "--require-signature",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["valid"], true);
    assert_eq!(report["anchored"], true);

    // strict also requires a timestamp -> exit 1
    let out = run(&[
        "verify",
        bundle.to_str().unwrap(),
        "--anchor",
        &anchor,
        "--trust-key",
        pubkey.to_str().unwrap(),
        "--strict",
    ]);
    assert_eq!(out.status.code(), Some(1));

    // digest + export
    let out = run(&["digest", bundle.to_str().unwrap()]);
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), b.digest.unwrap());
    let out = run(&["export-case", bundle.to_str().unwrap()]);
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(doc["@graph"].as_array().unwrap().len() > 5);

    // usage error -> exit 2
    assert_eq!(run(&["verify", "/nonexistent.json"]).status.code(), Some(2));
}
