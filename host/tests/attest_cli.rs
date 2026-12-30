//! CLI gate for `bhote attest issue|verify` (optional `attest` feature):
//! consent is required and visible, the signed document verifies only
//! for the pinned anchor and declared audience, and refusals exit
//! non-zero with machine-readable JSON.
#![cfg(feature = "attest")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn bhote() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bhote"))
}

fn run(args: &[&str]) -> Output {
    bhote().args(args).output().expect("run bhote")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bhote-attest-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn issue_requires_consent_and_verify_binds_anchor_and_audience() {
    let dir = scratch("roundtrip");
    let key = dir.join("attest.key");
    let pubkey = dir.join("attest.pub");
    let doc = dir.join("device-check.json");

    let out = run(&[
        "keygen",
        "--private-key",
        key.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "keygen: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Without --consent: consent text is shown, nothing is signed.
    let out = run(&[
        "attest",
        "issue",
        "--key-file",
        key.to_str().unwrap(),
        "--purpose",
        "fraud-prevention",
        "--audience",
        "example-service",
        "--out",
        doc.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("consent text:"), "{stderr}");
    assert!(stderr.contains("no stable device identifier"), "{stderr}");
    assert!(stderr.contains("issuer: did:key:z"), "{stderr}");
    assert!(!doc.exists(), "document written without consent");
    let anchor = stderr
        .lines()
        .find_map(|l| l.strip_prefix("issuer: "))
        .expect("issuer line")
        .trim()
        .to_string();

    // With --consent: signed document is written.
    let out = run(&[
        "attest",
        "issue",
        "--key-file",
        key.to_str().unwrap(),
        "--purpose",
        "fraud-prevention",
        "--audience",
        "example-service",
        "--nonce",
        "challenge-token-0123456789",
        "--exception-ref",
        "bhote-0123456789abcdef",
        "--consent",
        "--out",
        doc.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "issue: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wire = fs::read_to_string(&doc).unwrap();
    assert!(wire.contains("\"type\":\"bhote.device-check\""), "{wire}");
    assert!(!wire.contains("machine_id"), "{wire}");

    // Verify for the pinned anchor + audience + challenge.
    let out = run(&[
        "attest",
        "verify",
        "--file",
        doc.to_str().unwrap(),
        "--anchor",
        &anchor,
        "--audience",
        "example-service",
        "--purpose",
        "fraud-prevention",
        "--nonce",
        "challenge-token-0123456789",
        "--exception-ref",
        "bhote-0123456789abcdef",
    ]);
    assert!(
        out.status.success(),
        "verify: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["anchor"], anchor);
    assert_eq!(report["purpose"], "fraud-prevention");
    assert!(report["doc_id"].as_str().unwrap().starts_with("sha256:"));

    // Wrong audience: refused, exit 1, JSON error.
    let out = run(&[
        "attest",
        "verify",
        "--file",
        doc.to_str().unwrap(),
        "--anchor",
        &anchor,
        "--audience",
        "other-service",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], false);

    // Unpinned anchor: refused even though the signature is valid.
    let out = run(&[
        "attest",
        "verify",
        "--file",
        doc.to_str().unwrap(),
        "--anchor",
        "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
        "--audience",
        "example-service",
    ]);
    assert_eq!(out.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}
