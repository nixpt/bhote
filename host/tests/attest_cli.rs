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
    assert!(
        stderr.contains("an ID made for example-service only"),
        "{stderr}"
    );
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

/// Keygen + `attest issue`, returning the signed document.
fn issue_doc(
    dir: &std::path::Path,
    key: &str,
    audience: &str,
    extra: &[&str],
) -> Result<serde_json::Value, String> {
    let key_path = dir.join(key);
    if !key_path.exists() {
        let out = run(&[
            "keygen",
            "--private-key",
            key_path.to_str().unwrap(),
            "--public-key",
            dir.join(format!("{key}.pub")).to_str().unwrap(),
        ]);
        assert!(out.status.success());
    }
    let mut args = vec![
        "attest",
        "issue",
        "--key-file",
        key_path.to_str().unwrap(),
        "--purpose",
        "fraud-prevention",
        "--audience",
        audience,
        "--consent",
    ];
    args.extend_from_slice(extra);
    let out = run(&args);
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(serde_json::from_slice(&out.stdout).unwrap())
}

#[test]
fn two_services_cannot_match_the_signer() {
    let dir = scratch("unlinkable");
    let shop = issue_doc(&dir, "a.key", "shop-one", &[]).unwrap();
    let bank = issue_doc(&dir, "a.key", "bank-two", &[]).unwrap();
    assert_ne!(shop["iss"], bank["iss"]);
    assert_ne!(shop["sigs"][0]["by"], bank["sigs"][0]["by"]);
    // One service can still pin: same DID next time, and `attest did`
    // prints it without issuing anything.
    let again = issue_doc(&dir, "a.key", "shop-one", &[]).unwrap();
    assert_eq!(shop["iss"], again["iss"]);
    let out = run(&[
        "attest",
        "did",
        "--key-file",
        dir.join("a.key").to_str().unwrap(),
        "--audience",
        "shop-one",
    ]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        shop["iss"].as_str().unwrap()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn consent_text_shows_id_challenge_and_reference() {
    let dir = scratch("disclosure");
    let nonce = "challenge-token-0123456789";
    let exception_ref = "bhote-0123456789abcdef";
    let doc = issue_doc(
        &dir,
        "a.key",
        "example-service",
        &["--nonce", nonce, "--exception-ref", exception_ref],
    )
    .unwrap();
    let text = doc["consent_text"].as_str().unwrap();
    for shown in [
        doc["iss"].as_str().unwrap(),
        nonce,
        exception_ref,
        &doc["iat"].to_string(),
        &doc["exp"].to_string(),
    ] {
        assert!(text.contains(shown), "consent text omits {shown}: {text}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn identifier_in_exception_ref_is_refused() {
    let dir = scratch("exception-ref");
    let err = issue_doc(
        &dir,
        "a.key",
        "example-service",
        &["--exception-ref", "serial:ABC123/machine-id-9f8e7d"],
    )
    .expect_err("identifier-like exception_ref was signed");
    assert!(err.contains("exception_ref"), "{err}");
    // Refused before the text is shown: nobody is asked to agree to it.
    assert!(!err.contains("consent text:"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}
