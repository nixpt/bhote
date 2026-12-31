//! CLI gate for `bhote attest issue|verify` (optional `attest` feature):
//! consent is required and visible, the signed document verifies only
//! for the pinned anchor and declared audience, and refusals exit
//! non-zero with machine-readable JSON.
#![cfg(feature = "attest")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const SHOP: &str = "https://shop.example";
/// Any well-formed value works: nothing here looks up a site's keys.
const LINEAGE: &str = "sha256:0101010101010101010101010101010101010101010101010101010101010101";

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
        SHOP,
        "--lineage",
        LINEAGE,
        "--out",
        doc.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("consent text:"), "{stderr}");
    assert!(
        stderr.contains("an ID made for https://shop.example only"),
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
        SHOP,
        "--lineage",
        LINEAGE,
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
        SHOP,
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
        "https://bank.example",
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
        SHOP,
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
        "--lineage",
        LINEAGE,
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
    let shop = issue_doc(&dir, "a.key", SHOP, &[]).unwrap();
    let bank = issue_doc(&dir, "a.key", "https://bank.example", &[]).unwrap();
    assert_ne!(shop["iss"], bank["iss"]);
    assert_ne!(shop["sigs"][0]["by"], bank["sigs"][0]["by"]);
    // One service can still pin: same DID next time, and `attest did`
    // prints it without issuing anything.
    let again = issue_doc(&dir, "a.key", SHOP, &[]).unwrap();
    assert_eq!(shop["iss"], again["iss"]);
    let out = run(&[
        "attest",
        "did",
        "--key-file",
        dir.join("a.key").to_str().unwrap(),
        "--audience",
        SHOP,
        "--lineage",
        LINEAGE,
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
        SHOP,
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
        SHOP,
        &["--exception-ref", "serial:ABC123/machine-id-9f8e7d"],
    )
    .expect_err("identifier-like exception_ref was signed");
    assert!(err.contains("exception_ref"), "{err}");
    // Refused before the text is shown: nobody is asked to agree to it.
    assert!(!err.contains("consent text:"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lineage_is_required_and_changes_the_id() {
    let dir = scratch("lineage");
    let shop = issue_doc(&dir, "a.key", SHOP, &[]).unwrap();
    let key = dir.join("a.key");
    let did = |extra: &[&str]| {
        let mut args = vec!["attest", "did", "--key-file", key.to_str().unwrap()];
        args.extend_from_slice(&["--audience", SHOP]);
        args.extend_from_slice(extra);
        run(&args)
    };
    // Leaving it out is an error, not an ID made from the address alone.
    let out = did(&[]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--lineage"));
    let out = did(&["--lineage", "sha256:01"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    // A new owner of the same address has other keys, so another ID.
    let out = did(&["--lineage", &LINEAGE.replace("01", "02")]);
    assert!(out.status.success());
    let new_owner = String::from_utf8(out.stdout).unwrap();
    assert!(new_owner.starts_with("did:key:z"), "{new_owner}");
    assert_ne!(new_owner.trim(), shop["iss"].as_str().unwrap());
    // The site cannot read the lineage from the document.
    assert!(
        !shop
            .to_string()
            .contains(LINEAGE.trim_start_matches("sha256:"))
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn only_a_canonical_origin_is_signed_or_verified() {
    let dir = scratch("origin");
    let doc = issue_doc(&dir, "a.key", SHOP, &[]).unwrap();
    let file = dir.join("doc.json");
    fs::write(&file, doc.to_string()).unwrap();
    let verify = |audience: &str| {
        run(&[
            "attest",
            "verify",
            "--file",
            file.to_str().unwrap(),
            "--anchor",
            doc["iss"].as_str().unwrap(),
            "--audience",
            audience,
        ])
    };
    assert!(verify(SHOP).status.success());
    for bad in [
        "example-service",
        "https://shop.example/",
        "https://shop.example:443",
        "https://Shop.example",
        "http://localhost:8080",
    ] {
        let err = issue_doc(&dir, "a.key", bad, &[]).expect_err(bad);
        assert!(err.contains("audience"), "{err}");
        assert!(!err.contains("consent text:"), "{err}");
        // `verify` keeps its contract: JSON on stdout and exit 1.
        let out = verify(bad);
        assert_eq!(out.status.code(), Some(1), "{bad}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ok"], false);
    }
    let local = issue_doc(&dir, "a.key", "http://localhost:8080", &["--dev-localhost"]).unwrap();
    assert_eq!(local["audience"], "http://localhost:8080");
    let _ = fs::remove_dir_all(&dir);
}
