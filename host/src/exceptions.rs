//! Signed, expiring exception manifests for findings.
//!
//! A manifest is an Ed25519-signed JSON document (`bhote.signed_exceptions.v1`)
//! listing finding kinds/paths that may be suppressed on a named host until an
//! expiry instant. Trust in the public key is supplied out-of-band (CLI flag or
//! future policy file); the document only carries a key identifier.

use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const EXCEPTIONS_SCHEMA: &str = "bhote.signed_exceptions.v1";
const SIGN_DOMAIN: &[u8] = b"bhote.signed_exceptions.v1\0";
pub const VERIFY_SCHEMA: &str = "bhote.exceptions_verify.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExceptionRule {
    id: String,
    kind: String,
    path: String,
    reason: String,
    expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsignedDoc {
    schema: String,
    issuer: String,
    issued_at: String,
    exceptions: Vec<ExceptionRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureBlock {
    alg: String,
    key_id: String,
    value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedDoc {
    schema: String,
    issuer: String,
    issued_at: String,
    exceptions: Vec<ExceptionRule>,
    signature: SignatureBlock,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExceptionStatus {
    pub id: String,
    pub kind: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub reason: String,
    pub expires_at: String,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub schema: &'static str,
    pub signature_valid: bool,
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub active: usize,
    pub expired: usize,
    pub scope_mismatch: usize,
    pub invalid: usize,
    pub exceptions: Vec<ExceptionStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeygenInfo {
    pub key_id: String,
    pub private_key_path: String,
    pub public_key_path: String,
    pub public_key: String,
}

#[derive(Debug, Clone)]
struct EvaluatedRule {
    rule: ExceptionRule,
    status: &'static str,
    detail: Option<String>,
}

#[derive(Debug, Clone)]
struct Evaluation {
    report: VerifyReport,
    rules: Vec<EvaluatedRule>,
}

pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()),
                        canonical_json(v)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn signed_message(unsigned: &Value) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGN_DOMAIN.len() + 256);
    msg.extend_from_slice(SIGN_DOMAIN);
    msg.extend_from_slice(canonical_json(unsigned).as_bytes());
    msg
}

fn unsigned_value(doc: &Value) -> Result<Value> {
    let obj = doc
        .as_object()
        .context("exception manifest must be a JSON object")?;
    let mut stripped = obj.clone();
    stripped.remove("signature");
    Ok(Value::Object(stripped))
}

pub fn sign_document(doc: &Value, key: &SigningKey, key_id: Option<&str>) -> Result<Value> {
    let unsigned_val = unsigned_value(doc)?;
    let unsigned: UnsignedDoc =
        serde_json::from_value(unsigned_val).context("invalid unsigned exception manifest")?;
    validate_unsigned(&unsigned)?;
    let canonical_unsigned = serde_json::to_value(&unsigned)?;
    let msg = signed_message(&canonical_unsigned);
    let sig = key.sign(&msg);
    let public_hex = hex_encode(&key.verifying_key().to_bytes());
    let kid = match key_id {
        Some(k) if !k.trim().is_empty() => k.trim().to_string(),
        Some(_) => bail!("--key-id must not be empty"),
        None => format!("ed25519-{}", &public_hex[..16]),
    };
    let mut out = canonical_unsigned;
    out.as_object_mut()
        .expect("unsigned document is an object")
        .insert(
            "signature".to_string(),
            serde_json::to_value(SignatureBlock {
                alg: "ed25519".to_string(),
                key_id: kid,
                value: hex_encode(&sig.to_bytes()),
            })?,
        );
    Ok(out)
}

fn validate_unsigned(doc: &UnsignedDoc) -> Result<()> {
    if doc.schema != EXCEPTIONS_SCHEMA {
        bail!(
            "unsupported schema `{}` (expected `{EXCEPTIONS_SCHEMA}`)",
            doc.schema
        );
    }
    if doc.issuer.trim().is_empty() {
        bail!("`issuer` must not be empty");
    }
    parse_utc_timestamp(&doc.issued_at).context("invalid `issued_at` timestamp")?;
    if doc.exceptions.is_empty() {
        bail!("`exceptions` must contain at least one rule");
    }
    let mut seen = HashSet::new();
    for (idx, rule) in doc.exceptions.iter().enumerate() {
        validate_rule(rule).with_context(|| format!("exceptions[{idx}]"))?;
        if !seen.insert(rule.id.clone()) {
            bail!("duplicate exception id `{}`", rule.id);
        }
    }
    Ok(())
}

fn validate_rule(rule: &ExceptionRule) -> Result<()> {
    if rule.id.trim().is_empty() {
        bail!("`id` must not be empty");
    }
    if rule.kind.trim().is_empty() {
        bail!("`kind` must not be empty");
    }
    if rule.path.trim().is_empty() {
        bail!("`path` must not be empty");
    }
    if rule.reason.trim().is_empty() {
        bail!("`reason` must not be empty");
    }
    if rule.host.as_deref().is_some_and(|h| h.trim().is_empty()) {
        bail!("`host` must not be empty when present");
    }
    parse_expiry_boundary(&rule.expires_at).context("invalid `expires_at` timestamp")?;
    Ok(())
}

fn evaluate(doc: &Value, key: &VerifyingKey, now_unix: i64, host: &str) -> Evaluation {
    let mut report = VerifyReport {
        schema: VERIFY_SCHEMA,
        signature_valid: false,
        valid: false,
        key_id: None,
        issuer: None,
        active: 0,
        expired: 0,
        scope_mismatch: 0,
        invalid: 0,
        exceptions: Vec::new(),
        error: None,
    };
    let unsigned = match unsigned_value(doc) {
        Ok(v) => v,
        Err(e) => {
            report.error = Some(format!("{e:#}"));
            return Evaluation {
                report,
                rules: Vec::new(),
            };
        }
    };
    let parsed_unsigned: std::result::Result<UnsignedDoc, _> =
        serde_json::from_value(unsigned.clone());
    let unsigned_doc = match parsed_unsigned {
        Ok(u) => u,
        Err(e) => {
            report.error = Some(format!("invalid exception manifest: {e}"));
            return Evaluation {
                report,
                rules: Vec::new(),
            };
        }
    };
    report.issuer = Some(unsigned_doc.issuer.clone());
    if parsed_unsigned_doc_has_duplicate_rules(&unsigned_doc) {
        report.error = Some("duplicate exception ids".to_string());
        return Evaluation {
            report,
            rules: Vec::new(),
        };
    }
    let signed: std::result::Result<SignedDoc, _> = serde_json::from_value(doc.clone());
    let signed_doc = match signed {
        Ok(s) => s,
        Err(e) => {
            report.error = Some(format!("missing or invalid signature block: {e}"));
            return Evaluation {
                report,
                rules: Vec::new(),
            };
        }
    };
    report.key_id = Some(signed_doc.signature.key_id.clone());
    if signed_doc.signature.alg != "ed25519" {
        report.error = Some(format!(
            "unsupported signature algorithm `{}`",
            signed_doc.signature.alg
        ));
        return Evaluation {
            report,
            rules: Vec::new(),
        };
    }
    let sig_bytes = match hex_decode::<64>(&signed_doc.signature.value) {
        Ok(b) => b,
        Err(e) => {
            report.error = Some(format!("invalid signature encoding: {e}"));
            return Evaluation {
                report,
                rules: Vec::new(),
            };
        }
    };
    let msg = signed_message(&unsigned);
    let sig = Signature::from_bytes(&sig_bytes);
    match key.verify_strict(&msg, &sig) {
        Ok(()) => {
            report.signature_valid = true;
        }
        Err(_) => {
            report.error = Some("signature verification failed".to_string());
            return Evaluation {
                report,
                rules: Vec::new(),
            };
        }
    }
    if unsigned_doc.schema != EXCEPTIONS_SCHEMA {
        report.error = Some(format!(
            "unsupported schema `{}` (expected `{EXCEPTIONS_SCHEMA}`)",
            unsigned_doc.schema
        ));
        return Evaluation {
            report,
            rules: Vec::new(),
        };
    }
    if unsigned_doc.issuer.trim().is_empty() {
        report.error = Some("`issuer` must not be empty".to_string());
        return Evaluation {
            report,
            rules: Vec::new(),
        };
    }
    if parse_utc_timestamp(&unsigned_doc.issued_at).is_err() {
        report.error = Some("invalid `issued_at` timestamp".to_string());
        return Evaluation {
            report,
            rules: Vec::new(),
        };
    }

    let mut evaluated = Vec::new();
    let mut seen = HashSet::new();
    for rule in signed_doc.exceptions {
        let mut detail = validate_rule(&rule).err().map(|e| format!("{e:#}"));
        if detail.is_none() && !seen.insert(rule.id.clone()) {
            detail = Some(format!("duplicate exception id `{}`", rule.id));
        }
        let status = if detail.is_some() {
            report.invalid += 1;
            "invalid"
        } else {
            let boundary = parse_expiry_boundary(&rule.expires_at).unwrap_or(i64::MAX);
            if now_unix >= boundary {
                report.expired += 1;
                "expired"
            } else if let Some(pattern) = rule.host.as_deref() {
                if !glob_match(pattern, host) {
                    report.scope_mismatch += 1;
                    "scope_mismatch"
                } else {
                    report.active += 1;
                    "active"
                }
            } else {
                report.active += 1;
                "active"
            }
        };
        evaluated.push(EvaluatedRule {
            rule,
            status,
            detail,
        });
    }
    report.valid = report.signature_valid && report.invalid == 0;
    report.exceptions = evaluated
        .iter()
        .map(|r| ExceptionStatus {
            id: r.rule.id.clone(),
            kind: r.rule.kind.clone(),
            path: r.rule.path.clone(),
            host: r.rule.host.clone(),
            reason: r.rule.reason.clone(),
            expires_at: r.rule.expires_at.clone(),
            status: r.status,
            detail: r.detail.clone(),
        })
        .collect();
    Evaluation {
        report,
        rules: evaluated,
    }
}

fn parsed_unsigned_doc_has_duplicate_rules(doc: &UnsignedDoc) -> bool {
    let mut seen = HashSet::new();
    doc.exceptions.iter().any(|r| !seen.insert(&r.id))
}

pub fn verify_document(doc: &Value, key: &VerifyingKey, now_unix: i64, host: &str) -> VerifyReport {
    evaluate(doc, key, now_unix, host).report
}

pub fn apply_to_report(
    report_val: &Value,
    exceptions_doc: &Value,
    key: &VerifyingKey,
    now_unix: i64,
    host: &str,
) -> Result<Value> {
    let ev = evaluate(exceptions_doc, key, now_unix, host);
    if !ev.report.signature_valid {
        bail!(
            "refusing to apply exceptions: {}",
            ev.report
                .error
                .as_deref()
                .unwrap_or("invalid signed exception manifest")
        );
    }
    if !ev.report.valid {
        let bad: Vec<String> = ev
            .rules
            .iter()
            .filter(|r| r.status == "invalid")
            .map(|r| {
                format!(
                    "{}: {}",
                    r.rule.id,
                    r.detail.as_deref().unwrap_or("invalid rule")
                )
            })
            .collect();
        bail!(
            "refusing to apply exceptions with invalid rules: {}",
            bad.join("; ")
        );
    }
    let mut obj = report_val
        .as_object()
        .cloned()
        .context("report input must be a JSON object to apply exceptions")?;
    let findings = obj
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let active: Vec<&ExceptionRule> = ev
        .rules
        .iter()
        .filter(|r| r.status == "active")
        .map(|r| &r.rule)
        .collect();
    let mut remaining = Vec::new();
    let mut suppressed = Vec::new();
    for finding in findings {
        let kind = finding.get("kind").and_then(Value::as_str).unwrap_or("");
        let path = finding.get("path").and_then(Value::as_str).unwrap_or("");
        let matched = active
            .iter()
            .find(|rule| (rule.kind == "*" || rule.kind == kind) && glob_match(&rule.path, path));
        match matched {
            Some(rule) => {
                let mut entry = finding.as_object().cloned().unwrap_or_else(|| {
                    let mut m = Map::new();
                    m.insert("finding".to_string(), finding.clone());
                    m
                });
                entry.insert("exception_id".to_string(), json!(rule.id));
                entry.insert("exception_expires_at".to_string(), json!(rule.expires_at));
                entry.insert("exception_reason".to_string(), json!(rule.reason));
                suppressed.push(Value::Object(entry));
            }
            None => remaining.push(finding),
        }
    }
    let recomputed_ok = if !suppressed.is_empty() {
        !remaining.iter().any(|f| {
            matches!(
                f.get("severity").and_then(Value::as_str),
                Some("high" | "critical")
            )
        })
    } else {
        report_val
            .get("ok")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                !remaining.iter().any(|f| {
                    matches!(
                        f.get("severity").and_then(Value::as_str),
                        Some("high" | "critical")
                    )
                })
            })
    };
    obj.insert("ok".to_string(), Value::Bool(recomputed_ok));
    obj.insert("findings".to_string(), Value::Array(remaining));
    obj.insert("suppressed".to_string(), Value::Array(suppressed.clone()));
    obj.insert(
        "exceptions".to_string(),
        json!({
            "schema": EXCEPTIONS_SCHEMA,
            "issuer": ev.report.issuer,
            "key_id": ev.report.key_id,
            "host": host,
            "evaluated_at_unix": now_unix,
            "active": ev.report.active,
            "expired": ev.report.expired,
            "scope_mismatch": ev.report.scope_mismatch,
            "applied": suppressed.len(),
        }),
    );
    Ok(Value::Object(obj))
}

pub fn render_verify_text(report: &VerifyReport) -> String {
    let mut out = if report.valid {
        format!(
            "bhote exceptions: VALID signature (key_id={}, issuer={})\n",
            report.key_id.as_deref().unwrap_or("-"),
            report.issuer.as_deref().unwrap_or("-")
        )
    } else {
        format!(
            "bhote exceptions: INVALID ({})\n",
            report.error.as_deref().unwrap_or("manifest rejected")
        )
    };
    out.push_str(&format!(
        "  active={} expired={} scope_mismatch={} invalid={}\n",
        report.active, report.expired, report.scope_mismatch, report.invalid
    ));
    for e in &report.exceptions {
        out.push_str(&format!(
            "  [{}] {} kind={} path={} expires_at={}{}\n",
            e.status.to_uppercase(),
            e.id,
            e.kind,
            e.path,
            e.expires_at,
            e.detail
                .as_deref()
                .map(|d| format!(" — {d}"))
                .unwrap_or_default()
        ));
    }
    out
}

pub fn now_unix() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

pub fn current_host() -> String {
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(s) = fs::read_to_string(path) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}

pub fn key_id_for(public_key: &str) -> String {
    format!("ed25519-{}", &public_key[..public_key.len().min(16)])
}

pub fn keygen(out_dir: &Path, name: &str, force: bool) -> Result<KeygenInfo> {
    if name.trim().is_empty() || name.contains('/') {
        bail!("key name must be a non-empty file stem without `/`");
    }
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create key directory {}", out_dir.display()))?;
    let private_path: PathBuf = out_dir.join(format!("{name}.key"));
    let public_path: PathBuf = out_dir.join(format!("{name}.pub"));
    if !force && (private_path.exists() || public_path.exists()) {
        bail!(
            "refusing to overwrite existing key files (pass --force): {}, {}",
            private_path.display(),
            public_path.display()
        );
    }
    let mut seed = [0u8; 32];
    {
        let mut urandom = fs::File::open("/dev/urandom")
            .context("open /dev/urandom for exception signing key generation")?;
        urandom
            .read_exact(&mut seed)
            .context("read random seed from /dev/urandom")?;
    }
    let signing = SigningKey::from_bytes(&seed);
    let public_hex = hex_encode(&signing.verifying_key().to_bytes());
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    let mut f = opts
        .open(&private_path)
        .with_context(|| format!("create {}", private_path.display()))?;
    writeln!(f, "{}", hex_encode(&seed))?;
    fs::set_permissions(&private_path, fs::Permissions::from_mode(0o600))?;
    fs::write(&public_path, format!("{public_hex}\n"))
        .with_context(|| format!("write {}", public_path.display()))?;
    Ok(KeygenInfo {
        key_id: key_id_for(&public_hex),
        private_key_path: private_path.display().to_string(),
        public_key_path: public_path.display().to_string(),
        public_key: public_hex,
    })
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = fs::read(path).with_context(|| format!("read private key {}", path.display()))?;
    let bytes = parse_key_material(&raw).with_context(|| {
        format!(
            "invalid Ed25519 private key in {} (expected 32 raw bytes or 64 hex chars)",
            path.display()
        )
    })?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn load_verifying_key(spec: &str) -> Result<VerifyingKey> {
    let trimmed = spec.trim();
    let bytes = if !trimmed.is_empty()
        && trimmed.len() >= 64
        && trimmed.chars().all(|c| c.is_ascii_hexdigit())
    {
        hex_decode::<32>(trimmed).map_err(|e| anyhow!("invalid public key hex: {e}"))?
    } else {
        let path = Path::new(trimmed);
        let raw = fs::read(path)
            .with_context(|| format!("read public key `{trimmed}` (or provide 64 hex chars)"))?;
        parse_key_material(&raw).with_context(|| {
            format!(
                "invalid Ed25519 public key in {} (expected 32 raw bytes or 64 hex chars)",
                path.display()
            )
        })?
    };
    VerifyingKey::from_bytes(&bytes).map_err(|e| anyhow!("invalid Ed25519 public key: {e}"))
}

fn parse_key_material(raw: &[u8]) -> Result<[u8; 32]> {
    let text = std::str::from_utf8(raw).ok().map(str::trim);
    if let Some(hex) = text
        && hex.len() == 64
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return hex_decode::<32>(hex);
    }
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    bail!("expected 32 raw bytes or 64 hex characters")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    let trimmed = text.trim();
    let trimmed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if trimmed.len() != N * 2 {
        bail!("expected {} hex characters, got {}", N * 2, trimmed.len());
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; N];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0]).ok_or_else(|| anyhow!("non-hex character"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| anyhow!("non-hex character"))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_expiry_boundary(text: &str) -> Result<i64> {
    let trimmed = text.trim();
    if trimmed.len() == 10 {
        let midnight = parse_utc_timestamp(trimmed)?;
        return midnight
            .checked_add(86_400)
            .context("expiry timestamp overflow");
    }
    parse_utc_timestamp(trimmed)
}

pub fn parse_utc_timestamp(text: &str) -> Result<i64> {
    let s = text.trim();
    let b = s.as_bytes();
    if b.len() != 10 && b.len() < 20 {
        bail!("expected YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ");
    }
    if b[4] != b'-' || b[7] != b'-' {
        bail!("expected YYYY-MM-DD prefix");
    }
    let year = parse_digits(&b[0..4])? as i64;
    let month = parse_digits(&b[5..7])? as i64;
    let day = parse_digits(&b[8..10])? as i64;
    if !(1970..=9999).contains(&year) {
        bail!("year out of range (1970..=9999)");
    }
    if !(1..=12).contains(&month) {
        bail!("month out of range");
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        bail!("day out of range for {year:04}-{month:02}");
    }
    let mut secs = days_from_civil(year, month, day) * 86_400;
    if b.len() == 10 {
        return Ok(secs);
    }
    if b[10] != b'T' && b[10] != b't' {
        bail!("expected `T` between date and time");
    }
    if b[13] != b':' || b[16] != b':' {
        bail!("expected HH:MM:SS");
    }
    let hour = parse_digits(&b[11..13])? as i64;
    let minute = parse_digits(&b[14..16])? as i64;
    let second = parse_digits(&b[17..19])? as i64;
    if hour > 23 || minute > 59 || second > 59 {
        bail!("time out of range");
    }
    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == start {
            bail!("fractional seconds missing digits");
        }
    }
    if idx >= b.len() || (b[idx] != b'Z' && b[idx] != b'z') {
        bail!("timestamp must be UTC and end with `Z`");
    }
    if idx + 1 != b.len() {
        bail!("trailing characters after UTC timestamp");
    }
    secs += hour * 3600 + minute * 60 + second;
    Ok(secs)
}

fn parse_digits(bytes: &[u8]) -> Result<u32> {
    if !bytes.iter().all(u8::is_ascii_digit) {
        bail!("expected digits");
    }
    let mut n = 0u32;
    for b in bytes {
        n = n * 10 + u32::from(b - b'0');
    }
    Ok(n)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' => {
                if i + 1 < p.len() && p[i + 1] == '*' {
                    if i + 2 < p.len() && p[i + 2] == '/' {
                        tokens.push(Token::DoubleStarSlash);
                        i += 3;
                    } else {
                        tokens.push(Token::DoubleStar);
                        i += 2;
                    }
                } else {
                    tokens.push(Token::Star);
                    i += 1;
                }
            }
            '?' => {
                tokens.push(Token::Question);
                i += 1;
            }
            c => {
                tokens.push(Token::Literal(c));
                i += 1;
            }
        }
    }
    let mut memo = vec![vec![None; s.len() + 1]; tokens.len() + 1];
    glob_match_rec(&tokens, 0, &s, 0, &mut memo)
}

#[derive(Clone, Copy)]
enum Token {
    Literal(char),
    Question,
    Star,
    DoubleStar,
    DoubleStarSlash,
}

fn glob_match_rec(
    tokens: &[Token],
    ti: usize,
    s: &[char],
    si: usize,
    memo: &mut [Vec<Option<bool>>],
) -> bool {
    if let Some(cached) = memo[ti][si] {
        return cached;
    }
    let result = if ti == tokens.len() {
        si == s.len()
    } else {
        match tokens[ti] {
            Token::Literal(c) => {
                si < s.len() && s[si] == c && glob_match_rec(tokens, ti + 1, s, si + 1, memo)
            }
            Token::Question => {
                si < s.len() && s[si] != '/' && glob_match_rec(tokens, ti + 1, s, si + 1, memo)
            }
            Token::Star => {
                glob_match_rec(tokens, ti + 1, s, si, memo)
                    || (si < s.len() && s[si] != '/' && glob_match_rec(tokens, ti, s, si + 1, memo))
            }
            Token::DoubleStar => {
                glob_match_rec(tokens, ti + 1, s, si, memo)
                    || (si < s.len() && glob_match_rec(tokens, ti, s, si + 1, memo))
            }
            Token::DoubleStarSlash => {
                if glob_match_rec(tokens, ti + 1, s, si, memo) {
                    true
                } else {
                    let mut j = si;
                    while j < s.len() && s[j] != '/' {
                        j += 1;
                    }
                    j > si && j < s.len() && glob_match_rec(tokens, ti, s, j + 1, memo)
                }
            }
        }
    };
    memo[ti][si] = Some(result);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> (SigningKey, VerifyingKey) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let verifying = signing.verifying_key();
        (signing, verifying)
    }

    fn manifest(rules: Value) -> Value {
        json!({
            "schema": EXCEPTIONS_SCHEMA,
            "issuer": "security-team",
            "issued_at": "2026-01-01T00:00:00Z",
            "exceptions": rules,
        })
    }

    fn rule(id: &str, kind: &str, path: &str, expires_at: &str) -> Value {
        json!({
            "id": id,
            "kind": kind,
            "path": path,
            "reason": "reviewed exception",
            "expires_at": expires_at,
        })
    }

    #[test]
    fn sign_verify_apply_and_expiry() {
        let (signing, verifying) = keypair();
        let doc = manifest(json!([
            rule("EX-1", "elf_binary", "vendor/**", "2026-06-30"),
            rule(
                "EX-2",
                "script_executable",
                "tools/*.sh",
                "2025-01-01T00:00:00Z"
            )
        ]));
        let signed = sign_document(&doc, &signing, Some("test-key")).unwrap();
        let now = parse_utc_timestamp("2026-02-01T00:00:00Z").unwrap();
        let report = verify_document(&signed, &verifying, now, "build-01");
        assert!(report.signature_valid && report.valid);
        assert_eq!((report.active, report.expired), (1, 1));
        assert_eq!(report.exceptions[0].status, "active");
        assert_eq!(report.exceptions[1].status, "expired");

        let report_input = json!({
            "ok": false,
            "findings": [
                {"kind": "elf_binary", "severity": "high", "path": "vendor/lib/a.so", "evidence": "ELF"},
                {"kind": "elf_binary", "severity": "high", "path": "bin/bhote", "evidence": "ELF"},
                {"kind": "script_executable", "severity": "medium", "path": "tools/run.sh", "evidence": "sh"}
            ]
        });
        let applied = apply_to_report(&report_input, &signed, &verifying, now, "build-01").unwrap();
        assert_eq!(applied["findings"].as_array().unwrap().len(), 2);
        assert_eq!(applied["suppressed"].as_array().unwrap().len(), 1);
        assert_eq!(applied["suppressed"][0]["exception_id"], "EX-1");
        assert_eq!(applied["ok"], false);
        assert_eq!(applied["exceptions"]["active"], 1);
        assert_eq!(applied["exceptions"]["expired"], 1);

        let all_suppressed = json!({
            "ok": false,
            "findings": [
                {"kind": "elf_binary", "severity": "high", "path": "vendor/lib/a.so", "evidence": "ELF"}
            ]
        });
        let applied =
            apply_to_report(&all_suppressed, &signed, &verifying, now, "build-01").unwrap();
        assert_eq!(applied["ok"], true);
        assert_eq!(applied["findings"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn tampering_and_wrong_key_are_rejected() {
        let (signing, verifying) = keypair();
        let doc = manifest(json!([rule(
            "EX-1",
            "elf_binary",
            "vendor/**",
            "2026-06-30"
        )]));
        let signed = sign_document(&doc, &signing, None).unwrap();
        let now = parse_utc_timestamp("2026-02-01T00:00:00Z").unwrap();
        assert!(verify_document(&signed, &verifying, now, "h").signature_valid);

        let mut tampered = signed.clone();
        tampered["exceptions"][0]["path"] = json!("**");
        let rep = verify_document(&tampered, &verifying, now, "h");
        assert!(!rep.signature_valid && !rep.valid);
        assert!(
            apply_to_report(
                &json!({"ok": true, "findings": []}),
                &tampered,
                &verifying,
                now,
                "h"
            )
            .is_err()
        );

        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert!(!verify_document(&signed, &other, now, "h").signature_valid);
    }

    #[test]
    fn host_scope_glob_and_timestamp_boundaries() {
        let (signing, verifying) = keypair();
        let mut r = rule("EX-1", "*", "var/cache/**", "2026-06-30");
        r.as_object_mut()
            .unwrap()
            .insert("host".into(), json!("ci-*"));
        let signed = sign_document(&manifest(json!([r])), &signing, None).unwrap();
        let before_boundary = parse_utc_timestamp("2026-06-29T23:59:59Z").unwrap();
        let at_boundary = parse_utc_timestamp("2026-07-01T00:00:00Z").unwrap();
        let rep = verify_document(&signed, &verifying, before_boundary, "ci-runner-3");
        assert_eq!(rep.exceptions[0].status, "active");
        let rep = verify_document(&signed, &verifying, before_boundary, "laptop");
        assert_eq!(rep.exceptions[0].status, "scope_mismatch");
        assert_eq!(rep.scope_mismatch, 1);
        let rep = verify_document(&signed, &verifying, at_boundary, "ci-runner-3");
        assert_eq!(rep.exceptions[0].status, "expired");

        assert!(glob_match("vendor/**", "vendor/a/b"));
        assert!(glob_match("vendor/**", "vendor/"));
        assert!(!glob_match("vendor/*", "vendor/a/b"));
        assert!(glob_match("**/*.so", "lib/x.so"));
        assert!(glob_match("**/*.so", "a/b/x.so"));
        assert!(!glob_match("**/*.so", "x.so.bak"));
        assert!(glob_match("a/**/b", "a/b"));
        assert!(glob_match("a/**/b", "a/x/y/b"));
        assert!(!glob_match("a/**/b", "a/xb"));
        assert!(glob_match("foo?.txt", "foo1.txt"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn malformed_rules_and_duplicate_ids_fail_closed() {
        let (signing, verifying) = keypair();
        let doc = manifest(json!([
            rule("EX-1", "elf_binary", "vendor/**", "not-a-date"),
            rule("EX-2", "elf_binary", "vendor/**", "2026-06-30")
        ]));
        assert!(sign_document(&doc, &signing, None).is_err());
        let unsigned = unsigned_value(&doc).unwrap();
        let sig = signing.sign(&signed_message(&unsigned));
        let mut signed = unsigned;
        signed.as_object_mut().unwrap().insert(
            "signature".to_string(),
            json!({
                "alg": "ed25519",
                "key_id": "test",
                "value": hex_encode(&sig.to_bytes())
            }),
        );
        let now = parse_utc_timestamp("2026-02-01T00:00:00Z").unwrap();
        let rep = verify_document(&signed, &verifying, now, "h");
        assert!(rep.signature_valid);
        assert!(!rep.valid);
        assert_eq!(rep.invalid, 1);
        assert!(
            apply_to_report(
                &json!({"ok": true, "findings": []}),
                &signed,
                &verifying,
                now,
                "h"
            )
            .is_err()
        );

        let dup = manifest(json!([
            rule("EX-1", "elf_binary", "vendor/**", "2026-06-30"),
            rule("EX-1", "elf_binary", "vendor/**", "2026-06-30")
        ]));
        assert!(sign_document(&dup, &signing, None).is_err());
    }

    #[test]
    fn canonical_json_is_key_order_independent() {
        let a = json!({"b": 1, "a": {"z": [true, null], "y": "x"}, "c": 2});
        let b = json!({"c": 2, "a": {"y": "x", "z": [true, null]}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(
            canonical_json(&a),
            r#"{"a":{"y":"x","z":[true,null]},"b":1,"c":2}"#
        );
    }

    #[test]
    fn keygen_sign_load_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("bhote-exceptions-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let info = keygen(&dir, "test", false).unwrap();
        let mode = fs::metadata(&info.private_key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(keygen(&dir, "test", false).is_err());
        let signing = load_signing_key(Path::new(&info.private_key_path)).unwrap();
        let verifying = load_verifying_key(&info.public_key_path).unwrap();
        assert_eq!(signing.verifying_key().to_bytes(), verifying.to_bytes());
        let doc = manifest(json!([rule(
            "EX-1",
            "elf_binary",
            "vendor/**",
            "2099-01-01"
        )]));
        let signed = sign_document(&doc, &signing, None).unwrap();
        let now = parse_utc_timestamp("2026-02-01T00:00:00Z").unwrap();
        assert!(verify_document(&signed, &verifying, now, "h").valid);
        let _ = fs::remove_dir_all(&dir);
    }
}
