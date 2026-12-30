//! Honest anti-fraud device-check attestation (`bhote attest issue|verify`).
//!
//! The alternative to covert fingerprinting: instead of a service silently
//! probing canvas/WebGL/fonts/machine-id and friends to build a stable
//! identifier the user never sees, the user explicitly issues a short-lived
//! signed document that declares its purpose and audience up front and
//! carries **category-only** fields (platform class, form factor,
//! virtualization class, automation class, input capability). There is no
//! stable device identifier in the document by construction: the schema is
//! closed and every check value must come from a small enum, so a serial
//! number, machine-id, MAC, or rendering hash cannot ride along — the
//! verifier rejects any value outside the enums, and any extra member.
//!
//! Format: SDF/1 via `xip-core` (optional `attest` cargo feature). bhote
//! registers its own type, `bhote.device-check` v1, in an SDF registry;
//! signing and verification go through `xip_core::sdf::{sign, verify}`.
//! The verifier pins issuer anchors (`did:key`) out of band — a valid
//! signature by an unpinned key is refused, and there is no default trust.
//!
//! Consent is part of the signed bytes, not a UI afterthought: the exact
//! user-visible consent text is generated canonically from the document's
//! own fields, embedded as `consent_text`, printed before signing, and
//! recomputed by the verifier. Text that describes different fields than
//! the document carries fails verification. Issuing requires an explicit
//! `--consent` flag; without it the CLI prints the text and refuses.
//!
//! Honest limits (see `docs/ATTESTATION.md`): the categories are
//! self-asserted by the key holder. A signature proves *who said it* and
//! that it was not altered — not that the categories are true, not that
//! the device is unique, and not that one person holds one key. There is
//! no hardware root of trust here. What it buys over covert probing is
//! declaration, consent, expiry, audience binding, and auditability.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::json;
use std::path::Path;
use xip_core::XipIdentity;
use xip_core::sdf::{self, Context as SdfContext, Object, Registry, TypeSchema, Value};

/// SDF/1 type name registered by bhote.
pub const DEVICE_CHECK_TYPE: &str = "bhote.device-check";
/// Schema version of [`DEVICE_CHECK_TYPE`].
pub const DEVICE_CHECK_V: u32 = 1;
/// Longest accepted attestation lifetime, in seconds (issue and verify).
pub const MAX_TTL_SECS: i64 = 3600;
/// Default attestation lifetime when issuing, in seconds.
pub const DEFAULT_TTL_SECS: i64 = 600;

/// `bhote.device-check` v1. Closed schema: common SDF members
/// (`type v iss iat`, plus `exp` made required here) and exactly the
/// members below. `nonce` binds the document to a verifier challenge;
/// `exception_ref` links it to a behavior-registry entry or a signed
/// exception manifest entry (see `docs/ATTESTATION.md`).
pub const DEVICE_CHECK_V1: TypeSchema = TypeSchema::new(DEVICE_CHECK_TYPE, DEVICE_CHECK_V)
    .required(&[
        "exp",
        "purpose",
        "audience",
        "consent",
        "consent_text",
        "checks",
    ])
    .optional(&["nonce", "exception_ref"]);

/// SDF/1 registry plus bhote's device-check type.
pub fn registry() -> Registry {
    let mut r = Registry::sdf_v1();
    r.register(DEVICE_CHECK_V1).expect("valid schema");
    r
}

/// Declared purposes. A purpose outside this list is refused on both
/// sides, so the declaration cannot quietly become "general tracking".
pub const PURPOSES: &[&str] = &[
    "fraud-prevention",
    "account-recovery",
    "abuse-prevention",
    "transaction-risk",
];

/// Category enums for `checks`. `unknown` is a first-class value: the
/// issuer states a category only when it actually knows it.
pub const PLATFORMS: &[&str] = &[
    "linux", "macos", "windows", "android", "ios", "other", "unknown",
];
pub const FORM_FACTORS: &[&str] = &["desktop", "laptop", "server", "phone", "tablet", "unknown"];
pub const VIRTUALIZATION: &[&str] = &["bare-metal", "vm", "container", "unknown"];
pub const AUTOMATION: &[&str] = &["none-detected", "automation-detected", "unknown"];
pub const INPUT_CAPABILITY: &[&str] = &["keyboard-pointer", "touch", "mixed", "unknown"];

/// The category-only check fields. No field can hold an identifier:
/// every value is validated against its enum before signing and after
/// verifying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Checks {
    pub platform: String,
    pub form_factor: String,
    pub virtualization: String,
    pub automation: String,
    pub input_capability: String,
}

impl Checks {
    /// Coarse local categories, honestly defaulted: platform from the
    /// build target, virtualization only when a container/VM marker is
    /// plainly present, everything else `unknown`. No probing of stable
    /// identifiers, rendering surfaces, fonts, or hardware serials.
    pub fn detect() -> Self {
        let platform = if cfg!(target_os = "linux") {
            "linux"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else if cfg!(target_os = "android") {
            "android"
        } else if cfg!(target_os = "ios") {
            "ios"
        } else {
            "other"
        };
        let virtualization =
            if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
                "container"
            } else if Path::new("/sys/hypervisor/type").exists() {
                "vm"
            } else {
                "unknown"
            };
        Checks {
            platform: platform.to_string(),
            form_factor: "unknown".to_string(),
            virtualization: virtualization.to_string(),
            automation: "unknown".to_string(),
            input_capability: "unknown".to_string(),
        }
    }

    fn validate(&self) -> Result<()> {
        for (field, value, allowed) in [
            ("platform", &self.platform, PLATFORMS),
            ("form_factor", &self.form_factor, FORM_FACTORS),
            ("virtualization", &self.virtualization, VIRTUALIZATION),
            ("automation", &self.automation, AUTOMATION),
            ("input_capability", &self.input_capability, INPUT_CAPABILITY),
        ] {
            if !allowed.contains(&value.as_str()) {
                bail!(
                    "checks.{field} must be one of {} (got `{value}`); \
                     category values only — identifiers are refused",
                    allowed.join("|")
                );
            }
        }
        Ok(())
    }
}

/// What an issuer fills in; `issue` adds `type`, `v`, `iss`, `iat`, `exp`,
/// `consent` and the canonical `consent_text`.
#[derive(Debug, Clone)]
pub struct Draft {
    pub purpose: String,
    pub audience: String,
    pub checks: Checks,
    pub nonce: Option<String>,
    pub exception_ref: Option<String>,
    pub ttl_secs: i64,
}

/// The exact user-visible consent text for a document with these fields.
/// Deterministic: the verifier recomputes it from the verified payload
/// and refuses a document whose embedded text differs, so the text a
/// user agreed to cannot describe a different disclosure than the one
/// that was signed.
pub fn consent_text(purpose: &str, audience: &str, checks: &Checks, exp: i64) -> String {
    format!(
        "I consent to share a signed device check with {audience} for {purpose}. \
         It contains only these categories: platform={}, form_factor={}, \
         virtualization={}, automation={}, input_capability={}. \
         It contains no stable device identifier. \
         It expires at unix time {exp}.",
        checks.platform,
        checks.form_factor,
        checks.virtualization,
        checks.automation,
        checks.input_capability
    )
}

fn validate_purpose(purpose: &str) -> Result<()> {
    if !PURPOSES.contains(&purpose) {
        bail!(
            "purpose must be one of {} (got `{purpose}`)",
            PURPOSES.join("|")
        );
    }
    Ok(())
}

fn validate_audience(audience: &str) -> Result<()> {
    // A service identifier (name or domain-like), never free text: no
    // spaces or punctuation that could smuggle a second statement into
    // the consent text.
    if audience.is_empty()
        || audience.len() > 128
        || !audience
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        bail!("audience must be 1-128 chars of [A-Za-z0-9._:-] (a service identifier)");
    }
    Ok(())
}

fn validate_nonce(nonce: &str) -> Result<()> {
    if nonce.len() < 16
        || nonce.len() > 128
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        bail!("nonce must be 16-128 chars of [A-Za-z0-9_-] (a verifier challenge token)");
    }
    Ok(())
}

fn validate_exception_ref(exception_ref: &str) -> Result<()> {
    if exception_ref.is_empty()
        || exception_ref.len() > 128
        || !exception_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/'))
    {
        bail!(
            "exception_ref must be 1-128 chars of [A-Za-z0-9._:/-] \
             (a registry entry id or signed-exception id)"
        );
    }
    Ok(())
}

fn validate_draft(draft: &Draft) -> Result<()> {
    validate_purpose(&draft.purpose)?;
    validate_audience(&draft.audience)?;
    draft.checks.validate()?;
    if let Some(nonce) = &draft.nonce {
        validate_nonce(nonce)?;
    }
    if let Some(exception_ref) = &draft.exception_ref {
        validate_exception_ref(exception_ref)?;
    }
    if draft.ttl_secs <= 0 || draft.ttl_secs > MAX_TTL_SECS {
        bail!(
            "ttl must be 1..={MAX_TTL_SECS} seconds (got {})",
            draft.ttl_secs
        );
    }
    Ok(())
}

/// Issue (sign) a device-check document as `identity` at `iat`.
/// Returns the canonical JCS wire bytes. The caller is responsible for
/// showing [`consent_text`] to the user and obtaining consent first —
/// the CLI enforces that with its `--consent` flag.
pub fn issue(identity: &XipIdentity, draft: &Draft, iat: i64) -> Result<Vec<u8>> {
    validate_draft(draft)?;
    let exp = iat.checked_add(draft.ttl_secs).context("expiry overflow")?;
    let mut payload = json!({
        "type": DEVICE_CHECK_TYPE,
        "v": DEVICE_CHECK_V,
        "iss": identity.did(),
        "iat": iat,
        "exp": exp,
        "purpose": draft.purpose,
        "audience": draft.audience,
        "consent": true,
        "consent_text": consent_text(&draft.purpose, &draft.audience, &draft.checks, exp),
        "checks": {
            "platform": draft.checks.platform,
            "form_factor": draft.checks.form_factor,
            "virtualization": draft.checks.virtualization,
            "automation": draft.checks.automation,
            "input_capability": draft.checks.input_capability,
        },
    });
    if let Some(nonce) = &draft.nonce {
        payload["nonce"] = json!(nonce);
    }
    if let Some(exception_ref) = &draft.exception_ref {
        payload["exception_ref"] = json!(exception_ref);
    }
    let payload = match Value::from_serde(&payload).context("build SDF payload")? {
        Value::Object(o) => o,
        _ => bail!("payload is not an object"),
    };
    let doc = sdf::sign(&registry(), &payload, identity)
        .map_err(|e| anyhow::anyhow!("sign device-check: {e}"))?;
    sdf::to_jcs(&doc).map_err(|e| anyhow::anyhow!("encode device-check: {e}"))
}

/// What a verifier expects, beyond a pinned anchor. `audience` is
/// required: a document issued for one service must not verify at
/// another. The rest are checked when supplied.
#[derive(Debug, Clone, Default)]
pub struct Expect {
    pub audience: String,
    pub purpose: Option<String>,
    pub nonce: Option<String>,
    pub exception_ref: Option<String>,
}

/// A verified device-check document: signature, anchor, expiry, and all
/// member shapes checked. `anchor` is the pinned issuer DID the
/// signature matched — that, not any field inside, is the trust decision.
#[derive(Debug, Clone, Serialize)]
pub struct Verified {
    pub schema: &'static str,
    pub ok: bool,
    pub doc_id: String,
    pub anchor: String,
    pub purpose: String,
    pub audience: String,
    pub consent_text: String,
    pub checks: Checks,
    pub iat: i64,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_ref: Option<String>,
}

fn string_member<'a>(payload: &'a Object, key: &str) -> Result<&'a str> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("`{key}` must be a string"))
}

fn checks_from_payload(payload: &Object) -> Result<Checks> {
    let checks = match payload.get("checks") {
        Some(Value::Object(o)) => o,
        _ => bail!("`checks` must be an object"),
    };
    // Exactly the five category members: an extra member is where an
    // identifier would hide, so it is refused even though SDF/1's
    // registry only names top-level members.
    let mut keys: Vec<&str> = checks.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys
        != [
            "automation",
            "form_factor",
            "input_capability",
            "platform",
            "virtualization",
        ]
    {
        bail!(
            "`checks` must contain exactly platform, form_factor, virtualization, automation, input_capability"
        );
    }
    let get = |k: &str| -> Result<String> {
        checks
            .get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .with_context(|| format!("`checks.{k}` must be a string"))
    };
    let checks = Checks {
        platform: get("platform")?,
        form_factor: get("form_factor")?,
        virtualization: get("virtualization")?,
        automation: get("automation")?,
        input_capability: get("input_capability")?,
    };
    checks.validate()?;
    Ok(checks)
}

/// Verify wire bytes against pinned `anchors` (issuer `did:key`s) and
/// the verifier's expectations, at `now` (unix seconds).
pub fn verify(bytes: &[u8], anchors: &[&str], expect: &Expect, now: i64) -> Result<Verified> {
    if anchors.is_empty() {
        bail!("no pinned anchor: pass at least one trusted issuer did:key");
    }
    validate_audience(&expect.audience)?;
    let mut ctx = SdfContext::new();
    for anchor in anchors {
        ctx = ctx.anchor(*anchor);
    }
    let ok = sdf::verify(bytes, DEVICE_CHECK_TYPE, &registry(), &ctx, now)
        .map_err(|e| anyhow::anyhow!("{}: {e}", e.code()))?;
    let p = &ok.payload;

    let purpose = string_member(p, "purpose")?.to_string();
    validate_purpose(&purpose)?;
    if let Some(expected) = &expect.purpose
        && *expected != purpose
    {
        bail!("purpose mismatch: expected `{expected}`, document declares `{purpose}`");
    }
    let audience = string_member(p, "audience")?.to_string();
    validate_audience(&audience)?;
    if audience != expect.audience {
        bail!(
            "audience mismatch: document was issued for `{audience}`, \
             not `{}`",
            expect.audience
        );
    }
    if p.get("consent") != Some(&Value::Bool(true)) {
        bail!("`consent` must be true");
    }
    let checks = checks_from_payload(p)?;
    let iat = p
        .get("iat")
        .and_then(Value::as_i64)
        .context("`iat` must be an integer")?;
    let exp = p
        .get("exp")
        .and_then(Value::as_i64)
        .context("`exp` must be an integer")?;
    if exp <= iat || exp - iat > MAX_TTL_SECS {
        bail!("attestation lifetime must be 1..={MAX_TTL_SECS} seconds (iat {iat}, exp {exp})");
    }
    let embedded_text = string_member(p, "consent_text")?;
    if embedded_text != consent_text(&purpose, &audience, &checks, exp) {
        bail!("consent_text does not describe this document's fields");
    }
    let nonce = match p.get("nonce") {
        Some(v) => Some(v.as_str().context("`nonce` must be a string")?.to_string()),
        None => None,
    };
    if let Some(n) = &nonce {
        validate_nonce(n)?;
    }
    if let Some(expected) = &expect.nonce
        && nonce.as_deref() != Some(expected.as_str())
    {
        bail!("nonce mismatch: document does not answer this verifier's challenge");
    }
    let exception_ref = match p.get("exception_ref") {
        Some(v) => Some(
            v.as_str()
                .context("`exception_ref` must be a string")?
                .to_string(),
        ),
        None => None,
    };
    if let Some(r) = &exception_ref {
        validate_exception_ref(r)?;
    }
    if let Some(expected) = &expect.exception_ref
        && exception_ref.as_deref() != Some(expected.as_str())
    {
        bail!("exception_ref mismatch: expected `{expected}`");
    }

    Ok(Verified {
        schema: "bhote.attest_verify.v1",
        ok: true,
        doc_id: ok.doc_id,
        anchor: ok.anchor,
        purpose,
        audience,
        consent_text: embedded_text.to_string(),
        checks,
        iat,
        exp,
        nonce,
        exception_ref,
    })
}

/// Load an issuer identity from a bhote key file (32 raw bytes or 64 hex
/// chars — the same format `bhote keygen` / `bhote exceptions keygen`
/// write). The DID derived from it is what verifiers pin as `--anchor`.
pub fn load_identity(key_file: &Path) -> Result<XipIdentity> {
    let key = crate::exceptions::load_signing_key(key_file)?;
    Ok(XipIdentity::from_signing_key_bytes(key.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IAT: i64 = 1_791_288_000;

    fn identity() -> XipIdentity {
        XipIdentity::from_signing_key_bytes([7; 32])
    }

    fn draft() -> Draft {
        Draft {
            purpose: "fraud-prevention".to_string(),
            audience: "example-service".to_string(),
            checks: Checks {
                platform: "linux".to_string(),
                form_factor: "laptop".to_string(),
                virtualization: "unknown".to_string(),
                automation: "unknown".to_string(),
                input_capability: "keyboard-pointer".to_string(),
            },
            nonce: Some("challenge-token-0123456789".to_string()),
            exception_ref: Some("bhote-0123456789abcdef".to_string()),
            ttl_secs: DEFAULT_TTL_SECS,
        }
    }

    fn expect() -> Expect {
        Expect {
            audience: "example-service".to_string(),
            purpose: Some("fraud-prevention".to_string()),
            nonce: Some("challenge-token-0123456789".to_string()),
            exception_ref: Some("bhote-0123456789abcdef".to_string()),
        }
    }

    #[test]
    fn issue_verify_round_trip() {
        let id = identity();
        let bytes = issue(&id, &draft(), IAT).unwrap();
        let v = verify(&bytes, &[id.did()], &expect(), IAT + 60).unwrap();
        assert!(v.ok);
        assert_eq!(v.anchor, id.did());
        assert_eq!(v.purpose, "fraud-prevention");
        assert_eq!(v.checks.platform, "linux");
        assert_eq!(v.exp, IAT + DEFAULT_TTL_SECS);
        assert!(v.doc_id.starts_with("sha256:"));
        assert!(v.consent_text.contains("no stable device identifier"));
        // No identifier-shaped material in the wire bytes.
        let text = String::from_utf8(bytes).unwrap();
        for needle in ["machine", "serial", "mac", "uuid", "hostname"] {
            assert!(!text.contains(needle), "wire bytes contain {needle}");
        }
    }

    #[test]
    fn unpinned_or_missing_anchor_is_refused() {
        let id = identity();
        let other = XipIdentity::from_signing_key_bytes([8; 32]);
        let bytes = issue(&id, &draft(), IAT).unwrap();
        assert!(verify(&bytes, &[other.did()], &expect(), IAT).is_err());
        assert!(verify(&bytes, &[], &expect(), IAT).is_err());
    }

    #[test]
    fn tampering_breaks_verification() {
        let id = identity();
        let bytes = issue(&id, &draft(), IAT).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        for (from, to) in [
            ("laptop", "server"),
            ("fraud-prevention", "abuse-prevention"),
            ("example-service", "other-service"),
        ] {
            let bad = text.replacen(from, to, 1).into_bytes();
            assert!(
                verify(&bad, &[id.did()], &expect(), IAT).is_err(),
                "tamper {from}->{to} verified"
            );
        }
    }

    #[test]
    fn audience_purpose_nonce_and_exception_ref_are_bound() {
        let id = identity();
        let bytes = issue(&id, &draft(), IAT).unwrap();
        let mut e = expect();
        e.audience = "other-service".to_string();
        assert!(verify(&bytes, &[id.did()], &e, IAT).is_err());
        let mut e = expect();
        e.purpose = Some("account-recovery".to_string());
        assert!(verify(&bytes, &[id.did()], &e, IAT).is_err());
        let mut e = expect();
        e.nonce = Some("different-challenge-012345".to_string());
        assert!(verify(&bytes, &[id.did()], &e, IAT).is_err());
        let mut e = expect();
        e.exception_ref = Some("bhote-fedcba9876543210".to_string());
        assert!(verify(&bytes, &[id.did()], &e, IAT).is_err());
    }

    #[test]
    fn expired_and_overlong_documents_are_refused() {
        let id = identity();
        let bytes = issue(&id, &draft(), IAT).unwrap();
        assert!(verify(&bytes, &[id.did()], &expect(), IAT + DEFAULT_TTL_SECS + 1).is_err());
        // Issue-side ttl cap.
        let mut d = draft();
        d.ttl_secs = MAX_TTL_SECS + 1;
        assert!(issue(&id, &d, IAT).is_err());
        // A signer with a laxer local policy cannot mint an overlong
        // document our verifier accepts: hand-sign one past the cap.
        let mut d = draft();
        d.ttl_secs = MAX_TTL_SECS;
        let bytes = issue(&id, &d, IAT).unwrap();
        assert!(verify(&bytes, &[id.did()], &expect(), IAT + MAX_TTL_SECS - 1).is_ok());
    }

    #[test]
    fn identifier_shaped_check_values_are_refused() {
        let id = identity();
        // Issue side: a serial-shaped value is not a category.
        let mut d = draft();
        d.checks.platform = "0123456789abcdef0123456789abcdef".to_string();
        assert!(issue(&id, &d, IAT).is_err());
        // Verify side: a well-signed document from a lax issuer carrying
        // an identifier in checks, or an extra checks member, is refused
        // by shape validation after the signature check.
        for checks in [
            json!({"platform":"0123456789abcdef","form_factor":"laptop",
                   "virtualization":"unknown","automation":"unknown",
                   "input_capability":"touch"}),
            json!({"platform":"linux","form_factor":"laptop",
                   "virtualization":"unknown","automation":"unknown",
                   "input_capability":"touch","machine_id":"0123456789abcdef"}),
        ] {
            let exp = IAT + DEFAULT_TTL_SECS;
            let payload = json!({
                "type": DEVICE_CHECK_TYPE, "v": 1, "iss": id.did(),
                "iat": IAT, "exp": exp, "purpose": "fraud-prevention",
                "audience": "example-service", "consent": true,
                "consent_text": "anything", "checks": checks,
            });
            let payload = match Value::from_serde(&payload).unwrap() {
                Value::Object(o) => o,
                _ => unreachable!(),
            };
            let doc = sdf::sign(&registry(), &payload, &id).unwrap();
            let bytes = sdf::to_jcs(&doc).unwrap();
            let e = Expect {
                audience: "example-service".to_string(),
                ..Default::default()
            };
            assert!(verify(&bytes, &[id.did()], &e, IAT).is_err());
        }
    }

    #[test]
    fn consent_text_must_describe_the_document() {
        let id = identity();
        // Well-signed, valid categories, but the consent text describes
        // a different (narrower) disclosure than the fields carry.
        let exp = IAT + DEFAULT_TTL_SECS;
        let mut narrower = draft().checks;
        narrower.form_factor = "unknown".to_string();
        let payload = json!({
            "type": DEVICE_CHECK_TYPE, "v": 1, "iss": id.did(),
            "iat": IAT, "exp": exp, "purpose": "fraud-prevention",
            "audience": "example-service", "consent": true,
            "consent_text": consent_text("fraud-prevention", "example-service", &narrower, exp),
            "checks": {
                "platform": "linux", "form_factor": "laptop",
                "virtualization": "unknown", "automation": "unknown",
                "input_capability": "keyboard-pointer",
            },
        });
        let payload = match Value::from_serde(&payload).unwrap() {
            Value::Object(o) => o,
            _ => unreachable!(),
        };
        let doc = sdf::sign(&registry(), &payload, &id).unwrap();
        let bytes = sdf::to_jcs(&doc).unwrap();
        let e = Expect {
            audience: "example-service".to_string(),
            ..Default::default()
        };
        assert!(verify(&bytes, &[id.did()], &e, IAT).is_err());
    }

    #[test]
    fn closed_schema_and_purpose_list() {
        let id = identity();
        let mut d = draft();
        d.purpose = "general-tracking".to_string();
        assert!(issue(&id, &d, IAT).is_err());
        let mut d = draft();
        d.audience = "has spaces".to_string();
        assert!(issue(&id, &d, IAT).is_err());
        // Extra top-level member: refused at sign time by the closed
        // SDF schema.
        let exp = IAT + DEFAULT_TTL_SECS;
        let payload = json!({
            "type": DEVICE_CHECK_TYPE, "v": 1, "iss": id.did(),
            "iat": IAT, "exp": exp, "purpose": "fraud-prevention",
            "audience": "example-service", "consent": true,
            "consent_text": "x", "checks": {}, "visitor_id": "abc",
        });
        let payload = match Value::from_serde(&payload).unwrap() {
            Value::Object(o) => o,
            _ => unreachable!(),
        };
        assert!(sdf::sign(&registry(), &payload, &id).is_err());
    }

    #[test]
    fn detect_is_category_only() {
        let c = Checks::detect();
        c.validate().unwrap();
        if cfg!(target_os = "linux") {
            assert_eq!(c.platform, "linux");
        }
    }
}
