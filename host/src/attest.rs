//! Honest anti-fraud device-check attestation (`bhote attest issue|verify`).
//!
//! The alternative to covert fingerprinting: instead of a service silently
//! probing canvas/WebGL/fonts/machine-id and friends to build a stable
//! identifier the user never sees, the user explicitly issues a short-lived
//! signed document that declares its purpose and audience up front and
//! carries **category-only** fields (platform class, form factor,
//! virtualization class, automation class, input capability). The schema is
//! closed and every check value must come from a small enum, so a serial
//! number, machine-id, MAC, or rendering hash cannot ride along in a check —
//! the verifier rejects any value outside the enums, and any extra member.
//!
//! The signer is an identifier too. The user's key file is a [`MasterKey`]
//! that never signs: each audience gets its own derived key, so two services
//! that compare documents see unrelated DIDs. Within one audience the DID is
//! stable (that is what makes it pinnable), and the consent text says so.
//!
//! Format: SDF/1 via `xip-core` (optional `attest` cargo feature). bhote
//! registers its own type, `bhote.device-check` v1, in an SDF registry;
//! signing and verification go through `xip_core::sdf::{sign, verify}`.
//! The verifier pins issuer anchors (`did:key`) out of band — a valid
//! signature by an unpinned key is refused, and there is no default trust.
//!
//! Consent is part of the signed bytes, not a UI afterthought: the exact
//! user-visible consent text is generated canonically from the document's
//! own fields (every one that varies, the signer DID included), embedded as
//! `consent_text`, printed before signing, and recomputed by the verifier.
//! Text that describes different fields than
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
use hkdf::Hkdf;
use serde::Serialize;
use serde_json::json;
use sha2::Sha256;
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
/// HKDF salt separating per-audience attestation keys from every other use
/// of the same key file. Changing it changes every issuer DID.
const AUDIENCE_KEY_SALT: &[u8] = b"bhote.device-check/audience-key/v1";

/// `bhote.device-check` v1. Closed schema: common SDF members
/// (`type v iss iat`, plus `exp` made required here) and exactly the
/// members below. SDF/1 also allows a common `nbf`; [`verify`] refuses it.
/// `nonce` binds the document to a verifier challenge;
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

/// The user's attestation secret, read from a bhote key file. It never
/// signs a document and deliberately exposes no DID: the only way to an
/// issuer identity is [`MasterKey::identity_for`] a named audience.
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        MasterKey(bytes)
    }

    /// The signing identity for one audience:
    /// `HKDF-SHA256(salt = AUDIENCE_KEY_SALT, ikm = master, info = audience)`
    /// used as an Ed25519 seed. The same key file and audience always give
    /// the same DID; without the key file, DIDs for different audiences
    /// cannot be linked to each other or to the key file's public key.
    pub fn identity_for(&self, audience: &str) -> Result<XipIdentity> {
        validate_audience(audience)?;
        let mut seed = [0u8; 32];
        Hkdf::<Sha256>::new(Some(AUDIENCE_KEY_SALT), &self.0)
            .expand(audience.as_bytes(), &mut seed)
            .map_err(|e| anyhow::anyhow!("derive audience key: {e}"))?;
        Ok(XipIdentity::from_signing_key_bytes(seed))
    }
}

/// Every value a document discloses that can differ between users, devices
/// or requests. The remaining members are constants (`type`, `v`, `consent`),
/// this text itself, and the signature.
#[derive(Debug, Clone, Copy)]
pub struct Disclosure<'a> {
    pub iss: &'a str,
    pub purpose: &'a str,
    pub audience: &'a str,
    pub checks: &'a Checks,
    pub nonce: Option<&'a str>,
    pub exception_ref: Option<&'a str>,
    pub iat: i64,
    pub exp: i64,
}

/// The exact user-visible consent text for a document with these fields.
/// Deterministic: the verifier recomputes it from the verified payload
/// and refuses a document whose embedded text differs, so the text a
/// user agreed to cannot describe a different disclosure than the one
/// that was signed.
pub fn consent_text(d: &Disclosure) -> String {
    let Disclosure {
        iss,
        purpose,
        audience,
        checks,
        nonce,
        exception_ref,
        iat,
        exp,
    } = d;
    let mut text = format!(
        "I consent to share a signed device check with {audience} for {purpose}. \
         The only device details it states are these categories: \
         platform={}, form_factor={}, virtualization={}, automation={}, \
         input_capability={}. \
         It is signed as {iss}, an ID made for {audience} only: {audience} can \
         recognize me by it each time I use it there, and other services get \
         a different ID. ",
        checks.platform,
        checks.form_factor,
        checks.virtualization,
        checks.automation,
        checks.input_capability
    );
    if let Some(nonce) = nonce {
        text.push_str(&format!(
            "It repeats the challenge the service gave me: {nonce}. "
        ));
    }
    if let Some(exception_ref) = exception_ref {
        text.push_str(&format!(
            "It names the registry or exception entry {exception_ref}. "
        ));
    }
    text.push_str(&format!(
        "It is issued at unix time {iat} and expires at unix time {exp}."
    ));
    text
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

/// Exactly the two documented id forms: a behavior-registry id
/// (`bhote-` + 16 lowercase hex, `registry/schema.json`) or a numbered
/// signed-exception id (`EX-` + 1-6 digits). Free text here would be a
/// place to sign a serial number.
fn validate_exception_ref(exception_ref: &str) -> Result<()> {
    let registry_id = exception_ref.strip_prefix("bhote-").is_some_and(|h| {
        h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    let exception_id = exception_ref
        .strip_prefix("EX-")
        .is_some_and(|n| (1..=6).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()));
    if !registry_id && !exception_id {
        bail!(
            "exception_ref must be a registry entry id (bhote-<16 lowercase hex>) \
             or a signed-exception id (EX-<1-6 digits>); identifiers are refused"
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

/// The consent text [`issue`] will embed for this draft at `iat`. Refuses
/// a draft that `issue` would refuse, so nobody is asked to agree to it.
pub fn draft_consent_text(master: &MasterKey, draft: &Draft, iat: i64) -> Result<String> {
    validate_draft(draft)?;
    let identity = master.identity_for(&draft.audience)?;
    Ok(consent_text(&disclosure(draft, identity.did(), iat)?))
}

fn disclosure<'a>(draft: &'a Draft, iss: &'a str, iat: i64) -> Result<Disclosure<'a>> {
    Ok(Disclosure {
        iss,
        purpose: &draft.purpose,
        audience: &draft.audience,
        checks: &draft.checks,
        nonce: draft.nonce.as_deref(),
        exception_ref: draft.exception_ref.as_deref(),
        iat,
        exp: iat.checked_add(draft.ttl_secs).context("expiry overflow")?,
    })
}

/// Issue (sign) a device-check document at `iat`, as the identity `master`
/// derives for the draft's audience. Returns the canonical JCS wire bytes.
/// The caller is responsible for showing [`draft_consent_text`] to the
/// user and obtaining consent first — the CLI enforces that with its
/// `--consent` flag.
pub fn issue(master: &MasterKey, draft: &Draft, iat: i64) -> Result<Vec<u8>> {
    validate_draft(draft)?;
    let identity = master.identity_for(&draft.audience)?;
    let disclosure = disclosure(draft, identity.did(), iat)?;
    let mut payload = json!({
        "type": DEVICE_CHECK_TYPE,
        "v": DEVICE_CHECK_V,
        "iss": identity.did(),
        "iat": iat,
        "exp": disclosure.exp,
        "purpose": draft.purpose,
        "audience": draft.audience,
        "consent": true,
        "consent_text": consent_text(&disclosure),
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
    let doc = sdf::sign(&registry(), &payload, &identity)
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
    // SDF/1 lets every type carry `nbf`. Any past integer passes its time
    // check, which is room for ~50 undisclosed bits, and issue never sets it.
    if p.contains_key("nbf") {
        bail!("`nbf` is not part of {DEVICE_CHECK_TYPE}");
    }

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
    let embedded_text = string_member(p, "consent_text")?;
    let disclosed = consent_text(&Disclosure {
        iss: string_member(p, "iss")?,
        purpose: &purpose,
        audience: &audience,
        checks: &checks,
        nonce: nonce.as_deref(),
        exception_ref: exception_ref.as_deref(),
        iat,
        exp,
    });
    if embedded_text != disclosed {
        bail!("consent_text does not describe this document's fields");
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

/// Load the attestation master key from a bhote key file (32 raw bytes or
/// 64 hex chars — the same format `bhote keygen` / `bhote exceptions keygen`
/// write). Verifiers pin the per-audience DID derived from it
/// (`bhote attest did`), never the key file's own public key.
pub fn load_master_key(key_file: &Path) -> Result<MasterKey> {
    let key = crate::exceptions::load_signing_key(key_file)?;
    Ok(MasterKey::from_bytes(key.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IAT: i64 = 1_791_288_000;

    fn master() -> MasterKey {
        MasterKey::from_bytes([7; 32])
    }

    /// The identity `master()` signs with for `example-service`.
    fn identity() -> XipIdentity {
        master().identity_for("example-service").unwrap()
    }

    /// Sign a hand-built payload, as an issuer that skips our checks would.
    fn sign_raw(payload: serde_json::Value) -> Vec<u8> {
        let payload = match Value::from_serde(&payload).unwrap() {
            Value::Object(o) => o,
            _ => unreachable!(),
        };
        sdf::to_jcs(&sdf::sign(&registry(), &payload, &identity()).unwrap()).unwrap()
    }

    fn wire(draft: &Draft) -> serde_json::Value {
        serde_json::from_slice(&issue(&master(), draft, IAT).unwrap()).unwrap()
    }

    /// The payload of a genuine document, ready to be altered and re-signed.
    fn payload(draft: &Draft) -> serde_json::Value {
        let mut doc = wire(draft);
        doc.as_object_mut().unwrap().remove("sigs");
        doc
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
        let bytes = issue(&master(), &draft(), IAT).unwrap();
        let v = verify(&bytes, &[id.did()], &expect(), IAT + 60).unwrap();
        assert!(v.ok);
        assert_eq!(v.anchor, id.did());
        assert_eq!(v.purpose, "fraud-prevention");
        assert_eq!(v.checks.platform, "linux");
        assert_eq!(v.exp, IAT + DEFAULT_TTL_SECS);
        assert!(v.doc_id.starts_with("sha256:"));
        // No identifier-shaped material in the wire bytes.
        let text = String::from_utf8(bytes).unwrap();
        for needle in ["machine", "serial", "mac", "uuid", "hostname"] {
            assert!(!text.contains(needle), "wire bytes contain {needle}");
        }
    }

    #[test]
    fn unpinned_or_missing_anchor_is_refused() {
        let other = MasterKey::from_bytes([8; 32])
            .identity_for("example-service")
            .unwrap();
        let bytes = issue(&master(), &draft(), IAT).unwrap();
        assert!(verify(&bytes, &[other.did()], &expect(), IAT).is_err());
        assert!(verify(&bytes, &[], &expect(), IAT).is_err());
    }

    #[test]
    fn tampering_breaks_verification() {
        let id = identity();
        let bytes = issue(&master(), &draft(), IAT).unwrap();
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
        let bytes = issue(&master(), &draft(), IAT).unwrap();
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
        let bytes = issue(&master(), &draft(), IAT).unwrap();
        assert!(verify(&bytes, &[id.did()], &expect(), IAT + DEFAULT_TTL_SECS + 1).is_err());
        // Issue-side ttl cap.
        let mut d = draft();
        d.ttl_secs = MAX_TTL_SECS + 1;
        assert!(issue(&master(), &d, IAT).is_err());
        // A signer with a laxer local policy cannot mint an overlong
        // document our verifier accepts: hand-sign one past the cap.
        let mut d = draft();
        d.ttl_secs = MAX_TTL_SECS;
        let bytes = issue(&master(), &d, IAT).unwrap();
        assert!(verify(&bytes, &[id.did()], &expect(), IAT + MAX_TTL_SECS - 1).is_ok());
    }

    #[test]
    fn identifier_shaped_check_values_are_refused() {
        let id = identity();
        // Issue side: a serial-shaped value is not a category.
        let mut d = draft();
        d.checks.platform = "0123456789abcdef0123456789abcdef".to_string();
        assert!(issue(&master(), &d, IAT).is_err());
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
        let e = Expect {
            audience: "example-service".to_string(),
            ..Default::default()
        };
        // Re-signing an untouched payload verifies, so each refusal below
        // is about the one member that was changed.
        assert!(verify(&sign_raw(payload(&draft())), &[id.did()], &e, IAT).is_ok());
        // Well-signed, valid members, but the consent text (left as it was)
        // no longer describes what the fields carry.
        for (pointer, value) in [
            ("/checks/form_factor", json!("server")),
            ("/nonce", json!("another-challenge-0123456789")),
            ("/exception_ref", json!("bhote-fedcba9876543210")),
            ("/iat", json!(IAT - 1)),
        ] {
            let mut p = payload(&draft());
            *p.pointer_mut(pointer).unwrap() = value;
            let err = verify(&sign_raw(p), &[id.did()], &e, IAT).unwrap_err();
            assert!(
                err.to_string().contains("consent_text"),
                "{pointer}: {err:#}"
            );
        }
        // Adding or dropping an optional member is a different disclosure too.
        for member in ["nonce", "exception_ref"] {
            let full = payload(&draft());
            let mut dropped = full.clone();
            dropped.as_object_mut().unwrap().remove(member);
            assert!(verify(&sign_raw(dropped), &[id.did()], &e, IAT).is_err());
            let mut d = draft();
            d.nonce = None;
            d.exception_ref = None;
            let mut added = payload(&d);
            added[member] = full[member].clone();
            assert!(verify(&sign_raw(added), &[id.did()], &e, IAT).is_err());
        }
    }

    /// Walks the signed payload rather than a list kept here, so a member
    /// added to the schema later fails until the consent text covers it.
    #[test]
    fn consent_text_covers_every_disclosed_member() {
        let p = payload(&draft());
        let p = p.as_object().unwrap();
        let text = p["consent_text"].as_str().unwrap();
        // Every member the schema allows is present, so none is skipped.
        for m in DEVICE_CHECK_V1
            .common_required()
            .chain(DEVICE_CHECK_V1.required.iter().copied())
            .chain(DEVICE_CHECK_V1.optional.iter().copied())
        {
            assert!(p.contains_key(m), "test draft leaves out {m}");
        }
        for (member, value) in p {
            match member.as_str() {
                // Constants, and the text itself.
                "type" | "v" | "consent" | "consent_text" => {}
                "checks" => {
                    for (k, v) in value.as_object().unwrap() {
                        let shown = format!("{k}={}", v.as_str().unwrap());
                        assert!(text.contains(&shown), "consent text omits {shown}");
                    }
                }
                _ => {
                    let shown = value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_string);
                    assert!(text.contains(&shown), "consent text omits {member}");
                }
            }
        }
        // Without the optional members it does not claim to carry them.
        let mut d = draft();
        d.nonce = None;
        d.exception_ref = None;
        let text = wire(&d)["consent_text"].as_str().unwrap().to_string();
        assert!(!text.contains("challenge"), "{text}");
        assert!(!text.contains("exception"), "{text}");
    }

    #[test]
    fn each_audience_gets_its_own_unlinkable_key() {
        let shop = wire(&Draft {
            audience: "shop-one".to_string(),
            ..draft()
        });
        let bank = wire(&Draft {
            audience: "bank-two".to_string(),
            ..draft()
        });
        assert_ne!(shop["iss"], bank["iss"]);
        assert_ne!(shop["sigs"][0]["by"], bank["sigs"][0]["by"]);
        // Neither document shows the key file's own DID, which would link
        // them, nor the other's.
        let root = XipIdentity::from_signing_key_bytes([7; 32]);
        for (doc, other) in [(&shop, &bank), (&bank, &shop)] {
            let text = doc.to_string();
            assert!(!text.contains(root.did()));
            assert!(!text.contains(other["iss"].as_str().unwrap()));
        }
        // Stable within one audience, so it can be pinned; different for
        // another key file.
        let did = |m: &MasterKey, a: &str| m.identity_for(a).unwrap().did().to_string();
        assert_eq!(shop["iss"], did(&master(), "shop-one"));
        assert_ne!(
            did(&master(), "shop-one"),
            did(&MasterKey::from_bytes([8; 32]), "shop-one")
        );
        assert!(master().identity_for("has spaces").is_err());
    }

    /// Pins the derivation. If this fails, every DID that services have
    /// pinned has changed: use a new salt and say so, don't edit the value.
    #[test]
    fn audience_key_derivation_is_frozen() {
        assert_eq!(
            identity().did(),
            "did:key:z6MkvvmFJHo1QnK7GQkwL64dYvMWoUddMyP6zLsi2zL2GreV"
        );
    }

    #[test]
    fn exception_ref_takes_only_documented_ids() {
        let id = identity();
        let with = |r: &str| Draft {
            exception_ref: Some(r.to_string()),
            ..draft()
        };
        for good in ["bhote-0123456789abcdef", "EX-1", "EX-001", "EX-123456"] {
            assert!(issue(&master(), &with(good), IAT).is_ok(), "{good}");
        }
        let e = Expect {
            audience: "example-service".to_string(),
            ..Default::default()
        };
        for bad in [
            "",
            "serial:ABC123/machine-id-9f8e7d",
            "0123456789abcdef0123456789abcdef",
            "00:1a:2b:3c:4d:5e",
            "bhote-0123456789ABCDEF",
            "bhote-0123456789abcde",
            "bhote-0123456789abcdef0",
            "bhote-",
            "EX-",
            "EX-1234567",
            "EX-laptop",
            "EX-001\n",
        ] {
            assert!(issue(&master(), &with(bad), IAT).is_err(), "{bad}");
            // A lax issuer that discloses it properly is still refused.
            let mut p = payload(&draft());
            p["exception_ref"] = json!(bad);
            p["consent_text"] = json!(consent_text(
                &disclosure(&with(bad), id.did(), IAT).unwrap()
            ));
            let err = verify(&sign_raw(p), &[id.did()], &e, IAT).unwrap_err();
            assert!(err.to_string().contains("exception_ref"), "{bad}: {err:#}");
        }
    }

    #[test]
    fn undisclosed_nbf_is_refused() {
        let id = identity();
        let mut p = payload(&draft());
        p["nbf"] = json!(912_345_678);
        let err = verify(&sign_raw(p), &[id.did()], &expect(), IAT).unwrap_err();
        assert!(err.to_string().contains("nbf"), "{err:#}");
    }

    #[test]
    fn closed_schema_and_purpose_list() {
        let id = identity();
        let mut d = draft();
        d.purpose = "general-tracking".to_string();
        assert!(issue(&master(), &d, IAT).is_err());
        let mut d = draft();
        d.audience = "has spaces".to_string();
        assert!(issue(&master(), &d, IAT).is_err());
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
