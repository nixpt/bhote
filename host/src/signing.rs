//! Ed25519 signing for bhote manifests (quarantine `manifest.json`,
//! wrap records, or any other file whose integrity matters).
//!
//! Signing is a non-breaking sidecar: `bhote sign-manifest <file>` writes
//! `<file>.sig.json` next to the manifest and never modifies the manifest
//! itself, so existing consumers (`restore`, `verify`) keep parsing the
//! original JSON unchanged. The signature covers a domain-separated copy
//! of the exact manifest bytes:
//!
//! ```text
//! message = "bhote.manifest.v1\0" || manifest_bytes
//! ```
//!
//! Keys are plain hex text files (64 hex chars = 32 bytes) so they are
//! inspectable with standard tools. The private key file is created with
//! mode `0o600` inside a `0o700` directory and is never printed. Keep it
//! out of version control — anyone holding it can forge manifests.

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const SIGNED_SCHEMA_V1: &str = "bhote.signed_manifest.v1";
const DOMAIN: &[u8] = b"bhote.manifest.v1\0";

/// Sidecar written by `sign-manifest` (default: `<manifest>.sig.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedManifest {
    pub schema: String,
    pub algorithm: String,
    /// Hex-encoded Ed25519 public key that produced `signature`.
    pub public_key: String,
    /// Hex SHA-256 of the exact manifest bytes that were signed.
    pub manifest_sha256: String,
    /// Hex-encoded 64-byte Ed25519 signature over `DOMAIN || manifest`.
    pub signature: String,
}

pub fn default_private_key_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set; pass --private-key")?;
    Ok(PathBuf::from(home).join(".local/state/bhote/signing.key"))
}

pub fn default_public_key_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set; pass --public-key")?;
    Ok(PathBuf::from(home).join(".local/state/bhote/signing.pub"))
}

pub fn default_signature_path(manifest: &Path) -> PathBuf {
    let mut name = manifest.as_os_str().to_os_string();
    name.push(".sig.json");
    PathBuf::from(name)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        bail!("hex string has odd length ({})", cleaned.len());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .context("invalid hex digit")?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .context("invalid hex digit")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn signed_message(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN.len() + manifest_bytes.len());
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(manifest_bytes);
    msg
}

/// Generate a fresh keypair from OS randomness (`/dev/urandom`).
pub fn generate_keypair() -> Result<(SigningKey, VerifyingKey)> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .context("open /dev/urandom")?
        .read_exact(&mut seed)
        .context("read /dev/urandom")?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok((signing, verifying))
}

/// Write a new keypair to disk. Refuses to overwrite either file unless
/// `force` is set, so an existing identity is never silently replaced.
pub fn write_keypair(private_path: &Path, public_path: &Path, force: bool) -> Result<String> {
    for p in [private_path, public_path] {
        if p.exists() && !force {
            bail!(
                "refusing to overwrite existing key file {} (pass --force)",
                p.display()
            );
        }
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    if let Some(parent) = private_path.parent()
        && !parent.as_os_str().is_empty()
    {
        // Best effort: the private key's directory should not be world-readable.
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let (signing, verifying) = generate_keypair()?;
    let private_hex = hex_encode(&signing.to_bytes());
    let public_hex = hex_encode(verifying.as_bytes());

    write_key_file(private_path, &private_hex, 0o600, force)
        .with_context(|| format!("write private key {}", private_path.display()))?;
    write_key_file(public_path, &public_hex, 0o644, force)
        .with_context(|| format!("write public key {}", public_path.display()))?;
    Ok(public_hex)
}

/// Linux `O_NOFOLLOW` (bhote is Linux-only; no libc dep for one flag).
const O_NOFOLLOW: i32 = 0o400_000;

/// Write a key file with its final permissions from creation: the private
/// key must never exist, even briefly, at umask-default 0644. Without
/// `force` creation is exclusive (`O_EXCL`, which also refuses a planted
/// symlink); with `force` an existing file is truncated only after
/// `fchmod` to `mode`, and a symlink is refused outright (`O_NOFOLLOW`).
fn write_key_file(path: &Path, hex: &str, mode: u32, force: bool) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).mode(mode).custom_flags(O_NOFOLLOW);
    if force {
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            bail!("refusing to write key through symlink {}", path.display());
        }
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    // Creation mode is masked by umask (0600 survives any sane umask, but
    // a pre-existing file under --force keeps its old mode): pin the exact
    // mode on the open fd before any key bytes land.
    file.set_permissions(fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {mode:o} {}", path.display()))?;
    file.write_all(format!("{hex}\n").as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    file.sync_all().ok();
    Ok(())
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("read private key {}", path.display()))?;
    let bytes =
        hex_decode(&raw).with_context(|| format!("parse private key {}", path.display()))?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!(
            "private key {} must be 32 bytes (64 hex chars)",
            path.display()
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("read public key {}", path.display()))?;
    let bytes = hex_decode(&raw).with_context(|| format!("parse public key {}", path.display()))?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!(
            "public key {} must be 32 bytes (64 hex chars)",
            path.display()
        )
    })?;
    VerifyingKey::from_bytes(&key)
        .with_context(|| format!("invalid Ed25519 public key {}", path.display()))
}

/// Sign the exact bytes of `manifest` and write the sidecar to `out`.
pub fn sign_manifest(manifest: &Path, private_key: &Path, out: &Path) -> Result<SignedManifest> {
    let bytes =
        fs::read(manifest).with_context(|| format!("read manifest {}", manifest.display()))?;
    let signing = load_signing_key(private_key)?;
    let signature = signing.sign(&signed_message(&bytes));
    let signed = SignedManifest {
        schema: SIGNED_SCHEMA_V1.to_string(),
        algorithm: "ed25519".to_string(),
        public_key: hex_encode(signing.verifying_key().as_bytes()),
        manifest_sha256: sha256_hex(&bytes),
        signature: hex_encode(&signature.to_bytes()),
    };
    fs::write(out, serde_json::to_string_pretty(&signed)?)
        .with_context(|| format!("write signature {}", out.display()))?;
    Ok(signed)
}

/// Verify `manifest` against its sidecar and the expected public key.
///
/// Fails closed on: unknown schema/algorithm, a sidecar signed by a
/// different key than `public_key`, a manifest whose SHA-256 no longer
/// matches the sidecar (tampering), or an invalid signature.
pub fn verify_manifest(
    manifest: &Path,
    public_key: &Path,
    signature_path: &Path,
) -> Result<SignedManifest> {
    let bytes =
        fs::read(manifest).with_context(|| format!("read manifest {}", manifest.display()))?;
    let raw = fs::read_to_string(signature_path)
        .with_context(|| format!("read signature {}", signature_path.display()))?;
    let signed: SignedManifest = serde_json::from_str(&raw)
        .with_context(|| format!("parse signature {}", signature_path.display()))?;
    if signed.schema != SIGNED_SCHEMA_V1 {
        bail!(
            "unsupported signed-manifest schema `{}` (expected `{SIGNED_SCHEMA_V1}`)",
            signed.schema
        );
    }
    if signed.algorithm != "ed25519" {
        bail!("unsupported signature algorithm `{}`", signed.algorithm);
    }

    let verifying = load_verifying_key(public_key)?;
    if hex_encode(verifying.as_bytes()) != signed.public_key.to_lowercase() {
        bail!(
            "manifest was signed by a different key (sidecar public_key {}, expected {})",
            signed.public_key,
            hex_encode(verifying.as_bytes())
        );
    }

    let actual_sha = sha256_hex(&bytes);
    if actual_sha != signed.manifest_sha256.to_lowercase() {
        bail!(
            "manifest tampered: SHA-256 mismatch (signed {}, actual {actual_sha})",
            signed.manifest_sha256
        );
    }

    let sig_bytes = hex_decode(&signed.signature).context("parse signature hex")?;
    let sig: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes (128 hex chars)"))?;
    verifying
        .verify(&signed_message(&bytes), &Signature::from_bytes(&sig))
        .map_err(|_| {
            anyhow::anyhow!(
                "Ed25519 signature verification failed for {}",
                manifest.display()
            )
        })?;
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_base(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("bhote-signing-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    fn write_manifest(base: &Path) -> PathBuf {
        let manifest = base.join("manifest.json");
        fs::write(
            &manifest,
            r#"{"id":"1-abc","original_path":"/tmp/x","sha256":"00"}"#,
        )
        .unwrap();
        manifest
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let base = temp_base("roundtrip");
        let priv_key = base.join("signing.key");
        let pub_key = base.join("signing.pub");
        let public_hex = write_keypair(&priv_key, &pub_key, false).unwrap();
        assert_eq!(public_hex.len(), 64);
        assert_eq!(
            fs::metadata(&priv_key).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let manifest = write_manifest(&base);
        let sidecar = default_signature_path(&manifest);
        let signed = sign_manifest(&manifest, &priv_key, &sidecar).unwrap();
        assert_eq!(signed.schema, SIGNED_SCHEMA_V1);
        assert_eq!(signed.public_key, public_hex);

        let verified = verify_manifest(&manifest, &pub_key, &sidecar).unwrap();
        assert_eq!(verified.signature, signed.signature);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tampered_manifest_fails_verification() {
        let base = temp_base("tamper");
        let priv_key = base.join("signing.key");
        let pub_key = base.join("signing.pub");
        write_keypair(&priv_key, &pub_key, false).unwrap();
        let manifest = write_manifest(&base);
        let sidecar = default_signature_path(&manifest);
        sign_manifest(&manifest, &priv_key, &sidecar).unwrap();

        // Attacker rewrites the manifest (e.g. points restore elsewhere).
        fs::write(
            &manifest,
            r#"{"id":"1-abc","original_path":"/etc/cron.d/x","sha256":"00"}"#,
        )
        .unwrap();
        let err = verify_manifest(&manifest, &pub_key, &sidecar).unwrap_err();
        assert!(err.to_string().contains("tampered"), "{err}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn wrong_key_fails_verification() {
        let base = temp_base("wrong-key");
        let priv_key = base.join("signing.key");
        let pub_key = base.join("signing.pub");
        write_keypair(&priv_key, &pub_key, false).unwrap();
        let manifest = write_manifest(&base);
        let sidecar = default_signature_path(&manifest);
        sign_manifest(&manifest, &priv_key, &sidecar).unwrap();

        // A different identity's public key must not validate the sidecar.
        let other_priv = base.join("other.key");
        let other_pub = base.join("other.pub");
        write_keypair(&other_priv, &other_pub, false).unwrap();
        let err = verify_manifest(&manifest, &other_pub, &sidecar).unwrap_err();
        assert!(err.to_string().contains("different key"), "{err}");

        // Nor may the attacker re-sign with their key and pass as us:
        // sidecar now names the attacker's key, still not the expected one.
        sign_manifest(&manifest, &other_priv, &sidecar).unwrap();
        let err = verify_manifest(&manifest, &pub_key, &sidecar).unwrap_err();
        assert!(err.to_string().contains("different key"), "{err}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn keygen_refuses_overwrite_without_force() {
        let base = temp_base("overwrite");
        let priv_key = base.join("signing.key");
        let pub_key = base.join("signing.pub");
        let first = write_keypair(&priv_key, &pub_key, false).unwrap();
        assert!(write_keypair(&priv_key, &pub_key, false).is_err());
        let second = write_keypair(&priv_key, &pub_key, true).unwrap();
        assert_ne!(first, second);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn malformed_keys_are_rejected() {
        let base = temp_base("malformed");
        let bad = base.join("bad.key");
        fs::write(&bad, "not-hex-at-all\n").unwrap();
        assert!(load_signing_key(&bad).is_err());
        fs::write(&bad, "abcd\n").unwrap();
        assert!(load_signing_key(&bad).is_err());
        assert!(load_verifying_key(&bad).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn keygen_never_follows_symlink_or_widens_mode() {
        let base = temp_base("symlink");
        let target = base.join("victim.txt");
        fs::write(&target, "keep me").unwrap();
        let priv_key = base.join("signing.key");
        let pub_key = base.join("signing.pub");
        std::os::unix::fs::symlink(&target, &priv_key).unwrap();
        // Planted symlink: refused with and without --force, target intact.
        assert!(write_keypair(&priv_key, &pub_key, false).is_err());
        assert!(write_keypair(&priv_key, &pub_key, true).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep me");

        // --force over a pre-existing world-readable file ends at 0600.
        fs::remove_file(&priv_key).unwrap();
        fs::write(&priv_key, "old").unwrap();
        fs::set_permissions(&priv_key, fs::Permissions::from_mode(0o644)).unwrap();
        write_keypair(&priv_key, &pub_key, true).unwrap();
        assert_eq!(
            fs::metadata(&priv_key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&pub_key).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let _ = fs::remove_dir_all(&base);
    }
}
