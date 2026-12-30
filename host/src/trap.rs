//! Canary traps ("honeypot bait") for `bhote`.
//!
//! Plants decoy fingerprint/secret files with unique canary values in a trap
//! directory. Nothing legitimate should ever read them, so any access,
//! modification, or disappearance is a high-confidence alarm — including
//! when a sandbox bypass let something reach files it should never see.
//!
//! Detection is best-effort and layered: atime movement (subject to mount
//! options such as `relatime`/`noatime`), SHA-256 drift, size/mode change,
//! and missing files. The manifest stores hashes and metadata only, never
//! the canary values themselves.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MANIFEST_NAME: &str = ".bhote-trap-manifest.json";
const SCHEMA: &str = "bhote.canary_trap.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrapEntry {
    pub label: String,
    pub rel_path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
    pub atime_epoch_s: i64,
    pub mtime_epoch_s: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrapManifest {
    pub schema: String,
    pub trap_id: String,
    pub planted_at_epoch_s: u64,
    pub entries: Vec<TrapEntry>,
}

#[derive(Debug, Serialize)]
pub struct PlantReport {
    pub ok: bool,
    pub trap_id: String,
    pub trap_dir: PathBuf,
    pub planted: Vec<PathBuf>,
    /// Poisoned environment token to inject into the guarded process env.
    /// If this value ever shows up in egress/logs, something leaked env.
    pub env_name: String,
    pub env_value: String,
}

fn sha256_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    fs::File::open("/dev/urandom")
        .context("open /dev/urandom")?
        .read_exact(&mut buf)
        .context("read /dev/urandom")?;
    let mut hex = String::with_capacity(bytes * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Derive a distinct canary per decoy so a leaked value identifies its source.
fn canary(seed: &str, label: &str) -> String {
    sha256_bytes(format!("bhote-canary:{seed}:{label}").as_bytes())
}

fn decoys(seed: &str) -> Vec<(&'static str, PathBuf, String)> {
    vec![
        (
            "machine_id",
            PathBuf::from("machine-id"),
            format!("{}\n", &canary(seed, "machine_id")[..32]),
        ),
        (
            "tpm_public",
            PathBuf::from("tpm2/public.pem"),
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                canary(seed, "tpm_public")
            ),
        ),
        (
            "tpm_eventlog",
            PathBuf::from("tpm2/eventlog.bin"),
            format!("{}\n", canary(seed, "tpm_eventlog")),
        ),
        (
            "env_token",
            PathBuf::from(".env"),
            format!(
                "BHOTE_CANARY_TOKEN=bhote-canary-{}\nAPI_TOKEN=bhote-canary-{}\n",
                &canary(seed, "env_token")[..32],
                &canary(seed, "api_token")[..32]
            ),
        ),
        (
            "api_key",
            PathBuf::from("credentials/api_key.txt"),
            format!("sk-bhote-canary-{}\n", &canary(seed, "api_key")[..40]),
        ),
        (
            "cookie",
            PathBuf::from("cookies.txt"),
            format!(
                "# Netscape HTTP Cookie File\n.example.invalid\tTRUE\t/\tTRUE\t0\tbhote_canary\t{}\n",
                &canary(seed, "cookie")[..32]
            ),
        ),
    ]
}

pub fn plant(dir: &Path) -> Result<PlantReport> {
    if dir.join(MANIFEST_NAME).exists() {
        bail!(
            "canary trap already planted in {} (run `bhote trap remove` first)",
            dir.display()
        );
    }
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        bail!(
            "refusing to plant canary trap in non-empty directory {}",
            dir.display()
        );
    }
    fs::create_dir_all(dir).with_context(|| format!("create trap dir {}", dir.display()))?;
    let trap_dir = dir
        .canonicalize()
        .with_context(|| format!("canonicalize {}", dir.display()))?;

    let seed = random_hex(16)?;
    let trap_id = canary(&seed, "trap_id")[..16].to_string();
    let mut entries = Vec::new();
    let mut planted = Vec::new();
    for (label, rel, content) in decoys(&seed) {
        let path = trap_dir.join(&rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        // Decoys are deliberately readable bait (0o644), unlike the manifest.
        fs::write(&path, &content).with_context(|| format!("plant {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        // Backdate atime a day: under relatime, any later read then moves
        // atime to now, which check() can see. (noatime mounts still hide
        // reads; hash/missing detection remains.)
        backdate_atime(&path)?;
        let meta = fs::metadata(&path)?;
        entries.push(TrapEntry {
            label: label.to_string(),
            rel_path: rel,
            sha256: sha256_bytes(content.as_bytes()),
            size: meta.len(),
            mode: meta.permissions().mode() & 0o7777,
            atime_epoch_s: meta.atime(),
            mtime_epoch_s: meta.mtime(),
        });
        planted.push(path);
    }

    let manifest = TrapManifest {
        schema: SCHEMA.to_string(),
        trap_id: trap_id.clone(),
        planted_at_epoch_s: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        entries,
    };
    let manifest_path = trap_dir.join(MANIFEST_NAME);
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;

    Ok(PlantReport {
        ok: true,
        trap_id,
        trap_dir,
        planted,
        env_name: "BHOTE_CANARY_TOKEN".to_string(),
        env_value: format!("bhote-canary-{}", &canary(&seed, "env_token")[..32]),
    })
}

fn backdate_atime(path: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let meta = fs::metadata(path)?;
    let c_path = CString::new(path.as_os_str().as_bytes()).context("trap path contains NUL")?;
    let times = [
        libc::timespec {
            tv_sec: meta.atime() - 86_400,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: meta.mtime(),
            tv_nsec: meta.mtime_nsec(),
        },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("backdate atime {}", path.display()));
    }
    Ok(())
}

/// A manifest `rel_path` must be a plain relative path staying inside
/// the trap dir: no absolute paths, no `..`, no `.`/empty components.
/// Validated on load so `check` (which reads and backdates atime, often
/// as root), its re-arm loop, and `remove` all share the same guard —
/// a crafted manifest must not point any of them outside the trap dir.
fn validate_rel_path(rel: &Path) -> Result<()> {
    let mut components = rel.components().peekable();
    if components.peek().is_none() {
        bail!("trap manifest path is empty");
    }
    for component in components {
        if !matches!(component, std::path::Component::Normal(_)) {
            bail!("trap manifest path escapes trap dir: {}", rel.display());
        }
    }
    Ok(())
}

fn load_manifest(dir: &Path) -> Result<(PathBuf, TrapManifest)> {
    let trap_dir = dir
        .canonicalize()
        .with_context(|| format!("canonicalize {}", dir.display()))?;
    let manifest_path = trap_dir.join(MANIFEST_NAME);
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("read trap manifest {}", manifest_path.display()))?;
    let manifest: TrapManifest = serde_json::from_str(&raw).context("parse trap manifest")?;
    if manifest.schema != SCHEMA {
        bail!("unsupported trap manifest schema `{}`", manifest.schema);
    }
    for entry in &manifest.entries {
        validate_rel_path(&entry.rel_path)?;
        // Lexically inside is not enough if an intermediate directory was
        // swapped for a symlink out of the trap dir.
        if let Some(parent) = trap_dir.join(&entry.rel_path).parent()
            && let Ok(canonical_parent) = parent.canonicalize()
            && !canonical_parent.starts_with(&trap_dir)
        {
            bail!(
                "trap manifest path escapes trap dir via symlinked parent: {}",
                entry.rel_path.display()
            );
        }
    }
    Ok((trap_dir, manifest))
}

/// Returns NDJSON-ready findings in scanner shape
/// (`{kind, severity, path, evidence}`); empty means untouched.
pub fn check(dir: &Path) -> Result<(String, Vec<serde_json::Value>)> {
    let (trap_dir, manifest) = load_manifest(dir)?;
    let mut findings = Vec::new();
    for entry in &manifest.entries {
        let path = trap_dir.join(&entry.rel_path);
        let mut alarm = |evidence: String| {
            findings.push(serde_json::json!({
                "kind": "canary_trap_triggered",
                "severity": "critical",
                "path": path,
                "evidence": evidence,
                "trap_id": manifest.trap_id,
                "label": entry.label,
            }));
        };
        // Stat before any read: reading here would move atime ourselves.
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                alarm(format!("canary decoy `{}` is missing", entry.label));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            alarm(format!(
                "canary decoy `{}` replaced by a symlink",
                entry.label
            ));
            continue;
        }
        if meta.atime() > entry.atime_epoch_s {
            alarm(format!(
                "canary decoy `{}` was read (atime {} -> {})",
                entry.label,
                entry.atime_epoch_s,
                meta.atime()
            ));
        }
        if meta.len() != entry.size || meta.mtime() != entry.mtime_epoch_s {
            alarm(format!(
                "canary decoy `{}` modified (size {} -> {}, mtime {} -> {})",
                entry.label,
                entry.size,
                meta.len(),
                entry.mtime_epoch_s,
                meta.mtime()
            ));
        }
        if meta.permissions().mode() & 0o7777 != entry.mode {
            alarm(format!(
                "canary decoy `{}` mode changed ({:o} -> {:o})",
                entry.label,
                entry.mode,
                meta.permissions().mode() & 0o7777
            ));
        }
        match fs::read(&path) {
            Ok(bytes) => {
                let actual = sha256_bytes(&bytes);
                if actual != entry.sha256 {
                    alarm(format!(
                        "canary decoy `{}` content drifted (sha256 {} -> {actual})",
                        entry.label, entry.sha256
                    ));
                }
            }
            Err(e) => alarm(format!("canary decoy `{}` unreadable: {e}", entry.label)),
        }
    }
    // Our own hash reads above may have moved atimes; refresh the recorded
    // atimes so the next check does not alarm on bhote itself. Findings
    // from this check have already been captured.
    let mut refreshed = manifest.clone();
    for entry in &mut refreshed.entries {
        let path = trap_dir.join(&entry.rel_path);
        // Re-arm: backdate again so the next foreign read moves atime.
        // Never follow a swapped-in symlink: utimensat would backdate
        // the link target, wherever it points.
        if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_symlink()) {
            let _ = backdate_atime(&path);
        }
        if let Ok(meta) = fs::metadata(&path) {
            entry.atime_epoch_s = meta.atime();
        }
    }
    let manifest_path = trap_dir.join(MANIFEST_NAME);
    if fs::write(&manifest_path, serde_json::to_string_pretty(&refreshed)?).is_ok() {
        let _ = fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600));
    }
    Ok((manifest.trap_id, findings))
}

pub fn remove(dir: &Path) -> Result<serde_json::Value> {
    let (trap_dir, manifest) = load_manifest(dir)?;
    let mut removed = Vec::new();
    for entry in &manifest.entries {
        validate_rel_path(&entry.rel_path)?;
        let path = trap_dir.join(&entry.rel_path);
        if path.exists() || path.symlink_metadata().is_ok() {
            fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
            removed.push(path);
        }
    }
    fs::remove_file(trap_dir.join(MANIFEST_NAME))?;
    // Best-effort: drop now-empty decoy subdirs, keep the trap dir itself.
    for sub in ["tpm2", "credentials"] {
        let _ = fs::remove_dir(trap_dir.join(sub));
    }
    Ok(serde_json::json!({
        "ok": true,
        "trap_id": manifest.trap_id,
        "trap_dir": trap_dir,
        "removed": removed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_trap(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("bhote-trap-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        base.join("trap")
    }

    #[test]
    fn plant_check_remove_roundtrip() {
        let dir = temp_trap("roundtrip");
        let report = plant(&dir).unwrap();
        assert_eq!(report.planted.len(), 6);
        assert!(report.env_value.starts_with("bhote-canary-"));
        // Manifest must not contain canary values.
        let raw = fs::read_to_string(dir.join(MANIFEST_NAME)).unwrap();
        assert!(!raw.contains(&report.env_value));
        assert_eq!(
            fs::metadata(dir.join(MANIFEST_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Re-planting over a live trap is refused.
        assert!(plant(&dir).is_err());

        let (trap_id, findings) = check(&dir).unwrap();
        assert_eq!(trap_id, report.trap_id);
        assert!(
            findings.is_empty(),
            "fresh trap must be quiet: {findings:?}"
        );

        let out = remove(&dir).unwrap();
        assert_eq!(out["ok"], true);
        assert!(!dir.join("machine-id").exists());
        assert!(!dir.join(MANIFEST_NAME).exists());
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn check_alarms_on_tamper_and_missing() {
        let dir = temp_trap("tamper");
        plant(&dir).unwrap();
        fs::write(dir.join("credentials/api_key.txt"), "sk-real-stolen\n").unwrap();
        fs::remove_file(dir.join("machine-id")).unwrap();

        let (_, findings) = check(&dir).unwrap();
        assert!(
            findings
                .iter()
                .all(|f| f["kind"] == "canary_trap_triggered" && f["severity"] == "critical")
        );
        let labels: Vec<&str> = findings
            .iter()
            .filter_map(|f| f["label"].as_str())
            .collect();
        assert!(labels.contains(&"api_key"), "{labels:?}");
        assert!(labels.contains(&"machine_id"), "{labels:?}");
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn check_alarms_on_atime_movement() {
        let dir = temp_trap("atime");
        plant(&dir).unwrap();
        // Simulate a read by rewinding the recorded atime in the manifest
        // (mount relatime/noatime makes a real read non-deterministic here).
        let manifest_path = dir.join(MANIFEST_NAME);
        let mut manifest: TrapManifest =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        for entry in &mut manifest.entries {
            entry.atime_epoch_s -= 3600;
        }
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let (_, findings) = check(&dir).unwrap();
        assert_eq!(findings.len(), manifest.entries.len());
        assert!(
            findings
                .iter()
                .all(|f| f["evidence"].as_str().unwrap().contains("was read"))
        );
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn plant_refuses_nonempty_dir() {
        let dir = temp_trap("nonempty");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("real.txt"), "keep me").unwrap();
        assert!(plant(&dir).is_err());
        assert_eq!(fs::read_to_string(dir.join("real.txt")).unwrap(), "keep me");
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn crafted_manifest_paths_are_rejected_everywhere() {
        let dir = temp_trap("crafted");
        plant(&dir).unwrap();
        let manifest_path = dir.join(MANIFEST_NAME);
        let original = fs::read_to_string(&manifest_path).unwrap();
        for evil in [
            "../outside.txt",
            "/etc/passwd",
            "tpm2/../../outside.txt",
            ".",
            "",
        ] {
            let mut manifest: TrapManifest = serde_json::from_str(&original).unwrap();
            manifest.entries[0].rel_path = PathBuf::from(evil);
            fs::write(
                &manifest_path,
                serde_json::to_string_pretty(&manifest).unwrap(),
            )
            .unwrap();
            assert!(check(&dir).is_err(), "check must reject {evil:?}");
            assert!(remove(&dir).is_err(), "remove must reject {evil:?}");
        }
        // Symlinked intermediate dir escaping the trap dir is rejected too.
        fs::write(&manifest_path, &original).unwrap();
        let outside = dir.parent().unwrap().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::remove_dir_all(dir.join("tpm2")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("tpm2")).unwrap();
        assert!(check(&dir).is_err(), "check must reject symlinked parent");
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }
}
