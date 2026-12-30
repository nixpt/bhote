//! Canary traps ("honeypot bait") for `bhote`.
//!
//! Plants decoy fingerprint/secret files with unique canary values in a trap
//! directory: the original machine-id/TPM/secret decoys plus a fake
//! sysfs/procfs tree shaped like the Linux fingerprint sources in
//! `docs/LINUX-GUARDS.md` (DMI, boot_id, EDID, battery serial, MAC,
//! block/LUKS, GPU UUID, efivars, lockdown) for apps that take a
//! sysfs/root prefix — real `/sys` is kernel-owned and cannot be
//! canaried, which is what `bhote watch` (fanotify) covers. Nothing
//! legitimate should ever read them, so any access,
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
    /// Canonical fingerprint source id from `fingerprint::SOURCES`
    /// (e.g. `dmi`) when the decoy mirrors a real source; empty for
    /// non-fingerprint secret canaries. Additive in schema v1, absent
    /// in manifests planted before Wave 5.
    #[serde(default)]
    pub source: String,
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

fn uuid_from_canary(seed: &str, label: &str) -> String {
    let h = canary(seed, label);
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

/// 128-byte EDID-shaped decoy: valid header + checksum so a parser
/// accepts the shape, canary-derived serial so a leaked value names
/// this trap. Binary content; the manifest still stores only its hash.
fn edid_decoy(seed: &str) -> Vec<u8> {
    let serial = canary(seed, "edid_serial");
    let mut edid = vec![0u8; 128];
    edid[..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
    // Manufacturer "BHT" packed 5-bit, product code, serial (canary).
    edid[8] = 0x09;
    edid[9] = 0x94;
    edid[10] = 0x01;
    edid[12..16].copy_from_slice(
        &u32::from_str_radix(&serial[..8], 16)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    edid[16] = 1; // manufacture week
    edid[17] = 36; // 2026 - 1990
    edid[18] = 1; // EDID version
    edid[19] = 4; // revision
    let sum: u32 = edid[..127].iter().map(|b| u32::from(*b)).sum();
    edid[127] = ((256 - (sum % 256)) % 256) as u8;
    edid
}

/// Canonical fingerprint source id for a decoy label, empty for
/// non-fingerprint secret canaries (`.env`/API key/cookie).
fn canonical_source(label: &str) -> &'static str {
    match label {
        "machine_id" | "dbus_machine_id" => "machine_id",
        "dmi_product_uuid" | "dmi_product_serial" | "dmi_board_serial" | "dmi_product_name"
        | "dmi_sys_vendor" | "dmi_bios_version" => "dmi",
        "tpm_public" | "tpm_eventlog" | "tpm_version" => "tpm",
        "boot_id" => "boot_id",
        "hostname" => "hostname",
        "edid" => "display_edid",
        "battery_serial" | "battery_model" => "battery",
        "mac_address" => "mac_address",
        "block_serial" | "block_model" => "block_device",
        "luks_uuid" => "luks_uuid",
        "gpu_uuid" => "gpu_uuid",
        "secureboot_efivar" => "efivars",
        "kernel_lockdown" => "kernel_lockdown",
        _ => "",
    }
}

/// (label, rel_path, content). Every rel_path is traversal-validated in
/// `plant` before anything is written.
fn decoys(seed: &str) -> Vec<(&'static str, PathBuf, Vec<u8>)> {
    let text = |label: &'static str, rel: &str, content: String| {
        (label, PathBuf::from(rel), content.into_bytes())
    };
    let mac = canary(seed, "mac_address");
    vec![
        text(
            "machine_id",
            "machine-id",
            format!("{}\n", &canary(seed, "machine_id")[..32]),
        ),
        text(
            "dbus_machine_id",
            "var/lib/dbus/machine-id",
            format!("{}\n", &canary(seed, "dbus_machine_id")[..32]),
        ),
        text(
            "tpm_public",
            "tpm2/public.pem",
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                canary(seed, "tpm_public")
            ),
        ),
        text(
            "tpm_eventlog",
            "tpm2/eventlog.bin",
            format!("{}\n", canary(seed, "tpm_eventlog")),
        ),
        text(
            "tpm_version",
            "sys/class/tpm/tpm0/tpm_version_major",
            "2\n".to_string(),
        ),
        text(
            "env_token",
            ".env",
            format!(
                "BHOTE_CANARY_TOKEN=bhote-canary-{}\nAPI_TOKEN=bhote-canary-{}\n",
                &canary(seed, "env_token")[..32],
                &canary(seed, "api_token")[..32]
            ),
        ),
        text(
            "api_key",
            "credentials/api_key.txt",
            format!("sk-bhote-canary-{}\n", &canary(seed, "api_key")[..40]),
        ),
        text(
            "cookie",
            "cookies.txt",
            format!(
                "# Netscape HTTP Cookie File\n.example.invalid\tTRUE\t/\tTRUE\t0\tbhote_canary\t{}\n",
                &canary(seed, "cookie")[..32]
            ),
        ),
        // Fake sysfs/procfs fingerprint tree (Wave 5). Paths mirror the
        // real sources so a sysfs-root-taking sweeper walks into them.
        text(
            "dmi_product_uuid",
            "sys/class/dmi/id/product_uuid",
            format!("{}\n", uuid_from_canary(seed, "dmi_product_uuid")),
        ),
        text(
            "dmi_product_serial",
            "sys/class/dmi/id/product_serial",
            format!(
                "BHOTE-CANARY-{}\n",
                &canary(seed, "dmi_product_serial")[..16]
            ),
        ),
        text(
            "dmi_board_serial",
            "sys/class/dmi/id/board_serial",
            format!("BHOTE-CANARY-{}\n", &canary(seed, "dmi_board_serial")[..16]),
        ),
        text(
            "dmi_product_name",
            "sys/class/dmi/id/product_name",
            format!("bhote-canary-{}\n", &canary(seed, "dmi_product_name")[..8]),
        ),
        text(
            "dmi_sys_vendor",
            "sys/class/dmi/id/sys_vendor",
            format!("bhote-canary-{}\n", &canary(seed, "dmi_sys_vendor")[..8]),
        ),
        text(
            "dmi_bios_version",
            "sys/class/dmi/id/bios_version",
            format!("bhote-canary-{}\n", &canary(seed, "dmi_bios_version")[..8]),
        ),
        text(
            "boot_id",
            "proc/sys/kernel/random/boot_id",
            format!("{}\n", uuid_from_canary(seed, "boot_id")),
        ),
        text(
            "hostname",
            "proc/sys/kernel/hostname",
            format!("bhote-canary-{}\n", &canary(seed, "hostname")[..8]),
        ),
        (
            "edid",
            PathBuf::from("sys/class/drm/card0-DP-1/edid"),
            edid_decoy(seed),
        ),
        text(
            "battery_serial",
            "sys/class/power_supply/BAT0/serial_number",
            format!("BHOTE-CANARY-{}\n", &canary(seed, "battery_serial")[..16]),
        ),
        text(
            "battery_model",
            "sys/class/power_supply/BAT0/model_name",
            format!("bhote-canary-{}\n", &canary(seed, "battery_model")[..8]),
        ),
        text(
            "mac_address",
            "sys/class/net/eth0/address",
            // Locally administered, unicast: 02:xx:... from the canary.
            format!(
                "02:{}:{}:{}:{}:{}\n",
                &mac[0..2],
                &mac[2..4],
                &mac[4..6],
                &mac[6..8],
                &mac[8..10]
            ),
        ),
        text(
            "block_serial",
            "sys/class/block/sda/device/serial",
            format!("BHOTE-CANARY-{}\n", &canary(seed, "block_serial")[..16]),
        ),
        text(
            "block_model",
            "sys/class/block/sda/device/model",
            format!("bhote-canary-{}\n", &canary(seed, "block_model")[..8]),
        ),
        text(
            "luks_uuid",
            "sys/class/block/dm-0/dm/uuid",
            format!("CRYPT-LUKS2-{}\n", &canary(seed, "luks_uuid")[..32]),
        ),
        text(
            "gpu_uuid",
            "proc/driver/nvidia/gpus/0000:01:00.0/information",
            format!(
                "Model: bhote-canary\nGPU UUID: GPU-{}\n",
                uuid_from_canary(seed, "gpu_uuid")
            ),
        ),
        (
            "secureboot_efivar",
            PathBuf::from(
                "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            ),
            // EFI variable attribute word + value byte, as in real efivars.
            vec![0x07, 0x00, 0x00, 0x00, 0x01],
        ),
        text(
            "kernel_lockdown",
            "sys/kernel/security/lockdown",
            "none [integrity] confidentiality\n".to_string(),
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
    let decoy_list = decoys(&seed);
    // Traversal-validate the whole plant list before writing anything:
    // a future decoy path must never point outside the trap dir.
    let mut seen = std::collections::BTreeSet::new();
    for (_, rel, _) in &decoy_list {
        validate_rel_path(rel)?;
        if !seen.insert(rel.clone()) {
            bail!("duplicate canary decoy path {}", rel.display());
        }
    }
    for (label, rel, content) in decoy_list {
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
            source: canonical_source(label).to_string(),
            rel_path: rel,
            sha256: sha256_bytes(&content),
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
                "source": if entry.source.is_empty() { canonical_source(&entry.label) } else { entry.source.as_str() },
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
    // Best-effort: drop now-empty decoy subdirs (deepest first, so the
    // fake sysfs/procfs tree collapses), keep the trap dir itself.
    // Only directories named by manifest entries are touched.
    let mut subdirs: Vec<PathBuf> = Vec::new();
    for entry in &manifest.entries {
        let mut parent = entry.rel_path.parent().map(Path::to_path_buf);
        while let Some(dir) = parent {
            if dir.as_os_str().is_empty() {
                break;
            }
            parent = dir.parent().map(Path::to_path_buf);
            subdirs.push(dir);
        }
    }
    subdirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    subdirs.dedup();
    for sub in subdirs {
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
        assert_eq!(report.planted.len(), 26);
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

    #[test]
    fn fingerprint_decoys_shaped_and_hash_only() {
        let dir = temp_trap("fingerprint");
        plant(&dir).unwrap();
        // Fake sysfs/procfs tree mirrors the real fingerprint sources.
        for rel in [
            "var/lib/dbus/machine-id",
            "sys/class/dmi/id/product_uuid",
            "sys/class/dmi/id/product_serial",
            "proc/sys/kernel/random/boot_id",
            "sys/class/drm/card0-DP-1/edid",
            "sys/class/power_supply/BAT0/serial_number",
            "sys/class/net/eth0/address",
            "sys/class/block/dm-0/dm/uuid",
            "proc/driver/nvidia/gpus/0000:01:00.0/information",
            "sys/kernel/security/lockdown",
        ] {
            assert!(dir.join(rel).is_file(), "missing decoy {rel}");
        }
        // Quiet when untouched — before this test reads any decoy
        // itself (a read moves atime, which is the alarm working).
        let (_, findings) = check(&dir).unwrap();
        assert!(findings.is_empty(), "{findings:?}");
        let boot_id = fs::read_to_string(dir.join("proc/sys/kernel/random/boot_id")).unwrap();
        assert_eq!(boot_id.trim().len(), 36);
        assert_eq!(boot_id.trim().matches('-').count(), 4);
        let mac = fs::read_to_string(dir.join("sys/class/net/eth0/address")).unwrap();
        assert!(mac.starts_with("02:"), "locally administered MAC: {mac}");
        let edid = fs::read(dir.join("sys/class/drm/card0-DP-1/edid")).unwrap();
        assert_eq!(edid.len(), 128);
        assert_eq!(
            &edid[..8],
            &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
        );
        assert_eq!(edid.iter().map(|b| u32::from(*b)).sum::<u32>() % 256, 0);
        // Manifest: hashes/metadata + source ids only, never decoy values.
        let raw = fs::read_to_string(dir.join(MANIFEST_NAME)).unwrap();
        for rel in [
            "sys/class/dmi/id/product_serial",
            "sys/class/power_supply/BAT0/serial_number",
            "proc/sys/kernel/random/boot_id",
        ] {
            let value = fs::read_to_string(dir.join(rel)).unwrap();
            assert!(!raw.contains(value.trim()), "manifest leaks {rel} value");
        }
        let manifest: TrapManifest = serde_json::from_str(&raw).unwrap();
        for entry in &manifest.entries {
            match entry.label.as_str() {
                "env_token" | "api_key" | "cookie" => {
                    assert!(entry.source.is_empty(), "{}", entry.label)
                }
                _ => {
                    assert!(!entry.source.is_empty(), "{}", entry.label);
                    assert!(
                        crate::fingerprint::SOURCES
                            .iter()
                            .any(|s| s.id == entry.source),
                        "{} -> {} is not canonical",
                        entry.label,
                        entry.source
                    );
                }
            }
        }
        assert!(manifest.entries.iter().any(|e| e.source == "display_edid"));
        // Remove collapses the whole fake tree.
        remove(&dir).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn pre_wave5_manifest_without_source_still_loads() {
        let dir = temp_trap("old-manifest");
        plant(&dir).unwrap();
        let manifest_path = dir.join(MANIFEST_NAME);
        let mut value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        for entry in value["entries"].as_array_mut().unwrap() {
            entry.as_object_mut().unwrap().remove("source");
        }
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&value).unwrap(),
        )
        .unwrap();
        let (_, findings) = check(&dir).unwrap();
        assert!(findings.is_empty(), "{findings:?}");
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn decoy_paths_are_traversal_safe_and_unique() {
        let list = decoys("seed");
        let mut seen = std::collections::BTreeSet::new();
        for (label, rel, content) in &list {
            validate_rel_path(rel).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert!(seen.insert(rel.clone()), "duplicate decoy path {rel:?}");
            assert!(!content.is_empty(), "{label} decoy is empty");
        }
    }
}
