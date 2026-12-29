//! Reversible quarantine vault for `bhote` ("bite without blind deletion").
//!
//! Moves an offending file/shim into a `0o700` vault directory, removes all
//! permission bits (`0o000`) on the payload so it cannot execute, and stores a
//! JSON manifest so `bhote restore <id>` can reinstate it cleanly.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: PathBuf,
    pub original_mode: u32,
    pub sha256: String,
    pub reason: String,
    pub quarantined_at_epoch_s: u64,
    pub payload_path: PathBuf,
}

pub fn default_vault_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set; pass --vault")?;
    Ok(PathBuf::from(home).join(".local/state/bhote/quarantine"))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn move_file(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(src, dst)
                .with_context(|| format!("copy {} -> {}", src.display(), dst.display()))?;
            fs::remove_file(src).with_context(|| format!("remove {}", src.display()))?;
            Ok(())
        }
    }
}

pub fn quarantine_file(target: &Path, vault: &Path, reason: &str) -> Result<QuarantineRecord> {
    if !target.is_file() {
        bail!("quarantine target is not a regular file: {}", target.display());
    }
    let abs = target
        .canonicalize()
        .with_context(|| format!("canonicalize {}", target.display()))?;
    let meta = fs::metadata(&abs)?;
    let original_mode = meta.permissions().mode() & 0o7777;
    let sha = sha256_file(&abs)?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let short = &sha[..12.min(sha.len())];
    let id = format!("{ts}-{short}");

    fs::create_dir_all(vault).with_context(|| format!("create vault {}", vault.display()))?;
    fs::set_permissions(vault, fs::Permissions::from_mode(0o700))?;

    let entry_dir = vault.join(&id);
    fs::create_dir_all(&entry_dir)?;
    fs::set_permissions(&entry_dir, fs::Permissions::from_mode(0o700))?;

    let payload_path = entry_dir.join("payload");
    move_file(&abs, &payload_path)?;
    // Strip all permission bits so the payload cannot be executed or read accidentally.
    fs::set_permissions(&payload_path, fs::Permissions::from_mode(0o000))?;

    let rec = QuarantineRecord {
        id: id.clone(),
        original_path: abs,
        original_mode,
        sha256: sha,
        reason: reason.to_string(),
        quarantined_at_epoch_s: ts,
        payload_path,
    };
    let manifest_path = entry_dir.join("manifest.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&rec)?)?;
    Ok(rec)
}

pub fn restore_entry(id: &str, vault: &Path) -> Result<QuarantineRecord> {
    if id.contains('/') || id.is_empty() {
        bail!("invalid quarantine id `{id}`");
    }
    let entry_dir = vault.join(id);
    let manifest_path = entry_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("read quarantine manifest {}", manifest_path.display()))?;
    let rec: QuarantineRecord = serde_json::from_str(&raw)?;

    if rec.original_path.exists() {
        bail!(
            "refusing to overwrite existing file at {}",
            rec.original_path.display()
        );
    }
    if let Some(parent) = rec.original_path.parent() {
        fs::create_dir_all(parent)?;
    }

    // Temporarily allow owner read to verify integrity before restoring.
    fs::set_permissions(&rec.payload_path, fs::Permissions::from_mode(0o400))?;
    let actual_sha = sha256_file(&rec.payload_path)?;
    if actual_sha != rec.sha256 {
        let _ = fs::set_permissions(&rec.payload_path, fs::Permissions::from_mode(0o000));
        bail!(
            "quarantine payload corrupted for {id}: expected {}, got {actual_sha}",
            rec.sha256
        );
    }
    move_file(&rec.payload_path, &rec.original_path)?;
    fs::set_permissions(
        &rec.original_path,
        fs::Permissions::from_mode(rec.original_mode),
    )?;
    let _ = fs::remove_file(&manifest_path);
    let _ = fs::remove_dir(&entry_dir);
    Ok(rec)
}
