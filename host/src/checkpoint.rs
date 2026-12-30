//! Checkpoint provenance: a hash-chained manifest of checkpoint
//! records, verified before upload or teardown.
//!
//! The failure this guards against is mundane and expensive: a long
//! training run finishes, the checkpoint is uploaded (or the rented
//! machine torn down) on the assumption it is good, and only later
//! does anyone discover the artifact was truncated, corrupted, or
//! never loadable at all — with the original already gone.
//!
//! `bhote checkpoint record` hashes every file in a checkpoint
//! (streaming SHA-256, sorted relative paths, symlinks refused),
//! checks structural loadability of recognized containers
//! (safetensors header/offsets, zip central directory, JSON), and
//! optionally runs an operator-supplied load probe (the only honest
//! test for formats like pickle-based weights, which are never
//! unpickled here). The record is appended to an NDJSON manifest
//! whose entries are hash-chained like the session ledger, so edits
//! to history are detectable.
//!
//! `bhote checkpoint verify` re-hashes and re-checks. `bhote
//! checkpoint gate --purpose teardown|upload -- <cmd>` runs `<cmd>`
//! only when verification passes; on an unverified checkpoint it
//! refuses, exits 1, and the command never runs. Hash equality
//! alone is not enough: a checkpoint recorded after corruption
//! hashes perfectly and still fails structural/probe checks.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SCHEMA: &str = "bhote.checkpoint.v1";
const JSON_PARSE_CAP: u64 = 64 * 1024 * 1024;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .with_context(|| format!("read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

// ── structural loadability ──────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Structural {
    /// Recognized container, internally consistent.
    Ok,
    /// Recognized container, broken (truncated/corrupt).
    Broken(String),
    /// Format we cannot judge without executing a loader.
    Unknown,
}

fn check_safetensors(path: &Path, size: u64) -> Structural {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return Structural::Broken(format!("open: {e}")),
    };
    let mut len_buf = [0u8; 8];
    if file.read_exact(&mut len_buf).is_err() {
        return Structural::Broken("shorter than 8-byte header length".into());
    }
    let header_len = u64::from_le_bytes(len_buf);
    if header_len == 0 || header_len > size.saturating_sub(8) || header_len > JSON_PARSE_CAP {
        return Structural::Broken(format!(
            "header length {header_len} does not fit file size {size}"
        ));
    }
    let mut header = vec![0u8; header_len as usize];
    if file.read_exact(&mut header).is_err() {
        return Structural::Broken("truncated header".into());
    }
    let parsed: Value = match serde_json::from_slice(&header) {
        Ok(v) => v,
        Err(e) => return Structural::Broken(format!("header is not JSON: {e}")),
    };
    let Some(obj) = parsed.as_object() else {
        return Structural::Broken("header is not a JSON object".into());
    };
    let data_len = size - 8 - header_len;
    let mut tensors = 0usize;
    for (name, spec) in obj {
        if name == "__metadata__" {
            continue;
        }
        tensors += 1;
        let Some(offsets) = spec.get("data_offsets").and_then(Value::as_array) else {
            return Structural::Broken(format!("tensor {name}: missing data_offsets"));
        };
        if offsets.len() != 2 {
            return Structural::Broken(format!("tensor {name}: data_offsets must have 2 entries"));
        }
        let (Some(begin), Some(end)) = (offsets[0].as_u64(), offsets[1].as_u64()) else {
            return Structural::Broken(format!("tensor {name}: non-integer data_offsets"));
        };
        if begin > end || end > data_len {
            return Structural::Broken(format!(
                "tensor {name}: data_offsets [{begin}, {end}] exceed data section {data_len} (truncated?)"
            ));
        }
        if spec.get("dtype").and_then(Value::as_str).is_none()
            || spec.get("shape").and_then(Value::as_array).is_none()
        {
            return Structural::Broken(format!("tensor {name}: missing dtype/shape"));
        }
    }
    if tensors == 0 {
        return Structural::Broken("header declares no tensors".into());
    }
    Structural::Ok
}

fn check_zip(path: &Path, size: u64) -> Structural {
    // End-of-central-directory record lives in the last 64 KiB
    // (+ comment). A truncated upload loses it or points outside
    // the file; both are caught here without extracting anything.
    let tail_len = size.min(64 * 1024 + 22);
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return Structural::Broken(format!("open: {e}")),
    };
    if file.seek(SeekFrom::Start(size - tail_len)).is_err() {
        return Structural::Broken("seek failed".into());
    }
    let mut tail = vec![0u8; tail_len as usize];
    if file.read_exact(&mut tail).is_err() {
        return Structural::Broken("truncated tail".into());
    }
    let eocd = tail
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .map(|pos| pos as u64);
    let Some(eocd_rel) = eocd else {
        return Structural::Broken("no zip end-of-central-directory (truncated?)".into());
    };
    let eocd_abs = size - tail_len + eocd_rel;
    if eocd_abs + 22 > size {
        return Structural::Broken("truncated end-of-central-directory".into());
    }
    let at = |offset: u64, len: usize| -> u64 {
        let start = (eocd_abs - (size - tail_len) + offset) as usize;
        let mut value = 0u64;
        for i in (0..len).rev() {
            value = (value << 8) | tail[start + i] as u64;
        }
        value
    };
    let entries = at(10, 2);
    let cd_size = at(12, 4);
    let cd_offset = at(16, 4);
    if entries == 0 {
        return Structural::Broken("zip declares zero entries".into());
    }
    if cd_offset.saturating_add(cd_size) > eocd_abs {
        return Structural::Broken(format!(
            "central directory [{cd_offset}, +{cd_size}] exceeds file (truncated?)"
        ));
    }
    Structural::Ok
}

fn check_json(path: &Path, size: u64) -> Structural {
    if size > JSON_PARSE_CAP {
        return Structural::Unknown;
    }
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(_) => Structural::Ok,
            Err(e) => Structural::Broken(format!("invalid JSON: {e}")),
        },
        Err(e) => Structural::Broken(format!("read: {e}")),
    }
}

/// Classify one file. `weights_like` marks formats whose structural
/// health can stand in for loadability when no probe is supplied.
pub fn structural_check(path: &Path, size: u64) -> (&'static str, Structural, bool) {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if name.ends_with(".safetensors") {
        ("safetensors", check_safetensors(path, size), true)
    } else if name.ends_with(".npz") || name.ends_with(".zip") {
        ("zip", check_zip(path, size), true)
    } else if name.ends_with(".pt") || name.ends_with(".pth") || name.ends_with(".bin") {
        // Modern checkpoints here are zip containers; legacy ones are
        // pickle. Accept the zip shape structurally; anything else
        // is unknown and needs an operator load probe — pickle is
        // code execution and is never run by this tool.
        let mut magic = [0u8; 4];
        let is_zip = fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut magic))
            .is_ok()
            && &magic == b"PK\x03\x04";
        if is_zip {
            ("zip", check_zip(path, size), true)
        } else {
            ("pickle_or_raw", Structural::Unknown, true)
        }
    } else if name.ends_with(".json") {
        ("json", check_json(path, size), false)
    } else {
        ("other", Structural::Unknown, false)
    }
}

// ── collection ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub rel_path: String,
    pub size: u64,
    pub sha256: String,
    pub format: &'static str,
    pub structural: Structural,
    pub weights_like: bool,
}

#[derive(Debug, Clone)]
pub struct Collected {
    pub root: PathBuf,
    pub files: Vec<FileEntry>,
    pub total_bytes: u64,
    pub root_hash: String,
}

fn root_hash(files: &[FileEntry]) -> String {
    let mut hasher = Sha256::new();
    for file in files {
        hasher.update(file.rel_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(file.size.to_le_bytes());
        hasher.update(b"\0");
        hasher.update(file.sha256.as_bytes());
        hasher.update(b"\n");
    }
    hex(&hasher.finalize())
}

/// Hash a checkpoint file or directory tree. Symlinks inside the
/// tree are refused: a link to weights outside the tree would escape
/// the hash and could change or vanish after verification.
pub fn collect(path: &Path) -> Result<Collected> {
    let root = fs::canonicalize(path)
        .with_context(|| format!("checkpoint path {} does not exist", path.display()))?;
    let mut paths: Vec<(String, PathBuf)> = Vec::new();
    if root.is_file() {
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("checkpoint")
            .to_string();
        paths.push((name, root.clone()));
    } else if root.is_dir() {
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let mut entries: Vec<_> = fs::read_dir(&dir)
                .with_context(|| format!("read checkpoint dir {}", dir.display()))?
                .collect::<std::result::Result<_, _>>()?;
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let file_type = entry.file_type()?;
                let entry_path = entry.path();
                if file_type.is_symlink() {
                    bail!(
                        "checkpoint contains symlink {} — refusing to hash a target outside the tree",
                        entry_path.display()
                    );
                } else if file_type.is_dir() {
                    stack.push(entry_path);
                } else if file_type.is_file() {
                    let rel = entry_path
                        .strip_prefix(&root)
                        .unwrap_or(&entry_path)
                        .display()
                        .to_string();
                    paths.push((rel, entry_path));
                } else {
                    bail!(
                        "checkpoint contains non-regular file {}",
                        entry_path.display()
                    );
                }
            }
        }
    } else {
        bail!(
            "checkpoint path {} is neither file nor directory",
            root.display()
        );
    }
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    if paths.is_empty() {
        bail!("checkpoint {} contains no files", root.display());
    }
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    for (rel_path, file_path) in paths {
        let size = fs::metadata(&file_path)?.len();
        if size == 0 {
            bail!("checkpoint file {} is empty", file_path.display());
        }
        let sha256 = sha256_file(&file_path)?;
        let (format, structural, weights_like) = structural_check(&file_path, size);
        total_bytes = total_bytes.saturating_add(size);
        files.push(FileEntry {
            rel_path,
            size,
            sha256,
            format,
            structural,
            weights_like,
        });
    }
    let hash = root_hash(&files);
    Ok(Collected {
        root,
        files,
        total_bytes,
        root_hash: hash,
    })
}

/// Cheap mutation fingerprint (size + mtime per file) used to detect
/// a load probe — or anything else — modifying the checkpoint
/// between hashing and the gated command, without re-hashing
/// gigabytes.
fn metadata_fingerprint(root: &Path, files: &[FileEntry]) -> BTreeMap<String, (u64, i64)> {
    let mut out = BTreeMap::new();
    for file in files {
        let path = if root.is_file() {
            root.to_path_buf()
        } else {
            root.join(&file.rel_path)
        };
        if let Ok(meta) = fs::metadata(&path) {
            use std::os::unix::fs::MetadataExt;
            out.insert(
                file.rel_path.clone(),
                (meta.len(), meta.mtime() * 1_000_000_000 + meta.mtime_nsec()),
            );
        }
    }
    out
}

// ── load probe ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Probe {
    /// argv template; `{}` in any argument is replaced with the
    /// checkpoint path, otherwise the path is appended.
    pub argv: Vec<String>,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub detail: String,
}

pub fn run_probe(probe: &Probe, checkpoint: &Path) -> ProbeResult {
    if probe.argv.is_empty() {
        return ProbeResult {
            ok: false,
            exit_code: None,
            detail: "empty probe argv".into(),
        };
    }
    let path_text = checkpoint.display().to_string();
    let mut argv: Vec<String> = probe
        .argv
        .iter()
        .map(|arg| arg.replace("{}", &path_text))
        .collect();
    if !probe.argv.iter().any(|arg| arg.contains("{}")) {
        argv.push(path_text);
    }
    let child = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            return ProbeResult {
                ok: false,
                exit_code: None,
                detail: format!("spawn {}: {e}", argv[0]),
            };
        }
    };
    let deadline = Instant::now() + probe.timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return ProbeResult {
                    ok: status.success(),
                    exit_code: status.code(),
                    detail: format!("probe exited with {status}"),
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ProbeResult {
                        ok: false,
                        exit_code: None,
                        detail: format!("probe timed out after {:?}", probe.timeout),
                    };
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                return ProbeResult {
                    ok: false,
                    exit_code: None,
                    detail: format!("wait probe: {e}"),
                };
            }
        }
    }
}

/// Loadability verdict from structural checks plus an optional
/// probe. Fail-closed: with no probe and no structurally-verifiable
/// weights file, loadability is unproven and the gate refuses.
pub fn loadability(collected: &Collected, probe: Option<&ProbeResult>) -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    let mut weights_verified = false;
    for file in &collected.files {
        match &file.structural {
            Structural::Broken(detail) => {
                reasons.push(format!(
                    "{}: structural check failed: {detail}",
                    file.rel_path
                ));
            }
            Structural::Ok if file.weights_like => weights_verified = true,
            Structural::Unknown if file.weights_like => {
                reasons.push(format!(
                    "{}: format {} cannot be verified structurally; supply a load probe",
                    file.rel_path, file.format
                ));
            }
            _ => {}
        }
    }
    if let Some(probe) = probe {
        if probe.ok {
            // A passing operator probe is the ground truth for
            // loadability; structural unknowns are superseded, but
            // structural breakage is not (the probe may have loaded
            // a different file than the broken one).
            reasons.retain(|r| r.contains("structural check failed"));
            return (reasons.is_empty(), reasons);
        }
        reasons.push(format!("load probe failed: {}", probe.detail));
        return (false, reasons);
    }
    if !weights_verified && reasons.is_empty() {
        reasons.push("no structurally verifiable weights file and no load probe supplied".into());
    }
    (reasons.is_empty() && weights_verified, reasons)
}

// ── hash-chained manifest ───────────────────────────────────────────────

fn entry_hash(prev_hash: Option<&str>, entry_without_hash: &Map<String, Value>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(
        serde_json::to_string(entry_without_hash)
            .unwrap_or_default()
            .as_bytes(),
    );
    hex(&hasher.finalize())
}

struct ManifestLock {
    path: PathBuf,
}

impl ManifestLock {
    fn acquire(manifest: &Path) -> Result<Self> {
        let path = PathBuf::from(format!("{}.lock", manifest.display()));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(mut file) => {
                    let _ = writeln!(file, "{}", std::process::id());
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::metadata(&path) {
                        let age = now_ms() / 1000;
                        let modified = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        if age.saturating_sub(modified) > 60 {
                            let _ = fs::remove_file(&path);
                            continue;
                        }
                    }
                    if Instant::now() >= deadline {
                        bail!("timed out waiting for manifest lock {}", path.display());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(e).with_context(|| format!("create lock {}", path.display()));
                }
            }
        }
    }
}

impl Drop for ManifestLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn read_manifest(path: &Path) -> Result<Vec<Map<String, Value>>> {
    let text =
        fs::read_to_string(path).with_context(|| format!("read manifest {}", path.display()))?;
    let mut entries = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            bail!(
                "manifest {} corrupt: blank line {}",
                path.display(),
                idx + 1
            );
        }
        let value: Value = serde_json::from_str(line).with_context(|| {
            format!("manifest {} line {}: invalid JSON", path.display(), idx + 1)
        })?;
        let obj = value
            .as_object()
            .with_context(|| {
                format!(
                    "manifest {} line {} is not an object",
                    path.display(),
                    idx + 1
                )
            })?
            .clone();
        entries.push(obj);
    }
    Ok(entries)
}

/// Verify seq/prev_hash/hash chain. Returns human-readable errors;
/// empty means the chain is intact.
pub fn verify_chain(entries: &[Map<String, Value>]) -> Vec<String> {
    let mut errors = Vec::new();
    let mut expected_seq = 1u64;
    let mut prev_hash: Option<String> = None;
    for (idx, entry) in entries.iter().enumerate() {
        let line = idx + 1;
        if entry.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
            errors.push(format!("line {line}: unexpected schema"));
        }
        if entry.get("seq").and_then(Value::as_u64) != Some(expected_seq) {
            errors.push(format!("line {line}: expected seq {expected_seq}"));
        }
        expected_seq = entry
            .get("seq")
            .and_then(Value::as_u64)
            .map(|s| s.saturating_add(1))
            .unwrap_or(expected_seq + 1);
        let stored_prev = match entry.get("prev_hash") {
            Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            _ => {
                errors.push(format!("line {line}: missing prev_hash"));
                None
            }
        };
        if stored_prev != prev_hash {
            errors.push(format!("line {line}: prev_hash mismatch"));
        }
        let stored_hash = entry
            .get("hash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if stored_hash.is_empty() {
            errors.push(format!("line {line}: missing hash"));
        } else {
            let mut without = entry.clone();
            without.remove("hash");
            if entry_hash(stored_prev.as_deref(), &without) != stored_hash {
                errors.push(format!("line {line}: hash mismatch (manifest tampered?)"));
            }
        }
        prev_hash = Some(stored_hash);
    }
    errors
}

fn append_entry(manifest: &Path, mut entry: Map<String, Value>) -> Result<(u64, String)> {
    if let Some(parent) = manifest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create manifest dir {}", parent.display()))?;
    }
    let _lock = ManifestLock::acquire(manifest)?;
    let existing = if manifest.exists() {
        read_manifest(manifest)?
    } else {
        Vec::new()
    };
    let chain_errors = verify_chain(&existing);
    if !chain_errors.is_empty() {
        bail!(
            "refusing to append to manifest {} with broken chain: {}",
            manifest.display(),
            chain_errors.join("; ")
        );
    }
    let seq = existing.len() as u64 + 1;
    let prev_hash = existing
        .last()
        .and_then(|e| e.get("hash"))
        .and_then(Value::as_str)
        .map(str::to_string);
    entry.insert("schema".into(), json!(SCHEMA));
    entry.insert("seq".into(), json!(seq));
    entry.insert(
        "prev_hash".into(),
        match &prev_hash {
            Some(h) => json!(h),
            None => Value::Null,
        },
    );
    let hash = entry_hash(prev_hash.as_deref(), &entry);
    entry.insert("hash".into(), json!(hash));
    let mut line = serde_json::to_string(&entry)?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(manifest)
        .with_context(|| format!("open manifest {} for append", manifest.display()))?;
    file.write_all(line.as_bytes())?;
    file.sync_data().ok();
    Ok((seq, hash))
}

fn emit(value: &Value) {
    println!("{value}");
    let _ = std::io::stdout().flush();
}

// ── record / verify / gate ──────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct Provenance {
    pub run_id: Option<String>,
    pub session_id: Option<String>,
    pub git_rev: Option<String>,
    pub command: Option<String>,
}

pub struct RecordOpts {
    pub manifest: PathBuf,
    pub path: PathBuf,
    pub provenance: Provenance,
    pub probe: Option<Probe>,
}

pub fn cmd_record(opts: RecordOpts) -> Result<ExitCode> {
    let collected = collect(&opts.path)?;
    // The manifest must not live inside the checkpoint: appending
    // the record would mutate the very tree being hashed.
    if let Ok(manifest_abs) = fs::canonicalize(&opts.manifest)
        && collected.root.is_dir()
        && manifest_abs.starts_with(&collected.root)
    {
        bail!("manifest must not be inside the checkpoint directory");
    }
    if collected.root.is_dir() {
        let manifest_parent = opts
            .manifest
            .parent()
            .and_then(|p| fs::canonicalize(p).ok());
        if let Some(parent) = manifest_parent
            && parent.starts_with(&collected.root)
        {
            bail!("manifest must not be inside the checkpoint directory");
        }
    }
    // Probe before final hashing order is collect-then-probe here:
    // structural state is already captured; a probe that mutates
    // the checkpoint is caught by the fingerprint comparison.
    let fingerprint_before = metadata_fingerprint(&collected.root, &collected.files);
    let probe_result = opts
        .probe
        .as_ref()
        .map(|probe| run_probe(probe, &collected.root));
    let fingerprint_after = metadata_fingerprint(&collected.root, &collected.files);
    let (mut loadable, mut reasons) = loadability(&collected, probe_result.as_ref());
    if fingerprint_before != fingerprint_after {
        loadable = false;
        reasons.push("checkpoint mutated during load probe".into());
    }
    let checkpoint_id = {
        let mut hasher = Sha256::new();
        hasher.update(collected.root_hash.as_bytes());
        hasher.update(now_ms().to_le_bytes());
        hex(&hasher.finalize()[..16])
    };
    let files_json: Vec<Value> = collected
        .files
        .iter()
        .map(|file| {
            json!({
                "rel_path": file.rel_path,
                "size": file.size,
                "sha256": file.sha256,
                "format": file.format,
                "structural": match &file.structural {
                    Structural::Ok => json!("ok"),
                    Structural::Broken(detail) => json!({"broken": detail}),
                    Structural::Unknown => json!("unknown"),
                },
            })
        })
        .collect();
    let mut entry = Map::new();
    entry.insert("event".into(), json!("checkpoint_record"));
    entry.insert("checkpoint_id".into(), json!(checkpoint_id));
    entry.insert("timestamp_unix_ms".into(), json!(now_ms()));
    entry.insert("path".into(), json!(collected.root.display().to_string()));
    entry.insert("root_hash".into(), json!(collected.root_hash));
    entry.insert("file_count".into(), json!(collected.files.len()));
    entry.insert("total_bytes".into(), json!(collected.total_bytes));
    entry.insert("files".into(), json!(files_json));
    entry.insert(
        "provenance".into(),
        json!({
            "run_id": opts.provenance.run_id,
            "session_id": opts.provenance.session_id,
            "git_rev": opts.provenance.git_rev,
            "command": opts.provenance.command,
        }),
    );
    entry.insert(
        "load_probe".into(),
        json!(opts.probe.as_ref().map(|p| &p.argv)),
    );
    entry.insert(
        "probe_result".into(),
        json!(probe_result.as_ref().map(|r| json!({
            "ok": r.ok, "exit_code": r.exit_code, "detail": r.detail,
        }))),
    );
    entry.insert("verified".into(), json!(loadable));
    entry.insert("unverified_reasons".into(), json!(reasons));
    let (seq, head) = append_entry(&opts.manifest, entry)?;
    emit(&json!({
        "schema": SCHEMA,
        "kind": "checkpoint_recorded",
        "checkpoint_id": checkpoint_id,
        "seq": seq,
        "manifest_head": head,
        "path": collected.root.display().to_string(),
        "root_hash": collected.root_hash,
        "file_count": collected.files.len(),
        "total_bytes": collected.total_bytes,
        "verified": loadable,
        "unverified_reasons": reasons,
    }));
    // An unverified checkpoint is still recorded (provenance of the
    // bad artifact matters), but the exit code says so loudly.
    Ok(if loadable {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[derive(Debug)]
pub struct Verdict {
    pub ok: bool,
    pub reasons: Vec<String>,
    pub checkpoint_id: Option<String>,
    pub root_hash: Option<String>,
    pub files_checked: usize,
}

fn find_record<'a>(
    entries: &'a [Map<String, Value>],
    path: Option<&Path>,
    checkpoint_id: Option<&str>,
) -> Option<&'a Map<String, Value>> {
    entries.iter().rev().find(|entry| {
        if let Some(id) = checkpoint_id {
            return entry.get("checkpoint_id").and_then(Value::as_str) == Some(id);
        }
        if let Some(path) = path {
            let canonical = fs::canonicalize(path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            return entry.get("path").and_then(Value::as_str) == Some(canonical.as_str());
        }
        true
    })
}

/// Re-hash, re-check structure, optionally re-probe, and compare
/// against the latest matching manifest record.
pub fn verify_checkpoint(
    manifest: &Path,
    path: Option<&Path>,
    checkpoint_id: Option<&str>,
    probe: Option<&Probe>,
) -> Result<Verdict> {
    let entries = read_manifest(manifest)?;
    let mut reasons = verify_chain(&entries);
    let Some(record) = find_record(&entries, path, checkpoint_id) else {
        reasons.push("no matching checkpoint record in manifest".into());
        return Ok(Verdict {
            ok: false,
            reasons,
            checkpoint_id: checkpoint_id.map(str::to_string),
            root_hash: None,
            files_checked: 0,
        });
    };
    let record_id = record
        .get("checkpoint_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let recorded_root = record
        .get("root_hash")
        .and_then(Value::as_str)
        .map(str::to_string);
    let checkpoint_path = match path {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(
            record
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
    };
    let collected = match collect(&checkpoint_path) {
        Ok(c) => c,
        Err(e) => {
            reasons.push(format!("cannot collect checkpoint: {e:#}"));
            return Ok(Verdict {
                ok: false,
                reasons,
                checkpoint_id: record_id,
                root_hash: recorded_root,
                files_checked: 0,
            });
        }
    };
    // Per-file comparison: missing, extra, and changed files are
    // each named, not hidden behind a root-hash mismatch.
    let recorded_files: BTreeMap<String, (u64, String)> = record
        .get("files")
        .and_then(Value::as_array)
        .map(|files| {
            files
                .iter()
                .filter_map(|file| {
                    Some((
                        file.get("rel_path")?.as_str()?.to_string(),
                        (
                            file.get("size")?.as_u64()?,
                            file.get("sha256")?.as_str()?.to_string(),
                        ),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let current_files: BTreeMap<String, (u64, String)> = collected
        .files
        .iter()
        .map(|f| (f.rel_path.clone(), (f.size, f.sha256.clone())))
        .collect();
    for (rel, recorded) in &recorded_files {
        match current_files.get(rel) {
            None => reasons.push(format!("{rel}: missing since record")),
            Some(current) if current != recorded => {
                reasons.push(format!("{rel}: changed since record (size or sha256)"));
            }
            _ => {}
        }
    }
    for rel in current_files.keys() {
        if !recorded_files.contains_key(rel) {
            reasons.push(format!("{rel}: present but not in record"));
        }
    }
    if recorded_root.as_deref() != Some(collected.root_hash.as_str()) {
        reasons.push("root hash mismatch".into());
    }
    // Loadability is re-judged now, not trusted from record time:
    // a checkpoint recorded after corruption has matching hashes
    // and must still fail here.
    let fingerprint_before = metadata_fingerprint(&collected.root, &collected.files);
    let probe_result = probe.map(|p| run_probe(p, &collected.root));
    let fingerprint_after = metadata_fingerprint(&collected.root, &collected.files);
    let (loadable, load_reasons) = loadability(&collected, probe_result.as_ref());
    if !loadable {
        reasons.extend(load_reasons);
    }
    if fingerprint_before != fingerprint_after {
        reasons.push("checkpoint mutated during load probe".into());
    }
    if record.get("verified").and_then(Value::as_bool) != Some(true) && probe.is_none() {
        // Recorded unverified and no fresh probe to redeem it. (A
        // fresh passing probe above can redeem an unknown-format
        // record; structural breakage still fails regardless.)
        let recorded_reasons = record
            .get("unverified_reasons")
            .map(|r| r.to_string())
            .unwrap_or_default();
        reasons.push(format!(
            "checkpoint was recorded unverified ({recorded_reasons}); re-record or verify with a load probe"
        ));
    }
    Ok(Verdict {
        ok: reasons.is_empty(),
        reasons,
        checkpoint_id: record_id,
        root_hash: Some(collected.root_hash),
        files_checked: collected.files.len(),
    })
}

pub struct VerifyOpts {
    pub manifest: PathBuf,
    pub path: Option<PathBuf>,
    pub checkpoint_id: Option<String>,
    pub probe: Option<Probe>,
}

pub fn cmd_verify(opts: VerifyOpts) -> Result<ExitCode> {
    let verdict = verify_checkpoint(
        &opts.manifest,
        opts.path.as_deref(),
        opts.checkpoint_id.as_deref(),
        opts.probe.as_ref(),
    )?;
    emit(&json!({
        "schema": SCHEMA,
        "kind": "checkpoint_verify",
        "ok": verdict.ok,
        "checkpoint_id": verdict.checkpoint_id,
        "root_hash": verdict.root_hash,
        "files_checked": verdict.files_checked,
        "reasons": verdict.reasons,
    }));
    Ok(if verdict.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub struct GateOpts {
    pub manifest: PathBuf,
    pub path: Option<PathBuf>,
    pub checkpoint_id: Option<String>,
    pub probe: Option<Probe>,
    /// `teardown`, `upload`, or a free-form purpose label.
    pub purpose: String,
    /// Command to run only if verified (empty = verdict only).
    pub then: Vec<String>,
}

/// The gate that refuses teardown/upload of an unverified
/// checkpoint: verification first, command second, never the
/// reverse. On refusal the command is not executed at all.
pub fn cmd_gate(opts: GateOpts) -> Result<ExitCode> {
    let verdict = verify_checkpoint(
        &opts.manifest,
        opts.path.as_deref(),
        opts.checkpoint_id.as_deref(),
        opts.probe.as_ref(),
    )?;
    emit(&json!({
        "schema": SCHEMA,
        "kind": "checkpoint_gate",
        "purpose": opts.purpose,
        "ok": verdict.ok,
        "checkpoint_id": verdict.checkpoint_id,
        "root_hash": verdict.root_hash,
        "files_checked": verdict.files_checked,
        "reasons": verdict.reasons,
        "command_executed": verdict.ok && !opts.then.is_empty(),
    }));
    if !verdict.ok {
        eprintln!(
            "bhote: refusing {} of unverified checkpoint: {}",
            opts.purpose,
            verdict.reasons.join("; ")
        );
        return Ok(ExitCode::from(1));
    }
    if opts.then.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let status = std::process::Command::new(&opts.then[0])
        .args(&opts.then[1..])
        .status()
        .with_context(|| format!("run gated command {}", opts.then[0]))?;
    Ok(match status.code() {
        Some(code) => ExitCode::from(code.clamp(0, 255) as u8),
        None => ExitCode::from(1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bhote-checkpoint-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Minimal valid safetensors: one F32 tensor, 4 data bytes.
    fn write_safetensors(path: &Path, truncate_data: bool) {
        let header = br#"{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#;
        let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(header);
        if !truncate_data {
            bytes.extend_from_slice(&[0u8; 4]);
        }
        fs::write(path, bytes).unwrap();
    }

    fn make_checkpoint(dir: &Path) -> PathBuf {
        let ckpt = dir.join("ckpt");
        fs::create_dir_all(&ckpt).unwrap();
        write_safetensors(&ckpt.join("model.safetensors"), false);
        fs::write(ckpt.join("config.json"), "{\"hidden\": 8}").unwrap();
        ckpt
    }

    fn record(manifest: &Path, ckpt: &Path, probe: Option<Probe>) -> ExitCode {
        cmd_record(RecordOpts {
            manifest: manifest.to_path_buf(),
            path: ckpt.to_path_buf(),
            provenance: Provenance {
                run_id: Some("run-1".into()),
                session_id: Some("s1".into()),
                git_rev: Some("abc123".into()),
                command: Some("train --epochs 3".into()),
            },
            probe,
        })
        .unwrap()
    }

    #[test]
    fn record_verify_gate_happy_path() {
        let dir = temp_dir("happy");
        let ckpt = make_checkpoint(&dir);
        let manifest = dir.join("manifest.ndjson");
        assert_eq!(record(&manifest, &ckpt, None), ExitCode::SUCCESS);
        let verdict = verify_checkpoint(&manifest, Some(&ckpt), None, None).unwrap();
        assert!(verdict.ok, "{:?}", verdict.reasons);
        assert_eq!(verdict.files_checked, 2);
        // Gate executes the command when verified.
        let marker = dir.join("torn-down");
        let code = cmd_gate(GateOpts {
            manifest: manifest.clone(),
            path: Some(ckpt.clone()),
            checkpoint_id: None,
            probe: None,
            purpose: "teardown".into(),
            then: vec!["touch".into(), marker.display().to_string()],
        })
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(marker.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_checkpoint_refused_even_with_matching_hashes() {
        let dir = temp_dir("corrupt");
        let ckpt = dir.join("ckpt");
        fs::create_dir_all(&ckpt).unwrap();
        // Truncated data section: header promises 4 bytes, file ends.
        write_safetensors(&ckpt.join("model.safetensors"), true);
        let manifest = dir.join("manifest.ndjson");
        // Recorded after corruption: hashes will match perfectly.
        assert_eq!(record(&manifest, &ckpt, None), ExitCode::from(1));
        let verdict = verify_checkpoint(&manifest, Some(&ckpt), None, None).unwrap();
        assert!(!verdict.ok);
        assert!(
            verdict.reasons.iter().any(|r| r.contains("structural")),
            "{:?}",
            verdict.reasons
        );
        // Teardown command must not run.
        let marker = dir.join("torn-down");
        let code = cmd_gate(GateOpts {
            manifest: manifest.clone(),
            path: Some(ckpt.clone()),
            checkpoint_id: None,
            probe: None,
            purpose: "teardown".into(),
            then: vec!["touch".into(), marker.display().to_string()],
        })
        .unwrap();
        assert_eq!(code, ExitCode::from(1));
        assert!(!marker.exists(), "gate must refuse before executing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mutation_after_record_detected() {
        let dir = temp_dir("mutate");
        let ckpt = make_checkpoint(&dir);
        let manifest = dir.join("manifest.ndjson");
        assert_eq!(record(&manifest, &ckpt, None), ExitCode::SUCCESS);
        // Flip a data byte, add a file, remove a file: each named.
        let weights = ckpt.join("model.safetensors");
        let mut bytes = fs::read(&weights).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&weights, bytes).unwrap();
        fs::write(ckpt.join("extra.txt"), "surprise").unwrap();
        fs::remove_file(ckpt.join("config.json")).unwrap();
        let verdict = verify_checkpoint(&manifest, Some(&ckpt), None, None).unwrap();
        assert!(!verdict.ok);
        let joined = verdict.reasons.join("\n");
        assert!(joined.contains("model.safetensors: changed"), "{joined}");
        assert!(
            joined.contains("extra.txt: present but not in record"),
            "{joined}"
        );
        assert!(joined.contains("config.json: missing"), "{joined}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_tampering_breaks_chain_and_blocks_append() {
        let dir = temp_dir("tamper");
        let ckpt = make_checkpoint(&dir);
        let manifest = dir.join("manifest.ndjson");
        assert_eq!(record(&manifest, &ckpt, None), ExitCode::SUCCESS);
        let text = fs::read_to_string(&manifest).unwrap();
        fs::write(&manifest, text.replace("run-1", "run-9")).unwrap();
        let verdict = verify_checkpoint(&manifest, Some(&ckpt), None, None).unwrap();
        assert!(!verdict.ok);
        assert!(verdict.reasons.iter().any(|r| r.contains("hash mismatch")));
        // Appending onto a broken chain is refused.
        let result = cmd_record(RecordOpts {
            manifest: manifest.clone(),
            path: ckpt.clone(),
            provenance: Provenance::default(),
            probe: None,
        });
        assert!(result.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_format_needs_probe_and_probe_decides() {
        let dir = temp_dir("probe");
        let ckpt = dir.join("ckpt");
        fs::create_dir_all(&ckpt).unwrap();
        // Pickle-shaped weights: structurally unknowable here.
        fs::write(ckpt.join("model.pt"), b"\x80\x04fake-pickle-bytes").unwrap();
        let manifest = dir.join("manifest.ndjson");
        assert_eq!(record(&manifest, &ckpt, None), ExitCode::from(1));
        let verdict = verify_checkpoint(&manifest, Some(&ckpt), None, None).unwrap();
        assert!(!verdict.ok);
        assert!(verdict.reasons.iter().any(|r| r.contains("load probe")));
        // A passing operator probe redeems it at verify/gate time.
        let passing = Probe {
            argv: vec!["true".into()],
            timeout: Duration::from_secs(5),
        };
        let verdict = verify_checkpoint(&manifest, Some(&ckpt), None, Some(&passing)).unwrap();
        assert!(verdict.ok, "{:?}", verdict.reasons);
        // A failing probe refuses upload.
        let failing = Probe {
            argv: vec!["false".into()],
            timeout: Duration::from_secs(5),
        };
        let marker = dir.join("uploaded");
        let code = cmd_gate(GateOpts {
            manifest: manifest.clone(),
            path: Some(ckpt.clone()),
            checkpoint_id: None,
            probe: Some(failing),
            purpose: "upload".into(),
            then: vec!["touch".into(), marker.display().to_string()],
        })
        .unwrap();
        assert_eq!(code, ExitCode::from(1));
        assert!(!marker.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip_container_structural_check() {
        let dir = temp_dir("zip");
        // Minimal stored zip with one entry, built by hand.
        let name = b"w.bin";
        let data = b"1234";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // ver/flags/method/time/date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc (unchecked here)
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        zip.extend_from_slice(name);
        zip.extend_from_slice(data);
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[0u8; 42]);
        let cd_size = (zip.len() as u32) - cd_offset;
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        let good = dir.join("model.npz");
        fs::write(&good, &zip).unwrap();
        let (_, structural, weights) = structural_check(&good, zip.len() as u64);
        assert_eq!(structural, Structural::Ok);
        assert!(weights);
        // Truncated upload: central directory gone.
        let bad = dir.join("truncated.npz");
        fs::write(&bad, &zip[..zip.len() / 2]).unwrap();
        let (_, structural, _) = structural_check(&bad, (zip.len() / 2) as u64);
        assert!(
            matches!(structural, Structural::Broken(_)),
            "{structural:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlink_and_manifest_inside_checkpoint_refused() {
        let dir = temp_dir("symlink");
        let ckpt = make_checkpoint(&dir);
        std::os::unix::fs::symlink("/etc/hostname", ckpt.join("linked.bin")).unwrap();
        assert!(collect(&ckpt).is_err());
        fs::remove_file(ckpt.join("linked.bin")).unwrap();
        let inside = ckpt.join("manifest.ndjson");
        let result = cmd_record(RecordOpts {
            manifest: inside,
            path: ckpt.clone(),
            provenance: Provenance::default(),
            probe: None,
        });
        assert!(result.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_of_records_and_latest_wins() {
        let dir = temp_dir("chain");
        let ckpt = make_checkpoint(&dir);
        let manifest = dir.join("manifest.ndjson");
        assert_eq!(record(&manifest, &ckpt, None), ExitCode::SUCCESS);
        // Checkpoint legitimately advances; re-record; verify uses
        // the latest record for the path.
        fs::write(ckpt.join("config.json"), "{\"hidden\": 16}").unwrap();
        assert_eq!(record(&manifest, &ckpt, None), ExitCode::SUCCESS);
        let entries = read_manifest(&manifest).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(verify_chain(&entries).is_empty());
        let verdict = verify_checkpoint(&manifest, Some(&ckpt), None, None).unwrap();
        assert!(verdict.ok, "{:?}", verdict.reasons);
        let _ = fs::remove_dir_all(&dir);
    }
}
