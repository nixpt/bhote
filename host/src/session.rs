//! Append-only hash-chained session provenance ledger (NDJSON).
//!
//! Each `bhote session run` records a `start` entry before launching the
//! sandboxed child and an `exit` entry after it finishes. Every entry carries
//! the hash of the previous entry and its own SHA-256 hash, so edits,
//! reordering, or insertions break `bhote session verify`. Pinning the latest
//! hash externally (`verify --expect-head <hash>`) also detects truncation.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "bhote.session.v1";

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

fn entry_hash(prev_hash: Option<&str>, entry_without_hash: &Map<String, Value>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.unwrap_or("").as_bytes());
    hasher.update(b"\n");
    let canonical = serde_json::to_string(entry_without_hash).unwrap_or_default();
    hasher.update(canonical.as_bytes());
    hex(&hasher.finalize())
}

struct LedgerLock {
    path: PathBuf,
}

impl LedgerLock {
    fn acquire(ledger: &Path) -> Result<Self> {
        let path = PathBuf::from(format!("{}.lock", ledger.display()));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}\n", std::process::id());
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Recover a lock abandoned by a crashed writer.
                    if let Ok(meta) = fs::metadata(&path) {
                        let age = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                            .saturating_sub(meta.modified()
                                .ok()
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                                .unwrap_or(0));
                        if age > 60 {
                            let _ = fs::remove_file(&path);
                            continue;
                        }
                    }
                    if Instant::now() >= deadline {
                        bail!("timed out waiting for ledger lock {}", path.display());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e).with_context(|| format!("create lock {}", path.display())),
            }
        }
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct Tail {
    seq: u64,
    prev_hash: Option<String>,
    needs_newline: bool,
}

fn read_tail(path: &Path) -> Result<Tail> {
    if !path.exists() {
        return Ok(Tail {
            seq: 0,
            prev_hash: None,
            needs_newline: false,
        });
    }
    let content =
        fs::read_to_string(path).with_context(|| format!("read ledger {}", path.display()))?;
    let needs_newline = !content.is_empty() && !content.ends_with('\n');
    let mut seq = 0u64;
    let mut prev_hash = None;
    for (idx, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            bail!(
                "ledger {} is corrupt: blank line at {}; refusing to append",
                path.display(),
                idx + 1
            );
        }
        let val: Value = serde_json::from_str(line).with_context(|| {
            format!(
                "ledger {} is corrupt at line {}; refusing to append",
                path.display(),
                idx + 1
            )
        })?;
        let entry = val
            .as_object()
            .with_context(|| format!("ledger {} line {} is not an object", path.display(), idx + 1))?;
        seq = entry
            .get("seq")
            .and_then(Value::as_u64)
            .with_context(|| format!("ledger {} line {} has no seq", path.display(), idx + 1))?;
        prev_hash = Some(
            entry
                .get("hash")
                .and_then(Value::as_str)
                .with_context(|| format!("ledger {} line {} has no hash", path.display(), idx + 1))?
                .to_string(),
        );
    }
    Ok(Tail {
        seq,
        prev_hash,
        needs_newline,
    })
}

fn append_entry(ledger: &Path, mut entry: Map<String, Value>) -> Result<(u64, String)> {
    if let Some(parent) = ledger.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create ledger directory {}", parent.display()))?;
        }
    }
    let _lock = LedgerLock::acquire(ledger)?;
    let tail = read_tail(ledger)?;
    let seq = tail.seq + 1;
    entry.insert("schema".into(), json!(SCHEMA));
    entry.insert("seq".into(), json!(seq));
    entry.insert(
        "prev_hash".into(),
        match &tail.prev_hash {
            Some(h) => json!(h),
            None => Value::Null,
        },
    );
    let hash = entry_hash(tail.prev_hash.as_deref(), &entry);
    entry.insert("hash".into(), json!(hash));
    let mut line = serde_json::to_string(&entry)?;
    line.push('\n');
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(ledger)
        .with_context(|| format!("open ledger {} for append", ledger.display()))?;
    if tail.needs_newline {
        f.write_all(b"\n")?;
    }
    f.write_all(line.as_bytes())?;
    f.sync_data().ok();
    Ok((seq, hash))
}

#[derive(Debug, Clone)]
pub struct StartMeta {
    pub command: Vec<String>,
    pub exe: PathBuf,
    pub exe_sha256: String,
    pub profile_path: PathBuf,
    pub profile_target: String,
    pub profile_sha256: String,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub error: Option<String>,
}

impl Outcome {
    pub fn exited(code: i32, signal: Option<i32>, timed_out: bool) -> Self {
        Self {
            exit_code: Some(code),
            signal,
            timed_out,
            error: None,
        }
    }

    pub fn failed(error: impl Into<String>) -> Self {
        Self {
            exit_code: None,
            signal: None,
            timed_out: false,
            error: Some(error.into()),
        }
    }
}

pub struct Session {
    ledger: PathBuf,
    session_id: String,
    start_ms: u64,
    started: Instant,
}

impl Session {
    pub fn start(ledger: &Path, meta: &StartMeta) -> Result<Self> {
        let start_ms = now_ms();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut id_hasher = Sha256::new();
        id_hasher.update(nanos.to_le_bytes());
        id_hasher.update(std::process::id().to_le_bytes());
        id_hasher.update(meta.exe_sha256.as_bytes());
        id_hasher.update(meta.profile_sha256.as_bytes());
        for arg in &meta.command {
            id_hasher.update(arg.as_bytes());
            id_hasher.update(b"\0");
        }
        let session_id = hex(&id_hasher.finalize()[..16]);
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "<unknown>".to_string());
        let uid = fs::metadata("/proc/self").map(|m| m.uid()).ok();
        let mut entry = Map::new();
        entry.insert("session_id".into(), json!(session_id));
        entry.insert("event".into(), json!("start"));
        entry.insert("timestamp_unix_ms".into(), json!(start_ms));
        entry.insert("command".into(), json!(meta.command));
        entry.insert("exe".into(), json!(meta.exe.display().to_string()));
        entry.insert("exe_sha256".into(), json!(meta.exe_sha256));
        entry.insert("profile_path".into(), json!(meta.profile_path.display().to_string()));
        entry.insert("profile_target".into(), json!(meta.profile_target));
        entry.insert("profile_sha256".into(), json!(meta.profile_sha256));
        entry.insert("cwd".into(), json!(cwd));
        entry.insert("runner_pid".into(), json!(std::process::id()));
        entry.insert("runner_uid".into(), json!(uid));
        append_entry(ledger, entry)?;
        Ok(Self {
            ledger: ledger.to_path_buf(),
            session_id,
            start_ms,
            started: Instant::now(),
        })
    }

    pub fn finish(self, outcome: &Outcome) -> Result<()> {
        let duration_ms = self.started.elapsed().as_millis() as u64;
        let mut entry = Map::new();
        entry.insert("session_id".into(), json!(self.session_id));
        entry.insert("event".into(), json!("exit"));
        entry.insert("timestamp_unix_ms".into(), json!(now_ms()));
        entry.insert("start_timestamp_unix_ms".into(), json!(self.start_ms));
        entry.insert("duration_ms".into(), json!(duration_ms));
        entry.insert("exit_code".into(), json!(outcome.exit_code));
        entry.insert("signal".into(), json!(outcome.signal));
        entry.insert("timed_out".into(), json!(outcome.timed_out));
        entry.insert("error".into(), json!(outcome.error));
        append_entry(&self.ledger, entry)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub schema: &'static str,
    pub ok: bool,
    pub ledger: String,
    pub entries: usize,
    pub sessions: usize,
    pub head_hash: Option<String>,
    pub errors: Vec<String>,
}

pub fn verify_ledger(path: &Path, expect_head: Option<&str>) -> Result<VerifyReport> {
    let content =
        fs::read_to_string(path).with_context(|| format!("read ledger {}", path.display()))?;
    let mut errors = Vec::new();
    let mut entries = 0usize;
    let mut expected_seq = 1u64;
    let mut prev_hash: Option<String> = None;
    let mut head_hash: Option<String> = None;
    let mut open: BTreeMap<String, ()> = BTreeMap::new();
    let mut seen_sessions: BTreeMap<String, ()> = BTreeMap::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            errors.push(format!("line {line_no}: blank line"));
            continue;
        }
        let val: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                errors.push(format!("line {line_no}: invalid JSON: {e}"));
                continue;
            }
        };
        let Some(obj) = val.as_object() else {
            errors.push(format!("line {line_no}: entry is not an object"));
            continue;
        };
        entries += 1;
        if obj.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
            errors.push(format!("line {line_no}: unexpected schema"));
        }
        if obj.get("seq").and_then(Value::as_u64) != Some(expected_seq) {
            errors.push(format!(
                "line {line_no}: expected seq {expected_seq}, got {:?}",
                obj.get("seq")
            ));
        }
        expected_seq = obj
            .get("seq")
            .and_then(Value::as_u64)
            .map(|s| s.saturating_add(1))
            .unwrap_or(expected_seq + 1);
        let stored_prev = match obj.get("prev_hash") {
            Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            _ => {
                errors.push(format!("line {line_no}: missing or invalid prev_hash"));
                None
            }
        };
        if stored_prev != prev_hash {
            errors.push(format!(
                "line {line_no}: prev_hash mismatch (expected {:?}, got {:?})",
                prev_hash, stored_prev
            ));
        }
        let stored_hash = match obj.get("hash").and_then(Value::as_str) {
            Some(h) => h.to_string(),
            None => {
                errors.push(format!("line {line_no}: missing hash"));
                String::new()
            }
        };
        if !stored_hash.is_empty() {
            let mut without = obj.clone();
            without.remove("hash");
            let computed = entry_hash(stored_prev.as_deref(), &without);
            if computed != stored_hash {
                errors.push(format!(
                    "line {line_no}: hash mismatch (computed {computed}, stored {stored_hash})"
                ));
            }
        }
        let event = obj.get("event").and_then(Value::as_str).unwrap_or("");
        let sid = obj
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("<missing>")
            .to_string();
        match event {
            "start" => {
                if seen_sessions.contains_key(&sid) {
                    errors.push(format!("line {line_no}: duplicate start for session {sid}"));
                }
                seen_sessions.insert(sid.clone(), ());
                open.insert(sid, ());
            }
            "exit" => {
                if !seen_sessions.contains_key(&sid) {
                    errors.push(format!("line {line_no}: exit without start for session {sid}"));
                } else if open.remove(&sid).is_none() {
                    errors.push(format!("line {line_no}: duplicate exit for session {sid}"));
                }
            }
            other => errors.push(format!("line {line_no}: unknown event `{other}`")),
        }
        prev_hash = Some(stored_hash.clone());
        head_hash = Some(stored_hash);
    }
    for sid in open.keys() {
        errors.push(format!("unterminated session {sid} (no exit entry)"));
    }
    if let Some(expected) = expect_head {
        match &head_hash {
            Some(head) if head.eq_ignore_ascii_case(expected.trim()) => {}
            Some(head) => errors.push(format!(
                "head hash mismatch: expected {}, got {head}",
                expected.trim()
            )),
            None => errors.push("cannot match --expect-head on an empty ledger".to_string()),
        }
    }
    Ok(VerifyReport {
        schema: "bhote.session_verify.v1",
        ok: errors.is_empty(),
        ledger: path.display().to_string(),
        entries,
        sessions: seen_sessions.len(),
        head_hash,
        errors,
    })
}

pub fn render_verify(report: &VerifyReport) -> String {
    let mut out = String::new();
    if report.ok {
        out.push_str(&format!(
            "ledger ok: {} entries, {} session(s), head {}\n",
            report.entries,
            report.sessions,
            report.head_hash.as_deref().unwrap_or("<empty>")
        ));
    } else {
        out.push_str(&format!(
            "ledger INVALID: {} entries, {} session(s), {} error(s)\n",
            report.entries,
            report.sessions,
            report.errors.len()
        ));
        for err in &report.errors {
            out.push_str(&format!("  - {err}\n"));
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionRow {
    pub session_id: String,
    pub target: Option<String>,
    pub command: Vec<String>,
    pub exe: Option<String>,
    pub started_ms: u64,
    pub duration_ms: Option<u64>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: Option<bool>,
    pub error: Option<String>,
}

pub fn list_ledger(path: &Path) -> Result<Vec<SessionRow>> {
    let content =
        fs::read_to_string(path).with_context(|| format!("read ledger {}", path.display()))?;
    let mut rows: BTreeMap<String, SessionRow> = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .with_context(|| format!("ledger {} line {} invalid JSON", path.display(), idx + 1))?;
        let event = val.get("event").and_then(Value::as_str).unwrap_or("");
        let sid = val
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if sid.is_empty() {
            continue;
        }
        match event {
            "start" => {
                let command = val
                    .get("command")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                rows.insert(
                    sid.clone(),
                    SessionRow {
                        session_id: sid,
                        target: val
                            .get("profile_target")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        command,
                        exe: val.get("exe").and_then(Value::as_str).map(str::to_string),
                        started_ms: val
                            .get("timestamp_unix_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        duration_ms: None,
                        exit_code: None,
                        signal: None,
                        timed_out: None,
                        error: None,
                    },
                );
            }
            "exit" => {
                if let Some(row) = rows.get_mut(&sid) {
                    row.duration_ms = val.get("duration_ms").and_then(Value::as_u64);
                    row.exit_code = val
                        .get("exit_code")
                        .and_then(Value::as_i64)
                        .map(|v| v as i32);
                    row.signal = val.get("signal").and_then(Value::as_i64).map(|v| v as i32);
                    row.timed_out = val.get("timed_out").and_then(Value::as_bool);
                    row.error = val.get("error").and_then(Value::as_str).map(str::to_string);
                }
            }
            _ => {}
        }
    }
    Ok(rows.into_values().collect())
}

pub fn render_list(rows: &[SessionRow]) -> String {
    if rows.is_empty() {
        return "no sessions recorded\n".to_string();
    }
    let mut out = String::new();
    for row in rows {
        let result = if let Some(err) = &row.error {
            format!("error: {err}")
        } else if row.timed_out == Some(true) {
            "timed out".to_string()
        } else if let Some(sig) = row.signal {
            format!("signal {sig}")
        } else if let Some(code) = row.exit_code {
            format!("exit {code}")
        } else {
            "unfinished".to_string()
        };
        out.push_str(&format!(
            "{}  {}  {}  [{}]  {}ms\n",
            &row.session_id[..row.session_id.len().min(12)],
            row.target.as_deref().unwrap_or("<unknown>"),
            row.command.join(" "),
            result,
            row.duration_ms.map(|d| d.to_string()).unwrap_or_else(|| "?".to_string())
        ));
    }
    out
}

pub fn rows_to_json(rows: &[SessionRow]) -> String {
    serde_json::to_string_pretty(rows).unwrap_or_else(|_| "[]".to_string())
}

pub fn verify_to_json(report: &VerifyReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> StartMeta {
        StartMeta {
            command: vec!["/bin/echo".into(), "hello".into()],
            exe: PathBuf::from("/bin/echo"),
            exe_sha256: "a".repeat(64),
            profile_path: PathBuf::from("/tmp/profile.json"),
            profile_target: "demo".into(),
            profile_sha256: "b".repeat(64),
        }
    }

    fn temp_ledger(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bhote-session-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.ndjson")
    }

    #[test]
    fn start_and_exit_chain_verifies() {
        let path = temp_ledger("ok");
        let s = Session::start(&path, &meta()).unwrap();
        let sid = s.session_id.clone();
        s.finish(&Outcome::exited(0, None, false)).unwrap();
        let report = verify_ledger(&path, None).unwrap();
        assert!(report.ok, "{:?}", report.errors);
        assert_eq!(report.entries, 2);
        assert_eq!(report.sessions, 1);
        assert_eq!(report.head_hash.as_deref().unwrap().len(), 64);
        let rows = list_ledger(&path).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].session_id, sid);
        assert_eq!(rows[0].exit_code, Some(0));
        assert_eq!(rows[0].target.as_deref(), Some("demo"));
        assert!(render_verify(&report).contains("ledger ok"));
        assert!(render_list(&rows).contains("exit 0"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn multiple_sessions_share_one_chain() {
        let path = temp_ledger("multi");
        for code in [0, 3] {
            let s = Session::start(&path, &meta()).unwrap();
            s.finish(&Outcome::exited(code, None, false)).unwrap();
        }
        let report = verify_ledger(&path, None).unwrap();
        assert!(report.ok, "{:?}", report.errors);
        assert_eq!(report.entries, 4);
        assert_eq!(report.sessions, 2);
        let rows = list_ledger(&path).unwrap();
        assert_eq!(rows.len(), 2);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn tampering_is_detected() {
        let path = temp_ledger("tamper");
        let s = Session::start(&path, &meta()).unwrap();
        s.finish(&Outcome::exited(0, None, false)).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        let tampered = content.replace("\"demo\"", "\"evil\"");
        fs::write(&path, tampered).unwrap();
        let report = verify_ledger(&path, None).unwrap();
        assert!(!report.ok);
        assert!(report.errors.iter().any(|e| e.contains("hash mismatch")));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reordering_breaks_chain() {
        let path = temp_ledger("reorder");
        for _ in 0..2 {
            let s = Session::start(&path, &meta()).unwrap();
            s.finish(&Outcome::exited(0, None, false)).unwrap();
        }
        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let swapped = format!(
            "{}\n{}\n{}\n{}\n",
            lines[1], lines[0], lines[2], lines[3]
        );
        fs::write(&path, swapped).unwrap();
        let report = verify_ledger(&path, None).unwrap();
        assert!(!report.ok);
        assert!(report.errors.iter().any(|e| e.contains("seq")));
        assert!(report.errors.iter().any(|e| e.contains("prev_hash")));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn unterminated_session_and_expect_head() {
        let path = temp_ledger("unterminated");
        let _s = Session::start(&path, &meta()).unwrap();
        let report = verify_ledger(&path, None).unwrap();
        assert!(!report.ok);
        assert!(report.errors.iter().any(|e| e.contains("unterminated")));
        let head = report.head_hash.clone().unwrap();
        let pinned = verify_ledger(&path, Some(&head)).unwrap();
        assert!(pinned.errors.iter().all(|e| !e.contains("head hash mismatch")));
        let mismatch = verify_ledger(&path, Some(&"0".repeat(64))).unwrap();
        assert!(mismatch
            .errors
            .iter()
            .any(|e| e.contains("head hash mismatch")));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn malformed_lines_are_reported() {
        let path = temp_ledger("malformed");
        fs::write(&path, "not json\n\n{}\n").unwrap();
        let report = verify_ledger(&path, None).unwrap();
        assert!(!report.ok);
        assert!(report.errors.iter().any(|e| e.contains("invalid JSON")));
        assert!(report.errors.iter().any(|e| e.contains("blank line")));
        assert!(report.errors.iter().any(|e| e.contains("unexpected schema")));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
