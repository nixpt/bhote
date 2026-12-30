//! Resource-watch guard: detect runaway / orphaned CPU and GPU burn and
//! escalate warn -> SIGTERM -> SIGKILL, but only for processes that no
//! live session, fresh heartbeat, supervising lock holder, or allowlist
//! entry accounts for.
//!
//! The core is fake-`/proc`-testable: every input (process table, GPU
//! reading, session ledger, heartbeat files, lock table, clock, signal
//! delivery) is injected, so the policy state machine is exercised in
//! unit tests without touching real processes. The CLI layer in
//! `main.rs` supplies the real `/proc`, an optional fail-soft
//! `nvidia-smi` probe, and real signal delivery.
//!
//! Safety posture, in order:
//! - Warn-only by default. Signals require explicit `--enforce`.
//! - `--enforce` refuses to arm unless a coverage source (session
//!   ledger, heartbeat, lock file, allowlist) is configured, or the
//!   operator explicitly acknowledges uncovered enforcement.
//! - Never signal pid <= 1, ourselves, our ancestors, uid 0, another
//!   uid's processes, zombies, or kernel threads.
//! - Re-verify `(pid, starttime)` immediately before signalling, so a
//!   recycled pid is never signalled by mistake.
//! - A configured-but-unreadable coverage source blocks signalling
//!   (warn only): broken evidence must not become a kill.
//! - GPU probing is fail-soft: a missing/failing probe degrades to
//!   CPU + GPU-fd-holder detection and an NDJSON event, never an error.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SCHEMA: &str = "bhote.resource_watch.v1";
const STATE_SCHEMA: &str = "bhote.resource_watch_state.v1";

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ticks_per_sec() -> u64 {
    // SAFETY: sysconf with a valid name; -1 on error falls back to the
    // near-universal Linux USER_HZ of 100.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 { v as u64 } else { 100 }
}

fn current_uid() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
}

// ── process table (fake-/proc testable) ─────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub pgrp: i64,
    pub session: i64,
    pub tty_nr: i64,
    pub state: String,
    pub comm: String,
    pub cmdline: String,
    pub uid: Option<u32>,
    /// utime + stime in clock ticks.
    pub cpu_ticks: u64,
    /// Field 22 of stat; with pid, uniquely identifies a process
    /// incarnation (PID-reuse guard).
    pub starttime: u64,
    /// Device paths of open GPU fds (`/dev/nvidia*`, `/dev/kfd`, …).
    pub gpu_fds: Vec<String>,
}

impl ProcInfo {
    pub fn identity(&self) -> String {
        format!("{}:{}", self.pid, self.starttime)
    }
    pub fn is_zombie(&self) -> bool {
        self.state == "Z" || self.state == "X"
    }
    pub fn is_kernel_thread(&self) -> bool {
        self.ppid == 0 && self.cmdline.is_empty()
    }
}

/// Parse one `/proc/<pid>/stat` line. `comm` may contain spaces and
/// parentheses, so fields are split after the last `)`.
pub fn parse_stat(raw: &str) -> Option<(u32, String, Vec<String>)> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: u32 = raw[..open].trim().parse().ok()?;
    let comm = raw[open + 1..close].to_string();
    let rest: Vec<String> = raw[close + 1..]
        .split_whitespace()
        .map(str::to_string)
        .collect();
    // rest[0] is field 3 (state); need through field 22 (starttime).
    if rest.len() < 20 {
        return None;
    }
    Some((pid, comm, rest))
}

fn read_proc(proc_root: &Path, pid: u32) -> Option<ProcInfo> {
    let dir = proc_root.join(pid.to_string());
    let raw = fs::read_to_string(dir.join("stat")).ok()?;
    let (stat_pid, comm, f) = parse_stat(&raw)?;
    if stat_pid != pid {
        return None;
    }
    let parse_i64 = |idx: usize| f.get(idx).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    let parse_u64 = |idx: usize| f.get(idx).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    // f indexes: 0 state, 1 ppid, 2 pgrp, 3 session, 4 tty_nr,
    // 11 utime (field 14), 12 stime (15), 19 starttime (22).
    let uid = fs::read_to_string(dir.join("status"))
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u32>()
                    .ok()
            })
        });
    let cmdline = fs::read(dir.join("cmdline"))
        .map(|bytes| {
            bytes
                .split(|b| *b == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let mut gpu_fds = Vec::new();
    if let Ok(entries) = fs::read_dir(dir.join("fd")) {
        for entry in entries.flatten() {
            if let Ok(target) = fs::read_link(entry.path()) {
                let target = target.display().to_string();
                if target.starts_with("/dev/nvidia")
                    || target == "/dev/kfd"
                    || target.starts_with("/dev/dri/renderD")
                {
                    gpu_fds.push(target);
                }
            }
        }
    }
    gpu_fds.sort();
    gpu_fds.dedup();
    Some(ProcInfo {
        pid,
        ppid: parse_i64(1).max(0) as u32,
        pgrp: parse_i64(2),
        session: parse_i64(3),
        tty_nr: parse_i64(4),
        state: f.first().cloned().unwrap_or_default(),
        comm,
        cmdline,
        uid,
        cpu_ticks: parse_u64(11).saturating_add(parse_u64(12)),
        starttime: parse_u64(19),
        gpu_fds,
    })
}

/// Snapshot every readable process under `proc_root` (`/proc` in
/// production, a fixture tree in tests). Unreadable/vanished entries
/// are skipped: a process exiting mid-scan is normal, not an error.
pub fn read_snapshot(proc_root: &Path) -> BTreeMap<u32, ProcInfo> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if let Some(info) = read_proc(proc_root, pid) {
            out.insert(pid, info);
        }
    }
    out
}

/// Ancestor pids of `pid` (parent first), cycle- and depth-guarded.
pub fn ancestors(snapshot: &BTreeMap<u32, ProcInfo>, pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([pid]);
    let mut cur = pid;
    for _ in 0..64 {
        let Some(info) = snapshot.get(&cur) else {
            break;
        };
        let parent = info.ppid;
        if parent == 0 || !seen.insert(parent) || !snapshot.contains_key(&parent) {
            break;
        }
        out.push(parent);
        cur = parent;
    }
    out
}

/// Orphaned: reparented to init, or its parent is gone from the table.
/// Orphanhood alone never triggers action — it is evidence combined
/// with sustained burn and missing coverage.
pub fn is_orphan(snapshot: &BTreeMap<u32, ProcInfo>, info: &ProcInfo) -> bool {
    info.ppid == 1 || (info.ppid != 0 && !snapshot.contains_key(&info.ppid))
}

// ── GPU reading (fail-soft) ─────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct GpuReading {
    /// `ok`, `snapshot`, `off`, or `unavailable`.
    pub status: String,
    pub detail: Option<String>,
    /// pid -> GPU memory MiB held.
    pub mem_mib_by_pid: BTreeMap<u32, u64>,
}

impl GpuReading {
    pub fn off() -> Self {
        Self {
            status: "off".into(),
            detail: None,
            mem_mib_by_pid: BTreeMap::new(),
        }
    }
    fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            status: "unavailable".into(),
            detail: Some(detail.into()),
            mem_mib_by_pid: BTreeMap::new(),
        }
    }
}

/// Parse `nvidia-smi --query-compute-apps=pid,used_memory
/// --format=csv,noheader,nounits` output. Garbled lines are skipped;
/// a wholly garbled reading is the caller's `unavailable` case.
pub fn parse_gpu_csv(text: &str) -> BTreeMap<u32, u64> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split(',').map(str::trim);
        let (Some(pid), Some(mem)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(pid), Ok(mem)) = (pid.parse::<u32>(), mem.parse::<u64>()) {
            let entry = out.entry(pid).or_insert(0u64);
            *entry = (*entry).saturating_add(mem);
        }
    }
    out
}

/// Run the GPU probe with a hard timeout. Any failure — binary
/// missing, non-zero exit, timeout, spawn error — is `unavailable`,
/// never an error: CPU and fd-holder detection carry on without it.
pub fn probe_gpu(bin: &Path, timeout: Duration) -> GpuReading {
    let child = std::process::Command::new(bin)
        .args([
            "--query-compute-apps=pid,used_memory",
            "--format=csv,noheader,nounits",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return GpuReading::unavailable(format!("spawn {}: {e}", bin.display())),
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return GpuReading::unavailable(format!(
                        "{} exited with {status}",
                        bin.display()
                    ));
                }
                let mut buf = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    use std::io::Read;
                    let _ = stdout.read_to_string(&mut buf);
                }
                return GpuReading {
                    status: "ok".into(),
                    detail: None,
                    mem_mib_by_pid: parse_gpu_csv(&buf),
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return GpuReading::unavailable(format!(
                        "{} timed out after {:?}",
                        bin.display(),
                        timeout
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return GpuReading::unavailable(format!("wait {}: {e}", bin.display())),
        }
    }
}

/// Replay a recorded probe output (testing / post-incident analysis).
pub fn gpu_from_snapshot_file(path: &Path) -> GpuReading {
    match fs::read_to_string(path) {
        Ok(text) => GpuReading {
            status: "snapshot".into(),
            detail: Some(path.display().to_string()),
            mem_mib_by_pid: parse_gpu_csv(&text),
        },
        Err(e) => GpuReading::unavailable(format!("read {}: {e}", path.display())),
    }
}

// ── coverage: session ledger, heartbeats, flock holders ────────────────

#[derive(Debug, Clone)]
pub struct OpenSession {
    pub session_id: String,
    pub runner_pid: Option<u32>,
    pub started_ms: u64,
}

#[derive(Debug, Clone)]
pub struct Heartbeat {
    pub pid: Option<u32>,
    pub session_id: Option<String>,
    pub ts_unix: u64,
}

#[derive(Debug, Clone)]
pub struct LockInfo {
    pub path: PathBuf,
    /// Pid holding the flock per the kernel lock table, if any.
    pub holder_pid: Option<u32>,
    /// Pid written inside the lock/pid file, if parseable.
    pub claimed_pid: Option<u32>,
    /// `held`, `stale_no_holder`, or `unknown` (lock table unreadable).
    pub status: String,
}

#[derive(Debug, Default, Clone)]
pub struct Coverage {
    pub open_sessions: Vec<OpenSession>,
    pub heartbeats: Vec<Heartbeat>,
    pub locks: Vec<LockInfo>,
    /// False when a configured source could not be read/parsed.
    /// Signalling is blocked while coverage evidence is broken.
    pub evidence_ok: bool,
    pub problems: Vec<String>,
}

/// Parse a `bhote session` NDJSON ledger into still-open sessions
/// (a `start` with no matching `exit`).
pub fn parse_session_ledger(text: &str) -> Result<Vec<OpenSession>, String> {
    let mut open: BTreeMap<String, OpenSession> = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: Value =
            serde_json::from_str(line).map_err(|e| format!("line {}: {e}", idx + 1))?;
        let session_id = value
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if session_id.is_empty() {
            continue;
        }
        match value.get("event").and_then(Value::as_str) {
            Some("start") => {
                open.insert(
                    session_id.clone(),
                    OpenSession {
                        session_id,
                        runner_pid: value
                            .get("runner_pid")
                            .and_then(Value::as_u64)
                            .map(|p| p as u32),
                        started_ms: value
                            .get("timestamp_unix_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    },
                );
            }
            Some("exit") => {
                open.remove(&session_id);
            }
            _ => {}
        }
    }
    Ok(open.into_values().collect())
}

/// Parse heartbeat NDJSON. Entries may carry `pid` and/or
/// `session_id` plus `ts_unix` (or `timestamp_unix_ms`). A heartbeat
/// with neither pid nor session id proves only that *something* is
/// alive; it deliberately covers no process.
pub fn parse_heartbeats(text: &str) -> Result<Vec<Heartbeat>, String> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let value: Value =
            serde_json::from_str(line).map_err(|e| format!("line {line_no}: {e}"))?;
        let ts_unix = value.get("ts_unix").and_then(Value::as_u64).or_else(|| {
            value
                .get("timestamp_unix_ms")
                .and_then(Value::as_u64)
                .map(|ms| ms / 1000)
        });
        let Some(ts_unix) = ts_unix else {
            return Err(format!("line {line_no}: missing ts_unix/timestamp_unix_ms"));
        };
        let pid = match value.get("pid") {
            None => None,
            Some(v) => Some(
                v.as_u64()
                    .ok_or_else(|| format!("line {line_no}: pid is not an unsigned integer"))?
                    as u32,
            ),
        };
        let session_id = match value.get("session_id") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| format!("line {line_no}: session_id is not a string"))?
                    .to_string(),
            ),
        };
        out.push(Heartbeat {
            pid,
            session_id,
            ts_unix,
        });
    }
    Ok(out)
}

/// Decode Linux `st_dev` into (major, minor) as printed by
/// `/proc/locks`.
fn dev_major_minor(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major, minor)
}

/// Parse `/proc/locks` into (major, minor, inode) -> holder pid.
/// Format: `1: FLOCK  ADVISORY  WRITE 1234 08:01:12345 0 EOF`
/// (major/minor hex, inode decimal). This reads the kernel's holder
/// table instead of try-locking, so checking a lock never perturbs
/// a waiter blocked on it.
pub fn parse_proc_locks(text: &str) -> BTreeMap<(u64, u64, u64), u32> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // fields: id: TYPE CLASS MODE pid major:minor:inode start end
        if fields.len() < 6 || fields[1] != "FLOCK" {
            continue;
        }
        let Ok(pid) = fields[4].parse::<u32>() else {
            continue;
        };
        let mut dev_parts = fields[5].split(':');
        let (Some(major), Some(minor), Some(inode)) =
            (dev_parts.next(), dev_parts.next(), dev_parts.next())
        else {
            continue;
        };
        if let (Ok(major), Ok(minor), Ok(inode)) = (
            u64::from_str_radix(major, 16),
            u64::from_str_radix(minor, 16),
            inode.parse::<u64>(),
        ) {
            out.insert((major, minor, inode), pid);
        }
    }
    out
}

fn inspect_lock(lock_path: &Path, lock_table: Option<&BTreeMap<(u64, u64, u64), u32>>) -> LockInfo {
    let claimed_pid = fs::read_to_string(lock_path).ok().and_then(|text| {
        text.split_whitespace()
            .next()
            .and_then(|tok| tok.parse::<u32>().ok())
    });
    let holder_pid = lock_table.and_then(|table| {
        let meta = fs::metadata(lock_path).ok()?;
        let (major, minor) = dev_major_minor(meta.dev());
        table.get(&(major, minor, meta.ino())).copied()
    });
    let status = if holder_pid.is_some() {
        "held"
    } else if lock_table.is_some() && lock_path.exists() {
        // The file exists but the kernel shows no holder: whatever
        // took this lock is gone. A stale lock legitimizes nothing.
        "stale_no_holder"
    } else {
        "unknown"
    };
    LockInfo {
        path: lock_path.to_path_buf(),
        holder_pid,
        claimed_pid,
        status: status.to_string(),
    }
}

pub fn load_coverage(cfg: &Config) -> Coverage {
    let mut coverage = Coverage {
        evidence_ok: true,
        ..Coverage::default()
    };
    if let Some(ledger) = &cfg.session_ledger {
        match fs::read_to_string(ledger) {
            Ok(text) => match parse_session_ledger(&text) {
                Ok(sessions) => coverage.open_sessions = sessions,
                Err(e) => {
                    coverage.evidence_ok = false;
                    coverage
                        .problems
                        .push(format!("session ledger {}: {e}", ledger.display()));
                }
            },
            Err(e) => {
                coverage.evidence_ok = false;
                coverage
                    .problems
                    .push(format!("session ledger {}: {e}", ledger.display()));
            }
        }
    }
    for heartbeat_file in &cfg.heartbeat_files {
        match fs::read_to_string(heartbeat_file) {
            Ok(text) => match parse_heartbeats(&text) {
                Ok(beats) => coverage.heartbeats.extend(beats),
                Err(e) => {
                    coverage.evidence_ok = false;
                    coverage
                        .problems
                        .push(format!("heartbeat {}: {e}", heartbeat_file.display()));
                }
            },
            Err(e) => {
                coverage.evidence_ok = false;
                coverage
                    .problems
                    .push(format!("heartbeat {}: {e}", heartbeat_file.display()));
            }
        }
    }
    if !cfg.lock_files.is_empty() {
        let lock_table = match fs::read_to_string(cfg.proc_root.join("locks")) {
            Ok(text) => Some(parse_proc_locks(&text)),
            Err(e) => {
                coverage.evidence_ok = false;
                coverage.problems.push(format!(
                    "lock table {} unreadable ({e}); holder status unknown",
                    cfg.proc_root.join("locks").display()
                ));
                None
            }
        };
        for lock_file in &cfg.lock_files {
            coverage
                .locks
                .push(inspect_lock(lock_file, lock_table.as_ref()));
        }
    }
    coverage
}

// ── policy ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Config {
    pub proc_root: PathBuf,
    /// Percent of one core (1400 = fourteen cores saturated).
    pub cpu_threshold_pct: f64,
    pub gpu_mem_threshold_mib: u64,
    /// Continuous uncovered burn before the warn stage.
    pub sustain_secs: u64,
    /// Warn stage duration before SIGTERM.
    pub warn_grace_secs: u64,
    /// SIGTERM stage duration before SIGKILL (and between retries).
    pub term_grace_secs: u64,
    pub enforce: bool,
    pub dry_run: bool,
    pub enforce_uncovered: bool,
    pub allow_comm: Vec<String>,
    pub session_ledger: Option<PathBuf>,
    pub heartbeat_files: Vec<PathBuf>,
    pub heartbeat_max_age_secs: u64,
    pub lock_files: Vec<PathBuf>,
    pub self_pid: u32,
    /// Only processes with this uid may ever be signalled.
    pub uid: u32,
    pub ticks_per_sec: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            cpu_threshold_pct: 90.0,
            gpu_mem_threshold_mib: 256,
            sustain_secs: 600,
            warn_grace_secs: 600,
            term_grace_secs: 120,
            enforce: false,
            dry_run: false,
            enforce_uncovered: false,
            allow_comm: Vec::new(),
            session_ledger: None,
            heartbeat_files: Vec::new(),
            heartbeat_max_age_secs: 300,
            lock_files: Vec::new(),
            self_pid: std::process::id(),
            uid: current_uid(),
            ticks_per_sec: ticks_per_sec(),
        }
    }
}

impl Config {
    pub fn has_coverage_source(&self) -> bool {
        self.session_ledger.is_some()
            || !self.heartbeat_files.is_empty()
            || !self.lock_files.is_empty()
            || !self.allow_comm.is_empty()
    }

    /// Arming check: real signalling needs a way to tell legitimate
    /// long work from an orphan, or an explicit operator override.
    pub fn validate_arming(&self) -> Result<()> {
        if self.cpu_threshold_pct <= 0.0 {
            bail!("--cpu-threshold-pct must be > 0");
        }
        if self.enforce && !self.dry_run && !self.has_coverage_source() && !self.enforce_uncovered {
            bail!(
                "--enforce needs a coverage source (--session-ledger, --heartbeat, \
                 --lock-file, or --allow-comm) so legitimate long work is not killed, \
                 or --enforce-uncovered to acknowledge killing uncovered burners"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    None,
    Warned,
    Termed,
    Killed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tracked {
    pub pid: u32,
    pub starttime: u64,
    pub comm: String,
    pub prev_cpu_ticks: u64,
    pub prev_ts_unix: u64,
    pub burn_since_unix: Option<u64>,
    pub stage: Stage,
    pub stage_since_unix: u64,
    pub last_cpu_pct: Option<f64>,
    pub last_gpu_mem_mib: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub schema: String,
    pub procs: BTreeMap<String, Tracked>,
    /// Stale locks already reported (`path|claimed_pid`), for dedupe.
    #[serde(default)]
    pub stale_locks_reported: BTreeSet<String>,
    /// GPU-probe failure already reported (dedupe per outage).
    #[serde(default)]
    pub gpu_probe_unavailable_reported: bool,
    /// Coverage problems already reported (dedupe per problem).
    #[serde(default)]
    pub coverage_problems_reported: BTreeSet<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA.to_string(),
            procs: BTreeMap::new(),
            stale_locks_reported: BTreeSet::new(),
            gpu_probe_unavailable_reported: false,
            coverage_problems_reported: BTreeSet::new(),
        }
    }
}

impl State {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("read state {}", path.display()))?;
        let state: State = serde_json::from_str(&text)
            .with_context(|| format!("parse state {}", path.display()))?;
        if state.schema != STATE_SCHEMA {
            bail!(
                "state {} has unexpected schema {:?}",
                path.display(),
                state.schema
            );
        }
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("create state dir {}", parent.display()))?;
        }
        let tmp = PathBuf::from(format!("{}.tmp{}", path.display(), std::process::id()));
        let text = serde_json::to_string(self)?;
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("open state tmp {}", tmp.display()))?;
            file.write_all(text.as_bytes())?;
            file.sync_data().ok();
        }
        fs::rename(&tmp, path).with_context(|| format!("rename state into {}", path.display()))?;
        Ok(())
    }
}

/// Signal delivery seam: real `kill(2)` in production, a recorder in
/// tests. Implementations must re-verify the incarnation.
pub trait Signaler {
    fn signal(&mut self, pid: u32, starttime: u64, sig: i32) -> Result<(), String>;
}

pub struct RealSignaler {
    pub proc_root: PathBuf,
}

impl Signaler for RealSignaler {
    fn signal(&mut self, pid: u32, starttime: u64, sig: i32) -> Result<(), String> {
        if pid <= 1 {
            return Err("pid_le_1".to_string());
        }
        // PID-reuse guard: the incarnation we judged must still be
        // the incarnation we signal, and must still be signalable.
        match read_proc(&self.proc_root, pid) {
            Some(info) if info.starttime == starttime => {
                if info.is_zombie() {
                    return Err("zombie".to_string());
                }
                if info.is_kernel_thread() {
                    return Err("kernel_thread".to_string());
                }
                if info.uid.is_none() || info.uid == Some(0) || info.uid != Some(current_uid()) {
                    return Err("uid_changed".to_string());
                }
            }
            Some(_) => return Err("pid_reused".to_string()),
            None => return Err("process_gone".to_string()),
        }
        // SAFETY: kill(2) with a checked pid/signal pair.
        let rc = unsafe { libc::kill(pid as i32, sig) };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!(
                "kill({pid}, {sig}): {}",
                std::io::Error::last_os_error()
            ))
        }
    }
}

fn event(kind: &str, now: u64) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    map.insert("schema".into(), json!(SCHEMA));
    map.insert("kind".into(), json!(kind));
    map.insert("ts_unix".into(), json!(now));
    map
}

#[derive(Debug, Default)]
struct CoverageVerdict {
    covered_by: Option<String>,
    session_id: Option<String>,
    evidence: Vec<String>,
}

fn coverage_for(
    cfg: &Config,
    snapshot: &BTreeMap<u32, ProcInfo>,
    coverage: &Coverage,
    info: &ProcInfo,
    now: u64,
) -> CoverageVerdict {
    let mut verdict = CoverageVerdict::default();
    if cfg.allow_comm.iter().any(|name| name == &info.comm) {
        verdict.covered_by = Some("allowlist".into());
        return verdict;
    }
    let chain: BTreeSet<u32> = ancestors(snapshot, info.pid)
        .into_iter()
        .chain(std::iter::once(info.pid))
        .collect();
    // Live session: open in the ledger AND its runner still alive AND
    // the burner is the runner or its descendant. An open session
    // whose runner is dead covers nothing — that is exactly the
    // orphan shape (the supervisor died, the work kept burning).
    for session in &coverage.open_sessions {
        match session.runner_pid {
            Some(runner) if chain.contains(&runner) && snapshot.contains_key(&runner) => {
                verdict.covered_by = Some("session_ledger".into());
                verdict.session_id = Some(session.session_id.clone());
                return verdict;
            }
            Some(runner) if !snapshot.contains_key(&runner) => {
                verdict.evidence.push(format!(
                    "stale_session:{}:runner_dead:started_ms={}",
                    session.session_id, session.started_ms
                ));
            }
            _ => {}
        }
    }
    // Fresh heartbeat naming this process or an ancestor, or naming
    // a session that is open with a live runner ancestor.
    for heartbeat in &coverage.heartbeats {
        let future = heartbeat.ts_unix > now;
        let age = now.saturating_sub(heartbeat.ts_unix);
        let fresh = !future && age <= cfg.heartbeat_max_age_secs;
        let names_chain = heartbeat.pid.is_some_and(|pid| chain.contains(&pid));
        let names_open_session = heartbeat.session_id.as_ref().is_some_and(|sid| {
            coverage.open_sessions.iter().any(|s| {
                &s.session_id == sid
                    && s.runner_pid.is_some_and(|runner| {
                        chain.contains(&runner) && snapshot.contains_key(&runner)
                    })
            })
        });
        if fresh && (names_chain || names_open_session) {
            verdict.covered_by = Some("heartbeat".into());
            verdict.session_id = heartbeat.session_id.clone();
            return verdict;
        }
        if future {
            verdict.evidence.push(format!(
                "future_heartbeat:ts_unix={}:now={now}",
                heartbeat.ts_unix
            ));
        } else if !fresh && names_chain {
            verdict
                .evidence
                .push(format!("stale_heartbeat:age_secs={age}"));
        }
    }
    // Flock holder: a live supervising ancestor holding the lock
    // covers its descendants. The burner holding its own lock does
    // not legitimize itself, and a lock with no holder is stale.
    for lock in &coverage.locks {
        match lock.holder_pid {
            Some(holder) if holder != info.pid && chain.contains(&holder) => {
                if snapshot.contains_key(&holder) {
                    verdict.covered_by = Some("lock_holder".into());
                    verdict
                        .evidence
                        .push(format!("lock:{}:holder={holder}", lock.path.display()));
                    return verdict;
                }
                verdict
                    .evidence
                    .push(format!("lock:{}:holder_dead={holder}", lock.path.display()));
            }
            Some(holder) if holder == info.pid => {
                verdict
                    .evidence
                    .push(format!("lock:{}:self_held", lock.path.display()));
            }
            None if lock.status == "stale_no_holder" => {
                verdict.evidence.push(format!(
                    "lock:{}:stale_no_holder:claimed={}",
                    lock.path.display(),
                    lock.claimed_pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "none".into())
                ));
            }
            _ => {}
        }
    }
    verdict
}

/// Why a process must never be signalled, if applicable. Such
/// processes are still reported; only the action is refused.
fn signal_refusal(
    cfg: &Config,
    snapshot: &BTreeMap<u32, ProcInfo>,
    info: &ProcInfo,
    coverage: &Coverage,
) -> Option<&'static str> {
    if info.pid <= 1 {
        return Some("pid_le_1");
    }
    if info.pid == cfg.self_pid {
        return Some("self");
    }
    if ancestors(snapshot, cfg.self_pid).contains(&info.pid) {
        return Some("ancestor_of_self");
    }
    if info.is_zombie() {
        return Some("zombie");
    }
    if info.is_kernel_thread() {
        return Some("kernel_thread");
    }
    match info.uid {
        Some(0) => return Some("uid_0"),
        Some(uid) if uid != cfg.uid => return Some("other_uid"),
        None => return Some("uid_unknown"),
        _ => {}
    }
    if !coverage.evidence_ok {
        return Some("coverage_evidence_unavailable");
    }
    None
}

/// Evaluate one sample. Mutates `state` (burn timers, stages,
/// previous ticks) and returns NDJSON-ready events. Pure apart from
/// the injected `signaler`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate(
    cfg: &Config,
    snapshot: &BTreeMap<u32, ProcInfo>,
    gpu: &GpuReading,
    coverage: &Coverage,
    state: &mut State,
    now: u64,
    signaler: &mut dyn Signaler,
) -> Vec<Value> {
    let mut events = Vec::new();
    if gpu.status == "unavailable" && !state.gpu_probe_unavailable_reported {
        state.gpu_probe_unavailable_reported = true;
        let mut e = event("gpu_probe_unavailable", now);
        e.insert("detail".into(), json!(gpu.detail));
        e.insert(
            "fallback".into(),
            json!("cpu_and_gpu_fd_holder_detection_continue"),
        );
        events.push(Value::Object(e));
    }
    if gpu.status != "unavailable" {
        state.gpu_probe_unavailable_reported = false;
    }
    let current_problems: BTreeSet<String> = coverage.problems.iter().cloned().collect();
    for problem in &coverage.problems {
        if state.coverage_problems_reported.insert(problem.clone()) {
            let mut e = event("coverage_problem", now);
            e.insert("detail".into(), json!(problem));
            e.insert("signalling_blocked".into(), json!(!coverage.evidence_ok));
            events.push(Value::Object(e));
        }
    }
    state
        .coverage_problems_reported
        .retain(|problem| current_problems.contains(problem));
    // Stale locks are reported once per (path, claimed pid) until a
    // holder appears again.
    let mut live_stale_keys = BTreeSet::new();
    for lock in &coverage.locks {
        if lock.status == "stale_no_holder" {
            let key = format!(
                "{}|{}",
                lock.path.display(),
                lock.claimed_pid.map(|p| p.to_string()).unwrap_or_default()
            );
            live_stale_keys.insert(key.clone());
            if state.stale_locks_reported.insert(key) {
                let mut e = event("stale_lock", now);
                e.insert("lock".into(), json!(lock.path.display().to_string()));
                e.insert("claimed_pid".into(), json!(lock.claimed_pid));
                e.insert(
                    "claimed_alive".into(),
                    json!(
                        lock.claimed_pid
                            .is_some_and(|pid| snapshot.contains_key(&pid))
                    ),
                );
                events.push(Value::Object(e));
            }
        }
    }
    state
        .stale_locks_reported
        .retain(|k| live_stale_keys.contains(k));

    let mut seen_identities = BTreeSet::new();
    for info in snapshot.values() {
        let identity = info.identity();
        seen_identities.insert(identity.clone());
        let tracked = state.procs.entry(identity).or_insert_with(|| Tracked {
            pid: info.pid,
            starttime: info.starttime,
            comm: info.comm.clone(),
            prev_cpu_ticks: info.cpu_ticks,
            prev_ts_unix: now,
            burn_since_unix: None,
            stage: Stage::None,
            stage_since_unix: now,
            last_cpu_pct: None,
            last_gpu_mem_mib: None,
        });
        // CPU percent of one core since the previous sample of this
        // incarnation. First sighting has no rate yet.
        let cpu_pct = if tracked.prev_ts_unix < now && info.cpu_ticks >= tracked.prev_cpu_ticks {
            let delta_ticks = (info.cpu_ticks - tracked.prev_cpu_ticks) as f64;
            let elapsed = (now - tracked.prev_ts_unix) as f64;
            Some(delta_ticks / (cfg.ticks_per_sec as f64 * elapsed) * 100.0)
        } else if tracked.prev_ts_unix == now {
            tracked.last_cpu_pct
        } else {
            None
        };
        let gpu_mem = gpu.mem_mib_by_pid.get(&info.pid).copied();
        let mut reasons: Vec<String> = Vec::new();
        if cpu_pct.is_some_and(|pct| pct >= cfg.cpu_threshold_pct) {
            reasons.push("cpu_burn".into());
        }
        if gpu_mem.is_some_and(|mem| mem >= cfg.gpu_mem_threshold_mib) {
            reasons.push("gpu_memory_held".into());
        }
        if !info.gpu_fds.is_empty() && gpu.status == "unavailable" {
            // No trustworthy per-process GPU accounting: holding the
            // device open, sustained and uncovered, is itself the
            // orphan shape (it blocks everyone else's work). With a
            // working probe, the memory threshold above decides and
            // a small holder is not a burner.
            reasons.push("gpu_fd_held".into());
        }
        let burning = !reasons.is_empty() && !info.is_zombie();
        let verdict = coverage_for(cfg, snapshot, coverage, info, now);
        let covered = verdict.covered_by.is_some();

        tracked.comm = info.comm.clone();
        tracked.prev_cpu_ticks = info.cpu_ticks;
        tracked.prev_ts_unix = now;
        tracked.last_cpu_pct = cpu_pct;
        tracked.last_gpu_mem_mib = gpu_mem;

        if !burning || covered {
            if tracked.stage != Stage::None {
                let mut e = event(
                    if covered && burning {
                        "covered"
                    } else {
                        "recovered"
                    },
                    now,
                );
                e.insert("pid".into(), json!(info.pid));
                e.insert("comm".into(), json!(info.comm));
                e.insert("covered_by".into(), json!(verdict.covered_by));
                e.insert("session_id".into(), json!(verdict.session_id));
                e.insert("previous_stage".into(), json!(tracked.stage));
                events.push(Value::Object(e));
            }
            tracked.burn_since_unix = None;
            tracked.stage = Stage::None;
            tracked.stage_since_unix = now;
            continue;
        }

        // Burning and uncovered: run the escalation clock. The
        // operator's stated reason for leaving a process running
        // ("it died", "forgot to close it") is not evidence either
        // way; only live coverage is.
        let burn_since = *tracked.burn_since_unix.get_or_insert(now);
        let burn_secs = now.saturating_sub(burn_since);
        let orphan = is_orphan(snapshot, info);
        let mut base = event("", now);
        base.insert("pid".into(), json!(info.pid));
        base.insert("starttime".into(), json!(info.starttime));
        base.insert("comm".into(), json!(info.comm));
        base.insert("cmdline".into(), json!(info.cmdline));
        base.insert("ppid".into(), json!(info.ppid));
        base.insert("uid".into(), json!(info.uid));
        base.insert("orphan".into(), json!(orphan));
        base.insert("cpu_pct".into(), json!(cpu_pct));
        base.insert("gpu_mem_mib".into(), json!(gpu_mem));
        base.insert("gpu_fds".into(), json!(info.gpu_fds));
        base.insert("reasons".into(), json!(reasons));
        base.insert("burn_secs".into(), json!(burn_secs));
        base.insert("covered_by".into(), json!(verdict.covered_by));
        base.insert("evidence".into(), json!(verdict.evidence));
        base.insert("enforce".into(), json!(cfg.enforce));
        base.insert("dry_run".into(), json!(cfg.dry_run));

        match tracked.stage {
            Stage::None => {
                if burn_secs >= cfg.sustain_secs {
                    let mut e = base;
                    e.insert("kind".into(), json!("warn"));
                    e.insert(
                        "next".into(),
                        json!(format!(
                            "sigterm_in_{}s_if_still_burning_uncovered",
                            cfg.warn_grace_secs
                        )),
                    );
                    events.push(Value::Object(e));
                    tracked.stage = Stage::Warned;
                    tracked.stage_since_unix = now;
                }
            }
            Stage::Warned | Stage::Termed | Stage::Killed => {
                let (grace, sig, kind, next_stage) = match tracked.stage {
                    Stage::Warned => (cfg.warn_grace_secs, libc::SIGTERM, "sigterm", Stage::Termed),
                    _ => (cfg.term_grace_secs, libc::SIGKILL, "sigkill", Stage::Killed),
                };
                if now.saturating_sub(tracked.stage_since_unix) >= grace {
                    let mut e = base;
                    e.insert("kind".into(), json!(kind));
                    e.insert("signal".into(), json!(sig));
                    let action =
                        if let Some(refusal) = signal_refusal(cfg, snapshot, info, coverage) {
                            format!("refused:{refusal}")
                        } else if !cfg.enforce {
                            "skipped_warn_only".to_string()
                        } else if cfg.dry_run {
                            "dry_run".to_string()
                        } else {
                            match signaler.signal(info.pid, info.starttime, sig) {
                                Ok(()) => "sent".to_string(),
                                Err(err) => format!("failed:{err}"),
                            }
                        };
                    e.insert("action".into(), json!(action));
                    events.push(Value::Object(e));
                    tracked.stage = next_stage;
                    tracked.stage_since_unix = now;
                }
            }
        }
    }

    // Prune incarnations that left the table; a termed/killed
    // process disappearing is the escalation succeeding.
    let gone: Vec<String> = state
        .procs
        .keys()
        .filter(|identity| !seen_identities.contains(*identity))
        .cloned()
        .collect();
    for identity in gone {
        if let Some(tracked) = state.procs.remove(&identity)
            && matches!(tracked.stage, Stage::Termed | Stage::Killed)
        {
            let mut e = event("exited_after_escalation", now);
            e.insert("pid".into(), json!(tracked.pid));
            e.insert("comm".into(), json!(tracked.comm));
            e.insert("stage".into(), json!(tracked.stage));
            events.push(Value::Object(e));
        }
    }
    events
}

/// Worst current stage across tracked processes, for exit codes:
/// 0 nothing, 2 warned, 1 term/kill stage reached.
pub fn verdict_exit_code(state: &State) -> u8 {
    let mut code = 0u8;
    for tracked in state.procs.values() {
        code = code.max(match tracked.stage {
            Stage::None => 0,
            Stage::Warned => 2,
            Stage::Termed | Stage::Killed => 1,
        });
    }
    // 1 (escalated) outranks 2 (warned) despite the numeric order.
    if state
        .procs
        .values()
        .any(|t| matches!(t.stage, Stage::Termed | Stage::Killed))
    {
        1
    } else {
        code
    }
}

// ── CLI runner ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum GpuSource {
    Probe(PathBuf),
    Snapshot(PathBuf),
    Off,
}

#[derive(Debug, Clone)]
pub struct RunOpts {
    pub cfg: Config,
    pub watch: bool,
    pub count: Option<u64>,
    pub interval_secs: u64,
    /// One-shot mode with no prior state: sample twice this far
    /// apart so a CPU rate exists at all.
    pub sample_secs: u64,
    pub state_path: Option<PathBuf>,
    pub gpu_source: GpuSource,
}

fn read_gpu(source: &GpuSource) -> GpuReading {
    match source {
        GpuSource::Probe(bin) => probe_gpu(bin, Duration::from_secs(3)),
        GpuSource::Snapshot(path) => gpu_from_snapshot_file(path),
        GpuSource::Off => GpuReading::off(),
    }
}

fn emit(events: &[Value]) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    for value in events {
        let _ = writeln!(lock, "{value}");
    }
    let _ = lock.flush();
}

pub fn run(opts: RunOpts) -> Result<ExitCode> {
    opts.cfg.validate_arming()?;
    if opts.watch && opts.interval_secs == 0 {
        bail!("--interval-secs must be >= 1");
    }
    let mut state = match &opts.state_path {
        Some(path) if path.exists() => State::load(path)?,
        _ => State::default(),
    };
    let had_prior_state = !state.procs.is_empty();
    let mut signaler = RealSignaler {
        proc_root: opts.cfg.proc_root.clone(),
    };
    let mut seq = 0u64;
    let mut exit: u8;
    loop {
        seq += 1;
        if seq == 1 && !opts.watch && !had_prior_state && opts.sample_secs > 0 {
            // Seed previous ticks, wait, then evaluate the second
            // sample: a single snapshot has no CPU rate. Burn timers
            // start at the second sample, so a stateless one-shot
            // can warn only with --sustain-secs 0 and can never
            // reach SIGTERM/SIGKILL on its own.
            let snapshot = read_snapshot(&opts.cfg.proc_root);
            let gpu = read_gpu(&opts.gpu_source);
            let coverage = load_coverage(&opts.cfg);
            let seed_events = evaluate(
                &opts.cfg,
                &snapshot,
                &gpu,
                &coverage,
                &mut state,
                now_unix(),
                &mut signaler,
            );
            // Seeding may surface stale-lock / probe events; keep
            // those, drop nothing else (no stage can fire yet unless
            // sustain is 0, in which case it is a real warning).
            emit(&seed_events);
            std::thread::sleep(Duration::from_secs(opts.sample_secs));
        }
        let now = now_unix();
        let snapshot = read_snapshot(&opts.cfg.proc_root);
        let gpu = read_gpu(&opts.gpu_source);
        let coverage = load_coverage(&opts.cfg);
        let events = evaluate(
            &opts.cfg,
            &snapshot,
            &gpu,
            &coverage,
            &mut state,
            now,
            &mut signaler,
        );
        emit(&events);
        exit = verdict_exit_code(&state);
        let burning_uncovered = state
            .procs
            .values()
            .filter(|t| t.burn_since_unix.is_some())
            .count();
        let mut summary = event("summary", now);
        summary.insert("seq".into(), json!(seq));
        summary.insert("processes".into(), json!(snapshot.len()));
        summary.insert("burning_uncovered".into(), json!(burning_uncovered));
        summary.insert("gpu_probe".into(), json!(gpu.status));
        summary.insert("coverage_evidence_ok".into(), json!(coverage.evidence_ok));
        summary.insert("enforce".into(), json!(opts.cfg.enforce));
        summary.insert("dry_run".into(), json!(opts.cfg.dry_run));
        summary.insert("exit_code".into(), json!(exit));
        emit(&[Value::Object(summary)]);
        if let Some(path) = &opts.state_path {
            state.save(path)?;
        }
        if !opts.watch || opts.count.is_some_and(|c| seq >= c) {
            break;
        }
        std::thread::sleep(Duration::from_secs(opts.interval_secs));
    }
    Ok(ExitCode::from(exit))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(pid: u32, ppid: u32, comm: &str, ticks: u64) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            pgrp: pid as i64,
            session: pid as i64,
            tty_nr: 0,
            state: "R".into(),
            comm: comm.into(),
            cmdline: comm.into(),
            uid: Some(1000),
            cpu_ticks: ticks,
            starttime: 10_000 + pid as u64,
            gpu_fds: Vec::new(),
        }
    }

    fn cfg() -> Config {
        Config {
            cpu_threshold_pct: 90.0,
            sustain_secs: 0,
            warn_grace_secs: 60,
            term_grace_secs: 30,
            enforce: true,
            dry_run: false,
            enforce_uncovered: true,
            self_pid: 9999,
            uid: 1000,
            ticks_per_sec: 100,
            ..Config::default()
        }
    }

    #[derive(Default)]
    struct Recorder {
        sent: Vec<(u32, i32)>,
    }
    impl Signaler for Recorder {
        fn signal(&mut self, pid: u32, _starttime: u64, sig: i32) -> Result<(), String> {
            self.sent.push((pid, sig));
            Ok(())
        }
    }

    fn kinds(events: &[Value]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|e| e.get("kind").and_then(Value::as_str))
            .collect()
    }

    /// A browser-shaped burner: 1400% of one core, parent gone.
    /// Warn -> SIGTERM -> SIGKILL on the configured clock.
    #[test]
    fn orphan_cpu_burn_escalates_warn_term_kill() {
        let mut cfg = cfg();
        cfg.sustain_secs = 60;
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        // t=1000 seed; 1400 ticks/s = 1400% of one core at 100 Hz.
        let mut all = Vec::new();
        for now in [1000u64, 1010, 1071, 1132, 1163] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "browser", 1400 * now.saturating_sub(1000)))]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert_eq!(kinds(&all), ["warn", "sigterm", "sigkill"], "{all:?}");
        assert_eq!(rec.sent, [(42, libc::SIGTERM), (42, libc::SIGKILL)]);
        let warn = &all[0];
        assert_eq!(warn["orphan"], json!(true));
        assert!(warn["cpu_pct"].as_f64().unwrap() > 1000.0);
        assert_eq!(verdict_exit_code(&state), 1);
    }

    #[test]
    fn brief_burn_recovers_without_warn() {
        let mut cfg = cfg();
        cfg.sustain_secs = 60;
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        // 10s of burn (< 60s sustain), then idle.
        for (now, ticks) in [(1000, 0), (1010, 14_000), (1020, 14_000)] {
            let snapshot = BTreeMap::from([(42, info(42, 1, "compiler", ticks))]);
            let events = evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec);
            assert!(events.is_empty(), "{events:?}");
        }
        assert!(rec.sent.is_empty());
        assert_eq!(verdict_exit_code(&state), 0);
    }

    #[test]
    fn live_session_and_fresh_heartbeat_cover_long_work() {
        let mut cfg = cfg();
        cfg.session_ledger = Some(PathBuf::from("/unused"));
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            open_sessions: vec![OpenSession {
                session_id: "s1".into(),
                runner_pid: Some(10),
                started_ms: 0,
            }],
            heartbeats: vec![Heartbeat {
                pid: Some(10),
                session_id: Some("s1".into()),
                ts_unix: 5000,
            }],
            locks: Vec::new(),
            problems: Vec::new(),
        };
        let gpu = GpuReading::off();
        // 14-15h-scale run, compressed: hours of full burn, covered.
        for now in [1000u64, 5000, 20000, 54000] {
            let snapshot = BTreeMap::from([
                (10, info(10, 1, "runner", 0)),
                (42, info(42, 10, "trainer", 1400 * now.saturating_sub(1000))),
            ]);
            let mut coverage = coverage.clone();
            coverage.heartbeats[0].ts_unix = now;
            let events = evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec);
            assert!(events.is_empty(), "covered work must not alarm: {events:?}");
        }
        assert!(rec.sent.is_empty());
    }

    #[test]
    fn dead_runner_session_covers_nothing() {
        let cfg = cfg();
        let mut state = State::default();
        let mut rec = Recorder::default();
        // Session still "open" in the ledger, but the runner is gone
        // and the worker was reparented to init: the orphan shape.
        let coverage = Coverage {
            evidence_ok: true,
            open_sessions: vec![OpenSession {
                session_id: "s-dead".into(),
                runner_pid: Some(10),
                started_ms: 0,
            }],
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        let mut all = Vec::new();
        for now in [1000u64, 1061] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "trainer", 1400 * now.saturating_sub(1000)))]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert_eq!(kinds(&all), ["warn"]);
        assert!(
            all[0]["evidence"]
                .to_string()
                .contains("stale_session:s-dead:runner_dead")
        );
    }

    #[test]
    fn stale_heartbeat_does_not_cover() {
        let cfg = cfg();
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            heartbeats: vec![Heartbeat {
                pid: Some(42),
                session_id: None,
                ts_unix: 100,
            }],
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        let mut all = Vec::new();
        for now in [1000u64, 1061] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "worker", 1400 * now.saturating_sub(1000)))]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert_eq!(kinds(&all), ["warn"]);
        assert!(all[0]["evidence"].to_string().contains("stale_heartbeat"));
    }

    #[test]
    fn gpu_holder_escalates_and_probe_failure_is_fail_soft() {
        let cfg = cfg();
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            ..Coverage::default()
        };
        // Idle CPU, but holding 8 GiB of GPU with no session: the
        // orphaned-GPU-lock shape. Probe unavailable => fd evidence.
        let mut holder = info(77, 1, "trainer", 0);
        holder.gpu_fds = vec!["/dev/nvidia0".into()];
        let gpu = GpuReading::unavailable("nvidia-smi missing");
        let mut all = Vec::new();
        for now in [1000u64, 1061, 1122] {
            let snapshot = BTreeMap::from([(77, holder.clone())]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert_eq!(
            kinds(&all),
            ["gpu_probe_unavailable", "warn", "sigterm", "sigkill"]
        );
        assert_eq!(rec.sent, [(77, libc::SIGTERM), (77, libc::SIGKILL)]);
        assert!(all[1]["reasons"].to_string().contains("gpu_fd_held"));
    }

    #[test]
    fn gpu_memory_threshold_and_csv_parse() {
        let parsed = parse_gpu_csv("123, 8192\n456, 128\ngarbage\n123, 1024\n");
        assert_eq!(parsed[&123], 9216);
        assert_eq!(parsed[&456], 128);
        let cfg = cfg();
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            ..Coverage::default()
        };
        let gpu = GpuReading {
            status: "ok".into(),
            detail: None,
            mem_mib_by_pid: BTreeMap::from([(77, 8192)]),
        };
        let mut all = Vec::new();
        for now in [1000u64, 1030] {
            let snapshot = BTreeMap::from([(77, info(77, 1, "trainer", 0))]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert_eq!(kinds(&all), ["warn"]);
        assert!(all[0]["reasons"].to_string().contains("gpu_memory_held"));
        assert_eq!(all[0]["gpu_mem_mib"], json!(8192));
    }

    #[test]
    fn never_signals_root_other_uid_self_or_init() {
        let cfg = cfg();
        let coverage = Coverage {
            evidence_ok: true,
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        for (pid, uid) in [(1, 1000), (50, 0), (51, 1001), (9999, 1000)] {
            let mut state = State::default();
            let mut rec = Recorder::default();
            let mut all = Vec::new();
            for now in [1000u64, 1061, 1122] {
                let mut proc_info = info(pid, 1, "burner", 1400 * now.saturating_sub(1000));
                proc_info.uid = Some(uid);
                // self must appear in the table for the self check
                let snapshot = BTreeMap::from([(pid, proc_info)]);
                all.extend(evaluate(
                    &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
                ));
            }
            assert!(rec.sent.is_empty(), "pid {pid} uid {uid}: {all:?}");
            let term = all.iter().find(|e| e["kind"] == "sigterm").unwrap();
            assert!(
                term["action"].as_str().unwrap().starts_with("refused:"),
                "{term}"
            );
        }
    }

    #[test]
    fn warn_only_and_dry_run_send_nothing() {
        for (enforce, dry_run, expected) in
            [(false, false, "skipped_warn_only"), (true, true, "dry_run")]
        {
            let mut cfg = cfg();
            cfg.enforce = enforce;
            cfg.dry_run = dry_run;
            let mut state = State::default();
            let mut rec = Recorder::default();
            let coverage = Coverage {
                evidence_ok: true,
                ..Coverage::default()
            };
            let gpu = GpuReading::off();
            let mut all = Vec::new();
            for now in [1000u64, 1061, 1122] {
                let snapshot =
                    BTreeMap::from([(42, info(42, 1, "burner", 1400 * now.saturating_sub(1000)))]);
                all.extend(evaluate(
                    &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
                ));
            }
            assert!(rec.sent.is_empty());
            let term = all.iter().find(|e| e["kind"] == "sigterm").unwrap();
            assert_eq!(term["action"], json!(expected));
        }
    }

    #[test]
    fn broken_coverage_evidence_blocks_signalling() {
        let cfg = cfg();
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: false,
            problems: vec!["session ledger unreadable".into()],
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        let mut all = Vec::new();
        for now in [1000u64, 1061, 1122] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "burner", 1400 * now.saturating_sub(1000)))]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert!(rec.sent.is_empty());
        assert!(kinds(&all).contains(&"coverage_problem"));
        let term = all.iter().find(|e| e["kind"] == "sigterm").unwrap();
        assert_eq!(
            term["action"],
            json!("refused:coverage_evidence_unavailable")
        );
    }

    #[test]
    fn enforce_requires_coverage_source_or_acknowledgement() {
        let mut cfg = cfg();
        cfg.enforce_uncovered = false;
        assert!(cfg.validate_arming().is_err());
        cfg.allow_comm = vec!["trainer".into()];
        assert!(cfg.validate_arming().is_ok());
        cfg.allow_comm.clear();
        cfg.dry_run = true;
        assert!(
            cfg.validate_arming().is_ok(),
            "dry-run rehearsal needs no source"
        );
    }

    #[test]
    fn allowlisted_comm_is_covered() {
        let mut cfg = cfg();
        cfg.allow_comm = vec!["trainer".into()];
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        for now in [1000u64, 1061, 1122] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "trainer", 1400 * now.saturating_sub(1000)))]);
            let events = evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec);
            assert!(events.is_empty(), "{events:?}");
        }
    }

    #[test]
    fn proc_locks_and_session_and_heartbeat_parsers() {
        let locks = parse_proc_locks(
            "1: FLOCK  ADVISORY  WRITE 1234 08:01:98765 0 EOF\n\
             2: POSIX  ADVISORY  WRITE 55 08:01:111 0 EOF\n\
             garbage\n",
        );
        assert_eq!(locks[&(8, 1, 98765)], 1234);
        assert_eq!(locks.len(), 1);

        let ledger = concat!(
            "{\"session_id\":\"a\",\"event\":\"start\",\"runner_pid\":10,\"timestamp_unix_ms\":5}\n",
            "{\"session_id\":\"b\",\"event\":\"start\",\"runner_pid\":11,\"timestamp_unix_ms\":6}\n",
            "{\"session_id\":\"a\",\"event\":\"exit\"}\n",
        );
        let open = parse_session_ledger(ledger).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].session_id, "b");
        assert!(parse_session_ledger("not json\n").is_err());

        let beats = parse_heartbeats(
            "{\"ts_unix\":100,\"pid\":42}\n{\"timestamp_unix_ms\":200000,\"session_id\":\"b\"}\n{\"ts_unix\":300}\n",
        )
        .unwrap();
        assert_eq!(beats.len(), 3);
        assert_eq!(beats[1].ts_unix, 200);
        assert_eq!(beats[2].pid, None);
        assert!(parse_heartbeats("not json\n").is_err());
        assert!(parse_heartbeats("{\"pid\":42}\n").is_err());
        assert!(parse_heartbeats("{\"ts_unix\":1,\"pid\":\"x\"}\n").is_err());
    }

    #[test]
    fn future_heartbeat_does_not_cover() {
        let cfg = cfg();
        let mut state = State::default();
        let mut rec = Recorder::default();
        let coverage = Coverage {
            evidence_ok: true,
            heartbeats: vec![Heartbeat {
                pid: Some(42),
                session_id: None,
                ts_unix: 2000,
            }],
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        let mut all = Vec::new();
        for now in [1000u64, 1061] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "worker", 1400 * now.saturating_sub(1000)))]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert_eq!(kinds(&all), ["warn"]);
        assert!(all[0]["evidence"].to_string().contains("future_heartbeat"));
    }

    #[test]
    fn missing_parent_is_not_an_ancestor() {
        let snapshot = BTreeMap::from([(42, info(42, 77, "worker", 0))]);
        assert!(ancestors(&snapshot, 42).is_empty());
    }

    #[test]
    fn broken_coverage_load_marks_evidence_false() {
        let dir = std::env::temp_dir().join(format!("bhote-rw-cov-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let proc_root = dir.join("proc");
        fs::create_dir_all(&proc_root).unwrap();
        let lock = dir.join("run.lock");
        let beat = dir.join("heartbeat.ndjson");
        fs::write(&beat, "{not json}\n").unwrap();
        let mut cfg = cfg();
        cfg.proc_root = proc_root;
        cfg.lock_files = vec![lock];
        cfg.heartbeat_files = vec![beat];
        let coverage = load_coverage(&cfg);
        assert!(!coverage.evidence_ok);
        assert!(coverage.problems.iter().any(|p| p.contains("lock table")));
        assert!(coverage.problems.iter().any(|p| p.contains("heartbeat")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fake_proc_snapshot_parsing() {
        let dir = std::env::temp_dir().join(format!("bhote-rw-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let proc_dir = dir.join("4242");
        fs::create_dir_all(proc_dir.join("fd")).unwrap();
        // comm with spaces and parens; utime=1000 stime=500 starttime=777
        let mut fields = vec!["S", "1", "4242", "4242", "0"];
        fields.extend(["0"; 6]);
        fields.extend(["1000", "500"]);
        fields.extend(["0"; 6]);
        fields.push("777");
        fs::write(
            proc_dir.join("stat"),
            format!("4242 (my (odd) proc) {}\n", fields.join(" ")),
        )
        .unwrap();
        fs::write(
            proc_dir.join("status"),
            "Name:\todd\nUid:\t1000\t1000\t1000\t1000\n",
        )
        .unwrap();
        fs::write(proc_dir.join("cmdline"), b"trainer\0--epochs\0\0").unwrap();
        std::os::unix::fs::symlink("/dev/nvidia0", proc_dir.join("fd/3")).unwrap();
        std::os::unix::fs::symlink("/dev/null", proc_dir.join("fd/4")).unwrap();
        fs::write(
            dir.join("locks"),
            "1: FLOCK ADVISORY WRITE 4242 08:01:55 0 EOF\n",
        )
        .unwrap();

        let snapshot = read_snapshot(&dir);
        let proc_info = &snapshot[&4242];
        assert_eq!(proc_info.comm, "my (odd) proc");
        assert_eq!(proc_info.ppid, 1);
        assert_eq!(proc_info.cpu_ticks, 1500);
        assert_eq!(proc_info.starttime, 777);
        assert_eq!(proc_info.uid, Some(1000));
        assert_eq!(proc_info.cmdline, "trainer --epochs");
        assert_eq!(proc_info.gpu_fds, ["/dev/nvidia0"]);
        assert!(is_orphan(&snapshot, proc_info));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_holder_ancestor_covers_self_held_does_not() {
        let cfg = cfg();
        let gpu = GpuReading::off();
        // Ancestor (pid 10) holds the lock: covered.
        let coverage = Coverage {
            evidence_ok: true,
            locks: vec![LockInfo {
                path: PathBuf::from("/tmp/gpu.lock"),
                holder_pid: Some(10),
                claimed_pid: Some(10),
                status: "held".into(),
            }],
            ..Coverage::default()
        };
        let mut state = State::default();
        let mut rec = Recorder::default();
        for now in [1000u64, 1061] {
            let snapshot = BTreeMap::from([
                (10, info(10, 1, "supervisor", 0)),
                (42, info(42, 10, "trainer", 1400 * now.saturating_sub(1000))),
            ]);
            let events = evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec);
            assert!(events.is_empty(), "{events:?}");
        }
        // Burner holds its own lock, no session: not covered.
        let coverage = Coverage {
            evidence_ok: true,
            locks: vec![LockInfo {
                path: PathBuf::from("/tmp/gpu.lock"),
                holder_pid: Some(42),
                claimed_pid: Some(42),
                status: "held".into(),
            }],
            ..Coverage::default()
        };
        let mut state = State::default();
        let mut all = Vec::new();
        for now in [1000u64, 1061] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "trainer", 1400 * now.saturating_sub(1000)))]);
            all.extend(evaluate(
                &cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec,
            ));
        }
        assert_eq!(kinds(&all), ["warn"]);
        assert!(all[0]["evidence"].to_string().contains("self_held"));
    }

    #[test]
    fn stale_lock_reported_once() {
        let cfg = cfg();
        let gpu = GpuReading::off();
        let coverage = Coverage {
            evidence_ok: true,
            locks: vec![LockInfo {
                path: PathBuf::from("/tmp/gpu.lock"),
                holder_pid: None,
                claimed_pid: Some(4242),
                status: "stale_no_holder".into(),
            }],
            ..Coverage::default()
        };
        let mut state = State::default();
        let mut rec = Recorder::default();
        let snapshot = BTreeMap::new();
        let first = evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, 1000, &mut rec);
        let second = evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, 1001, &mut rec);
        assert_eq!(kinds(&first), ["stale_lock"]);
        assert_eq!(first[0]["claimed_alive"], json!(false));
        assert!(second.is_empty());
    }

    #[test]
    fn state_roundtrip_and_pid_reuse_is_new_incarnation() {
        let dir = std::env::temp_dir().join(format!("bhote-rw-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let cfg = cfg();
        let coverage = Coverage {
            evidence_ok: true,
            ..Coverage::default()
        };
        let gpu = GpuReading::off();
        let mut state = State::default();
        let mut rec = Recorder::default();
        for now in [1000u64, 1061, 1122] {
            let snapshot =
                BTreeMap::from([(42, info(42, 1, "burner", 1400 * now.saturating_sub(1000)))]);
            evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, now, &mut rec);
        }
        state.save(&path).unwrap();
        let loaded = State::load(&path).unwrap();
        assert_eq!(loaded.procs.len(), 1);
        assert_eq!(loaded.procs.values().next().unwrap().stage, Stage::Termed);
        // Same pid, new starttime: fresh incarnation, old one pruned
        // with an exited_after_escalation event, no inherited stage.
        let mut state = loaded;
        let mut reused = info(42, 1, "burner", 0);
        reused.starttime = 999_999;
        let snapshot = BTreeMap::from([(42, reused)]);
        let events = evaluate(&cfg, &snapshot, &gpu, &coverage, &mut state, 1200, &mut rec);
        assert_eq!(kinds(&events), ["exited_after_escalation"]);
        assert_eq!(state.procs.values().next().unwrap().stage, Stage::None);
        let _ = fs::remove_dir_all(&dir);
    }
}
