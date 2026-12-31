//! bhote — fail-closed `zandbox` (>= 0.2.0) launcher and PATH-shim wrapper.
//!
//! Reads `bhote.zandbox_profile.v1` JSON specs emitted by Crush's
//! `capsules/profile_emit.crush` and enforces them without private repo deps.

mod profile_diff;
mod doctor;
mod archive;
mod exceptions;
mod inspect;
mod egress;
mod heartbeat;
mod classify;
mod pack;
mod delete_guard;
mod fingerprint;
mod gate;
mod quarantine;
mod report;
mod session;
#[cfg(feature = "yara")]
mod yara;
#[cfg(feature = "ebpf")]
mod ebpf;
#[cfg(feature = "attest")]
mod attest;
#[cfg(feature = "attest")]
mod origin;
mod signing;
mod trap;
mod destructive;
mod env_scrub;
mod guards;
mod injection;
mod safe_exec;
mod snapshot;
mod input_watch;
mod resource_watch;
mod checkpoint;
mod fingerprint_mask;
mod web_fingerprint;
mod runtime_correlation;
mod watch;
mod ported;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use zandbox::{Profile, Seccomp, SeccompAction, SeccompProfile};

const SCHEMA_V1: &str = "bhote.zandbox_profile.v1";
const SHIM_MARKER: &str = "# bhote-managed-shim v1";

#[derive(Parser)]
#[command(name = "bhote", version, about = "Fail-closed zandbox launcher, enforcer, agent guards & report generator")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command inside a strict zandbox profile.
    Run {
        /// Path to a bhote.zandbox_profile.v1 JSON file.
        #[arg(long)]
        profile: PathBuf,
        /// Optional SHA-256 hex digest pinned for the target executable.
        #[arg(long)]
        verify_sha256: Option<String>,
        /// Pass through one environment variable from the caller
        /// (repeatable). The child environment is default-deny:
        /// only a synthetic PATH plus declared passthroughs.
        #[arg(long, alias = "env-allow")]
        allow_env: Vec<String>,
        /// Add a read-write Landlock directory (repeatable).
        #[arg(long)]
        allow_rw: Vec<PathBuf>,
        /// Add a read-only Landlock path and disable readonly_root("/") so
        /// deny_read paths are truly inaccessible (repeatable).
        #[arg(long)]
        allow_ro: Vec<PathBuf>,
        /// Delegated cgroup v2 parent directory (or set BHOTE_CGROUP_PARENT).
        #[arg(long)]
        cgroup_parent: Option<PathBuf>,
        /// Wall-clock leash: kill the child with SIGKILL after this many ms (exit 124).
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Explicit opt-out: keep host network namespace instead of net_ns.
        #[arg(long)]
        no_net_ns: bool,
        /// Non-strict mode: allow kernel features missing on this host
        /// (off by default — fail closed).
        #[arg(long)]
        best_effort: bool,
        /// Target program and arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Install an auditable PATH shim that runs a binary through `bhote run`
    /// with its SHA-256 baseline pinned.
    Wrap {
        /// Shim command name (e.g. `my-app` or `my-tool`).
        name: String,
        /// Path to a bhote.zandbox_profile.v1 JSON file.
        #[arg(long)]
        profile: PathBuf,
        /// Directory where the shim is written (default: ~/.local/bin).
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Pass through one environment variable (repeatable).
        /// The child environment is default-deny: only a synthetic
        /// PATH plus declared passthroughs.
        #[arg(long, alias = "env-allow")]
        allow_env: Vec<String>,
        /// Add a read-write Landlock directory (repeatable).
        #[arg(long)]
        allow_rw: Vec<PathBuf>,
        /// Add a read-only Landlock path (repeatable).
        #[arg(long)]
        allow_ro: Vec<PathBuf>,
        /// Overwrite an existing file at <bin-dir>/<name>.
        #[arg(long)]
        force: bool,
        /// Target executable path (absolute or resolved on PATH).
        #[arg(last = true, required = true)]
        target: Vec<String>,
    },
    /// Verify wrapped shims and pinned target binary SHA-256 hashes.
    Verify {
        /// Specific shim name to check (omit to check all).
        name: Option<String>,
        /// Directory containing shims (default: ~/.local/bin).
        #[arg(long)]
        bin_dir: Option<PathBuf>,
        /// Actively disarm (quarantine & chmod 000) any compromised shim.
        #[arg(long)]
        disarm: bool,
        /// Override quarantine vault directory (default: ~/.local/state/bhote/quarantine).
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Move a suspicious file into the reversible 0o700/0o000 quarantine vault.
    Quarantine {
        /// File to quarantine.
        path: PathBuf,
        /// Override quarantine vault directory.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Human-readable reason stored in manifest.json.
        #[arg(long, default_value = "manual quarantine")]
        reason: String,
    },
    /// Restore a previously quarantined file after verifying its SHA-256.
    Restore {
        /// Quarantine entry ID returned by `bhote quarantine` or `verify --disarm`.
        id: String,
        /// Override quarantine vault directory.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Compare two emitted bhote.zandbox_profile.v1 profiles and report
    /// capabilities, filesystem paths, egress, namespaces, and limits widened.
    ProfileDiff {
        /// Baseline profile JSON.
        before: PathBuf,
        /// Candidate profile JSON.
        after: PathBuf,
        /// Emit machine-readable JSON (bhote.profile_diff.v1).
        #[arg(long)]
        json: bool,
        /// Exit 1 when the candidate profile widens the security posture.
        #[arg(long)]
        strict: bool,
    },
    /// Probe Linux sandbox prerequisites (Landlock, seccomp, userns, cgroup v2)
    /// and sanity-check installed bhote systemd units.
    Doctor {
        /// Emit machine-readable JSON (bhote.doctor.v1).
        #[arg(long)]
        json: bool,
        /// Treat warnings as failures (exit 1 if any warning).
        #[arg(long)]
        strict: bool,
        /// Override systemd unit directories to scan (repeatable; defaults to
        /// /etc/systemd/system, /usr/lib/systemd/system, /lib/systemd/system).
        #[arg(long)]
        systemd_dir: Vec<PathBuf>,
    },
    /// Run a sandboxed command while recording a hash-chained provenance ledger.
    Session {
        #[command(subcommand)]
        cmd: SessionCmd,
    },
    /// Scan a tar, tar.gz, or zip archive without extracting it.
    Archive {
        /// Archive file to inspect.
        archive: PathBuf,
        /// Emit JSON report (compatible with `bhote report`).
        #[arg(long)]
        json: bool,
        /// Exit 1 when the archive has high/critical findings.
        #[arg(long)]
        strict: bool,
        /// Maximum number of entries (default 10000).
        #[arg(long)]
        max_entries: Option<usize>,
        /// Maximum total uncompressed MiB (default 512).
        #[arg(long)]
        max_uncompressed_mb: Option<u64>,
        /// Maximum single-entry uncompressed MiB (default 256).
        #[arg(long)]
        max_entry_mb: Option<u64>,
        /// Maximum compression ratio for entries above 1 MiB (default 200).
        #[arg(long)]
        max_ratio: Option<u64>,
    },
    /// Generate an Ed25519 keypair for signing manifests (private key 0o600).
    Keygen {
        /// Private key output path (default: ~/.local/state/bhote/signing.key).
        #[arg(long)]
        private_key: Option<PathBuf>,
        /// Public key output path (default: ~/.local/state/bhote/signing.pub).
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Overwrite existing key files.
        #[arg(long)]
        force: bool,
    },
    /// Sign a manifest file, writing an Ed25519 sidecar (`<manifest>.sig.json`).
    SignManifest {
        /// Manifest file to sign (e.g. a quarantine manifest.json).
        manifest: PathBuf,
        /// Private key path (default: ~/.local/state/bhote/signing.key).
        #[arg(long)]
        private_key: Option<PathBuf>,
        /// Sidecar output path (default: <manifest>.sig.json).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a signed manifest against its sidecar and expected public key.
    VerifyManifest {
        /// Manifest file to verify.
        manifest: PathBuf,
        /// Expected public key path (default: ~/.local/state/bhote/signing.pub).
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Sidecar path (default: <manifest>.sig.json).
        #[arg(long)]
        signature: Option<PathBuf>,
    },
    /// Parse a native binary (ELF/PE/Mach-O/COFF) with the `object` crate:
    /// format, architecture, imports, sections, symbols, and disguise
    /// findings (`hidden_elf`, `magic_mismatch`, `malformed_object`).
    /// Exits 1 when a high/critical finding is present.
    Inspect {
        /// File to inspect.
        path: PathBuf,
        /// Output format: `json` (default, scanner-compatible findings) or `text`.
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Canary traps: plant decoy fingerprint/secret files, alarm on any touch.
    Trap {
        #[command(subcommand)]
        action: TrapCmd,
    },
    /// Fanotify fingerprint-read watch (root pack role, fail-closed
    /// unprivileged): NDJSON `fingerprint_read` events with reader
    /// pid/comm for real /sys + /proc fingerprint sources. Notify-only
    /// unless --permission (allow-all spike; see docs/WATCH.md).
    /// Exit 0 quiet (no events, suppressions or overflows), 2 activity
    /// seen, 1 could not watch.
    Watch {
        /// Path to watch (repeatable; default: fingerprint source set).
        #[arg(long)]
        path: Vec<PathBuf>,
        /// Suppress reader pid in notify mode (repeatable; positive;
        /// counted in summary; never applied with --permission).
        #[arg(long)]
        allow_pid: Vec<i32>,
        /// Permission events instead of notifications (needs
        /// CAP_SYS_ADMIN; still allows every read in this spike).
        #[arg(long)]
        permission: bool,
        /// Stop after this many ms (0 = run until killed).
        #[arg(long, default_value_t = 0)]
        duration_ms: u64,
        /// Stop after this many emitted events (0 = no limit).
        #[arg(long, default_value_t = 0)]
        max_events: u64,
    },
    /// Run the host-side HTTP CONNECT egress allowlist proxy (standalone;
    /// see docs/EGRESS.md — `run` does not wire it into the net namespace yet).
    EgressProxy {
        /// Allowlisted destination host[:port] or *.domain[:port] (repeatable, required).
        #[arg(long, required = true)]
        allow: Vec<String>,
        /// Listen address for CONNECT requests.
        #[arg(long, default_value = "127.0.0.1:3128")]
        listen: String,
        /// Exit after handling this many connections (tests / one-shot gates).
        #[arg(long)]
        max_connections: Option<u64>,
        /// Check allowlisted hosts for CNAME cloaking (first-party
        /// subdomain CNAMEing to a third party); log
        /// `cloaking_suspected` NDJSON, still tunnel. Fail-soft on
        /// DNS errors. See docs/WEB-FINGERPRINT.md.
        #[arg(long)]
        cloaking_check: bool,
        /// Like --cloaking-check, but refuse cloaked hosts (403).
        /// Legitimate CDN delegation has the same DNS shape; opt in
        /// only where allowlisted subdomains are first-party served.
        #[arg(long)]
        deny_cloaked: bool,
        /// DNS resolver address (IP[:port]) for CNAME queries
        /// (default: first nameserver in /etc/resolv.conf).
        #[arg(long)]
        dns_resolver: Option<String>,
    },
    /// Check a URL for beacon shape and/or a host for CNAME cloaking
    /// (docs/WEB-FINGERPRINT.md). Prints JSON; exit 2 when flagged,
    /// 0 when not, 1 on error. URL analysis is offline; host checking
    /// queries DNS unless --cname supplies the chain.
    WebCheck {
        /// URL to analyze for beacon shape (pixel/beacon path, many
        /// or encoded query parameters). Never fetched.
        #[arg(long)]
        url: Option<String>,
        /// Hostname to check for CNAME cloaking.
        #[arg(long)]
        host: Option<String>,
        /// CNAME target in the chain (repeatable, immediate first).
        /// When given, no DNS query is made.
        #[arg(long)]
        cname: Vec<String>,
        /// DNS resolver address (IP[:port]) when querying the chain.
        #[arg(long)]
        dns_resolver: Option<String>,
    },
    /// Emit NDJSON heartbeat (one-shot or --watch); --check-stale is dead-man check.
    Heartbeat {
        #[arg(long)] watch: bool,
        #[arg(long, default_value_t = 60)] interval: u64,
        #[arg(long)] count: Option<u64>,
        #[arg(long)] trap_dir: Option<PathBuf>,
        #[arg(long)] scan_dir: Option<PathBuf>,
        #[arg(long)] out: Option<PathBuf>,
        #[arg(long)] check_stale: Option<PathBuf>,
        #[arg(long, default_value_t = 300)] max_age: u64,
    },
    /// Classify access events (NDJSON in) genuine/suspicious/malicious.
    Classify {
        /// Input NDJSON file (default stdin).
        #[arg(long)] input: Option<PathBuf>,
        /// Exit 1 at/above: malicious|suspicious|never.
        #[arg(long, default_value = "malicious", value_parser = ["malicious", "suspicious", "never"])]
        fail_on: String,
    },
    /// Runtime correlation (Wave 8): NDJSON runtime events in
    /// (fingerprint_read/egress/input_access/beacon/cloaked_egress/…),
    /// per-PID sweep accumulation in a sliding window, NDJSON
    /// bhote.runtime_correlation.v1 alerts out. Sweep alone is
    /// suspicious; sweep + egress/input/cloaked in-window is
    /// malicious. See docs/RUNTIME-CORRELATION.md.
    Correlate {
        /// Input NDJSON file (default stdin).
        #[arg(long)] input: Option<PathBuf>,
        /// Sliding accumulation window in seconds.
        #[arg(long, default_value_t = runtime_correlation::DEFAULT_WINDOW_SECS)]
        window_secs: f64,
        /// Exit 1 at/above: malicious|suspicious|never.
        #[arg(long, default_value = "malicious", value_parser = ["malicious", "suspicious", "never"], conflicts_with = "strict")]
        fail_on: String,
        /// Exit 1 on any alert (fail-on suspicious).
        #[arg(long)] strict: bool,
    },
    /// Pack mode: many guardian dogs, quorum alarm, peer heartbeats.
    /// With no subcommand, prints the verdict once; `--watch` runs the
    /// daemon shape the systemd unit uses (verdict NDJSON per interval).
    Pack {
        /// Path to bhote.pack_config.v1 JSON (see policies/pack.example.json).
        #[arg(long)]
        config: PathBuf,
        /// Override the config's bus path (e.g. systemd StateDirectory).
        #[arg(long)]
        bus: Option<PathBuf>,
        /// Daemon mode: re-evaluate and emit a verdict every interval.
        #[arg(long)]
        watch: bool,
        /// Watch interval in seconds.
        #[arg(long, default_value_t = 30)]
        interval: u64,
        /// Watch: stop after this many verdicts (default: forever).
        #[arg(long)]
        count: Option<u64>,
        #[command(subcommand)]
        action: Option<PackCmd>,
    },
    /// Mass-delete guard: watch a root (default $HOME) for delete bursts,
    /// pinpoint the culprit via /proc fd holders, kill only it (never a
    /// human/root process). NDJSON alarms.
    DeleteGuard {
        #[command(subcommand)]
        action: DeleteGuardCmd,
    },
    /// Install gate (Play Protect for Linux): hash, scan, classify, and
    /// verdict allow/warn/block for a tarball, AppImage, binary, or dir
    /// before install. NDJSON findings + verdict; exit 0 allow, 2 warn, 1 block.
    Gate {
        /// Artifact to gate: .tar/.tar.gz/.tgz, .AppImage, binary, or directory.
        artifact: PathBuf,
        /// Pinned SHA-256 the artifact must match.
        #[arg(long)]
        expect_sha256: Option<String>,
        /// Quarantine the artifact file when the verdict is block.
        #[arg(long)]
        quarantine_on_block: bool,
        /// Override quarantine vault directory.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Render a bhote JSON report as text, CSV, HTML, or SVG (via `noonoo`).
    Report {
        /// Path to JSON report file (or `-` for stdin).
        #[arg(long, default_value = "-")]
        input: String,
        /// Output format written to stdout when no --html/--svg/--csv file is set.
        #[arg(long, default_value = "text")]
        format: String,
        /// Write self-contained HTML report to this path.
        #[arg(long)]
        html: Option<PathBuf>,
        /// Write SVG report rendered via `noonoo` to this path.
        #[arg(long)]
        svg: Option<PathBuf>,
        /// Write CSV findings export to this path.
        #[arg(long)]
        csv: Option<PathBuf>,
        /// Write SARIF 2.1.0 findings to this path (for code scanning upload).
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Optional TTF font for `noonoo` outlined-glyph SVG rendering.
        #[arg(long)]
        font: Option<PathBuf>,
        /// Fail with exit code 1 when the report is not ok (CI/install gate).
        #[arg(long)]
        strict: bool,
        /// Signed exception manifest to apply before rendering/gating.
        #[arg(long)]
        exceptions: Option<PathBuf>,
        /// Trusted Ed25519 public key for `--exceptions` (64 hex chars or path).
        #[arg(long)]
        exceptions_key: Option<String>,
    },
    /// Manage signed, expiring finding exception manifests.
    Exceptions {
        #[command(subcommand)]
        cmd: ExceptionsCmd,
    },
    /// Honest anti-fraud device-check attestation: issue or verify a
    /// declared-purpose, category-only signed document (SDF/1
    /// `bhote.device-check` v1) instead of covert fingerprinting.
    /// Requires the `attest` cargo feature. See docs/ATTESTATION.md.
    #[cfg(feature = "attest")]
    Attest {
        #[command(subcommand)]
        cmd: AttestCmd,
    },
    /// Scan untrusted content (agent config, skill files, manifests)
    /// for prompt-injection / obfuscation. Exit 0 clean, 1 warnings,
    /// 2 hard-deny.
    ScanInjection {
        /// File to scan, or `-` for stdin (default).
        input: Option<String>,
        /// Scan a literal string instead of a file.
        #[arg(long)]
        command: Option<String>,
        /// Recursively scan a directory (per-file findings).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Suppress the clean/summary message.
        #[arg(long, short)]
        quiet: bool,
        /// Emit the bhote JSON report shape on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Scan a command or script for destructive patterns (recursive
    /// delete of home/root/protected paths, find -delete, mkfs, …).
    /// Exit 0 clean, 1 warnings, 2 hard-deny.
    ScanDestructive {
        /// File to scan, or `-` for stdin (default).
        input: Option<String>,
        /// Scan a literal command string instead of a file.
        #[arg(long)]
        command: Option<String>,
        /// Path that must never be recursively deleted (repeatable;
        /// also `BHOTE_PROTECTED_PATHS`, colon-separated).
        #[arg(long)]
        protect: Vec<String>,
        /// Environment variable name whose expansion must never be
        /// recursively deleted (repeatable; also
        /// `BHOTE_PROTECTED_VARS`).
        #[arg(long)]
        protect_env: Vec<String>,
        /// Suppress the clean/summary message.
        #[arg(long, short)]
        quiet: bool,
        /// Emit the bhote JSON report shape on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Scan a command (and any script it points at) with
    /// scan-destructive, then exec it. Exit 99 when blocked.
    SafeExec {
        /// default (block hard-deny) | deny (block warnings too) |
        /// warn (report only) | off (no scan). Overrides
        /// `SAFE_EXEC_MODE`.
        #[arg(long)]
        mode: Option<String>,
        /// Path that must never be recursively deleted (repeatable).
        #[arg(long)]
        protect: Vec<String>,
        /// Environment variable name that must never be recursively
        /// deleted (repeatable).
        #[arg(long)]
        protect_env: Vec<String>,
        /// Pass through one environment variable from the caller
        /// (repeatable). The child environment is default-deny:
        /// only a synthetic PATH plus declared passthroughs, so
        /// session/locale/SSH/CI/proxy/preload/container markers
        /// and exported secrets do not reach the command.
        #[arg(long = "env-allow", alias = "allow-env")]
        env_allow: Vec<String>,
        /// Command and arguments to run.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Age out stale ungoverned snapper snapshots: create a fresh
    /// baseline first, then delete stale permanent snapshots.
    SnapshotBaseline {
        /// Report what would happen, change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Only act when the oldest ungoverned snapshot is older
        /// than this many days.
        #[arg(long, default_value_t = 30)]
        max_age_days: i64,
        /// snapper executable (default: `snapper` on PATH).
        #[arg(long, default_value = "snapper")]
        snapper_bin: PathBuf,
        /// Also append log lines to this file.
        #[arg(long)]
        log_file: Option<PathBuf>,
        /// Snapper config names (default: home root).
        configs: Vec<String>,
    },
    /// Keyboard/mouse tracking watch: holders|scan|profile|trap-plant|trap-check.
    InputWatch {
        /// holders (live /proc fd scan) | scan <paths> | profile |
        /// trap-plant <dir> | trap-check <dir>
        action: String,
        /// Allowlist an extra holder process basename (repeatable).
        #[arg(long)]
        allow: Vec<String>,
        #[arg(long)]
        json: bool,
        paths: Vec<PathBuf>,
    },
    /// Resource-watch guard: detect sustained runaway/orphaned CPU or
    /// GPU burn with no live session/heartbeat/lock-holder coverage
    /// and escalate warn -> SIGTERM -> SIGKILL (signals only with
    /// --enforce). NDJSON events; exit 0 ok, 2 warned, 1 escalated.
    /// See docs/RESOURCE-WATCH.md.
    ResourceWatch {
        /// Keep sampling (daemon shape) instead of one evaluation.
        #[arg(long)]
        watch: bool,
        /// Watch: stop after this many evaluations.
        #[arg(long)]
        count: Option<u64>,
        /// Watch interval in seconds.
        #[arg(long, default_value_t = 10)]
        interval_secs: u64,
        /// One-shot with no prior state: seconds between the two
        /// seed/evaluate samples (a CPU rate needs two snapshots).
        #[arg(long, default_value_t = 2)]
        sample_secs: u64,
        /// Persist burn timers/stages/previous ticks across runs
        /// (cron/systemd-timer shape). Without it, a one-shot can
        /// never reach SIGTERM/SIGKILL.
        #[arg(long)]
        state: Option<PathBuf>,
        /// Process table root (default /proc; fixture trees in tests).
        #[arg(long, default_value = "/proc")]
        proc_root: PathBuf,
        /// CPU burn threshold, percent of one core (1400 = 14 cores).
        #[arg(long, default_value_t = 90.0)]
        cpu_threshold_pct: f64,
        /// GPU memory held (MiB) that counts as GPU burn.
        #[arg(long, default_value_t = 256)]
        gpu_mem_threshold_mib: u64,
        /// Continuous uncovered burn before warn.
        #[arg(long, default_value_t = 600)]
        sustain_secs: u64,
        /// Warn stage duration before SIGTERM.
        #[arg(long, default_value_t = 600)]
        warn_grace_secs: u64,
        /// SIGTERM stage duration before SIGKILL.
        #[arg(long, default_value_t = 120)]
        term_grace_secs: u64,
        /// Actually send SIGTERM/SIGKILL (default: warn only).
        #[arg(long)]
        enforce: bool,
        /// With --enforce, log would-be signals and send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Acknowledge enforcing with no coverage source configured.
        #[arg(long)]
        enforce_uncovered: bool,
        /// Process name (comm) that is always covered (repeatable).
        #[arg(long)]
        allow_comm: Vec<String>,
        /// bhote session ledger: open sessions with a live runner
        /// cover the runner's descendants.
        #[arg(long)]
        session_ledger: Option<PathBuf>,
        /// Heartbeat NDJSON file; fresh entries naming a pid or
        /// session cover that process tree (repeatable).
        #[arg(long)]
        heartbeat: Vec<PathBuf>,
        /// Heartbeat freshness window in seconds.
        #[arg(long, default_value_t = 300)]
        heartbeat_max_age_secs: u64,
        /// Flock/pid lock file whose holder is checked against the
        /// kernel lock table (repeatable). A stale lock covers
        /// nothing and is reported.
        #[arg(long)]
        lock_file: Vec<PathBuf>,
        /// GPU probe binary (fail-soft; missing/failing degrades to
        /// CPU + GPU-fd-holder detection).
        #[arg(long, default_value = "nvidia-smi")]
        nvidia_smi: PathBuf,
        /// Replay recorded nvidia-smi compute-apps CSV instead of
        /// probing (testing / post-incident analysis).
        #[arg(long)]
        gpu_snapshot_file: Option<PathBuf>,
        /// Disable GPU probing.
        #[arg(long)]
        no_gpu: bool,
        /// Only processes with this uid may be signalled (default:
        /// the invoking uid; uid 0 is always refused). Set this
        /// when running the guard as root over a user's jobs.
        #[arg(long)]
        uid: Option<u32>,
    },
    /// Checkpoint provenance: hash-chained manifest, verified
    /// loadability, and a gate that refuses teardown/upload of an
    /// unverified checkpoint. See docs/RESOURCE-WATCH.md.
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointCmd,
    },
    /// Fingerprint-mask strict fragment (Wave 3): show the mask set
    /// with per-mask breakage, or materialize the generic normalize
    /// files (synthetic machine-id, os-release, resolv.conf, hosts,
    /// hostname, UTC localtime).
    FingerprintMask {
        #[command(subcommand)]
        cmd: FingerprintMaskCmd,
    },
    /// Scan files/directories with operator-supplied YARA rules (yara-x);
    /// emits the standard `{ ok, findings }` JSON report. Requires the
    /// `yara` cargo feature.
    #[cfg(feature = "yara")]
    ScanYara {
        /// YARA rule file, or directory searched recursively for
        /// `*.yar`/`*.yara` (repeatable).
        #[arg(long, required = true)]
        rules: Vec<PathBuf>,
        /// Per-file scan timeout in seconds.
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        /// Fail with exit code 1 when any high/critical rule matches
        /// (CI/install gate).
        #[arg(long)]
        strict: bool,
        /// Files or directories to scan (directories are walked recursively).
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Watch a pinned BPF ring buffer (via `bpf-ringbuf-drain`) and apply
    /// one-shot per-PID thresholds (via `pid-event-policy`), or evaluate
    /// NDJSON PID events offline with `--eval`. Requires the `ebpf` feature.
    #[cfg(feature = "ebpf")]
    EbpfWatch {
        /// Pinned BPF RingBuf map path (e.g. /sys/fs/bpf/bhote_events).
        #[arg(long)]
        map_pin: Option<PathBuf>,
        /// Evaluate NDJSON PID events (`{"pid":u32,"kind":"fault|read|write","value":u64}`)
        /// from a file or `-` for stdin instead of opening a BPF map.
        #[arg(long)]
        eval: Option<String>,
        /// Page-fault count threshold for one-shot PID promotion.
        #[arg(long, default_value_t = 1000)]
        fault_threshold: u64,
        /// Read-byte threshold in MiB for one-shot PID promotion.
        #[arg(long, default_value_t = 64)]
        read_mb: u64,
        /// Stop watching after this many seconds (omit to run until killed).
        #[arg(long)]
        duration_secs: Option<u64>,
        /// Exit 1 if any PID crosses a threshold or a runtime
        /// correlation alert fires.
        #[arg(long)]
        strict: bool,
        /// Runtime-correlation accumulation window in seconds
        /// (Wave 8; applies to correlation event kinds in --eval
        /// and the ring buffer).
        #[arg(long, default_value_t = runtime_correlation::DEFAULT_WINDOW_SECS)]
        window_secs: f64,
    },
    /// Audit (and optionally repair) AI-agent permission/settings configs
    /// (~/.claude, ~/.cece, ~/.config/opencode) against a capability policy.
    AgentAudit {
        /// Home directory to scan (defaults to $HOME).
        #[arg(long)]
        home: Option<PathBuf>,
        /// Policy TOML path (defaults to discovery).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Losslessly repair findings in-place.
        #[arg(long)]
        fix: bool,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Scan a file or directory for hardcoded secrets and optional VCS
    /// `.gitignore`-tracked hygiene leaks (zero-network).
    ScanSecrets {
        /// File or directory to scan (defaults to `.`).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Also audit git-tracked files that match `.gitignore`.
        #[arg(long)]
        vcs: bool,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
        /// Exit 1 if any finding is detected.
        #[arg(long)]
        strict: bool,
    },
    /// Evaluate declarative TOML/JSON host-posture policies (process
    /// allow/deny, child-guard, listening-port guard) against live state.
    Posture {
        /// Directory containing `*.toml` / `*.json` posture policies.
        #[arg(long, default_value = "policies")]
        policy_dir: PathBuf,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
        /// Exit 1 if any policy check fails.
        #[arg(long)]
        strict: bool,
    },
    /// Ownership-aware Linux process-tree observation and cross-source
    /// verification (procfs vs cgroups/activities).
    Observe {
        /// Procfs root to inspect (defaults to `/proc`).
        #[arg(long, default_value = "/proc")]
        proc_root: PathBuf,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
        /// Exit 1 if any warning or critical verification finding is detected.
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum FingerprintMaskCmd {
    /// Print the fingerprint-mask fragment JSON (active/inactive
    /// masks, deny_read, normalize binds, breakage notes).
    Show {
        /// Opt an opt-in mask on (repeatable): drm-edid, proc-net,
        /// net-interfaces, pci-devices.
        #[arg(long)]
        opt_in: Vec<String>,
        /// Opt a default mask out (repeatable), e.g. power-supply
        /// for a battery widget.
        #[arg(long)]
        opt_out: Vec<String>,
        /// Do not deny the normalize originals.
        #[arg(long)]
        no_normalize: bool,
    },
    /// Write generic normalize files + manifest.json into a directory
    /// for a bind-capable launcher. The synthetic machine-id
    /// persists across calls for the same directory.
    Materialize {
        /// App name the synthetic machine-id belongs to.
        #[arg(long)]
        app: String,
        /// Output directory.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum ExceptionsCmd {
    /// Generate an Ed25519 keypair for signing exception manifests.
    Keygen {
        /// Directory to write `<name>.key` (0600) and `<name>.pub`.
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
        /// Key file stem.
        #[arg(long, default_value = "bhote-exceptions")]
        name: String,
        /// Overwrite existing key files.
        #[arg(long)]
        force: bool,
    },
    /// Sign an unsigned exception manifest with an Ed25519 private key.
    Sign {
        /// Unsigned manifest JSON file.
        #[arg(long)]
        input: PathBuf,
        /// Private key file (32 raw bytes or 64 hex chars).
        #[arg(long)]
        key_file: PathBuf,
        /// Key identifier embedded in the signature block.
        #[arg(long)]
        key_id: Option<String>,
        /// Output path (stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify signature, schema, expiry, and host scope of a signed manifest.
    Verify {
        /// Signed exception manifest JSON file.
        #[arg(long)]
        file: PathBuf,
        /// Trusted Ed25519 public key (64 hex chars or path).
        #[arg(long)]
        public_key: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Hostname to scope rules against (defaults to local hostname).
        #[arg(long)]
        host: Option<String>,
    },
}

#[cfg(feature = "attest")]
#[derive(Subcommand)]
enum AttestCmd {
    /// Issue a signed device-check document. Prints the exact consent
    /// text to stderr and refuses to sign without `--consent`.
    Issue {
        /// Private key file (32 raw bytes or 64 hex chars; see
        /// `bhote keygen`). A separate signing key is derived from it for
        /// each audience and lineage; `bhote attest did` prints the one
        /// to pin.
        #[arg(long)]
        key_file: PathBuf,
        /// Declared purpose: fraud-prevention|account-recovery|
        /// abuse-prevention|transaction-risk.
        #[arg(long, value_parser = ["fraud-prevention", "account-recovery", "abuse-prevention", "transaction-risk"])]
        purpose: String,
        /// Web origin of the site this document is for, exactly as
        /// https://host or https://host:port; verifiers must present the
        /// same audience.
        #[arg(long)]
        audience: String,
        /// The site's key lineage: `sha256:` and the hash of the first key
        /// confirmed for this site (docs/ATTESTATION.md). A different
        /// lineage is a different ID, so there is no default.
        #[arg(long)]
        lineage: String,
        /// Also accept http://localhost and http://127.0.0.1 as the
        /// audience, for a developer testing on their own machine.
        #[arg(long)]
        dev_localhost: bool,
        /// Explicit consent to the printed consent text. Without it,
        /// the text is printed and nothing is signed (exit 2).
        #[arg(long)]
        consent: bool,
        /// Verifier challenge token to bind into the document.
        #[arg(long)]
        nonce: Option<String>,
        /// Behavior-registry entry id (bhote-<16 hex>) or signed-exception
        /// id (EX-<digits>) this attestation is issued under
        /// (docs/ATTESTATION.md).
        #[arg(long)]
        exception_ref: Option<String>,
        /// Lifetime in seconds (1..=3600).
        #[arg(long, default_value_t = attest::DEFAULT_TTL_SECS)]
        ttl_secs: i64,
        /// Category override: linux|macos|windows|android|ios|other|unknown.
        #[arg(long)]
        platform: Option<String>,
        /// Category override: desktop|laptop|server|phone|tablet|unknown.
        #[arg(long)]
        form_factor: Option<String>,
        /// Category override: bare-metal|vm|container|unknown.
        #[arg(long)]
        virtualization: Option<String>,
        /// Category override: none-detected|automation-detected|unknown.
        #[arg(long)]
        automation: Option<String>,
        /// Category override: keyboard-pointer|touch|mixed|unknown.
        #[arg(long)]
        input_capability: Option<String>,
        /// Output path for the signed document (stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print the issuer did:key this key file uses for one audience and
    /// lineage: the value that site pins as `--anchor`. Any other audience
    /// or lineage gets a different, unlinkable DID.
    Did {
        /// Private key file, as for `attest issue`.
        #[arg(long)]
        key_file: PathBuf,
        /// Web origin, exactly as passed to `attest issue`.
        #[arg(long)]
        audience: String,
        /// Key lineage, exactly as passed to `attest issue`.
        #[arg(long)]
        lineage: String,
        /// Also accept http://localhost and http://127.0.0.1 as the
        /// audience, for a developer testing on their own machine.
        #[arg(long)]
        dev_localhost: bool,
    },
    /// Verify a signed device-check document against pinned issuer
    /// anchors and this verifier's audience. Prints JSON
    /// (bhote.attest_verify.v1); exit 0 when valid, 1 when refused.
    Verify {
        /// Signed device-check document file, or `-` for stdin.
        #[arg(long)]
        file: String,
        /// Pinned issuer did:key (repeatable, at least one required;
        /// there is no default trust anchor).
        #[arg(long, required = true)]
        anchor: Vec<String>,
        /// This verifier's web origin (https://host or
        /// https://host:port); must match the document's audience.
        #[arg(long)]
        audience: String,
        /// Also accept http://localhost and http://127.0.0.1 as the
        /// audience, for a developer testing on their own machine.
        #[arg(long)]
        dev_localhost: bool,
        /// Expected declared purpose, when the verifier requires one.
        #[arg(long)]
        purpose: Option<String>,
        /// Expected verifier challenge token.
        #[arg(long)]
        nonce: Option<String>,
        /// Expected registry/exception reference.
        #[arg(long)]
        exception_ref: Option<String>,
    },
}

#[derive(Subcommand)]
enum SessionCmd {
    /// Run a command under a sandbox profile and append start/exit records.
    Run {
        /// Path to a bhote.zandbox_profile.v1 JSON file.
        #[arg(long)]
        profile: PathBuf,
        /// Append-only NDJSON session ledger path.
        #[arg(long)]
        ledger: PathBuf,
        /// Optional SHA-256 hex digest pinned for the target executable.
        #[arg(long)]
        verify_sha256: Option<String>,
        /// Pass through one environment variable from the caller
        /// (repeatable). The child environment is default-deny:
        /// only a synthetic PATH plus declared passthroughs.
        #[arg(long, alias = "env-allow")]
        allow_env: Vec<String>,
        /// Add a read-write Landlock directory (repeatable).
        #[arg(long)]
        allow_rw: Vec<PathBuf>,
        /// Add a read-only Landlock path and disable readonly_root("/") (repeatable).
        #[arg(long)]
        allow_ro: Vec<PathBuf>,
        /// Delegated cgroup v2 parent directory (or set BHOTE_CGROUP_PARENT).
        #[arg(long)]
        cgroup_parent: Option<PathBuf>,
        /// Wall-clock leash: kill the child after this many ms (exit 124).
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Explicit opt-out: keep host network namespace instead of net_ns.
        #[arg(long)]
        no_net_ns: bool,
        /// Non-strict mode: allow kernel features missing on this host.
        #[arg(long)]
        best_effort: bool,
        /// Target program and arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Verify the ledger hash chain and session pairing (exit 1 on tamper).
    Verify {
        /// Path to the NDJSON ledger.
        ledger: PathBuf,
        /// Pin the expected last entry hash (detects truncation).
        #[arg(long)]
        expect_head: Option<String>,
        /// Emit machine-readable JSON (bhote.session_verify.v1).
        #[arg(long)]
        json: bool,
    },
    /// Summarize sessions recorded in a ledger.
    List {
        /// Path to the NDJSON ledger.
        ledger: PathBuf,
        /// Emit machine-readable JSON rows.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TrapCmd {
    /// Plant decoy machine-id/TPM/env-token/API-key/cookie canaries plus a
    /// fake sysfs/procfs fingerprint tree (DMI/boot_id/EDID/battery/MAC/…)
    /// in a
    /// new or empty trap directory (refuses non-empty dirs).
    Plant {
        /// Trap directory to create/use.
        dir: PathBuf,
    },
    /// Check a trap: NDJSON alarm findings on stdout, exit 1 if triggered.
    Check {
        /// Trap directory previously planted.
        dir: PathBuf,
    },
    /// Remove a planted trap's decoys and manifest.
    Remove {
        /// Trap directory previously planted.
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum PackCmd {
    /// Show pack roster, territory overlaps, and current verdict.
    Status,
    /// Append an event to the shared bus as one dog.
    Emit {
        #[arg(long)] dog: String,
        /// Event kind: heartbeat, or a finding kind.
        #[arg(long)] kind: String,
        #[arg(long, default_value = "info")] severity: String,
        #[arg(long, default_value = "")] subject: String,
    },
    /// Evaluate quorum alarms + stale peers; exit 1 when not ok.
    Check,
}

#[derive(Subcommand)]
enum DeleteGuardCmd {
    /// Run the watcher (long-running; systemd ExecStart).
    Watch {
        /// Watched root (default $HOME / MDG_GUARD_ROOT).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Deletes within the window that fire an alarm (HALT_THRESHOLD).
        #[arg(long)]
        threshold: Option<usize>,
        /// Burst window seconds (HALT_WINDOW).
        #[arg(long)]
        window: Option<u64>,
        /// Seconds between alarms (MDG_COOLDOWN).
        #[arg(long)]
        cooldown: Option<u64>,
        /// Log what would be killed, kill nothing (MDG_DRY_RUN=1).
        #[arg(long)]
        dry_run: bool,
    },
    /// Show config, marker state, and recent alarms.
    Status {
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

#[derive(clap::Args, Debug, Clone)]
struct ProbeArgs {
    /// Load-probe program: run with the checkpoint path ({} in an
    /// argument is replaced, otherwise the path is appended).
    /// Exit 0 means the checkpoint loads. This is the only honest
    /// loadability test for pickle-shaped weights.
    #[arg(long)]
    load_probe: Option<PathBuf>,
    /// Argument to the load probe (repeatable).
    #[arg(long)]
    load_probe_arg: Vec<String>,
    /// Load-probe timeout in seconds.
    #[arg(long, default_value_t = 600)]
    probe_timeout_secs: u64,
}

impl ProbeArgs {
    fn probe(&self) -> Option<checkpoint::Probe> {
        self.load_probe.as_ref().map(|program| {
            let mut argv = vec![program.display().to_string()];
            argv.extend(self.load_probe_arg.iter().cloned());
            checkpoint::Probe {
                argv,
                timeout: Duration::from_secs(self.probe_timeout_secs),
            }
        })
    }
}

#[derive(Subcommand)]
enum CheckpointCmd {
    /// Hash a checkpoint, check loadability, append a hash-chained
    /// manifest record. Exit 1 if recorded unverified.
    Record {
        /// Append-only NDJSON checkpoint manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// Checkpoint file or directory.
        path: PathBuf,
        /// Training run identifier for provenance.
        #[arg(long)]
        run_id: Option<String>,
        /// Session identifier for provenance (correlates with the
        /// session ledger / heartbeats).
        #[arg(long)]
        session_id: Option<String>,
        /// Source revision for provenance.
        #[arg(long)]
        git_rev: Option<String>,
        /// Producing command for provenance.
        #[arg(long)]
        command: Option<String>,
        #[command(flatten)]
        probe: ProbeArgs,
    },
    /// Re-hash and re-check a checkpoint against its manifest
    /// record. Exit 0 only when hash and loadability both pass.
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        /// Checkpoint file or directory (default: path in record).
        path: Option<PathBuf>,
        /// Verify a specific record instead of the latest for path.
        #[arg(long)]
        checkpoint_id: Option<String>,
        #[command(flatten)]
        probe: ProbeArgs,
    },
    /// Verify, then run the trailing command only if verified.
    /// Refuses (exit 1, command never runs) on an unverified
    /// checkpoint — the teardown/upload gate.
    Gate {
        #[arg(long)]
        manifest: PathBuf,
        /// Checkpoint file or directory being gated. Required:
        /// the artifact an irreversible command depends on should
        /// be named explicitly, never inferred.
        path: PathBuf,
        #[arg(long)]
        checkpoint_id: Option<String>,
        /// Purpose label recorded in the verdict: teardown, upload, …
        #[arg(long, default_value = "teardown")]
        purpose: String,
        #[command(flatten)]
        probe: ProbeArgs,
        /// Command to run only when verified (after `--`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        then: Vec<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
struct ProfileSpec {
    schema: String,
    #[serde(default)]
    min_zandbox_version: String,
    target: String,
    #[serde(default)]
    net_ns: bool,
    #[serde(default = "default_egress_mode")]
    egress_mode: String,
    #[serde(default)]
    allow_egress: Vec<String>,
    #[serde(default)]
    readonly_root: bool,
    #[serde(default)]
    allow_read: Vec<PathBuf>,
    #[serde(default)]
    allow_write: Vec<PathBuf>,
    #[serde(default)]
    deny_read: Vec<PathBuf>,
    #[serde(default = "default_seccomp")]
    seccomp: String,
    #[serde(default)]
    namespaces: Vec<String>,
    /// Default-deny child environment. Defaults to true when the
    /// field is absent: a profile that says nothing about the
    /// environment must not silently inherit the caller's.
    #[serde(default = "default_true")]
    env_clear: bool,
    /// Caller variables the profile declares as passthrough into
    /// the scrubbed child environment (union with `--env-allow`).
    #[serde(default)]
    env_allow: Vec<String>,
    #[serde(default = "default_path_env")]
    path_env: String,
    #[serde(default)]
    cgroup: Option<CgroupSpec>,
    /// Wave 3 fingerprint-mask fragment; absent = unmasked profile,
    /// behaviour unchanged.
    #[serde(default)]
    fingerprint_mask: Option<fingerprint_mask::FingerprintMaskSpec>,
}

#[derive(Debug, Clone, Deserialize)]
struct CgroupSpec {
    pids_max: Option<u64>,
    memory_max_mb: Option<u64>,
    cpu_quota_pct: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WrapRecord {
    name: String,
    shim_path: PathBuf,
    shim_sha256: String,
    target_path: PathBuf,
    target_sha256: String,
    profile_path: PathBuf,
}

fn default_egress_mode() -> String {
    "isolated".to_string()
}

fn default_seccomp() -> String {
    "default".to_string()
}

fn default_true() -> bool {
    true
}

fn default_path_env() -> String {
    env_scrub::DEFAULT_PATH.to_string()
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

fn resolve_executable(name: &str) -> Result<PathBuf> {
    let p = Path::new(name);
    if p.is_absolute() || name.contains('/') {
        return p
            .canonicalize()
            .with_context(|| format!("resolve executable `{name}`"));
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return cand
                    .canonicalize()
                    .with_context(|| format!("resolve executable `{}`", cand.display()));
            }
        }
    }
    bail!("executable `{name}` not found on PATH");
}

fn default_bin_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set; pass --bin-dir")?;
    Ok(PathBuf::from(home).join(".local/bin"))
}

fn state_dir_for(bin_dir: &Path) -> PathBuf {
    bin_dir.join(".bhote-wrap")
}

fn load_profile_spec(path: &Path) -> Result<ProfileSpec> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("read profile {}", path.display()))?;
    let spec: ProfileSpec =
        serde_json::from_str(&raw).with_context(|| format!("parse profile {}", path.display()))?;
    if spec.schema != SCHEMA_V1 {
        bail!(
            "unsupported profile schema `{}` (expected `{SCHEMA_V1}`)",
            spec.schema
        );
    }
    if !spec.min_zandbox_version.is_empty() && !zandbox_version_ok(&spec.min_zandbox_version) {
        bail!(
            "profile requires zandbox >= {}, this binary embeds 0.2.0",
            spec.min_zandbox_version
        );
    }
    egress::validate_profile_egress(&spec.egress_mode, &spec.allow_egress, spec.net_ns)
        .with_context(|| format!("profile {}", path.display()))?;
    if let Some(mask) = &spec.fingerprint_mask {
        // Unknown/conflicting mask ids fail at load, not at launch.
        fingerprint_mask::active_masks(mask)
            .with_context(|| format!("profile {}", path.display()))?;
    }
    Ok(spec)
}

fn zandbox_version_ok(min: &str) -> bool {
    let parse = |s: &str| -> Option<(u32, u32, u32)> {
        let mut it = s.trim().split('.');
        Some((
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
        ))
    };
    match parse(min) {
        Some(req) => (0, 2, 0) >= req,
        None => false,
    }
}

fn has_ns(spec: &ProfileSpec, name: &str) -> bool {
    spec.namespaces.is_empty() || spec.namespaces.iter().any(|n| n == name)
}

fn build_zandbox_profile(
    spec: &ProfileSpec,
    allow_env: &[String],
    allow_rw: &[PathBuf],
    allow_ro: &[PathBuf],
    cgroup_parent: Option<&Path>,
    no_net_ns: bool,
    best_effort: bool,
) -> Result<Profile> {
    if let Some(mask) = &spec.fingerprint_mask {
        // Fail closed: a masked profile must be enforceable with the
        // allowlists actually given (see fingerprint_mask module).
        let mut read_allow: Vec<PathBuf> = spec.allow_read.clone();
        read_allow.extend(allow_ro.iter().cloned());
        let mut write_allow: Vec<PathBuf> = spec.allow_write.clone();
        write_allow.extend(allow_rw.iter().cloned());
        fingerprint_mask::validate_launch(mask, &read_allow, &write_allow, best_effort)?;
        if mask.enabled && mask.normalize {
            eprintln!(
                "bhote: note: fingerprint_mask normalize originals are denied; generic bind values are not mounted yet (zandbox 0.2.0 has no bind API — see docs/FINGERPRINT-MASK.md)"
            );
        }
    }
    let mut p = Profile::new()
        .strict(!best_effort)
        .user_ns(has_ns(spec, "user"))
        .mount_ns(has_ns(spec, "mount"))
        .pid_ns(has_ns(spec, "pid"))
        .ipc_ns(has_ns(spec, "ipc"))
        .uts_ns(has_ns(spec, "uts"))
        .net_ns(spec.net_ns && !no_net_ns)
        .drop_capabilities([]);

    // Landlock: if explicit allow_ro paths are given, use strict allowlist mode
    // instead of readonly_root("/") so deny_read paths stay truly blocked.
    if !allow_ro.is_empty() || !spec.allow_read.is_empty() {
        for r in &spec.allow_read {
            if r.exists() {
                p = p.allow_read(r);
            }
        }
        for r in allow_ro {
            p = p.allow_read(r);
        }
    } else if spec.readonly_root {
        if !spec.deny_read.is_empty() {
            eprintln!(
                "bhote: note: profile `{}` uses readonly_root with deny_read; Landlock cannot subtract paths under `/`. Pass --allow-ro paths for strict read denial.",
                spec.target
            );
        }
        p = p.readonly_root(true);
    }

    for w in &spec.allow_write {
        if w.exists() {
            p = p.allow_write(w);
        }
    }
    for w in allow_rw {
        p = p.allow_write(w);
    }

    match spec.seccomp.as_str() {
        "off" | "none" => {}
        "application" => {
            p = p
                .seccomp(Seccomp::new(SeccompProfile::Application).action(SeccompAction::Errno(1)));
        }
        "default" | "" => {
            p = p.seccomp(Seccomp::new(SeccompProfile::Default).action(SeccompAction::Errno(1)));
        }
        other => bail!("unknown seccomp mode `{other}` (expected default, application, or off)"),
    }

    if spec.env_clear {
        // Default-deny: synthetic PATH plus declared passthroughs
        // only (profile `env_allow` union CLI `--env-allow`).
        // Session/locale/SSH/CI/proxy/preload/container markers
        // and exported secrets never reach the child undeclared.
        let mut allow: Vec<String> = spec.env_allow.clone();
        for key in allow_env {
            if !allow.contains(key) {
                allow.push(key.clone());
            }
        }
        if let Err(bad) = env_scrub::validate_allow(allow.iter().map(String::as_str)) {
            bail!("invalid environment passthrough name `{bad}`");
        }
        p = p.env_clear();
        for (key, val) in env_scrub::scrubbed_env_from_caller(&allow, &spec.path_env) {
            p = p.env(key, val);
        }
    }

    let cg_parent = cgroup_parent
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("BHOTE_CGROUP_PARENT").map(PathBuf::from));
    if let (Some(parent), Some(cg)) = (cg_parent, &spec.cgroup) {
        p = p.cgroup_parent(parent);
        if let Some(pids) = cg.pids_max {
            p = p.pids_max(pids);
        }
        if let Some(mb) = cg.memory_max_mb {
            p = p.memory_max(mb.saturating_mul(1024 * 1024));
        }
        if let Some(cpu) = cg.cpu_quota_pct {
            p = p.cpu_percent(cpu);
        }
    }

    Ok(p)
}

fn sh_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn render_shim(
    bhote_exe: &Path,
    profile_path: &Path,
    target_path: &Path,
    target_sha256: &str,
    allow_env: &[String],
    allow_rw: &[PathBuf],
    allow_ro: &[PathBuf],
) -> String {
    let mut args = vec![
        sh_quote(&bhote_exe.to_string_lossy()),
        "run".to_string(),
        "--profile".to_string(),
        sh_quote(&profile_path.to_string_lossy()),
        "--verify-sha256".to_string(),
        sh_quote(target_sha256),
    ];
    for e in allow_env {
        args.push("--allow-env".to_string());
        args.push(sh_quote(e));
    }
    for d in allow_rw {
        args.push("--allow-rw".to_string());
        args.push(sh_quote(&d.to_string_lossy()));
    }
    for d in allow_ro {
        args.push("--allow-ro".to_string());
        args.push(sh_quote(&d.to_string_lossy()));
    }
    args.push("--".to_string());
    args.push(sh_quote(&target_path.to_string_lossy()));
    args.push("\"$@\"".to_string());
    format!("#!/bin/sh\n{SHIM_MARKER}\nexec {}\n", args.join(" "))
}

/// Parse `--dns-resolver IP[:port]` (bare IP means port 53).
fn parse_dns_resolver(raw: Option<&str>) -> Result<Option<std::net::SocketAddr>> {
    match raw {
        None => Ok(None),
        Some(text) => {
            if let Ok(addr) = text.parse::<std::net::SocketAddr>() {
                return Ok(Some(addr));
            }
            let ip: std::net::IpAddr = text
                .parse()
                .with_context(|| format!("invalid --dns-resolver `{text}` (expected IP[:port])"))?;
            Ok(Some(std::net::SocketAddr::new(ip, 53)))
        }
    }
}

/// `bhote web-check`: beacon-shape analysis of a URL (offline) and/or
/// CNAME-cloaking assessment of a host (chain supplied via `--cname`,
/// or queried from DNS). JSON out; exit 2 when either check flags.
fn cmd_web_check(
    url: Option<String>,
    host: Option<String>,
    cname: Vec<String>,
    dns_resolver: Option<String>,
) -> Result<ExitCode> {
    if url.is_none() && host.is_none() {
        bail!("web-check requires --url and/or --host");
    }
    if !cname.is_empty() && host.is_none() {
        bail!("--cname requires --host");
    }
    let mut flagged = false;
    let mut out = serde_json::json!({"kind": "web_check"});
    if let Some(url) = &url {
        let analysis = web_fingerprint::analyze_beacon_url(url);
        flagged |= analysis.beacon_like;
        out["beacon"] = serde_json::json!({
            "url": url,
            "beacon_like": analysis.beacon_like,
            "pixel_like_path": analysis.pixel_like_path,
            "param_count": analysis.param_count,
            "encoded_params": analysis.encoded_params,
            "longest_value_len": analysis.longest_value_len,
            "reasons": analysis.reasons,
        });
    }
    if let Some(host) = &host {
        let chain = if !cname.is_empty() {
            cname
        } else {
            let resolver = parse_dns_resolver(dns_resolver.as_deref())?
                .or_else(web_fingerprint::system_resolver)
                .context("no DNS resolver configured or in /etc/resolv.conf")?;
            web_fingerprint::query_cname_chain(host, resolver)
                .with_context(|| format!("query CNAME chain for {host}"))?
        };
        let assessment = web_fingerprint::assess_cloaking(host, &chain);
        flagged |= assessment.cloaked;
        out["cloaking"] = serde_json::json!({
            "host": assessment.host,
            "cloaked": assessment.cloaked,
            "cname_chain": assessment.chain,
            "host_registrable": assessment.host_registrable,
            "final_target": assessment.final_target,
            "final_registrable": assessment.final_registrable,
            "reason": assessment.reason,
        });
    }
    println!("{}", serde_json::to_string(&out)?);
    Ok(if flagged {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_run(
    profile: PathBuf,
    verify_sha256: Option<String>,
    allow_env: Vec<String>,
    allow_rw: Vec<PathBuf>,
    allow_ro: Vec<PathBuf>,
    cgroup_parent: Option<PathBuf>,
    timeout_ms: Option<u64>,
    no_net_ns: bool,
    best_effort: bool,
    command: Vec<String>,
) -> Result<ExitCode> {
    let spec = load_profile_spec(&profile)?;
    if spec.egress_mode == "proxy_allowlist" {
        // Fail closed: the CONNECT proxy exists (`bhote egress-proxy`) but
        // the veth wiring that lets an isolated net namespace reach it does
        // not. Refuse rather than silently run isolated (app breaks
        // mysteriously) or honour --no-net-ns (allowlist bypassed entirely).
        bail!(
            "profile `{}` requests egress_mode=proxy_allowlist (allow_egress={:?}),              which `bhote run` cannot enforce yet: refusing to launch.              Run isolated (empty allow_egress) or see docs/EGRESS.md.",
            spec.target,
            spec.allow_egress
        );
    }
    if no_net_ns && !spec.allow_egress.is_empty() {
        bail!("--no-net-ns would bypass the profile egress allowlist; refusing");
    }
    let exe = resolve_executable(&command[0])?;

    if let Some(expected) = verify_sha256 {
        let actual = sha256_file(&exe)?;
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            bail!(
                "binary integrity check failed for {}: expected {}, got {}",
                exe.display(),
                expected.trim(),
                actual
            );
        }
    }

    let zprofile = build_zandbox_profile(
        &spec,
        &allow_env,
        &allow_rw,
        &allow_ro,
        cgroup_parent.as_deref(),
        no_net_ns,
        best_effort,
    )?;

    let outcome = spawn_sandbox(&exe, zprofile, &command[1..], timeout_ms)?;
    Ok(ExitCode::from(outcome.code))
}

struct SandboxOutcome {
    code: u8,
    signal: Option<i32>,
    timed_out: bool,
}

fn spawn_sandbox(
    exe: &Path,
    zprofile: Profile,
    args: &[String],
    timeout_ms: Option<u64>,
) -> Result<SandboxOutcome> {
    let cmd = zandbox::Command::new(exe, zprofile).args(args);
    let status = if let Some(limit_ms) = timeout_ms {
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow::anyhow!("zandbox failed closed for {}: {e}", exe.display()))?;
        let deadline = Instant::now() + Duration::from_millis(limit_ms);
        loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let finding = serde_json::json!({
                    "ok": false,
                    "kind": "timeout_killed",
                    "severity": "high",
                    "path": exe,
                    "evidence": format!("killed after {limit_ms}ms wall-clock leash"),
                });
                eprintln!("{}", serde_json::to_string(&finding)?);
                return Ok(SandboxOutcome {
                    code: 124,
                    signal: Some(9),
                    timed_out: true,
                });
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    } else {
        cmd.status()
            .map_err(|e| anyhow::anyhow!("zandbox failed closed for {}: {e}", exe.display()))?
    };
    let signal = status.signal();
    let code = status.code().unwrap_or(1);
    Ok(SandboxOutcome {
        code: code.clamp(0, 255) as u8,
        signal,
        timed_out: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_session_run(
    profile: PathBuf,
    ledger: PathBuf,
    verify_sha256: Option<String>,
    allow_env: Vec<String>,
    allow_rw: Vec<PathBuf>,
    allow_ro: Vec<PathBuf>,
    cgroup_parent: Option<PathBuf>,
    timeout_ms: Option<u64>,
    no_net_ns: bool,
    best_effort: bool,
    command: Vec<String>,
) -> Result<ExitCode> {
    let spec = load_profile_spec(&profile)?;
    let exe = resolve_executable(&command[0])?;
    let exe_sha256 = sha256_file(&exe)?;
    if let Some(expected) = verify_sha256
        && !exe_sha256.eq_ignore_ascii_case(expected.trim())
    {
        bail!(
            "binary integrity check failed for {}: expected {}, got {}",
            exe.display(),
            expected.trim(),
            exe_sha256
        );
    }
    let profile_sha256 = sha256_file(&profile)?;
    let meta = session::StartMeta {
        command: command.clone(),
        exe: exe.clone(),
        exe_sha256,
        profile_path: profile.clone(),
        profile_target: spec.target.clone(),
        profile_sha256,
    };
    let recorder = session::Session::start(&ledger, &meta)?;
    let zprofile = match build_zandbox_profile(
        &spec,
        &allow_env,
        &allow_rw,
        &allow_ro,
        cgroup_parent.as_deref(),
        no_net_ns,
        best_effort,
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = recorder.finish(&session::Outcome::failed(format!("{e:#}")));
            return Err(e);
        }
    };
    match spawn_sandbox(&exe, zprofile, &command[1..], timeout_ms) {
        Ok(outcome) => {
            recorder.finish(&session::Outcome::exited(
                outcome.code as i32,
                outcome.signal,
                outcome.timed_out,
            ))?;
            Ok(ExitCode::from(outcome.code))
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = recorder.finish(&session::Outcome::failed(msg));
            Err(e)
        }
    }
}

fn cmd_session(cmd: SessionCmd) -> Result<ExitCode> {
    match cmd {
        SessionCmd::Run {
            profile,
            ledger,
            verify_sha256,
            allow_env,
            allow_rw,
            allow_ro,
            cgroup_parent,
            timeout_ms,
            no_net_ns,
            best_effort,
            command,
        } => cmd_session_run(
            profile,
            ledger,
            verify_sha256,
            allow_env,
            allow_rw,
            allow_ro,
            cgroup_parent,
            timeout_ms,
            no_net_ns,
            best_effort,
            command,
        ),
        SessionCmd::Verify {
            ledger,
            expect_head,
            json,
        } => {
            let report = session::verify_ledger(&ledger, expect_head.as_deref())?;
            if json {
                println!("{}", session::verify_to_json(&report));
            } else {
                print!("{}", session::render_verify(&report));
            }
            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        SessionCmd::List { ledger, json } => {
            let rows = session::list_ledger(&ledger)?;
            if json {
                println!("{}", session::rows_to_json(&rows));
            } else {
                print!("{}", session::render_list(&rows));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_wrap(
    name: String,
    profile: PathBuf,
    bin_dir: Option<PathBuf>,
    allow_env: Vec<String>,
    allow_rw: Vec<PathBuf>,
    allow_ro: Vec<PathBuf>,
    force: bool,
    target: Vec<String>,
) -> Result<ExitCode> {
    if name.contains('/') || name.is_empty() {
        bail!("invalid shim name `{name}`");
    }
    let abs_profile = profile
        .canonicalize()
        .with_context(|| format!("resolve profile {}", profile.display()))?;
    let _ = load_profile_spec(&abs_profile)?;

    let target_exe = resolve_executable(&target[0])?;
    let target_sha = sha256_file(&target_exe)?;
    let bhote_exe = std::env::current_exe()
        .context("locate bhote executable")?
        .canonicalize()?;

    let dir = match bin_dir {
        Some(d) => d,
        None => default_bin_dir()?,
    };
    fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let shim_path = dir.join(&name);

    if shim_path.exists() && !force {
        let existing = fs::read_to_string(&shim_path).unwrap_or_default();
        if !existing.contains(SHIM_MARKER) {
            bail!(
                "refusing to overwrite non-bhote file {} (pass --force)",
                shim_path.display()
            );
        }
    }

    let script = render_shim(
        &bhote_exe,
        &abs_profile,
        &target_exe,
        &target_sha,
        &allow_env,
        &allow_rw,
        &allow_ro,
    );
    fs::write(&shim_path, &script).with_context(|| format!("write {}", shim_path.display()))?;
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755))?;
    let shim_sha = sha256_file(&shim_path)?;

    let sdir = state_dir_for(&dir);
    fs::create_dir_all(&sdir)?;
    let rec = WrapRecord {
        name: name.clone(),
        shim_path: shim_path.clone(),
        shim_sha256: shim_sha,
        target_path: target_exe,
        target_sha256: target_sha,
        profile_path: abs_profile,
    };
    let rec_path = sdir.join(format!("{name}.json"));
    fs::write(&rec_path, serde_json::to_string_pretty(&rec)?)?;
    println!("{}", serde_json::to_string(&rec)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_fingerprint_mask(cmd: FingerprintMaskCmd) -> Result<ExitCode> {
    match cmd {
        FingerprintMaskCmd::Show { opt_in, opt_out, no_normalize } => {
            let spec = fingerprint_mask::FingerprintMaskSpec {
                enabled: true,
                opt_out,
                opt_in,
                normalize: !no_normalize,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&fingerprint_mask::fragment_json(&spec)?)?
            );
            Ok(ExitCode::SUCCESS)
        }
        FingerprintMaskCmd::Materialize { app, out } => {
            let manifest = fingerprint_mask::materialize(&app, &out)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_verify(
    name: Option<String>,
    bin_dir: Option<PathBuf>,
    disarm: bool,
    vault: Option<PathBuf>,
) -> Result<ExitCode> {
    let dir = match bin_dir {
        Some(d) => d,
        None => default_bin_dir()?,
    };
    let sdir = state_dir_for(&dir);
    let mut records = Vec::new();
    if let Some(n) = name {
        records.push(sdir.join(format!("{n}.json")));
    } else if sdir.is_dir() {
        for entry in fs::read_dir(&sdir)? {
            let p = entry?.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                records.push(p);
            }
        }
        records.sort();
    }

    let mut findings = Vec::new();
    let mut disarmed = Vec::new();
    for rp in &records {
        let raw = fs::read_to_string(rp)?;
        let rec: WrapRecord = serde_json::from_str(&raw)?;
        let mut compromised = false;
        let mut reason = String::new();
        if !rec.shim_path.exists() {
            findings.push(serde_json::json!({
                "kind": "shim_missing",
                "severity": "critical",
                "path": rec.shim_path,
                "evidence": format!("wrapped shim `{}` missing", rec.name),
            }));
        } else {
            let cur_shim_sha = sha256_file(&rec.shim_path)?;
            if cur_shim_sha != rec.shim_sha256 {
                compromised = true;
                reason = format!("shim `{}` SHA-256 mismatch", rec.name);
                findings.push(serde_json::json!({
                    "kind": "shim_modified",
                    "severity": "critical",
                    "path": rec.shim_path,
                    "evidence": format!("expected {expected}, got {cur_shim_sha}", expected = rec.shim_sha256),
                }));
            }
        }
        if !rec.target_path.exists() {
            compromised = true;
            if reason.is_empty() {
                reason = format!("target `{}` missing", rec.name);
            }
            findings.push(serde_json::json!({
                "kind": "target_missing",
                "severity": "high",
                "path": rec.target_path,
                "evidence": format!("wrapped target `{}` missing", rec.name),
            }));
        } else {
            let cur_target_sha = sha256_file(&rec.target_path)?;
            if cur_target_sha != rec.target_sha256 {
                compromised = true;
                if reason.is_empty() {
                    reason = format!("target `{}` SHA-256 drifted", rec.name);
                }
                findings.push(serde_json::json!({
                    "kind": "target_drifted",
                    "severity": "high",
                    "path": rec.target_path,
                    "evidence": format!("expected {expected}, got {cur_target_sha}", expected = rec.target_sha256),
                }));
            }
        }
        if disarm && compromised && rec.shim_path.exists() {
            let vdir = match vault.clone() {
                Some(v) => v,
                None => quarantine::default_vault_dir()?,
            };
            let qrec = quarantine::quarantine_file(&rec.shim_path, &vdir, &reason)?;
            disarmed.push(serde_json::json!({
                "name": rec.name,
                "quarantine_id": qrec.id,
                "original_path": qrec.original_path,
                "reason": reason,
            }));
        }
    }

    let ok = findings.is_empty();
    let out = serde_json::json!({
        "ok": ok,
        "checked": records.len(),
        "findings": findings,
        "disarmed": disarmed,
    });
    println!("{}", serde_json::to_string(&out)?);
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_quarantine(path: PathBuf, vault: Option<PathBuf>, reason: String) -> Result<ExitCode> {
    let vdir = match vault {
        Some(v) => v,
        None => quarantine::default_vault_dir()?,
    };
    let rec = quarantine::quarantine_file(&path, &vdir, &reason)?;
    println!("{}", serde_json::to_string(&rec)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_restore(id: String, vault: Option<PathBuf>) -> Result<ExitCode> {
    let vdir = match vault {
        Some(v) => v,
        None => quarantine::default_vault_dir()?,
    };
    let rec = quarantine::restore_entry(&id, &vdir)?;
    println!("{}", serde_json::to_string(&rec)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_profile_diff(
    before: PathBuf,
    after: PathBuf,
    json: bool,
    strict: bool,
) -> Result<ExitCode> {
    let diff = profile_diff::load_and_diff(&before, &after)?;
    if json {
        println!("{}", profile_diff::to_json(&diff));
    } else {
        print!("{}", profile_diff::render_text(&diff));
    }
    if strict && diff.has_widening() {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_archive(
    path: PathBuf,
    json: bool,
    strict: bool,
    max_entries: Option<usize>,
    max_uncompressed_mb: Option<u64>,
    max_entry_mb: Option<u64>,
    max_ratio: Option<u64>,
) -> Result<ExitCode> {
    let mut cfg = archive::ScanConfig::default();
    if let Some(v) = max_entries {
        cfg.max_entries = v;
    }
    if let Some(v) = max_uncompressed_mb {
        cfg.max_uncompressed = v.saturating_mul(1024 * 1024);
    }
    if let Some(v) = max_entry_mb {
        cfg.max_entry_size = v.saturating_mul(1024 * 1024);
    }
    if let Some(v) = max_ratio {
        cfg.max_ratio = v;
    }
    let report = archive::scan_path(&path, &cfg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", archive::render_text(&report));
    }
    let ok = report
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if strict && !ok {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_doctor(json: bool, strict: bool, systemd_dir: Vec<PathBuf>) -> Result<ExitCode> {
    let dirs = if systemd_dir.is_empty() {
        doctor::default_systemd_dirs()
    } else {
        systemd_dir
    };
    let (unhealthy, output) = doctor::run(&dirs, json, strict)?;
    print!("{output}");
    if !output.is_empty() && !output.ends_with('\n') {
        println!();
    }
    if unhealthy {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_keygen(
    private_key: Option<PathBuf>,
    public_key: Option<PathBuf>,
    force: bool,
) -> Result<ExitCode> {
    let private_path = match private_key {
        Some(p) => p,
        None => signing::default_private_key_path()?,
    };
    let public_path = match public_key {
        Some(p) => p,
        None => signing::default_public_key_path()?,
    };
    let public_hex = signing::write_keypair(&private_path, &public_path, force)?;
    // Never print the private key; only its path and the public key.
    let out = serde_json::json!({
        "ok": true,
        "algorithm": "ed25519",
        "private_key_path": private_path,
        "public_key_path": public_path,
        "public_key": public_hex,
    });
    println!("{}", serde_json::to_string(&out)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_sign_manifest(
    manifest: PathBuf,
    private_key: Option<PathBuf>,
    out: Option<PathBuf>,
) -> Result<ExitCode> {
    let private_path = match private_key {
        Some(p) => p,
        None => signing::default_private_key_path()?,
    };
    let out_path = out.unwrap_or_else(|| signing::default_signature_path(&manifest));
    let signed = signing::sign_manifest(&manifest, &private_path, &out_path)?;
    let out = serde_json::json!({
        "ok": true,
        "manifest": manifest,
        "signature_path": out_path,
        "signed": signed,
    });
    println!("{}", serde_json::to_string(&out)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify_manifest(
    manifest: PathBuf,
    public_key: Option<PathBuf>,
    signature: Option<PathBuf>,
) -> Result<ExitCode> {
    let public_path = match public_key {
        Some(p) => p,
        None => signing::default_public_key_path()?,
    };
    let signature_path = signature.unwrap_or_else(|| signing::default_signature_path(&manifest));
    let signed = signing::verify_manifest(&manifest, &public_path, &signature_path)?;
    let out = serde_json::json!({
        "ok": true,
        "manifest": manifest,
        "signature_path": signature_path,
        "public_key": signed.public_key,
        "manifest_sha256": signed.manifest_sha256,
    });
    println!("{}", serde_json::to_string(&out)?);
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_inspect(path: PathBuf, format: String) -> Result<ExitCode> {
    let report = inspect::inspect_file(&path)?;
    match format.as_str() {
        "json" => println!("{}", serde_json::to_string(&report)?),
        "text" => print!("{}", inspect::render_text(&report)),
        other => bail!("unknown inspect format `{other}` (expected json|text)"),
    }
    Ok(if report.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

#[allow(clippy::too_many_arguments)]
fn cmd_trap(action: TrapCmd) -> Result<ExitCode> {
    match action {
        TrapCmd::Plant { dir } => {
            let report = trap::plant(&dir)?;
            println!("{}", serde_json::to_string(&report)?);
            Ok(ExitCode::SUCCESS)
        }
        TrapCmd::Check { dir } => {
            let (trap_id, findings) = trap::check(&dir)?;
            if findings.is_empty() {
                println!(
                    "{}",
                    serde_json::json!({"ok": true, "trap_id": trap_id, "findings": []})
                );
                Ok(ExitCode::SUCCESS)
            } else {
                // NDJSON: one scanner-shaped finding per line for monitors.
                for finding in &findings {
                    println!("{}", serde_json::to_string(finding)?);
                }
                Ok(ExitCode::from(1))
            }
        }
        TrapCmd::Remove { dir } => {
            let out = trap::remove(&dir)?;
            println!("{}", serde_json::to_string(&out)?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_gate(
    artifact: PathBuf,
    expect_sha256: Option<String>,
    quarantine_on_block: bool,
    vault: Option<PathBuf>,
) -> Result<ExitCode> {
    let mut verdict = gate::gate(&artifact, expect_sha256.as_deref())?;
    for f in &verdict.findings {
        println!("{}", serde_json::to_string(f)?);
    }
    if verdict.verdict == "block" && quarantine_on_block && artifact.is_file() {
        let vdir = match vault {
            Some(v) => v,
            None => quarantine::default_vault_dir()?,
        };
        let rec = quarantine::quarantine_file(
            &artifact,
            &vdir,
            &format!("install gate block, score {}", verdict.score),
        )?;
        verdict.quarantine_id = Some(rec.id);
    }
    println!("{}", serde_json::to_string(&verdict)?);
    Ok(match verdict.verdict.as_str() {
        "allow" => ExitCode::SUCCESS,
        "warn" => ExitCode::from(2),
        _ => ExitCode::from(1),
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_report(
    input: String,
    format: String,
    html: Option<PathBuf>,
    svg: Option<PathBuf>,
    csv: Option<PathBuf>,
    sarif: Option<PathBuf>,
    font: Option<PathBuf>,
    strict: bool,
    exceptions_path: Option<PathBuf>,
    exceptions_key: Option<String>,
) -> Result<ExitCode> {
    let raw = if input == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        buf
    } else {
        fs::read_to_string(&input).with_context(|| format!("read report {input}"))?
    };
    let mut val: serde_json::Value =
        serde_json::from_str(&raw).context("parse input JSON report")?;
    if let Some(path) = exceptions_path {
        let key_spec = exceptions_key
            .as_deref()
            .context("`--exceptions` requires `--exceptions-key <64-hex|path>`")?;
        let key = exceptions::load_verifying_key(key_spec)?;
        let ex_raw = fs::read_to_string(&path)
            .with_context(|| format!("read exception manifest {}", path.display()))?;
        let ex_doc: serde_json::Value = serde_json::from_str(&ex_raw)
            .with_context(|| format!("parse exception manifest {}", path.display()))?;
        let host = exceptions::current_host();
        val = exceptions::apply_to_report(
            &val,
            &ex_doc,
            &key,
            exceptions::now_unix(),
            &host,
        )?;
    } else if exceptions_key.is_some() {
        bail!("`--exceptions-key` requires `--exceptions`");
    }
    let html_doc = report::render_html(&val);
    let mut wrote_file = false;

    if let Some(hp) = html {
        fs::write(&hp, &html_doc).with_context(|| format!("write {}", hp.display()))?;
        wrote_file = true;
    }
    if let Some(sp) = svg {
        let svg_doc = report::render_svg_from_html(&html_doc, font.as_deref())?;
        fs::write(&sp, svg_doc).with_context(|| format!("write {}", sp.display()))?;
        wrote_file = true;
    }
    if let Some(cp) = csv {
        fs::write(&cp, report::render_csv(&val))
            .with_context(|| format!("write {}", cp.display()))?;
        wrote_file = true;
    }
    if let Some(sp) = sarif {
        fs::write(&sp, report::render_sarif(&val))
            .with_context(|| format!("write {}", sp.display()))?;
        wrote_file = true;
    }

    if !wrote_file {
        match format.as_str() {
            "text" => print!("{}", report::render_text(&val)),
            "csv" => print!("{}", report::render_csv(&val)),
            "html" => println!("{html_doc}"),
            "svg" => println!("{}", report::render_svg_from_html(&html_doc, font.as_deref())?),
            "sarif" => println!("{}", report::render_sarif(&val)),
            "json" => println!("{}", serde_json::to_string_pretty(&val)?),
            other => bail!("unknown report format `{other}` (expected text|csv|html|svg|sarif|json)"),
        }
    }

    if strict && !report::report_ok(&val) {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(feature = "yara")]
fn cmd_scan_yara(
    rules: Vec<PathBuf>,
    timeout_secs: u64,
    strict: bool,
    paths: Vec<PathBuf>,
) -> Result<ExitCode> {
    let report = yara::scan(&rules, &paths, Duration::from_secs(timeout_secs))?;
    println!("{}", serde_json::to_string(&report)?);
    if strict && !report::report_ok(&report) {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_exceptions(cmd: ExceptionsCmd) -> Result<ExitCode> {
    match cmd {
        ExceptionsCmd::Keygen {
            out_dir,
            name,
            force,
        } => {
            let info = exceptions::keygen(&out_dir, &name, force)?;
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(ExitCode::SUCCESS)
        }
        ExceptionsCmd::Sign {
            input,
            key_file,
            key_id,
            out,
        } => {
            let raw = fs::read_to_string(&input)
                .with_context(|| format!("read unsigned manifest {}", input.display()))?;
            let doc: serde_json::Value = serde_json::from_str(&raw)
                .with_context(|| format!("parse unsigned manifest {}", input.display()))?;
            let key = exceptions::load_signing_key(&key_file)?;
            let signed = exceptions::sign_document(&doc, &key, key_id.as_deref())?;
            let pretty = serde_json::to_string_pretty(&signed)?;
            if let Some(path) = out {
                fs::write(&path, format!("{pretty}\n"))
                    .with_context(|| format!("write signed manifest {}", path.display()))?;
            } else {
                println!("{pretty}");
            }
            Ok(ExitCode::SUCCESS)
        }
        ExceptionsCmd::Verify {
            file,
            public_key,
            json,
            host,
        } => {
            let raw = fs::read_to_string(&file)
                .with_context(|| format!("read signed manifest {}", file.display()))?;
            let doc: serde_json::Value = serde_json::from_str(&raw)
                .with_context(|| format!("parse signed manifest {}", file.display()))?;
            let key = exceptions::load_verifying_key(&public_key)?;
            let host = host.unwrap_or_else(exceptions::current_host);
            let report =
                exceptions::verify_document(&doc, &key, exceptions::now_unix(), &host);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", exceptions::render_verify_text(&report));
            }
            Ok(if report.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

#[cfg(feature = "attest")]
fn cmd_attest(cmd: AttestCmd) -> Result<ExitCode> {
    match cmd {
        AttestCmd::Issue {
            key_file,
            purpose,
            audience,
            lineage,
            dev_localhost,
            consent,
            nonce,
            exception_ref,
            ttl_secs,
            platform,
            form_factor,
            virtualization,
            automation,
            input_capability,
            out,
        } => {
            let master = attest::load_master_key(&key_file)?;
            let mut checks = attest::Checks::detect();
            if let Some(v) = platform {
                checks.platform = v;
            }
            if let Some(v) = form_factor {
                checks.form_factor = v;
            }
            if let Some(v) = virtualization {
                checks.virtualization = v;
            }
            if let Some(v) = automation {
                checks.automation = v;
            }
            if let Some(v) = input_capability {
                checks.input_capability = v;
            }
            let draft = attest::Draft {
                purpose,
                audience: origin::Origin::parse(&audience, dev_localhost)?,
                lineage: origin::Lineage::parse(&lineage)?,
                checks,
                nonce,
                exception_ref,
                ttl_secs,
            };
            let iat = exceptions::now_unix();
            // The consent text is user-visible before anything is
            // signed, and the signed bytes embed this exact text.
            let text = attest::draft_consent_text(&master, &draft, iat)?;
            let identity = master.identity_for(&draft.audience, &draft.lineage)?;
            eprintln!("issuer: {}", identity.did());
            eprintln!("site key lineage (not in the document): {}", draft.lineage);
            eprintln!("consent text: {text}");
            if !consent {
                eprintln!(
                    "refusing to sign without --consent: re-run with --consent \
                     only if you agree to the text above"
                );
                return Ok(ExitCode::from(2));
            }
            let bytes = attest::issue(&master, &draft, iat)?;
            if let Some(path) = out {
                fs::write(&path, &bytes)
                    .with_context(|| format!("write attestation {}", path.display()))?;
                eprintln!("wrote {}", path.display());
            } else {
                println!("{}", String::from_utf8_lossy(&bytes));
            }
            Ok(ExitCode::SUCCESS)
        }
        AttestCmd::Did {
            key_file,
            audience,
            lineage,
            dev_localhost,
        } => {
            let master = attest::load_master_key(&key_file)?;
            let audience = origin::Origin::parse(&audience, dev_localhost)?;
            let lineage = origin::Lineage::parse(&lineage)?;
            println!("{}", master.identity_for(&audience, &lineage)?.did());
            Ok(ExitCode::SUCCESS)
        }
        AttestCmd::Verify {
            file,
            anchor,
            audience,
            dev_localhost,
            purpose,
            nonce,
            exception_ref,
        } => {
            let bytes = if file == "-" {
                let mut buf = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut buf)
                    .context("read attestation from stdin")?;
                buf
            } else {
                fs::read(&file).with_context(|| format!("read attestation {file}"))?
            };
            let anchors: Vec<&str> = anchor.iter().map(String::as_str).collect();
            let result = origin::Origin::parse(&audience, dev_localhost).and_then(|audience| {
                let expect = attest::Expect {
                    audience,
                    purpose,
                    nonce,
                    exception_ref,
                };
                attest::verify(&bytes, &anchors, &expect, exceptions::now_unix())
            });
            match result {
                Ok(report) => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    Ok(ExitCode::SUCCESS)
                }
                Err(err) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "schema": "bhote.attest_verify.v1",
                            "ok": false,
                            "error": format!("{err:#}"),
                        }))?
                    );
                    Ok(ExitCode::from(1))
                }
            }
        }
    }
}

fn cmd_pack(
    config: PathBuf,
    bus: Option<PathBuf>,
    watch: bool,
    interval: u64,
    count: Option<u64>,
    action: Option<PackCmd>,
) -> Result<ExitCode> {
    let mut cfg = pack::PackConfig::load(&config)?;
    if let Some(bus) = bus {
        cfg.bus = bus;
    }
    if watch && action.is_some() {
        bail!("--watch is the daemon shape and takes no subcommand");
    }
    if interval == 0 {
        bail!("--interval must be >= 1");
    }
    match action {
        Some(PackCmd::Emit { dog, kind, severity, subject }) => {
            let event = pack::emit(&cfg, &dog, &kind, &severity, &subject, pack::now_unix())?;
            println!("{}", serde_json::to_string(&event)?);
            Ok(ExitCode::SUCCESS)
        }
        Some(PackCmd::Status | PackCmd::Check) | None if !watch => {
            let events = pack::read_bus(&cfg.bus)?;
            let verdict = pack::check(&cfg, &events, pack::now_unix());
            println!("{}", serde_json::to_string_pretty(&verdict)?);
            Ok(if verdict.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        None => {
            // Daemon shape (`bhote pack --config ... --bus ... --watch`,
            // as bhote-pack.service runs it): one compact verdict line
            // per interval, forever unless --count bounds it. A not-ok
            // verdict is reported, not exited on: Restart=on-failure
            // would otherwise crash-loop the daemon on every alarm.
            let mut seq = 0u64;
            loop {
                seq += 1;
                let events = pack::read_bus(&cfg.bus)?;
                let verdict = pack::check(&cfg, &events, pack::now_unix());
                println!("{}", serde_json::to_string(&verdict)?);
                std::io::stdout().flush().ok();
                if count.is_some_and(|c| seq >= c) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(interval));
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(_) => unreachable!("emit/status/check handled above"),
    }
}

fn read_scan_input(
    input: Option<String>,
    command: Option<String>,
) -> Result<Option<(String, String)>> {
    if let Some(text) = command {
        return Ok(Some((text, "<command>".to_string())));
    }
    match input.as_deref() {
        None | Some("-") => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            Ok(Some((buf, "<stdin>".to_string())))
        }
        Some(path) => {
            let content =
                guards::read_text_file(Path::new(path)).with_context(|| format!("read {path}"))?;
            Ok(content.map(|text| (text, path.to_string())))
        }
    }
}

fn emit_scan(
    scanner: &str,
    findings: &[guards::Finding],
    source: &str,
    quiet: bool,
    json: bool,
) -> ExitCode {
    if json {
        println!("{}", guards::render_json(findings, source));
        ExitCode::from(guards::verdict(findings))
    } else {
        ExitCode::from(guards::report(scanner, findings, source, quiet))
    }
}

/// Regular files under `root` for `scan-injection --dir`, sorted.
/// Uses `DirEntry::file_type()` (which does not follow symlinks) and
/// skips symlinks entirely: a symlinked directory cycle
/// (`loop -> ..`) previously made the walk recurse forever, and a
/// symlinked file could pull content from outside the scanned tree.
/// The root itself may be a symlink — the caller named it explicitly.
fn collect_scan_dir_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(&d)
            .with_context(|| format!("read directory {}", d.display()))?
            .collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let ft = entry
                .file_type()
                .with_context(|| format!("stat {}", entry.path().display()))?;
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) != Some(".git") {
                    stack.push(path);
                }
            } else if ft.is_file() {
                files.push(path);
            }
            // Sockets/FIFOs/devices are not scannable text; skip them
            // rather than blocking on a FIFO read.
        }
    }
    files.sort();
    Ok(files)
}

fn cmd_scan_injection(
    input: Option<String>,
    command: Option<String>,
    dir: Option<PathBuf>,
    quiet: bool,
    json: bool,
) -> Result<ExitCode> {
    if let Some(root) = dir {
        let mut all: Vec<(String, Vec<guards::Finding>)> = Vec::new();
        for path in collect_scan_dir_files(&root)? {
            if let Some(text) = guards::read_text_file(&path)? {
                let source = path.display().to_string();
                let findings = injection::scan(&text, guards::looks_like_manifest(&source));
                all.push((source, findings));
            }
        }
        all.sort_by(|a, b| a.0.cmp(&b.0));
        let worst = all
            .iter()
            .map(|(_, f)| guards::verdict(f))
            .max()
            .unwrap_or(0);
        if json {
            let flat: Vec<guards::Finding> =
                all.iter().flat_map(|(_, f)| f.iter().cloned()).collect();
            println!(
                "{}",
                guards::render_json(&flat, &root.display().to_string())
            );
        } else {
            for (source, findings) in &all {
                if !findings.is_empty() {
                    guards::report("scan-injection", findings, source, true);
                }
            }
            if !quiet {
                let verdict = match worst {
                    2 => "HARD-DENY",
                    1 => "warnings",
                    _ => "clean",
                };
                eprintln!(
                    "\n  scan-injection --dir {}: {} file(s) scanned, worst={verdict}",
                    root.display(),
                    all.len()
                );
            }
        }
        return Ok(ExitCode::from(worst));
    }
    match read_scan_input(input, command)? {
        Some((text, source)) => {
            let findings = injection::scan(&text, guards::looks_like_manifest(&source));
            Ok(emit_scan("scan-injection", &findings, &source, quiet, json))
        }
        None => {
            eprintln!("  scan-injection: input looks binary — skipped");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_scan_destructive(
    input: Option<String>,
    command: Option<String>,
    protect: Vec<String>,
    protect_env: Vec<String>,
    quiet: bool,
    json: bool,
) -> Result<ExitCode> {
    let protect = destructive::Protect {
        paths: protect,
        vars: protect_env,
    }
    .with_env_fallbacks();
    match read_scan_input(input, command)? {
        Some((text, source)) => {
            let findings = destructive::scan(&text, &protect);
            Ok(emit_scan(
                "scan-destructive",
                &findings,
                &source,
                quiet,
                json,
            ))
        }
        None => {
            eprintln!("  scan-destructive: input looks binary — skipped");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_safe_exec(
    mode: Option<String>,
    protect: Vec<String>,
    protect_env: Vec<String>,
    env_allow: Vec<String>,
    command: Vec<String>,
) -> Result<ExitCode> {
    // Clap's trailing_var_arg keeps a leading `--` in some positions;
    // strip one separator so `safe-exec -- echo hi` runs `echo`.
    let command: Vec<String> = match command.split_first() {
        Some((first, rest)) if first == "--" => rest.to_vec(),
        _ => command,
    };
    if command.is_empty() {
        bail!("safe-exec: no command given");
    }
    if let Err(bad) = env_scrub::validate_allow(env_allow.iter().map(String::as_str)) {
        bail!("safe-exec: invalid --env-allow name `{bad}`");
    }
    let mode = match mode {
        Some(m) => safe_exec::Mode::parse(&m)
            .with_context(|| format!("unknown safe-exec mode `{m}` (default|warn|deny|off)"))?,
        None => safe_exec::Mode::from_env(),
    };
    if mode != safe_exec::Mode::Off {
        let protect = destructive::Protect {
            paths: protect,
            vars: protect_env,
        }
        .with_env_fallbacks();
        let outcomes =
            safe_exec::scan_command(&command, &protect).context("scan command before exec")?;
        for outcome in &outcomes {
            if !outcome.findings.is_empty() {
                guards::report("scan-destructive", &outcome.findings, &outcome.source, true);
            }
        }
        if let Some(blocked) = safe_exec::blocking(&outcomes, mode) {
            let verdict = guards::verdict(&blocked.findings);
            eprintln!(
                "safe-exec: BLOCKED {} (scan returned {})",
                blocked.label,
                if verdict >= 2 { "hard-deny" } else { "warn" }
            );
            return Ok(ExitCode::from(99));
        }
    }
    // Name the fingerprint fields being closed (names only,
    // never values) so the scrub is visible, not silent.
    let scrubbed = env_scrub::scrubbed_fingerprint_names(std::env::vars_os(), &env_allow);
    if !scrubbed.is_empty() {
        eprintln!(
            "safe-exec: scrubbed environment ({}) — declare --env-allow NAME to pass one through",
            scrubbed.join(", ")
        );
    }
    use std::os::unix::process::CommandExt;
    // Default-deny environment in every mode (including `off`,
    // which only skips the scan): synthetic PATH plus declared
    // `--env-allow` passthroughs. The caller's session/locale/
    // SSH/CI/proxy/preload/container markers and exported secrets
    // do not reach the command.
    let err = std::process::Command::new(&command[0])
        .args(&command[1..])
        .env_clear()
        .envs(env_scrub::scrubbed_env_from_caller(&env_allow, ""))
        .exec();
    bail!("safe-exec: exec {}: {err}", command[0])
}

fn cmd_snapshot_baseline(
    dry_run: bool,
    max_age_days: i64,
    snapper_bin: PathBuf,
    log_file: Option<PathBuf>,
    configs: Vec<String>,
) -> Result<ExitCode> {
    let configs = if configs.is_empty() {
        vec!["home".to_string(), "root".to_string()]
    } else {
        configs
    };
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    snapshot::run(&snapshot::Options {
        dry_run,
        max_age_days,
        configs,
        snapper_bin,
        log_file,
        now_epoch,
    })?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::Run {
            profile,
            verify_sha256,
            allow_env,
            allow_rw,
            allow_ro,
            cgroup_parent,
            timeout_ms,
            no_net_ns,
            best_effort,
            command,
        } => cmd_run(
            profile,
            verify_sha256,
            allow_env,
            allow_rw,
            allow_ro,
            cgroup_parent,
            timeout_ms,
            no_net_ns,
            best_effort,
            command,
        ),
        Cmd::Wrap {
            name,
            profile,
            bin_dir,
            allow_env,
            allow_rw,
            allow_ro,
            force,
            target,
        } => cmd_wrap(
            name, profile, bin_dir, allow_env, allow_rw, allow_ro, force, target,
        ),
        Cmd::Verify {
            name,
            bin_dir,
            disarm,
            vault,
        } => cmd_verify(name, bin_dir, disarm, vault),
        Cmd::Quarantine {
            path,
            vault,
            reason,
        } => cmd_quarantine(path, vault, reason),
        Cmd::Restore { id, vault } => cmd_restore(id, vault),
        Cmd::ProfileDiff {
            before,
            after,
            json,
            strict,
        } => cmd_profile_diff(before, after, json, strict),
        Cmd::Doctor {
            json,
            strict,
            systemd_dir,
        } => cmd_doctor(json, strict, systemd_dir),
        Cmd::Session { cmd } => cmd_session(cmd),
        Cmd::Archive {
            archive,
            json,
            strict,
            max_entries,
            max_uncompressed_mb,
            max_entry_mb,
            max_ratio,
        } => cmd_archive(
            archive,
            json,
            strict,
            max_entries,
            max_uncompressed_mb,
            max_entry_mb,
            max_ratio,
        ),
        Cmd::Keygen {
            private_key,
            public_key,
            force,
        } => cmd_keygen(private_key, public_key, force),
        Cmd::SignManifest {
            manifest,
            private_key,
            out,
        } => cmd_sign_manifest(manifest, private_key, out),
        Cmd::VerifyManifest {
            manifest,
            public_key,
            signature,
        } => cmd_verify_manifest(manifest, public_key, signature),
        Cmd::Inspect { path, format } => cmd_inspect(path, format),
        Cmd::Trap { action } => cmd_trap(action),
        Cmd::Watch {
            path,
            allow_pid,
            permission,
            duration_ms,
            max_events,
        } => {
            let opts = watch::Opts {
                paths: path,
                allow_pid,
                permission,
                duration_ms,
                max_events,
            };
            match watch::run(&opts) {
                Ok(summary) if summary.saw_activity() => Ok(ExitCode::from(2)),
                Ok(_) => Ok(ExitCode::SUCCESS),
                Err(err) => {
                    // Fail-closed must be machine-visible, not just a
                    // stderr line a monitor never sees.
                    println!(
                        "{}",
                        serde_json::json!({
                            "schema": watch::SCHEMA,
                            "kind": "watch_failed",
                            "severity": "critical",
                            "error": format!("{err:#}"),
                        })
                    );
                    Err(err)
                }
            }
        }
        Cmd::EgressProxy {
            allow,
            listen,
            max_connections,
            cloaking_check,
            deny_cloaked,
            dns_resolver,
        } => parse_dns_resolver(dns_resolver.as_deref()).and_then(|resolver| {
            egress::parse_allowlist(&allow).and_then(|parsed| {
                egress::serve_proxy_with_options(
                    &listen,
                    parsed,
                    max_connections,
                    egress::CloakingOptions {
                        check: cloaking_check,
                        deny_cloaked,
                        resolver,
                    },
                )
            })
        })
        .map(|_| ExitCode::SUCCESS),
        Cmd::WebCheck {
            url,
            host,
            cname,
            dns_resolver,
        } => cmd_web_check(url, host, cname, dns_resolver),
        Cmd::Heartbeat { watch, interval, count, trap_dir, scan_dir, out, check_stale, max_age } => {
            heartbeat::run(heartbeat::Opts { watch, interval_secs: interval, count, trap_dir, scan_dir, out, check_stale, max_age_secs: max_age })
        }
        Cmd::Classify { input, fail_on } => classify::cmd_classify(input, fail_on),
        Cmd::Correlate { input, window_secs, fail_on, strict } =>
            runtime_correlation::cmd_correlate(input, window_secs, fail_on, strict),
        Cmd::Pack { config, bus, watch, interval, count, action } =>
            cmd_pack(config, bus, watch, interval, count, action),
        Cmd::DeleteGuard { action } => match action {
            DeleteGuardCmd::Watch { root, threshold, window, cooldown, dry_run } => {
                let mut cfg = delete_guard::Config::from_env(root);
                if let Some(v) = threshold { cfg.threshold = v; }
                if let Some(v) = window { cfg.window = Duration::from_secs(v); }
                if let Some(v) = cooldown { cfg.cooldown = Duration::from_secs(v); }
                if dry_run { cfg.dry_run = true; }
                delete_guard::cmd_watch(cfg)
            }
            DeleteGuardCmd::Status { root } => {
                delete_guard::cmd_status(&delete_guard::Config::from_env(root))
            }
        },
        Cmd::Gate {
            artifact,
            expect_sha256,
            quarantine_on_block,
            vault,
        } => cmd_gate(artifact, expect_sha256, quarantine_on_block, vault),
        Cmd::Report {
            input,
            format,
            html,
            svg,
            csv,
            sarif,
            font,
            strict,
            exceptions,
            exceptions_key,
        } => cmd_report(
            input,
            format,
            html,
            svg,
            csv,
            sarif,
            font,
            strict,
            exceptions,
            exceptions_key,
        ),
        Cmd::ResourceWatch {
            watch,
            count,
            interval_secs,
            sample_secs,
            state,
            proc_root,
            cpu_threshold_pct,
            gpu_mem_threshold_mib,
            sustain_secs,
            warn_grace_secs,
            term_grace_secs,
            enforce,
            dry_run,
            enforce_uncovered,
            allow_comm,
            session_ledger,
            heartbeat,
            heartbeat_max_age_secs,
            lock_file,
            nvidia_smi,
            gpu_snapshot_file,
            no_gpu,
            uid,
        } => {
            let mut cfg = resource_watch::Config {
                proc_root,
                cpu_threshold_pct,
                gpu_mem_threshold_mib,
                sustain_secs,
                warn_grace_secs,
                term_grace_secs,
                enforce,
                dry_run,
                enforce_uncovered,
                allow_comm,
                session_ledger,
                heartbeat_files: heartbeat,
                heartbeat_max_age_secs,
                lock_files: lock_file,
                ..resource_watch::Config::default()
            };
            cfg.self_pid = std::process::id();
            if let Some(uid) = uid {
                cfg.uid = uid;
            }
            let gpu_source = if no_gpu {
                resource_watch::GpuSource::Off
            } else if let Some(snapshot) = gpu_snapshot_file {
                resource_watch::GpuSource::Snapshot(snapshot)
            } else {
                resource_watch::GpuSource::Probe(nvidia_smi)
            };
            resource_watch::run(resource_watch::RunOpts {
                cfg,
                watch,
                count,
                interval_secs,
                sample_secs,
                state_path: state,
                gpu_source,
            })
        }
        Cmd::Checkpoint { action } => match action {
            CheckpointCmd::Record {
                manifest,
                path,
                run_id,
                session_id,
                git_rev,
                command,
                probe,
            } => checkpoint::cmd_record(checkpoint::RecordOpts {
                manifest,
                path,
                provenance: checkpoint::Provenance {
                    run_id,
                    session_id,
                    git_rev,
                    command,
                },
                probe: probe.probe(),
            }),
            CheckpointCmd::Verify {
                manifest,
                path,
                checkpoint_id,
                probe,
            } => checkpoint::cmd_verify(checkpoint::VerifyOpts {
                manifest,
                path,
                checkpoint_id,
                probe: probe.probe(),
            }),
            CheckpointCmd::Gate {
                manifest,
                path,
                checkpoint_id,
                purpose,
                probe,
                then,
            } => checkpoint::cmd_gate(checkpoint::GateOpts {
                manifest,
                path: Some(path),
                checkpoint_id,
                probe: probe.probe(),
                purpose,
                then,
            }),
        },
        #[cfg(feature = "yara")]
        Cmd::ScanYara {
            rules,
            timeout_secs,
            strict,
            paths,
        } => cmd_scan_yara(rules, timeout_secs, strict, paths),
        Cmd::Exceptions { cmd } => cmd_exceptions(cmd),
        #[cfg(feature = "attest")]
        Cmd::Attest { cmd } => cmd_attest(cmd),
        Cmd::ScanInjection {
            input,
            command,
            dir,
            quiet,
            json,
        } => cmd_scan_injection(input, command, dir, quiet, json),
        Cmd::ScanDestructive {
            input,
            command,
            protect,
            protect_env,
            quiet,
            json,
        } => cmd_scan_destructive(input, command, protect, protect_env, quiet, json),
        Cmd::SafeExec {
            mode,
            protect,
            protect_env,
            env_allow,
            command,
        } => cmd_safe_exec(mode, protect, protect_env, env_allow, command),
        Cmd::InputWatch { action, allow, json, paths } =>
            input_watch::cmd_input_watch(&action, &paths, &allow, json),
        Cmd::FingerprintMask { cmd } => cmd_fingerprint_mask(cmd),
        Cmd::SnapshotBaseline {
            dry_run,
            max_age_days,
            snapper_bin,
            log_file,
            configs,
        } => cmd_snapshot_baseline(dry_run, max_age_days, snapper_bin, log_file, configs),
        #[cfg(feature = "ebpf")]
        Cmd::EbpfWatch {
            map_pin,
            eval,
            fault_threshold,
            read_mb,
            duration_secs,
            strict,
            window_secs,
        } => {
            let read_bytes = read_mb.saturating_mul(1024 * 1024);
            match (map_pin, eval) {
                (_, Some(input)) => {
                    ebpf::eval_ndjson(&input, fault_threshold, read_bytes, strict, window_secs)
                }
                (Some(pin), None) => ebpf::watch_pinned_ringbuf(
                    &pin,
                    fault_threshold,
                    read_bytes,
                    duration_secs,
                    strict,
                    window_secs,
                ),
                (None, None) => Err(anyhow::anyhow!(
                    "ebpf-watch requires either --map-pin <path> or --eval <file|->"
                )),
            }
        }
        Cmd::AgentAudit {
            home,
            policy,
            fix,
            json,
        } => ported::cmd_agent_audit(home, policy, fix, json),
        Cmd::ScanSecrets {
            path,
            vcs,
            json,
            strict,
        } => ported::cmd_scan_secrets(path, vcs, json, strict),
        Cmd::Posture {
            policy_dir,
            json,
            strict,
        } => ported::cmd_posture(policy_dir, json, strict),
        Cmd::Observe {
            proc_root,
            json,
            strict,
        } => ported::cmd_observe(proc_root, json, strict),
    };
    match res {
        Ok(code) => code,
        Err(err) => {
            eprintln!("bhote: {err:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zandbox_version_gate() {
        assert!(zandbox_version_ok("0.2.0"));
        assert!(zandbox_version_ok("0.1.0"));
        assert!(!zandbox_version_ok("0.3.0"));
        assert!(!zandbox_version_ok("1.0.0"));
        assert!(!zandbox_version_ok("bad"));
    }

    #[test]
    fn sh_quote_escapes_single_quotes() {
        assert_eq!(sh_quote("/tmp/a'b c"), "'/tmp/a'\\''b c'");
    }

    #[test]
    fn parses_profile_emit_output() {
        let json = r#"{"schema":"bhote.zandbox_profile.v1","min_zandbox_version":"0.2.0","advisory_avoid":"GHSA-3f3h-pqxc-9g5q","target":"demo-app","mode":"app","net_ns":true,"egress_mode":"isolated","allow_egress":[],"readonly_root":true,"allow_write":["/tmp"],"deny_read":["/etc/machine-id"],"seccomp":"default","drop_capabilities":[],"namespaces":["pid","ipc","uts","user","mount","net"],"env_clear":true,"path_env":"/usr/local/bin:/usr/bin:/bin","cgroup":{"pids_max":128,"memory_max_mb":512,"cpu_quota_pct":100}}"#;
        let spec: ProfileSpec = serde_json::from_str(json).unwrap();
        assert_eq!(spec.schema, SCHEMA_V1);
        assert!(spec.net_ns);
        assert!(spec.readonly_root);
        assert!(spec.env_clear);
        assert!(spec.env_allow.is_empty());
        let p = build_zandbox_profile(&spec, &[], &[], &[], None, false, false).unwrap();
        assert!(p.is_strict());
    }

    #[test]
    fn profile_env_defaults_to_scrubbed() {
        // No env fields at all: default-deny, synthetic PATH, no
        // passthrough. An explicit env_allow is carried through.
        let spec: ProfileSpec =
            serde_json::from_str(r#"{"schema":"bhote.zandbox_profile.v1","target":"demo"}"#)
                .unwrap();
        assert!(spec.env_clear);
        assert!(spec.env_allow.is_empty());
        assert_eq!(spec.path_env, env_scrub::DEFAULT_PATH);
        let spec: ProfileSpec = serde_json::from_str(
            r#"{"schema":"bhote.zandbox_profile.v1","target":"demo","env_allow":["TERM"]}"#,
        )
        .unwrap();
        assert_eq!(spec.env_allow, ["TERM"]);
        // Invalid passthrough names fail closed at profile build.
        let bad: ProfileSpec = serde_json::from_str(
            r#"{"schema":"bhote.zandbox_profile.v1","target":"demo","env_allow":["A=B"]}"#,
        )
        .unwrap();
        assert!(build_zandbox_profile(&bad, &[], &[], &[], None, false, false).is_err());
    }

    #[test]
    fn masked_profile_requires_allowlist() {
        let json = r#"{"schema":"bhote.zandbox_profile.v1","min_zandbox_version":"0.2.0","target":"demo-app","net_ns":true,"egress_mode":"isolated","allow_egress":[],"readonly_root":true,"allow_write":[],"deny_read":[],"seccomp":"default","namespaces":["pid","ipc","uts","user","mount","net"],"env_clear":true,"path_env":"/usr/bin:/bin","fingerprint_mask":{"enabled":true}}"#;
        let spec: ProfileSpec = serde_json::from_str(json).unwrap();
        // No allowlist: readonly_root cannot subtract masks.
        assert!(build_zandbox_profile(&spec, &[], &[], &[], None, false, false).is_err());
        // Covering allowlist re-opens masks.
        assert!(build_zandbox_profile(
            &spec,
            &[],
            &[],
            &[PathBuf::from("/sys")],
            None,
            false,
            false
        )
        .is_err());
        // Narrow allowlist builds; unmasked profile is unchanged.
        assert!(build_zandbox_profile(
            &spec,
            &[],
            &[],
            &[PathBuf::from("/usr/bin")],
            None,
            false,
            false
        )
        .is_ok());
    }

    #[test]
    fn noonoo_renders_report_svg_and_escapes_html() {
        let val = serde_json::json!({
            "ok": false,
            "files_scanned": 2,
            "findings": [{
                "severity": "high",
                "kind": "obfuscated_exec",
                "path": "<script>evil.js</script>",
                "evidence": "eval(atob('x'))"
            }]
        });
        let html = report::render_html(&val);
        assert!(html.contains("&lt;script&gt;evil.js&lt;/script&gt;"));
        assert!(!html.contains("<script>evil.js</script>"));
        let svg = report::render_svg_from_html(&html, None).unwrap();
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("</svg>"));
        assert!(!report::report_ok(&val));
    }

    #[test]
    fn quarantine_and_restore_roundtrip() {
        let base = std::env::temp_dir().join(format!("bhote-qtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let victim = base.join("suspect.sh");
        let vault = base.join("vault");
        fs::write(&victim, "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).unwrap();

        let rec = quarantine::quarantine_file(&victim, &vault, "unit test").unwrap();
        assert!(!victim.exists());
        assert_eq!(
            fs::metadata(&rec.payload_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0
        );

        quarantine::restore_entry(&rec.id, &vault).unwrap();
        assert!(victim.exists());
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_dir_collect_skips_symlink_cycles() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("bhote-scandir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("tree");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.md"), "hello\n").unwrap();
        fs::write(root.join("sub/b.md"), "world\n").unwrap();
        // Directory cycle and a file symlink: neither is followed.
        symlink(&root, root.join("loop")).unwrap();
        symlink(root.join("a.md"), root.join("link.md")).unwrap();
        symlink("..", root.join("sub/up")).unwrap();
        let files = collect_scan_dir_files(&root).unwrap();
        assert_eq!(files, vec![root.join("a.md"), root.join("sub/b.md")]);
        let _ = fs::remove_dir_all(&base);
    }
}
