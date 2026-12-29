//! mass-delete-guard, ported from the battle-tuned bash watcher.
//!
//! Born from a real incident: an agent dispatch ran an install script
//! with literal `rm -rf $HOME` and the human could not intervene fast enough.
//! Watches a root (default `$HOME`) for delete/moved-from events; more than
//! `threshold` within `window` seconds fires an alarm that PINPOINTS the
//! culprit — processes holding open directory fds under the burst root — and
//! SIGKILLs exactly that: its agent scope, else its nearest kill-list
//! ancestor's tree, else its own tree. A human's process (controlling tty in
//! ancestry, or uid 0) is alarmed about, never killed. Nothing is killed by
//! name — with one exception: a HOME-wide burst with no attributable deleter
//! (the `rm -rf $HOME` signature) kills the kill-list. One alarm per cooldown.

use anyhow::{Context, Result};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Canonical EXCLUDE — LOAD-BEARING, battle-tuned; do NOT trim. Paths where
/// rapid deletion is normal: package-manager churn, __pycache__, rustup,
/// agent snapshot stores, git churn, cargo target dirs, CMake build dirs,
/// worktrees, Claude plugin re-syncs, venv tmp staging, gradle/cursor/claude
/// state, agent ephemeral stores, shell/git atomic locks. Each clause traces
/// to a real false positive that SIGKILLed a legit dispatch. Matched
/// case-insensitively, as in the original `inotifywait --excludei`.
pub const EXCLUDE: &str = r"(\.cache(/|$)|\.npm(/|$)|\.local/share/Trash(/|$)|\.cargo/(registry|git|target)(/|$)|/node_modules(/|$)|\.venvs?(/|$)|/venv(/|$)|/target[^/]*/(debug|release|incremental|deps|build)(/|$)|/build-tmp/|/\.cargo-target/|\.zcompdump|\.bash_history$|\.python_history$|\.(bash|zsh)_history\.(LOCK|new)$|\.config/(google-chrome|chromium|BraveSoftware|Mozilla|firefox|cursor|Cursor)(/|$)|/home/[^/]+/\.cursor(/|$)|\.gradle(/|$)|\.local/share/(Trash|webkit2gtk|keyrings)(/|$)|\.thumbnails/|paste-cache|file-history|shell-snapshots|\.claude/projects/.+/tool-results(/|$)|\.claude/(jobs|session-env|tasks|plans|daemon)(/|$)|\.claude/plugins/marketplaces(/|$)|/recup_dir\.|\.git/(objects|refs/(heads|tags|remotes)|packed-refs|logs|info)|\.git/[^/]+\.lock$|\.git/worktrees/[^/]+/modules/.+\.(lock|new)$|\.local/share/(uv|pipx|pnpm|bun)(/|$)|\.local/share/(opencode|kimi-cli|claude|codex|qwen|gemini|aider|cline|crush|cursor-agent)(/|$)|\.local/state/(halt-mass-delete|opencode)(/|$)|\.codex(/|$)|/\.agents(/|$)|__pycache__(/|$)|\.pyc(\.[0-9]+)?$|\.rustup(/|$)|\.bun/install/cache(/|$)|\.nvm/versions/(node|io\.js)(/|$)|/home/[^/]+/worktrees/[^/]+/|/CMakeFiles/|\.tmp[A-Za-z0-9]+(/|$)|/\.[^/]+/(cache|sessions|run|ml|snapshot)(/|$)|/\.[a-zA-Z0-9._-]*target(/|$)|/\.opencode(/|$)|\.config/opencode(/|$))";

pub const DEFAULT_KILL_LIST: &[&str] =
    &["opencode", "cursor-agent"];

#[derive(Debug, Clone)]
pub struct Config {
    pub root: PathBuf,
    pub threshold: usize,
    pub window: Duration,
    pub cooldown: Duration,
    pub dry_run: bool,
    pub kill_list: Vec<String>,
    pub proc_root: PathBuf,
    pub log: PathBuf,
    pub marker: PathBuf,
}

impl Config {
    pub fn from_env(root: Option<PathBuf>) -> Self {
        let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into()));
        let root = root
            .or_else(|| std::env::var_os("MDG_GUARD_ROOT").map(PathBuf::from))
            .unwrap_or_else(|| home.clone());
        let state = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/state"));
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() })));
        Self {
            root,
            threshold: env_parse("HALT_THRESHOLD", 60),
            window: Duration::from_secs(env_parse("HALT_WINDOW", 10)),
            cooldown: Duration::from_secs(env_parse("MDG_COOLDOWN", 30)),
            dry_run: std::env::var("MDG_DRY_RUN").is_ok_and(|v| v == "1"),
            kill_list: std::env::var("MDG_KILL_LIST")
                .map(|v| v.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_else(|_| DEFAULT_KILL_LIST.iter().map(|s| s.to_string()).collect()),
            proc_root: std::env::var_os("MDG_PROC_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/proc")),
            log: state.join("halt-mass-delete/log"),
            marker: runtime.join("MASS-DELETE-DETECTED"),
        }
    }
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

pub fn exclude_regex() -> Regex {
    // Site-specific churn dirs stay out of the public default:
    // MDG_EXCLUDE_EXTRA adds a caller-declared regex alternation.
    let extra = std::env::var("MDG_EXCLUDE_EXTRA").unwrap_or_default();
    let pat = if extra.is_empty() {
        format!("(?i){EXCLUDE}")
    } else {
        format!("(?i)({EXCLUDE}|{extra})")
    };
    Regex::new(&pat).expect("EXCLUDE compiles")
}

/// Sliding burst counter: > threshold deletes within window fires once.
pub struct Burst {
    threshold: usize,
    window: Duration,
    start: Option<Instant>,
    paths: Vec<PathBuf>,
}

impl Burst {
    pub fn new(threshold: usize, window: Duration) -> Self {
        Self { threshold, window, start: None, paths: Vec::new() }
    }
    /// Returns the burst paths when the threshold is exceeded.
    pub fn push(&mut self, path: PathBuf, now: Instant) -> Option<Vec<PathBuf>> {
        match self.start {
            Some(s) if now.duration_since(s) <= self.window => {}
            _ => {
                self.start = Some(now);
                self.paths.clear();
            }
        }
        self.paths.push(path);
        if self.paths.len() > self.threshold {
            let out = std::mem::take(&mut self.paths);
            self.start = None;
            Some(out)
        } else {
            None
        }
    }
}

/// Longest common directory of the burst's paths (falls back to root).
pub fn burst_root(paths: &[PathBuf], fallback: &Path) -> PathBuf {
    let mut root: Option<PathBuf> = None;
    for p in paths {
        let d = p.parent().unwrap_or(Path::new("/")).to_path_buf();
        root = Some(match root {
            None => d,
            Some(mut r) => {
                while !d.starts_with(&r) {
                    if !r.pop() {
                        break;
                    }
                }
                r
            }
        });
    }
    match root {
        Some(r) if r != Path::new("/") => r,
        _ => fallback.to_path_buf(),
    }
}

pub fn hot_dirs(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `$HOME/<first component>` of a path, or `$HOME` itself.
pub fn top_entry(path: &Path, home: &Path) -> PathBuf {
    match path.strip_prefix(home) {
        Ok(rel) => match rel.components().next() {
            Some(c) => home.join(c),
            None => home.to_path_buf(),
        },
        Err(_) => path.to_path_buf(),
    }
}

/// Guess what caused the burst from recent paths (logging only).
pub fn infer_trigger(paths: &[PathBuf]) -> &'static str {
    for p in paths {
        let s = p.to_string_lossy();
        if s.contains("/snapshot/") {
            return "agent_snapshot_gc";
        }
        if ["/cache/", "/sessions/", "/run/", "/ml/"]
            .iter()
            .any(|k| s.contains(k))
        {
            return "agent_ephemeral";
        }
        if s.contains("/.claude/") {
            return "claude_session_cleanup";
        }
        if s.contains("/.gradle/") {
            return "gradle_cache";
        }
        if s.contains("/.config/cursor/") || s.contains("/.config/Cursor/") {
            return "cursor_state";
        }
        if s.contains("/.local/share/cursor-agent/") || s.contains("/cursor-agent") {
            return "cursor_agent_state";
        }
        if s.contains("/.local/share/keyrings/") {
            return "keyrings_lock";
        }
        if s.contains("/.opencode/") || s.contains("/.config/opencode/") {
            return "opencode_state";
        }
        if s.contains("/worktrees/") {
            return "worktree_churn";
        }
    }
    "unknown"
}

// ── /proc access (injectable root for tests) ─────────────────────────────

fn proc_comm(proc_root: &Path, pid: u32) -> String {
    fs::read_to_string(proc_root.join(pid.to_string()).join("comm"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// (state, ppid, tty_nr) from stat; comm may contain spaces/parens.
fn proc_stat(proc_root: &Path, pid: u32) -> Option<(String, u32, i64)> {
    let raw = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let rest = raw.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    // f = state ppid pgrp session tty_nr …
    Some((f.first()?.to_string(), f.get(1)?.parse().ok()?, f.get(4)?.parse().ok()?))
}

fn proc_uid(proc_root: &Path, pid: u32) -> Option<u32> {
    let raw = fs::read_to_string(proc_root.join(pid.to_string()).join("status")).ok()?;
    raw.lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

fn proc_scope(proc_root: &Path, pid: u32) -> Option<String> {
    let raw = fs::read_to_string(proc_root.join(pid.to_string()).join("cgroup")).ok()?;
    raw.split('/')
        .map(|c| c.trim())
        .find(|c| c.starts_with("agent-") && c.ends_with(".scope"))
        .map(str::to_owned)
}

fn proc_pids(proc_root: &Path) -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(proc_root) {
        for e in rd.flatten() {
            if let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() {
                out.push(pid);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Culprit candidates: PIDs holding an open DIRECTORY fd under a hot dir, or
/// on an ancestor of a hot dir (rm keeps one fd on the subtree root while fts
/// descends) — but never the guard root itself (file managers hold that).
pub fn actors(
    proc_root: &Path,
    hot: &[PathBuf],
    guard_root: &Path,
    exclude_pids: &[u32],
) -> Vec<u32> {
    let mut found = BTreeSet::new();
    for pid in proc_pids(proc_root) {
        if exclude_pids.contains(&pid) {
            continue;
        }
        let fd_dir = proc_root.join(pid.to_string()).join("fd");
        let Ok(rd) = fs::read_dir(&fd_dir) else { continue };
        for e in rd.flatten() {
            let Ok(target) = fs::read_link(e.path()) else { continue };
            if !target.is_dir() {
                continue; // directory fds only (the walker's handle)
            }
            let hit = hot.iter().any(|dir| {
                target == *dir
                    || target.starts_with(dir)
                    || (dir.starts_with(&target)
                        && target != guard_root
                        && target.starts_with(guard_root))
            });
            if hit {
                found.insert(pid);
                break;
            }
        }
    }
    found.into_iter().collect()
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Human,
    Scope(String),
    Tree(u32),
    SelfTree(u32),
}

impl Class {
    pub fn label(&self) -> String {
        match self {
            Class::Human => "human".into(),
            Class::Scope(s) => format!("scope:{s}"),
            Class::Tree(p) => format!("tree:{p}"),
            Class::SelfTree(p) => format!("self:{p}"),
        }
    }
}

/// One walk up the ancestry; first boundary decides, so an agent started from
/// a terminal is still an agent. Human = uid 0, or controlling tty met before
/// any agent boundary → never kill.
pub fn classify(proc_root: &Path, pid: u32, kill_list: &[String]) -> Class {
    if proc_uid(proc_root, pid) == Some(0) {
        return Class::Human;
    }
    let mut p = pid;
    for _ in 0..64 {
        if p <= 1 {
            break;
        }
        if let Some(scope) = proc_scope(proc_root, p) {
            return Class::Scope(scope);
        }
        let comm = proc_comm(proc_root, p);
        if kill_list.iter().any(|k| k == &comm) {
            return Class::Tree(p);
        }
        match proc_stat(proc_root, p) {
            Some((_, ppid, tty)) => {
                if tty != 0 {
                    return Class::Human;
                }
                p = ppid;
            }
            None => break,
        }
    }
    Class::SelfTree(pid)
}

fn children_map(proc_root: &Path) -> HashMap<u32, Vec<u32>> {
    let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
    for pid in proc_pids(proc_root) {
        if let Some((_, ppid, _)) = proc_stat(proc_root, pid) {
            map.entry(ppid).or_default().push(pid);
        }
    }
    map
}

/// SIGKILL a tree (children first). Refuses pid<=1, self, and uid 0.
/// Returns pids killed (or would-kill under dry-run).
pub fn kill_tree(proc_root: &Path, pid: u32, dry_run: bool) -> Vec<u32> {
    let children = children_map(proc_root);
    let mut order = Vec::new();
    let mut stack = vec![pid];
    while let Some(p) = stack.pop() {
        order.push(p);
        if let Some(kids) = children.get(&p) {
            stack.extend(kids);
        }
    }
    order.reverse();
    let me = std::process::id();
    let mut done = Vec::new();
    for p in order {
        if p <= 1 || p == me || proc_uid(proc_root, p) == Some(0) {
            continue;
        }
        if dry_run || unsafe { libc::kill(p as i32, libc::SIGKILL) } == 0 {
            done.push(p);
        }
    }
    done
}

/// HOME-wide no-culprit net: live (non-zombie) kill-list processes owned by
/// the current uid, killed by name — the one exception.
pub fn kill_list_net(cfg: &Config) -> Vec<String> {
    let uid = unsafe { libc::getuid() };
    let mut killed = Vec::new();
    for pid in proc_pids(&cfg.proc_root) {
        let comm = proc_comm(&cfg.proc_root, pid);
        if !cfg.kill_list.contains(&comm) {
            continue;
        }
        if proc_uid(&cfg.proc_root, pid) != Some(uid) {
            continue;
        }
        if proc_stat(&cfg.proc_root, pid).is_some_and(|(s, _, _)| s == "Z") {
            continue;
        }
        if cfg.dry_run || unsafe { libc::kill(pid as i32, libc::SIGKILL) } == 0 {
            killed.push(format!("{comm}#{pid}"));
        }
    }
    killed
}

pub struct Guard {
    pub cfg: Config,
    last_fire: Option<Instant>,
}

impl Guard {
    pub fn new(cfg: Config) -> Self {
        Self { cfg, last_fire: None }
    }

    /// Fire one alarm for a burst; returns the NDJSON alarm object.
    pub fn fire(&mut self, paths: &[PathBuf], elapsed: Duration) -> serde_json::Value {
        let now = Instant::now();
        if self.last_fire.is_some_and(|t| now.duration_since(t) < self.cfg.cooldown) {
            return serde_json::json!({
                "schema": "bhote.delete_guard.v1", "kind": "suppressed",
                "reason": format!("within {}s cooldown", self.cfg.cooldown.as_secs()),
                "deletes": paths.len(),
            });
        }
        self.last_fire = Some(now);
        if let Some(parent) = self.cfg.marker.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&self.cfg.marker, b"");

        let root = burst_root(paths, &self.cfg.root);
        let home = &self.cfg.root;
        let top = top_entry(&root, home);
        let home_wide = root == *home || root == top;
        let mut hot = hot_dirs(paths);
        if hot.is_empty() {
            hot.push(root.clone());
        }
        let me = std::process::id();
        let ppid = proc_stat(&self.cfg.proc_root, me).map(|(_, p, _)| p).unwrap_or(0);
        let culprits = actors(&self.cfg.proc_root, &hot, home, &[me, ppid]);

        let mut targets: BTreeSet<Class> = BTreeSet::new();
        let mut humans = Vec::new();
        let mut culprit_rows = Vec::new();
        for pid in &culprits {
            let cls = classify(&self.cfg.proc_root, *pid, &self.cfg.kill_list);
            culprit_rows.push(serde_json::json!({
                "pid": pid, "comm": proc_comm(&self.cfg.proc_root, *pid),
                "class": cls.label(),
            }));
            match cls {
                Class::Human => {
                    humans.push(format!("{pid}:{}", proc_comm(&self.cfg.proc_root, *pid)))
                }
                other => {
                    targets.insert(other);
                }
            }
        }

        let mut killed: Vec<String> = Vec::new();
        for cls in &targets {
            match cls {
                Class::Scope(scope) => {
                    if self.cfg.dry_run
                        || std::process::Command::new("systemctl")
                            .args(["--user", "kill", "-s", "KILL", scope])
                            .status()
                            .is_ok_and(|s| s.success())
                    {
                        killed.push(scope.clone());
                    }
                }
                Class::Tree(pid) | Class::SelfTree(pid) => {
                    for p in kill_tree(&self.cfg.proc_root, *pid, self.cfg.dry_run) {
                        killed.push(format!("{}#{p}", proc_comm(&self.cfg.proc_root, p)));
                    }
                }
                Class::Human => unreachable!(),
            }
        }
        let mut note = String::new();
        if killed.is_empty() {
            if !humans.is_empty() {
                note = format!("none — deleter is human/root: {}", humans.join(" "));
            } else if root == *home {
                note = "HOME-WIDE burst, no attributable culprit — kill-list net".into();
                killed = kill_list_net(&self.cfg);
            } else {
                note = "none — no process holds the subtree; deletion already finished".into();
            }
        }

        let alarm = serde_json::json!({
            "schema": "bhote.delete_guard.v1",
            "kind": "mass_delete_alarm",
            "severity": "critical",
            "ts_unix": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            "deletes": paths.len(),
            "elapsed_secs": elapsed.as_secs_f64(),
            "threshold": self.cfg.threshold,
            "window_secs": self.cfg.window.as_secs(),
            "burst_root": root,
            "scope_of_burst": if home_wide { "HOME-WIDE" } else { "scoped" },
            "trigger_hint": infer_trigger(paths),
            "hot_dirs": hot,
            "recent_paths": paths.iter().rev().take(5).collect::<Vec<_>>(),
            "culprits": culprit_rows,
            "killed": killed,
            "dry_run": self.cfg.dry_run,
            "note": note,
        });
        self.append_log(&alarm);
        notify(&alarm);
        alarm
    }

    fn append_log(&self, alarm: &serde_json::Value) {
        if let Some(parent) = self.cfg.log.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.cfg.log) {
            let _ = writeln!(f, "{alarm}");
        }
    }
}

fn notify(alarm: &serde_json::Value) {
    let msg = format!(
        "{} deletes under {} (hint: {}). Killed: {}",
        alarm["deletes"],
        alarm["burst_root"].as_str().unwrap_or("?"),
        alarm["trigger_hint"].as_str().unwrap_or("unknown"),
        alarm["killed"],
    );
    let _ = std::process::Command::new("notify-send")
        .args(["-u", "normal", "-t", "15000", "⚠️  MASS-DELETE HALTED", &msg])
        .status();
}

fn add_watches(
    inotify: &mut inotify::Inotify,
    root: &Path,
    exclude: &Regex,
    map: &mut BTreeMap<inotify::WatchDescriptor, PathBuf>,
) {
    use inotify::WatchMask;
    let mask = WatchMask::DELETE
        | WatchMask::DELETE_SELF
        | WatchMask::MOVED_FROM
        | WatchMask::CREATE
        | WatchMask::MOVED_TO;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if exclude.is_match(&dir.to_string_lossy()) {
            continue;
        }
        if let Ok(wd) = inotify.watches().add(&dir, mask) {
            map.insert(wd, dir.clone());
        }
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(e.path());
                }
            }
        }
    }
}

pub fn cmd_watch(cfg: Config) -> Result<ExitCode> {
    use inotify::{EventMask, Inotify};
    let exclude = exclude_regex();
    let mut inotify = Inotify::init().context("inotify init")?;
    let mut map = BTreeMap::new();
    add_watches(&mut inotify, &cfg.root, &exclude, &mut map);
    println!(
        "{}",
        serde_json::json!({
            "schema": "bhote.delete_guard.v1", "kind": "watching",
            "root": cfg.root, "threshold": cfg.threshold,
            "window_secs": cfg.window.as_secs(), "dry_run": cfg.dry_run,
            "watches": map.len(),
        })
    );
    let mut guard = Guard::new(cfg);
    let mut burst = Burst::new(guard.cfg.threshold, guard.cfg.window);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let events = inotify.read_events_blocking(&mut buf).context("inotify read")?;
        for event in events {
            let Some(dir) = map.get(&event.wd).cloned() else { continue };
            let path = match event.name {
                Some(name) => dir.join(name),
                None => dir.clone(),
            };
            if event.mask.contains(EventMask::CREATE | EventMask::MOVED_TO)
                && event.mask.contains(EventMask::ISDIR)
            {
                add_watches(&mut inotify, &path, &exclude, &mut map);
                continue;
            }
            if !(event.mask.contains(EventMask::DELETE)
                || event.mask.contains(EventMask::DELETE_SELF)
                || event.mask.contains(EventMask::MOVED_FROM))
            {
                continue;
            }
            if exclude.is_match(&path.to_string_lossy()) {
                continue;
            }
            if let Some(paths) = burst.push(path, Instant::now()) {
                let alarm = guard.fire(&paths, guard.cfg.window);
                println!("{alarm}");
                let _ = std::io::stdout().flush();
            }
        }
    }
}

pub fn cmd_status(cfg: &Config) -> Result<ExitCode> {
    let recent: Vec<String> = fs::read_to_string(&cfg.log)
        .map(|raw| {
            raw.lines()
                .filter(|l| l.contains("mass_delete_alarm"))
                .rev()
                .take(3)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    println!(
        "{}",
        serde_json::json!({
            "schema": "bhote.delete_guard.v1", "kind": "status",
            "root": cfg.root, "threshold": cfg.threshold,
            "window_secs": cfg.window.as_secs(), "cooldown_secs": cfg.cooldown.as_secs(),
            "kill_list": cfg.kill_list, "dry_run": cfg.dry_run,
            "marker_present": cfg.marker.exists(), "marker": cfg.marker,
            "log": cfg.log, "recent_alarms": recent,
            "exclude": EXCLUDE,
        })
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fake_proc(base: &Path, pid: u32, comm: &str, ppid: u32, tty: i64, uid: u32, cgroup: &str) {
        let d = base.join(pid.to_string());
        fs::create_dir_all(d.join("fd")).unwrap();
        fs::write(d.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(d.join("stat"), format!("{pid} ({comm}) S {ppid} 1 1 {tty} 0 0\n")).unwrap();
        fs::write(d.join("status"), format!("Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"))
            .unwrap();
        fs::write(d.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
    }

    fn test_cfg(base: &Path) -> Config {
        Config {
            root: base.join("home"),
            threshold: 3,
            window: Duration::from_secs(10),
            cooldown: Duration::from_secs(30),
            dry_run: true,
            kill_list: DEFAULT_KILL_LIST.iter().map(|s| s.to_string()).collect(),
            proc_root: base.join("proc"),
            log: base.join("log"),
            marker: base.join("marker"),
        }
    }

    #[test]
    fn exclude_preserved_and_matches_churn() {
        let re = exclude_regex();
        for p in [
            "/home/u/.cache/x/y",
            "/home/u/proj/node_modules/pkg/index.js",
            "/home/u/.venvs/app/.tmpAb12Cd/test_module.py",
            "/home/u/.claude/plugins/marketplaces/claude-plugins-official/x",
            "/home/u/.agent-state/snapshot/s/objects/ab/cd",
            "/home/u/proj/target/debug/deps/libx.rlib",
            "/home/u/.gradle/caches/transforms/x",
            "/home/u/proj/__pycache__/m.pyc",
        ] {
            assert!(re.is_match(p), "should exclude {p}");
        }
        for p in ["/home/u/Documents/tax.pdf", "/home/u/src/main.rs", "/home/u/.agent-state/config.toml"] {
            assert!(!re.is_match(p), "should watch {p}");
        }
    }

    #[test]
    fn burst_threshold_and_window() {
        let mut b = Burst::new(3, Duration::from_secs(10));
        let t = Instant::now();
        assert!(b.push("/h/a".into(), t).is_none());
        assert!(b.push("/h/b".into(), t).is_none());
        assert!(b.push("/h/c".into(), t).is_none());
        assert_eq!(b.push("/h/d".into(), t).unwrap().len(), 4);
        // Window expiry resets.
        assert!(b.push("/h/e".into(), t).is_none());
        assert!(b.push("/h/f".into(), t + Duration::from_secs(11)).is_none());
    }

    #[test]
    fn classify_human_scope_tree_self() {
        let base = std::env::temp_dir().join(format!("bhote-dg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let proc_root = base.join("proc");
        // human shell (tty) -> rm
        fake_proc(&proc_root, 100, "bash", 1, 34816, 1000, "/user.slice");
        fake_proc(&proc_root, 101, "rm", 100, 0, 1000, "/user.slice");
        // agent scope -> rm
        fake_proc(&proc_root, 200, "opencode", 1, 0, 1000, "/user.slice/agent-worker1.scope");
        fake_proc(&proc_root, 201, "rm", 200, 0, 1000, "/user.slice/agent-worker1.scope");
        // kill-list ancestor, no scope
        fake_proc(&proc_root, 300, "cursor-agent", 1, 0, 1000, "/user.slice");
        fake_proc(&proc_root, 301, "find", 300, 0, 1000, "/user.slice");
        // orphan, root-owned
        fake_proc(&proc_root, 400, "rm", 1, 0, 1000, "/system.slice");
        fake_proc(&proc_root, 500, "rm", 1, 0, 0, "/system.slice");
        let kl: Vec<String> = DEFAULT_KILL_LIST.iter().map(|s| s.to_string()).collect();
        assert_eq!(classify(&proc_root, 101, &kl), Class::Human);
        assert_eq!(
            classify(&proc_root, 201, &kl),
            Class::Scope("agent-worker1.scope".into())
        );
        assert_eq!(classify(&proc_root, 301, &kl), Class::Tree(300));
        assert_eq!(classify(&proc_root, 400, &kl), Class::SelfTree(400));
        assert_eq!(classify(&proc_root, 500, &kl), Class::Human);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn actors_and_fire_dry_run() {
        let base = std::env::temp_dir().join(format!("bhote-dg2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let hot = home.join("proj/sub");
        fs::create_dir_all(&hot).unwrap();
        let proc_root = base.join("proc");
        fake_proc(&proc_root, 300, "cursor-agent", 1, 0, 1000, "/user.slice");
        fake_proc(&proc_root, 301, "rm", 300, 0, 1000, "/user.slice");
        // rm holds dir fd on ancestor of hot dir (proj), never home itself.
        symlink(home.join("proj"), proc_root.join("301/fd/3")).unwrap();
        fake_proc(&proc_root, 900, "nautilus", 1, 0, 1000, "/user.slice");
        symlink(&home, proc_root.join("900/fd/3")).unwrap();

        let found = actors(&proc_root, std::slice::from_ref(&hot), &home, &[]);
        assert_eq!(found, vec![301]);

        let mut cfg = test_cfg(&base);
        cfg.root = home.clone();
        let mut guard = Guard::new(cfg);
        let paths: Vec<PathBuf> =
            (0..5).map(|i| hot.join(format!("f{i}.txt"))).collect();
        let alarm = guard.fire(&paths, Duration::from_secs(1));
        assert_eq!(alarm["kind"], "mass_delete_alarm");
        assert_eq!(alarm["culprits"][0]["class"], "tree:300");
        assert!(alarm["killed"].to_string().contains("cursor-agent#300"));
        assert!(base.join("marker").exists());
        // Cooldown suppresses the next alarm.
        let again = guard.fire(&paths, Duration::from_secs(1));
        assert_eq!(again["kind"], "suppressed");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn home_wide_no_culprit_net_dry_run() {
        let base = std::env::temp_dir().join(format!("bhote-dg3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        fs::create_dir_all(&home).unwrap();
        let proc_root = base.join("proc");
        let uid = unsafe { libc::getuid() };
        fake_proc(&proc_root, 700, "opencode", 1, 0, uid, "/user.slice");
        fake_proc(&proc_root, 701, "opencode", 1, 0, uid, "/user.slice");
        // zombie: must not be counted
        fs::write(proc_root.join("701/stat"), "701 (opencode) Z 1 1 1 0 0 0\n").unwrap();
        let mut cfg = test_cfg(&base);
        cfg.root = home.clone();
        let mut guard = Guard::new(cfg);
        let paths = vec![home.join("a.txt"), home.join("b.txt")];
        // burst_root of top-level files is home itself.
        let alarm = guard.fire(&paths, Duration::from_secs(1));
        assert_eq!(alarm["scope_of_burst"], "HOME-WIDE");
        assert!(alarm["killed"].to_string().contains("opencode#700"));
        assert!(!alarm["killed"].to_string().contains("701"));
        let _ = fs::remove_dir_all(&base);
    }
}
