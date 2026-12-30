//! OBS: who owns a process — which Claude session, which agent, which tmux pane.
//!
//! This is an *evidence ladder*, not a lookup. Every answer carries the source that produced it
//! and whether it can be trusted, because the cheap signals lie:
//!
//! - `AGENT_NAME` and `CLAUDE_CODE_SESSION_ID` in a process environment are inherited, so every
//!   process started from a tmux server carries the identity of whichever session started that
//!   server (squadron#231). An env session id is therefore only believed when it is *verified*:
//!   `CLAUDE_PID` must equal the registry pid of that very session.
//! - The parent chain breaks for detached jobs (`ppid 1`), which is exactly why the verified
//!   env check backs it up.
//!
//! Session sources, most reliable first: the pid is a registry pid (`registry`); the nearest
//! ancestor is one (`parent-chain`); an env session id whose `CLAUDE_PID` matches that session's
//! registry pid (`env-verified`); otherwise none. Agent sources: the session's registry name
//! `at-<NAME>` (`registry-name`), the session job's intent `You are commander <x>`
//! (`job-intent`), the tmux pane's session `at-<name>` (`tmux-pane`), then env `AGENT_NAME`
//! (`env`, always flagged unverified).
//!
//! The registry and pane map arrive as plain structs: parsing `claude agents --json` and
//! `tmux list-panes` needs serde / subprocesses, which stay in the TUI crate.

use std::collections::{BTreeMap, HashSet};

use super::rate::RateSnapshot;
use super::source::ProcSource;
use super::types::ProcTree;

/// The rollup bucket for processes with no owner. Shown explicitly, never dropped.
pub const UNOWNED: &str = "(unowned)";

/// One Claude session as the registry (`claude agents --json --all`) describes it, joined with
/// its job's `state.json` where readable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRecord {
    /// Registry job id (the `~/.claude/jobs/<id>` directory name).
    pub id: String,
    /// The full session UUID, when the registry has one.
    pub session_id: Option<String>,
    /// Registry name, e.g. `at-VEGA` or `runecell-6-span-arm`.
    pub name: String,
    /// The session host's pid. Absent for dead or blocked sessions.
    pub pid: Option<u32>,
    /// `x` from a job intent starting `You are commander <x>` (lower-cased by the loader).
    pub intent_commander: Option<String>,
    /// The registry reports a process attached to the session: any `status` (busy or idle),
    /// or a working/busy `state`. Dead rows carry neither. Used to break pid collisions.
    pub live: bool,
    /// Registry `startedAt` (ms since epoch); `0` when absent.
    pub started_at_ms: u64,
}

impl SessionRecord {
    fn matches_env_session(&self, env_session: &str) -> bool {
        self.session_id.as_deref() == Some(env_session)
            || self.id == env_session
            || (!self.id.is_empty() && env_session.starts_with(&format!("{}-", self.id)))
    }

    /// The label shown for this session: its name, else its id.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

/// The session registry snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionRegistry {
    pub sessions: Vec<SessionRecord>,
}

/// One tmux pane (`#{session_name} #{pane_id} #{pane_pid}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaneRecord {
    pub tmux_session: String,
    pub pane_id: String,
    pub pane_pid: u32,
}

/// All tmux panes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaneMap {
    pub panes: Vec<PaneRecord>,
}

/// How the owning Claude session was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSource {
    Registry,
    ParentChain,
    EnvVerified,
}

impl SessionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionSource::Registry => "registry",
            SessionSource::ParentChain => "parent-chain",
            SessionSource::EnvVerified => "env-verified",
        }
    }
}

/// How the owning agent was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentSource {
    RegistryName,
    JobIntent,
    TmuxPane,
    /// `AGENT_NAME` from the process environment: inherited, so never trustworthy.
    Env,
}

impl AgentSource {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentSource::RegistryName => "registry-name",
            AgentSource::JobIntent => "job-intent",
            AgentSource::TmuxPane => "tmux-pane",
            AgentSource::Env => "env",
        }
    }
}

/// The resolved owner of one process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owner {
    pub agent: Option<String>,
    pub agent_source: Option<AgentSource>,
    /// `true` only for the env fallback, which cannot be verified.
    pub agent_unverified: bool,
    pub session_id: Option<String>,
    pub session_name: Option<String>,
    pub session_source: Option<SessionSource>,
    pub tmux_session: Option<String>,
    pub tmux_pane: Option<String>,
}

impl Owner {
    pub fn has_agent(&self) -> bool {
        self.agent.is_some()
    }
}

/// The outcome of [`resolve_owners`] (see `env_rejected`: it also counts env session ids ignored
/// because the process sits under the tmux server or a pane).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerResolution {
    pub owners: BTreeMap<u32, Owner>,
    /// Processes whose `/proc/[pid]/environ` could not be read when the ladder needed it
    /// (another uid, exited mid-walk). Never fatal, never root-gated.
    pub skipped_environ: usize,
    /// Processes that carried a `CLAUDE_CODE_SESSION_ID` that was ignored: it failed the
    /// `CLAUDE_PID` check, or the process has the tmux server / a tmux pane in its ancestor
    /// chain (its env is inherited from the server's starter even when the pair is live).
    pub env_rejected: usize,
}

/// Walk the ownership ladder for every process in `tree`.
pub fn resolve_owners<S: ProcSource + ?Sized>(
    tree: &ProcTree,
    source: &S,
    registry: &SessionRegistry,
    panes: &PaneMap,
) -> OwnerResolution {
    // Two registry rows can share a pid (a dead entry whose pid a live session recycled in an
    // `--all` listing). Pick one deterministically: a live (working/busy) row, then the
    // latest `startedAt`; remaining ties keep the first row.
    let mut by_pid: BTreeMap<u32, &SessionRecord> = BTreeMap::new();
    for s in &registry.sessions {
        let Some(pid) = s.pid else { continue };
        match by_pid.get(&pid) {
            Some(cur) if (cur.live, cur.started_at_ms) >= (s.live, s.started_at_ms) => {}
            _ => {
                by_pid.insert(pid, s);
            }
        }
    }
    // The tmux server and pane pids: anything below them inherited the tmux server's env,
    // which is the env of whichever session started the server, not of its own session.
    let tmux_pids: std::collections::HashSet<u32> = tree
        .processes
        .values()
        .filter(|p| is_tmux_process(p))
        .map(|p| p.pid)
        .chain(panes.panes.iter().map(|p| p.pane_pid))
        .collect();
    let pane_by_pid: BTreeMap<u32, &PaneRecord> =
        panes.panes.iter().map(|p| (p.pane_pid, p)).collect();

    let mut out = OwnerResolution::default();
    for &pid in tree.processes.keys() {
        let chain = ancestor_chain(tree, pid);
        let mut owner = Owner::default();
        let mut session: Option<&SessionRecord> = None;

        // 1 + 2: registry pid, then the nearest registry ancestor.
        for (depth, p) in chain.iter().enumerate() {
            if let Some(rec) = by_pid.get(p) {
                session = Some(rec);
                owner.session_source = Some(if depth == 0 {
                    SessionSource::Registry
                } else {
                    SessionSource::ParentChain
                });
                break;
            }
        }
        // The tmux pane is independent evidence (nearest pane-pid ancestor).
        let pane = chain.iter().find_map(|p| pane_by_pid.get(p).copied());
        if let Some(pane) = pane {
            owner.tmux_session = Some(pane.tmux_session.clone());
            owner.tmux_pane = Some(pane.pane_id.clone());
        }

        let agent_from_session = session.and_then(agent_of_session);
        let agent_from_pane = pane.and_then(|p| agent_from_tmux(&p.tmux_session));

        // 3 + the env fallback: only read the environment when the ladder still needs it.
        let need_env =
            session.is_none() || (agent_from_session.is_none() && agent_from_pane.is_none());
        let mut env_agent: Option<String> = None;
        if need_env {
            match source.environ(pid) {
                Ok(bytes) => {
                    let env = EnvView::parse(&bytes);
                    if session.is_none()
                        && let Some(env_session) = env.session_id {
                            // Under tmux the pair is inherited from the server's starter and
                            // can match a LIVE session; never believe it there.
                            // `TMUX`/`TMUX_PANE` in the env also counts: it catches a renamed
                            // server, or a failed `tmux list-panes`, that the pid set misses.
                            let under_tmux =
                                env.in_tmux || chain.iter().any(|p| tmux_pids.contains(p));
                            let verified = if under_tmux {
                                None
                            } else {
                                env.claude_pid.and_then(|cpid| {
                                    by_pid
                                        .get(&cpid)
                                        .copied()
                                        .filter(|s| s.matches_env_session(env_session))
                                })
                            };
                            match verified {
                                Some(rec) => {
                                    session = Some(rec);
                                    owner.session_source = Some(SessionSource::EnvVerified);
                                }
                                None => out.env_rejected += 1,
                            }
                        }
                    env_agent = env
                        .agent_name
                        .filter(|name| !name.is_empty())
                        .map(str::to_ascii_lowercase);
                }
                Err(_) => out.skipped_environ += 1,
            }
        }

        if let Some(rec) = session {
            owner.session_id = Some(rec.session_id.clone().unwrap_or_else(|| rec.id.clone()));
            owner.session_name = Some(rec.label().to_string());
        }
        // Agent ladder: registry name, job intent, tmux pane, env (unverified).
        let agent_from_session = session.and_then(agent_of_session);
        if let Some((agent, src)) = agent_from_session {
            owner.agent = Some(agent);
            owner.agent_source = Some(src);
        } else if let Some(agent) = agent_from_pane {
            owner.agent = Some(agent);
            owner.agent_source = Some(AgentSource::TmuxPane);
        } else if let Some(agent) = env_agent {
            owner.agent = Some(agent);
            owner.agent_source = Some(AgentSource::Env);
            owner.agent_unverified = true;
        }
        out.owners.insert(pid, owner);
    }
    out
}

/// `[pid, ppid, grandparent, …]` within the snapshot, cycle-guarded.
fn ancestor_chain(tree: &ProcTree, pid: u32) -> Vec<u32> {
    let mut chain = vec![pid];
    let mut seen = HashSet::new();
    seen.insert(pid);
    let mut cur = pid;
    while let Some(info) = tree.processes.get(&cur) {
        let ppid = info.ppid;
        if ppid == 0 || !seen.insert(ppid) || !tree.processes.contains_key(&ppid) {
            break;
        }
        chain.push(ppid);
        cur = ppid;
    }
    chain
}

/// `at-<NAME>` -> lower-cased `<NAME>`.
fn strip_at_prefix(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let rest = lower.strip_prefix("at-")?;
    (!rest.is_empty()).then(|| rest.to_string())
}

fn agent_of_session(rec: &SessionRecord) -> Option<(String, AgentSource)> {
    if let Some(agent) = strip_at_prefix(&rec.name) {
        return Some((agent, AgentSource::RegistryName));
    }
    rec.intent_commander
        .as_ref()
        .filter(|c| !c.is_empty())
        .map(|c| (c.to_ascii_lowercase(), AgentSource::JobIntent))
}

/// The tmux server, by its comm (`tmux: server`, `tmux`) or by an executable named `tmux`
/// (which survives a server whose comm was changed).
fn is_tmux_process(p: &super::types::ProcessInfo) -> bool {
    p.comm == "tmux: server"
        || p.comm == "tmux"
        || p.identity
            .executable
            .as_ref()
            .and_then(|exe| std::path::Path::new(exe.as_str()).file_name())
            .is_some_and(|name| name == "tmux")
}

fn agent_from_tmux(tmux_session: &str) -> Option<String> {
    strip_at_prefix(tmux_session)
}

/// The three environment variables the ladder cares about.
struct EnvView<'a> {
    session_id: Option<&'a str>,
    claude_pid: Option<u32>,
    agent_name: Option<&'a str>,
    /// `TMUX` or `TMUX_PANE` is set: the process inherited a tmux server's env.
    in_tmux: bool,
}

impl<'a> EnvView<'a> {
    fn parse(bytes: &'a [u8]) -> Self {
        let mut view = EnvView {
            session_id: None,
            claude_pid: None,
            agent_name: None,
            in_tmux: false,
        };
        for entry in bytes.split(|b| *b == 0) {
            let Ok(text) = std::str::from_utf8(entry) else {
                continue;
            };
            let Some((key, value)) = text.split_once('=') else {
                continue;
            };
            match key {
                "CLAUDE_CODE_SESSION_ID" if !value.is_empty() => view.session_id = Some(value),
                "CLAUDE_PID" => view.claude_pid = value.parse().ok(),
                "AGENT_NAME" => view.agent_name = Some(value),
                "TMUX" | "TMUX_PANE" if !value.is_empty() => view.in_tmux = true,
                _ => {}
            }
        }
        view
    }
}

/// One rollup row: a group's process count, summed CPU% (top-style, `2600` = 26 cores) and
/// summed RSS.
#[derive(Debug, Clone, PartialEq)]
pub struct OwnerRollup {
    /// The group name (agent, session label, or `tmux-session pane-id`), or [`UNOWNED`].
    pub name: String,
    /// `true` for the explicit unowned bucket.
    pub unowned: bool,
    pub process_count: u64,
    /// `None` when no process in the group has a measured rate (warming up).
    pub cpu_pct: Option<f64>,
    pub rss_kb_total: u64,
}

/// Rollups along the three ownership axes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OwnerRollups {
    pub by_agent: Vec<OwnerRollup>,
    pub by_session: Vec<OwnerRollup>,
    pub by_pane: Vec<OwnerRollup>,
}

/// Group `tree`'s processes by owner. Processes with no owner on an axis land in an explicit
/// `(unowned)` bucket on that axis instead of being dropped.
pub fn rollup_owners(
    tree: &ProcTree,
    rates: &RateSnapshot,
    owners: &BTreeMap<u32, Owner>,
) -> OwnerRollups {
    let mut agent: BTreeMap<Option<String>, OwnerRollup> = BTreeMap::new();
    let mut session: BTreeMap<Option<String>, OwnerRollup> = BTreeMap::new();
    let mut pane: BTreeMap<Option<String>, OwnerRollup> = BTreeMap::new();
    for (pid, info) in &tree.processes {
        let owner = owners.get(pid).cloned().unwrap_or_default();
        let cpu = rates.cpu_pct(*pid);
        let pane_key = match (&owner.tmux_session, &owner.tmux_pane) {
            (Some(s), Some(p)) => Some(format!("{s} {p}")),
            _ => None,
        };
        for (map, key) in [
            (&mut agent, owner.agent.clone()),
            (&mut session, owner.session_name.clone()),
            (&mut pane, pane_key),
        ] {
            let row = map.entry(key.clone()).or_insert_with(|| OwnerRollup {
                name: key.clone().unwrap_or_else(|| UNOWNED.to_string()),
                unowned: key.is_none(),
                process_count: 0,
                cpu_pct: None,
                rss_kb_total: 0,
            });
            row.process_count += 1;
            row.rss_kb_total += info.rss_kb;
            if let Some(cpu) = cpu {
                row.cpu_pct = Some(row.cpu_pct.unwrap_or(0.0) + cpu);
            }
        }
    }
    OwnerRollups {
        by_agent: sorted(agent),
        by_session: sorted(session),
        by_pane: sorted(pane),
    }
}

fn sorted(map: BTreeMap<Option<String>, OwnerRollup>) -> Vec<OwnerRollup> {
    let mut rows: Vec<OwnerRollup> = map.into_values().collect();
    rows.sort_by(|a, b| {
        let (ac, bc) = (a.cpu_pct.unwrap_or(-1.0), b.cpu_pct.unwrap_or(-1.0));
        bc.partial_cmp(&ac)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.rss_kb_total.cmp(&a.rss_kb_total))
            .then_with(|| a.name.cmp(&b.name))
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_prefix_is_case_insensitive_and_lowercases() {
        assert_eq!(strip_at_prefix("at-VEGA").as_deref(), Some("vega"));
        assert_eq!(strip_at_prefix("at-vega").as_deref(), Some("vega"));
        assert_eq!(strip_at_prefix("runecell-6"), None);
        assert_eq!(strip_at_prefix("at-"), None);
    }

    #[test]
    fn env_view_reads_the_three_keys_and_ignores_junk() {
        let raw =
            b"A=1\0CLAUDE_CODE_SESSION_ID=abc\0CLAUDE_PID=42\0AGENT_NAME=arisu\0\xff\xfe\0junk";
        let env = EnvView::parse(raw);
        assert_eq!(env.session_id, Some("abc"));
        assert_eq!(env.claude_pid, Some(42));
        assert_eq!(env.agent_name, Some("arisu"));
    }

    #[test]
    fn env_session_matches_full_uuid_or_job_id_prefix() {
        let rec = SessionRecord {
            id: "1de9981c".into(),
            session_id: Some("1de9981c-49ed-4935-937c-1f4c022b9d48".into()),
            ..Default::default()
        };
        assert!(rec.matches_env_session("1de9981c-49ed-4935-937c-1f4c022b9d48"));
        assert!(rec.matches_env_session("1de9981c"));
        assert!(!rec.matches_env_session("09f3659d-0000"));
    }
}
