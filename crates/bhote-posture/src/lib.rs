//! Zero-network declarative host-posture policy engine.
//!
//! Evaluates `*.toml` and `*.json` policy files against a live (or synthetic)
//! [`SystemState`]:
//! - `process_allowlist`: only listed process names may run
//! - `process_denylist`: listed process names must not run
//! - `child_guard`: forbid a parent process from spawning listed children
//! - `network_guard`: forbid (or require) a TCP listening port

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// One declarative posture rule. `kind` tags the variant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyRule {
    /// Only these process names may run; anything else is a violation.
    ProcessAllowlist {
        processes: Vec<String>,
        #[serde(default)]
        message: Option<String>,
    },
    /// These process names must not be running.
    ProcessDenylist {
        processes: Vec<String>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
    /// Forbid `parent` from spawning any of `forbid_children`.
    ChildGuard {
        parent: String,
        forbid_children: Vec<String>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
    /// Forbid (or require) a TCP port from listening.
    NetworkGuard {
        port: u16,
        #[serde(default)]
        deny: Option<bool>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        message: Option<String>,
    },
}

impl PolicyRule {
    pub fn kind(&self) -> &'static str {
        match self {
            PolicyRule::ProcessAllowlist { .. } => "process_allowlist",
            PolicyRule::ProcessDenylist { .. } => "process_denylist",
            PolicyRule::ChildGuard { .. } => "child_guard",
            PolicyRule::NetworkGuard { .. } => "network_guard",
        }
    }
}

/// A policy document (`*.toml` or `*.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyFile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub rules: Vec<PolicyRule>,
}

fn default_true() -> bool {
    true
}

/// A loaded policy + the file path it came from.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub file: PolicyFile,
    pub path: String,
}

impl LoadedPolicy {
    pub fn parse_toml(text: &str) -> Result<PolicyFile> {
        toml::from_str(text).context("policy TOML parse")
    }

    pub fn parse_json(text: &str) -> Result<PolicyFile> {
        serde_json::from_str(text).context("policy JSON parse")
    }

    pub fn parse_path(path: &Path, text: &str) -> Result<PolicyFile> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => Self::parse_json(text),
            _ => Self::parse_toml(text),
        }
    }
}

/// Load every `*.toml` and `*.json` in `policies_dir`.
/// Missing dir returns an empty set (not an error); unparseable files are skipped.
pub fn load_policy_dir(policies_dir: &Path) -> Result<Vec<LoadedPolicy>> {
    let mut out = Vec::new();
    if !policies_dir.is_dir() {
        return Ok(out);
    }
    let mut entries: Vec<_> = std::fs::read_dir(policies_dir)
        .with_context(|| format!("read_dir {}", policies_dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("toml" | "json")
                )
        })
        .collect();
    entries.sort();

    for path in entries {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if let Ok(file) = LoadedPolicy::parse_path(&path, &text) {
            out.push(LoadedPolicy {
                file,
                path: path.display().to_string(),
            });
        }
    }
    Ok(out)
}

/// One process in the system snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub parent: Option<u32>,
}

/// System snapshot evaluated against posture policies.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemState {
    pub processes: Vec<ProcInfo>,
    /// `(port, proto)` listeners, e.g. `(22, "tcp6")`.
    pub listeners: Vec<(u16, String)>,
}

impl SystemState {
    /// Capture live processes from `/proc/<pid>/stat` and TCP listeners from `/proc/net/tcp{,6}`.
    pub fn capture() -> Self {
        Self {
            processes: read_proc_processes(),
            listeners: read_listeners(),
        }
    }

    /// Child pids of `parent_pid`.
    pub fn children(&self, parent_pid: u32) -> Vec<u32> {
        self.processes
            .iter()
            .filter(|p| p.parent == Some(parent_pid))
            .map(|p| p.pid)
            .collect()
    }
}

fn read_proc_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let stat_path = entry.path().join("stat");
        let Ok(stat) = std::fs::read_to_string(&stat_path) else {
            continue;
        };
        if let Some(info) = parse_proc_stat(pid, &stat) {
            out.push(info);
        }
    }
    out
}

/// Parse `/proc/<pid>/stat` line into `ProcInfo`.
/// Format: `pid (comm) state ppid ...` where `comm` may contain spaces or `)`.
pub fn parse_proc_stat(pid: u32, stat: &str) -> Option<ProcInfo> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let name = stat[open + 1..close].to_string();
    let rest = stat[close + 1..].trim_start();
    let mut parts = rest.split_whitespace();
    let _state = parts.next()?;
    let ppid = parts.next()?.parse::<u32>().ok();
    Some(ProcInfo {
        pid,
        name,
        parent: ppid.filter(|&p| p > 0),
    })
}

/// Parse `/proc/net/tcp` + `/proc/net/tcp6` for LISTEN (`st == 0A`) ports.
fn read_listeners() -> Vec<(u16, String)> {
    let mut out = Vec::new();
    for (path, proto) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")] {
        if let Ok(text) = std::fs::read_to_string(path) {
            out.extend(parse_proc_net_tcp(&text, proto));
        }
    }
    out
}

pub fn parse_proc_net_tcp(text: &str, proto: &str) -> Vec<(u16, String)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let _sl = cols.next();
        let local = cols.next();
        let _remote = cols.next();
        let st = cols.next();
        if st == Some("0A")
            && let Some(local) = local
            && let Some(port) = local
                .rsplit(':')
                .next()
                .and_then(|h| u16::from_str_radix(h, 16).ok())
        {
            out.push((port, proto.to_string()));
        }
    }
    out
}

/// Outcome of evaluating one rule against [`SystemState`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyResult {
    pub policy_id: String,
    pub policy_name: String,
    pub rule_kind: &'static str,
    pub passed: bool,
    pub severity: String,
    pub message: String,
    pub remediation: Option<String>,
}

/// Evaluate all enabled policies against `state`.
pub fn check(policies: &[LoadedPolicy], state: &SystemState) -> Vec<PolicyResult> {
    let mut results = Vec::new();
    for lp in policies.iter().filter(|p| p.file.enabled) {
        for rule in &lp.file.rules {
            results.push(evaluate_rule(&lp.file, rule, state));
        }
    }
    results
}

fn evaluate_rule(policy: &PolicyFile, rule: &PolicyRule, state: &SystemState) -> PolicyResult {
    let policy_id = policy.id.clone();
    let policy_name = policy.name.clone();
    let rule_kind = rule.kind();

    match rule {
        PolicyRule::ProcessAllowlist {
            processes,
            message: custom_msg,
        } => {
            let allowed: HashMap<String, bool> = processes
                .iter()
                .map(|p| (p.to_lowercase(), true))
                .collect();
            let violators: Vec<&ProcInfo> = state
                .processes
                .iter()
                .filter(|p| !allowed.contains_key(&p.name.to_lowercase()))
                .collect();
            let passed = violators.is_empty();
            let message = custom_msg.clone().unwrap_or_else(|| {
                if passed {
                    format!("[{}] all processes in allowlist", policy.name)
                } else {
                    let names: Vec<String> = violators
                        .iter()
                        .take(5)
                        .map(|p| format!("{}({})", p.name, p.pid))
                        .collect();
                    format!(
                        "[{}] {} disallowed process(es): {}",
                        policy.name,
                        violators.len(),
                        names.join(", ")
                    )
                }
            });
            PolicyResult {
                policy_id,
                policy_name,
                rule_kind,
                passed,
                severity: if passed { "pass".into() } else { "fail".into() },
                message,
                remediation: if passed {
                    None
                } else {
                    Some(format!("alert: {} process(es) outside allowlist", violators.len()))
                },
            }
        }
        PolicyRule::ProcessDenylist {
            processes,
            action,
            message: custom_msg,
        } => {
            let denied: HashMap<String, bool> = processes
                .iter()
                .map(|p| (p.to_lowercase(), true))
                .collect();
            let violators: Vec<&ProcInfo> = state
                .processes
                .iter()
                .filter(|p| denied.contains_key(&p.name.to_lowercase()))
                .collect();
            let passed = violators.is_empty();
            let message = custom_msg.clone().unwrap_or_else(|| {
                if passed {
                    format!("[{}] no denied processes running", policy.name)
                } else {
                    let names: Vec<String> = violators
                        .iter()
                        .map(|p| format!("{}({})", p.name, p.pid))
                        .collect();
                    format!(
                        "[{}] denied process(es) running: {}",
                        policy.name,
                        names.join(", ")
                    )
                }
            });
            let act = action.as_deref().unwrap_or("alert");
            let remediation = if passed {
                None
            } else if act == "kill" {
                Some(format!(
                    "kill -9 {}",
                    violators
                        .iter()
                        .map(|p| p.pid.to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                ))
            } else {
                Some(format!("alert: {} denied process(es)", violators.len()))
            };
            PolicyResult {
                policy_id,
                policy_name,
                rule_kind,
                passed,
                severity: if passed { "pass".into() } else { "fail".into() },
                message,
                remediation,
            }
        }
        PolicyRule::ChildGuard {
            parent,
            forbid_children,
            action,
            message: custom_msg,
        } => {
            let parent_lc = parent.to_lowercase();
            let mut violations: Vec<String> = Vec::new();
            for pr in &state.processes {
                if pr.name.to_lowercase() == parent_lc {
                    for child_pid in state.children(pr.pid) {
                        if let Some(child_proc) =
                            state.processes.iter().find(|c| c.pid == child_pid)
                        {
                            let child_lc = child_proc.name.to_lowercase();
                            if forbid_children
                                .iter()
                                .any(|f| f.to_lowercase() == child_lc)
                            {
                                violations.push(format!(
                                    "{} (pid {}) spawned {} (pid {})",
                                    pr.name, pr.pid, child_proc.name, child_proc.pid
                                ));
                            }
                        }
                    }
                }
            }
            let passed = violations.is_empty();
            let message = custom_msg.clone().unwrap_or_else(|| {
                if passed {
                    format!("[{}] no forbidden children under {parent}", policy.name)
                } else {
                    format!("[{}] {}", policy.name, violations.join("; "))
                }
            });
            let act = action.as_deref().unwrap_or("alert");
            let remediation = if passed {
                None
            } else if act == "kill" {
                Some(format!("kill forbidden child: {}", violations.join("; ")))
            } else {
                Some(format!("alert: {}", violations.join("; ")))
            };
            PolicyResult {
                policy_id,
                policy_name,
                rule_kind,
                passed,
                severity: if passed { "pass".into() } else { "fail".into() },
                message,
                remediation,
            }
        }
        PolicyRule::NetworkGuard {
            port,
            deny,
            action,
            message: custom_msg,
        } => {
            let deny = deny.unwrap_or(true);
            let listening = state.listeners.iter().any(|(p, _)| *p == *port);
            let passed = if deny { !listening } else { listening };
            let message = custom_msg.clone().unwrap_or_else(|| {
                if passed {
                    format!(
                        "[{}] port {port} {} as required",
                        policy.name,
                        if deny { "not listening" } else { "listening" }
                    )
                } else {
                    format!(
                        "[{}] port {port} is listening but should {}listen",
                        policy.name,
                        if deny { "not " } else { "" }
                    )
                }
            });
            let act = action.as_deref().unwrap_or("alert");
            let remediation = if passed {
                None
            } else if act == "drop" {
                Some(format!("iptables -A INPUT -p tcp --dport {port} -j DROP"))
            } else {
                Some(format!("alert: port {port} violation"))
            };
            PolicyResult {
                policy_id,
                policy_name,
                rule_kind,
                passed,
                severity: if passed { "pass".into() } else { "fail".into() },
                message,
                remediation,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> SystemState {
        SystemState {
            processes: vec![
                ProcInfo { pid: 100, name: "nginx".into(), parent: Some(1) },
                ProcInfo { pid: 200, name: "bash".into(), parent: Some(100) },
                ProcInfo { pid: 300, name: "nc".into(), parent: Some(1) },
            ],
            listeners: vec![(8080, "tcp".into())],
        }
    }

    #[test]
    fn child_guard_catches_webserver_spawning_bash() {
        let pol = LoadedPolicy {
            path: "test.toml".into(),
            file: PolicyFile {
                id: "cg1".into(),
                name: "web-shell".into(),
                description: None,
                enabled: true,
                rules: vec![PolicyRule::ChildGuard {
                    parent: "nginx".into(),
                    forbid_children: vec!["bash".into(), "sh".into()],
                    action: Some("kill".into()),
                    message: None,
                }],
            },
        };
        let res = check(&[pol], &sample_state());
        assert_eq!(res.len(), 1);
        assert!(!res[0].passed);
        assert!(res[0].message.contains("nginx (pid 100) spawned bash"));
    }

    #[test]
    fn denylist_and_network_guard_evaluate_correctly() {
        let pol = LoadedPolicy {
            path: "test.toml".into(),
            file: PolicyFile {
                id: "net1".into(),
                name: "posture".into(),
                description: None,
                enabled: true,
                rules: vec![
                    PolicyRule::ProcessDenylist {
                        processes: vec!["nc".into()],
                        action: Some("kill".into()),
                        message: None,
                    },
                    PolicyRule::NetworkGuard {
                        port: 8080,
                        deny: Some(true),
                        action: Some("drop".into()),
                        message: None,
                    },
                ],
            },
        };
        let res = check(&[pol], &sample_state());
        assert_eq!(res.len(), 2);
        assert!(!res[0].passed);
        assert_eq!(res[0].remediation.as_deref(), Some("kill -9 300"));
        assert!(!res[1].passed);
        assert!(res[1].remediation.as_deref().unwrap().contains("8080"));
    }

    #[test]
    fn parse_proc_stat_handles_spaces_in_comm() {
        let line = "42 (my worker) S 1 42 42 0 -1 4194304";
        let info = parse_proc_stat(42, line).unwrap();
        assert_eq!(info.pid, 42);
        assert_eq!(info.name, "my worker");
        assert_eq!(info.parent, Some(1));
    }

    #[test]
    fn parse_proc_net_tcp_detects_listen_sockets() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue\n\
                       0: 0100007F:1F90 00000000:0000 0A 00000000:00000000\n\
                       1: 0100007F:0050 00000000:0000 01 00000000:00000000\n";
        let listeners = parse_proc_net_tcp(sample, "tcp");
        assert_eq!(listeners, vec![(8080, "tcp".to_string())]);
    }

    #[test]
    fn load_policy_dir_reads_toml_and_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("01.toml"),
            r#"
id = "t1"
name = "toml-pol"
enabled = true
[[rules]]
kind = "process_denylist"
processes = ["nc"]
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("02.json"),
            r#"{"id":"j1","name":"json-pol","enabled":true,"rules":[{"kind":"network_guard","port":9999,"deny":true}]}"#,
        )
        .unwrap();
        let loaded = load_policy_dir(dir.path()).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].file.id, "t1");
        assert_eq!(loaded[1].file.id, "j1");
    }
}
