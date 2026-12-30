//! # VCS Hygiene Audit
//!
//! Structural checks on what a repository *tracks*, as opposed to what its files
//! *contain*. The secrets scanner answers "is there a credential in this text?";
//! this module answers "is this file in git at all, and should it be?".
//!
//! ## Why this exists
//!
//! A real leak in this workspace went like this: a local config file held a
//! MCP server `JWT_SECRET` and was correctly listed in `.gitignore` — but it had been
//! `git add`-ed on one branch before that rule existed, and `.gitignore` does not
//! apply to already-tracked files. A cross-box merge then carried it to `main`.
//!
//! Nobody had done anything obviously wrong, and no content scanner would have
//! flagged the *mechanism*. The signal was purely structural and one command wide:
//! a file that `.gitignore` covers is nevertheless tracked. That state is almost
//! always an accident, and when the file is a config or credential file it is the
//! precondition for exactly the leak above.
//!
//! Cheap, near-zero false positives, and it catches the mistake at the point where
//! it is still free to fix — before the value reaches a shared branch's history,
//! where the only remedies left are rotation or a force-push.

use crate::Severity;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A file that `.gitignore` covers but git is still tracking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VcsFinding {
    /// Stable id: sha256(rule_id:relative_path)[0..12].
    pub id: String,
    pub file: String,
    pub rule_id: String,
    pub severity: Severity,
    pub description: String,
    /// True when the tracked file also trips a secrets rule. This is the
    /// difference between hygiene noise and an active credential exposure.
    pub carries_secret: bool,
    /// Rule ids of any secrets findings in this file (empty unless `carries_secret`).
    pub secret_rule_ids: Vec<String>,
}

pub const RULE_IGNORED_BUT_TRACKED: &str = "BH-VCS-001";

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

pub struct VcsAuditor;

impl Default for VcsAuditor {
    fn default() -> Self {
        Self::new()
    }
}

impl VcsAuditor {
    pub fn new() -> Self {
        Self
    }

    /// List files that are ignored by `.gitignore` yet still tracked.
    ///
    /// Returns an empty vec (never an error) when `root` is not a git repository or
    /// git is unavailable — this is an advisory audit, and a non-repo scan target is
    /// a normal condition, not a failure.
    pub fn ignored_but_tracked(&self, root: &Path) -> Vec<String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["ls-files", "-i", "-c", "--exclude-standard"])
            .output();

        let out = match out {
            Ok(o) if o.status.success() => o,
            _ => return Vec::new(),
        };

        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Full audit: find ignored-but-tracked files and escalate any that also carry
    /// a secret.
    ///
    /// Severity is deliberately split. A tracked `.pyc` or `Cargo.lock` is untidy and
    /// nothing more — reporting it as High trains people to ignore this rule, which
    /// is precisely how the original leak survived. Only a file that BOTH should not
    /// be tracked AND contains a credential earns Critical.
    pub fn audit(&self, root: &Path) -> Vec<VcsFinding> {
        let scanner = super::secrets::SecretsScanner::new();
        let root_buf: PathBuf = root.to_path_buf();

        self.ignored_but_tracked(root)
            .into_iter()
            .map(|rel| {
                let abs = root.join(&rel);
                let secret_rule_ids: Vec<String> = scanner
                    .scan_file(&abs, &root_buf)
                    .into_iter()
                    .map(|f| f.rule_id)
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();

                let carries_secret = !secret_rule_ids.is_empty();
                let severity = if carries_secret {
                    Severity::Critical
                } else {
                    Severity::Low
                };

                let description = if carries_secret {
                    format!(
                        "Tracked despite matching .gitignore, AND contains a credential ({}). \
                         This is the exact shape of a secret leak: the ignore rule implies the \
                         file was never meant to be in git, so the value is now in history and \
                         reachable by anyone with repository access. Rotate the credential; \
                         `git rm --cached` only stops it spreading further.",
                        secret_rule_ids.join(", ")
                    )
                } else {
                    "Tracked despite matching .gitignore. Usually a file added before the ignore \
                     rule existed (.gitignore does not apply retroactively). Harmless on its own, \
                     but this is the precondition for a credential leak if such a file ever holds \
                     one — `git rm --cached` to resolve."
                        .to_string()
                };

                VcsFinding {
                    id: sha256_hex(format!("{}:{}", RULE_IGNORED_BUT_TRACKED, rel).as_bytes())
                        [..12]
                        .to_string(),
                    file: rel,
                    rule_id: RULE_IGNORED_BUT_TRACKED.to_string(),
                    severity,
                    description,
                    carries_secret,
                    secret_rule_ids,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    /// Build a throwaway git repo. Returns the tempdir (keep it alive for the test).
    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let run = |args: &[&str]| {
            Command::new("git")
                .arg("-C")
                .arg(p)
                .args(args)
                .output()
                .expect("git");
        };
        run(&["init", "-q"]);
        run(&["config", "user.email", "t@example.com"]);
        run(&["config", "user.name", "t"]);
        dir
    }

    fn git(p: &Path, args: &[&str]) {
        Command::new("git")
            .arg("-C")
            .arg(p)
            .args(args)
            .output()
            .expect("git");
    }

    #[test]
    fn clean_repo_yields_no_findings() {
        let dir = repo();
        let p = dir.path();
        fs::write(p.join("main.rs"), "fn main() {}\n").unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-qm", "init"]);

        assert!(VcsAuditor::new().audit(p).is_empty());
    }

    #[test]
    fn a_non_repo_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(VcsAuditor::new().audit(dir.path()).is_empty());
    }

    /// The core case: tracked FIRST, ignored AFTERWARDS — which is how it happens
    /// in practice, since .gitignore has no effect on files already in the index.
    #[test]
    fn ignored_but_tracked_is_detected() {
        let dir = repo();
        let p = dir.path();
        fs::write(p.join("cache.bin"), "junk\n").unwrap();
        git(p, &["add", "cache.bin"]);
        git(p, &["commit", "-qm", "add cache"]);
        fs::write(p.join(".gitignore"), "cache.bin\n").unwrap();
        git(p, &["add", ".gitignore"]);
        git(p, &["commit", "-qm", "ignore cache"]);

        let f = VcsAuditor::new().audit(p);
        assert_eq!(f.len(), 1, "expected exactly the tracked+ignored file");
        assert_eq!(f[0].file, "cache.bin");
        assert_eq!(f[0].rule_id, RULE_IGNORED_BUT_TRACKED);
    }

    /// A tracked-but-ignored file with no credential must stay LOW. If routine
    /// build droppings scored Critical the rule would get muted, and a muted rule
    /// is worse than no rule.
    #[test]
    fn benign_ignored_but_tracked_file_stays_low() {
        let dir = repo();
        let p = dir.path();
        fs::write(p.join("build.log"), "compiled 42 crates\n").unwrap();
        git(p, &["add", "build.log"]);
        git(p, &["commit", "-qm", "log"]);
        fs::write(p.join(".gitignore"), "build.log\n").unwrap();
        git(p, &["add", ".gitignore"]);
        git(p, &["commit", "-qm", "ignore"]);

        let f = VcsAuditor::new().audit(p);
        assert_eq!(f.len(), 1);
        assert!(!f[0].carries_secret);
        assert_eq!(f[0].severity, Severity::Low);
    }

    /// The regression test for the actual incident: a gitignored config file
    /// carrying a prefix-less JWT_SECRET, still tracked. Must be Critical.
    #[test]
    fn ignored_but_tracked_config_carrying_a_secret_is_critical() {
        let dir = repo();
        let p = dir.path();
        fs::write(
            p.join("mcp_servers.json"),
            "{\n  \"env\": { \"JWT_SECRET\": \"a3f5c9d1e7b40286af19dc5b3e6708d4c2915ba7e0d83f461c7a29b5de40173f\" }\n}\n",
        )
        .unwrap();
        git(p, &["add", "mcp_servers.json"]);
        git(p, &["commit", "-qm", "add config"]);
        fs::write(p.join(".gitignore"), "mcp_servers.json\n").unwrap();
        git(p, &["add", ".gitignore"]);
        git(p, &["commit", "-qm", "ignore config"]);

        let f = VcsAuditor::new().audit(p);
        assert_eq!(f.len(), 1);
        assert!(
            f[0].carries_secret,
            "the JWT_SECRET must be seen — this is the case the old rule set missed"
        );
        assert_eq!(f[0].severity, Severity::Critical);
        assert!(f[0].secret_rule_ids.contains(&"BH-SEC-016".to_string()));
    }
}
