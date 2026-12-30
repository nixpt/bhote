//! Zero-network secrets scanner and VCS `.gitignore` hygiene auditor.

pub mod secrets;
pub mod vcs;

use serde::{Deserialize, Serialize};

pub use secrets::{SecretFinding, SecretsScan, SecretsScanner};
pub use vcs::{RULE_IGNORED_BUT_TRACKED, VcsAuditor, VcsFinding};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn score(&self) -> u8 {
        match self {
            Severity::Critical => 10,
            Severity::High => 7,
            Severity::Medium => 4,
            Severity::Low => 2,
            Severity::Info => 0,
        }
    }
}

const WORKTREE_PARENTS: [&str; 2] = [".claude", ".jagent"];

/// Is `path` a directory the walks never enter? True when its name is in `skip_dirs`,
/// or when it is `worktrees` directly inside `.claude` or `.jagent`.
pub(crate) fn is_skipped_dir(
    path: &std::path::Path,
    root: &std::path::Path,
    skip_dirs: &[&str],
) -> bool {
    let name = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n,
        None => return false,
    };
    if skip_dirs.contains(&name) {
        return true;
    }
    if name != "worktrees" {
        return false;
    }
    let parent = path.parent().unwrap_or(std::path::Path::new(""));
    let parent_name = if parent == root {
        root.canonicalize()
            .ok()
            .and_then(|c| c.file_name().map(|n| n.to_os_string()))
    } else {
        parent.file_name().map(|n| n.to_os_string())
    };
    parent_name
        .and_then(|n| n.to_str().map(|s| WORKTREE_PARENTS.contains(&s)))
        .unwrap_or(false)
}

/// Is this entry a real directory (not a symlink)?
pub(crate) fn is_real_dir(entry: &std::fs::DirEntry) -> bool {
    entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
}
