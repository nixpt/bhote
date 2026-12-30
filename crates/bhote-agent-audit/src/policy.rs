//! Policy — the audit ruleset (TOML), default policy, resolution order, writer.

use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::capability::PrivilegeClass;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Maximum privilege class permitted before BH-AGT-001 fires. Stored as a
    /// lower-case string in TOML (`"safe" | "privileged" | "dangerous"`).
    #[serde(default = "default_max_privilege")]
    pub max_privilege: String,

    /// Substring/prefix patterns; any rule matching fires BH-AGT-002.
    #[serde(default)]
    pub deny: Vec<String>,

    /// Acknowledged-exception patterns. A finding whose rule contains any of
    /// these is marked `accepted` — suppressed from the active findings and the
    /// fail-on gate, but still counted. Lets you triage a reviewed-OK critical
    /// (e.g. a specific vetted `sudo` admin command) so the periodic audit only
    /// alerts on genuinely-new drift.
    #[serde(default)]
    pub accept: Vec<String>,

    /// Days after which a rule is considered stale (advisory; used by callers).
    #[serde(default = "default_stale_days")]
    pub stale_days: u32,

    /// When true, absence of a `deny[]` block yields BH-AGT-008 (advisory).
    #[serde(default)]
    pub require_deny_block: bool,

    /// Extra dangerous substrings for classification.
    #[serde(default)]
    pub dangerous_patterns: Vec<String>,

    /// Extra privileged shell prefixes for classification.
    #[serde(default)]
    pub privileged_prefixes: Vec<String>,

    /// Absolute path prefixes whose config files are not audited at all —
    /// inert copies (backups, snapshots) that no live agent loads. Matched on
    /// whole path components, so `/a/backup` does not exclude `/a/backup-2`.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
}

fn default_max_privilege() -> String {
    "privileged".to_string()
}
fn default_stale_days() -> u32 {
    90
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_privilege: default_max_privilege(),
            deny: Vec::new(),
            accept: Vec::new(),
            stale_days: default_stale_days(),
            require_deny_block: false,
            dangerous_patterns: Vec::new(),
            privileged_prefixes: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

impl Policy {
    /// Is `path` under one of the `exclude_paths` prefixes? `Path::starts_with`
    /// compares whole components, so a sibling sharing a name prefix is kept.
    pub fn excludes(&self, path: &Path) -> bool {
        self.exclude_paths
            .iter()
            .any(|p| !p.is_empty() && path.starts_with(p))
    }

    /// The parsed `max_privilege` as a [`PrivilegeClass`]. Falls back to
    /// `Privileged` on an unrecognized value.
    pub fn max_privilege_class(&self) -> PrivilegeClass {
        match self.max_privilege.to_ascii_lowercase().as_str() {
            "safe" => PrivilegeClass::Safe,
            "dangerous" => PrivilegeClass::Dangerous,
            _ => PrivilegeClass::Privileged,
        }
    }

    /// Resolve the policy per DESIGN.md order:
    /// `--policy` › `$BHOTE_AGENT_POLICY` › `./.bhote/agent-policy.toml` ›
    /// `~/.config/bhote/agent-policy.toml` › built-in default.
    pub fn resolve(explicit: Option<&Path>) -> Result<Policy> {
        if let Some(p) = explicit {
            return Policy::load(p);
        }
        if let Ok(env_path) = env::var("BHOTE_AGENT_POLICY")
            && !env_path.is_empty() {
                return Policy::load(Path::new(&env_path));
            }
        let local = PathBuf::from("./.bhote/agent-policy.toml");
        if local.exists() {
            return Policy::load(&local);
        }
        if let Some(home) = home_dir() {
            let user = home.join(".config/bhote/agent-policy.toml");
            if user.exists() {
                return Policy::load(&user);
            }
        }
        Ok(Policy::default())
    }

    pub fn load(p: &Path) -> Result<Policy> {
        let text = std::fs::read_to_string(p)
            .with_context(|| format!("reading policy {}", p.display()))?;
        let policy: Policy =
            toml::from_str(&text).with_context(|| format!("parsing policy {}", p.display()))?;
        Ok(policy)
    }

    /// Serialize as a commented default policy.toml.
    pub fn default_toml() -> String {
        let mut s = String::new();
        s.push_str("# bhote-agent-audit policy — audit ruleset\n");
        s.push_str("# max_privilege: highest allowed class before BH-AGT-001 fires.\n");
        s.push_str("#   one of \"safe\" | \"privileged\" | \"dangerous\"\n");
        s.push_str("max_privilege = \"privileged\"\n\n");
        s.push_str("# Rules matching any of these substrings fire BH-AGT-002.\n");
        s.push_str("deny = []\n\n");
        s.push_str("# Acknowledged exceptions: a finding whose rule contains any of these is\n");
        s.push_str("# suppressed from the active set + fail-on gate (still tallied). Use to\n");
        s.push_str("# accept reviewed-OK criticals so the audit only alerts on NEW drift.\n");
        s.push_str("accept = []\n\n");
        s.push_str("# Days after which a rule is considered stale (advisory).\n");
        s.push_str("stale_days = 90\n\n");
        s.push_str("# When true, a missing deny[] block yields BH-AGT-008 (advisory).\n");
        s.push_str("require_deny_block = false\n\n");
        s.push_str("# Extra dangerous substrings for classification.\n");
        s.push_str("dangerous_patterns = []\n\n");
        s.push_str("# Extra privileged shell prefixes for classification.\n");
        s.push_str("privileged_prefixes = []\n\n");
        s.push_str("# Absolute path prefixes skipped entirely (inert backups/snapshots).\n");
        s.push_str("exclude_paths = []\n");
        s
    }

    /// Write the default policy to `path` (creating parent dirs).
    pub fn init_write(path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
        std::fs::write(path, Policy::default_toml())
            .with_context(|| format!("writing policy {}", path.display()))?;
        Ok(())
    }
}

pub fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME").map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclude_paths_match_whole_components() {
        let p: Policy = toml::from_str(r#"exclude_paths = ["/ws/backup"]"#).unwrap();
        assert!(p.excludes(Path::new("/ws/backup/proj/.claude/settings.json")));
        assert!(!p.excludes(Path::new("/ws/backup-2/proj/.claude/settings.json")));
        assert!(!p.excludes(Path::new("/ws/projects/.claude/settings.json")));
        assert!(!Policy::default().excludes(Path::new("/ws/backup/x")));
    }

    #[test]
    fn default_toml_round_trips_with_exclude_paths() {
        let p: Policy = toml::from_str(&Policy::default_toml()).unwrap();
        assert!(p.exclude_paths.is_empty());
    }
}
