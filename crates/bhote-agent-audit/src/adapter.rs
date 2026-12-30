//! Config adapters. `ClaudeAdapter` is FULL; `CeceAdapter` / `OpencodeAdapter`
//! are STUBs (discover real files, parse returns `[]`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use walkdir::WalkDir;

use crate::capability::ClassifyExtras;
use crate::grant::Grant;
use crate::policy::home_dir;

/// A discovered config file: its path + a kind label + rule count.
#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub agent: String,
    pub path: PathBuf,
    pub kind: String,
    pub rule_count: usize,
}

pub trait ConfigAdapter {
    fn agent(&self) -> &str;
    /// Known config file locations that exist.
    fn discover(&self) -> Vec<PathBuf>;
    /// Parse one file into grants. `extras` carries policy classification hints.
    fn parse(&self, p: &Path, extras: &ClassifyExtras) -> Result<Vec<Grant>>;
    /// Repair one file to keep exactly `keep`, preserving all other keys.
    fn write_fixed(&self, p: &Path, keep: &[Grant]) -> Result<()>;
    /// Human label for a discovered file's kind.
    fn kind_of(&self, p: &Path) -> String;
}

// ============================ Claude (FULL) ============================

pub struct ClaudeAdapter {
    /// Root to walk for project `.claude/settings*.json` files. Overridable for
    /// tests; defaults to `/workspace`.
    pub workspace_root: PathBuf,
    /// Home dir (for `~/.claude/...`). Overridable for tests.
    pub home: Option<PathBuf>,
}

impl Default for ClaudeAdapter {
    fn default() -> Self {
        ClaudeAdapter {
            workspace_root: PathBuf::from("/workspace"),
            home: home_dir(),
        }
    }
}

/// Path segments that mark a subtree we must skip during discovery.
const SKIP_SEGMENTS: &[&str] = &["/scratch/", "/target/", "/node_modules/", "/.git/"];

fn should_skip(path: &Path) -> bool {
    let s = path.to_string_lossy();
    SKIP_SEGMENTS.iter().any(|seg| s.contains(seg))
}

impl ClaudeAdapter {
    /// Is this file a Claude settings file we handle? Matches `settings.json`,
    /// `settings.local.json`, and any `settings*.json`.
    fn is_settings_file(name: &str) -> bool {
        name.starts_with("settings") && name.ends_with(".json")
    }
}

impl ConfigAdapter for ClaudeAdapter {
    fn agent(&self) -> &str {
        "claude"
    }

    fn discover(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();

        // 1. ~/.claude/settings.json + settings.local.json
        if let Some(home) = &self.home {
            for name in ["settings.json", "settings.local.json"] {
                let p = home.join(".claude").join(name);
                if p.exists() {
                    out.push(p);
                }
            }
        }

        // 2. Every `.claude/settings*.json` under the workspace root.
        if self.workspace_root.exists() {
            for entry in WalkDir::new(&self.workspace_root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| !should_skip(e.path()))
                .filter_map(|e| e.ok())
            {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let in_dot_claude = p
                    .parent()
                    .and_then(|d| d.file_name())
                    .map(|n| n == ".claude")
                    .unwrap_or(false);
                if !in_dot_claude {
                    continue;
                }
                let name = match p.file_name().and_then(|n| n.to_str()) {
                    Some(n) => n,
                    None => continue,
                };
                if ClaudeAdapter::is_settings_file(name) {
                    let canon = p.to_path_buf();
                    // Dedup: the workspace `.claude/settings.json` may be a symlink
                    // resolving into workspace-meta; compare on the path we found.
                    if !out.iter().any(|x| x == &canon) {
                        out.push(canon);
                    }
                }
            }
        }

        out
    }

    fn parse(&self, p: &Path, extras: &ClassifyExtras) -> Result<Vec<Grant>> {
        let text =
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        let json: serde_json::Value =
            serde_json::from_str(&text).with_context(|| format!("parsing JSON {}", p.display()))?;

        let mut grants = Vec::new();
        let perms = json.get("permissions");
        if let Some(perms) = perms {
            for (field, is_deny) in [("allow", false), ("deny", true)] {
                if let Some(arr) = perms.get(field).and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(rule) = item.as_str() {
                            grants.push(Grant::parse(
                                rule,
                                self.agent(),
                                p.to_path_buf(),
                                is_deny,
                                extras,
                            ));
                        }
                    }
                }
            }
        }
        Ok(grants)
    }

    fn write_fixed(&self, p: &Path, keep: &[Grant]) -> Result<()> {
        let text =
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        let mut json: serde_json::Value =
            serde_json::from_str(&text).with_context(|| format!("parsing JSON {}", p.display()))?;

        // Build the new allow list from kept grants for THIS file, preserving
        // their original order. Only allow[] is rewritten; deny[] and every
        // other key is preserved.
        let new_allow: Vec<serde_json::Value> = keep
            .iter()
            .filter(|g| g.source.as_path() == p && !g.is_deny)
            .map(|g| serde_json::Value::String(g.raw_rule.clone()))
            .collect();

        // Ensure permissions object exists.
        let obj = json
            .as_object_mut()
            .context("settings root is not a JSON object")?;
        let perms = obj
            .entry("permissions")
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        let perms_obj = perms
            .as_object_mut()
            .context("permissions is not a JSON object")?;
        perms_obj.insert(
            "allow".to_string(),
            serde_json::Value::Array(new_allow),
        );

        // Write .bak first (of the ORIGINAL content).
        let bak = p.with_extension(bak_extension(p));
        std::fs::write(&bak, &text).with_context(|| format!("writing backup {}", bak.display()))?;

        // Pretty-print with two-space indent to match Claude's style.
        let out = serde_json::to_string_pretty(&json)? + "\n";
        std::fs::write(p, out).with_context(|| format!("writing {}", p.display()))?;
        Ok(())
    }

    fn kind_of(&self, p: &Path) -> String {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let is_home = self
            .home
            .as_ref()
            .map(|h| p.starts_with(h.join(".claude")))
            .unwrap_or(false);
        if is_home {
            if name.contains("local") {
                "user-local".to_string()
            } else {
                "user".to_string()
            }
        } else if name.contains("local") {
            "project-local".to_string()
        } else {
            "project".to_string()
        }
    }
}

/// Compute the `.bak` extension appended to the file's existing extension.
/// `settings.local.json` → `settings.local.json.bak`.
fn bak_extension(p: &Path) -> String {
    match p.extension().and_then(|e| e.to_str()) {
        Some(ext) => format!("{}.bak", ext),
        None => "bak".to_string(),
    }
}

// ============================ Cece (STUB) ============================

pub struct CeceAdapter {
    pub home: Option<PathBuf>,
}
impl Default for CeceAdapter {
    fn default() -> Self {
        CeceAdapter { home: home_dir() }
    }
}
impl ConfigAdapter for CeceAdapter {
    fn agent(&self) -> &str {
        "cece"
    }
    fn discover(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(home) = &self.home {
            for rel in [".cece/config.toml", ".cece/mcp.json"] {
                let p = home.join(rel);
                if p.exists() {
                    out.push(p);
                }
            }
        }
        out
    }
    fn parse(&self, _p: &Path, _extras: &ClassifyExtras) -> Result<Vec<Grant>> {
        // TODO v0.2: model cece provider/MCP grants (config.toml + mcp.json).
        Ok(vec![])
    }
    fn write_fixed(&self, _p: &Path, _keep: &[Grant]) -> Result<()> {
        // TODO v0.2: cece repair.
        anyhow::bail!("cece adapter is a stub — repair not implemented (v0.2)")
    }
    fn kind_of(&self, p: &Path) -> String {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.contains("mcp") {
            "mcp".to_string()
        } else {
            "config".to_string()
        }
    }
}

// ============================ Opencode (STUB) ============================

pub struct OpencodeAdapter {
    pub home: Option<PathBuf>,
}
impl Default for OpencodeAdapter {
    fn default() -> Self {
        OpencodeAdapter { home: home_dir() }
    }
}
impl ConfigAdapter for OpencodeAdapter {
    fn agent(&self) -> &str {
        "opencode"
    }
    fn discover(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(home) = &self.home {
            let p = home.join(".config/opencode/opencode.jsonc");
            if p.exists() {
                out.push(p);
            }
        }
        out
    }
    fn parse(&self, _p: &Path, _extras: &ClassifyExtras) -> Result<Vec<Grant>> {
        // TODO v0.2: model opencode permission/MCP grants (opencode.jsonc).
        Ok(vec![])
    }
    fn write_fixed(&self, _p: &Path, _keep: &[Grant]) -> Result<()> {
        // TODO v0.2: opencode repair.
        anyhow::bail!("opencode adapter is a stub — repair not implemented (v0.2)")
    }
    fn kind_of(&self, _p: &Path) -> String {
        "config".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::ClassifyExtras;

    /// A minimal isolated temp dir under the scratch tmp area. We never touch
    /// real `~/.claude` or `/workspace/.claude` — tests use their own files.
    fn tmp_file(name: &str, contents: &str) -> PathBuf {
        let base = std::env::var("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let dir = base.join(format!("bhote-agent-audit-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, contents).unwrap();
        p
    }

    #[test]
    fn parse_permissions_allow_deny() {
        let json = r#"{
            "model": "sonnet",
            "permissions": { "allow": ["Bash(git *)", "Read(//workspace/**)"], "deny": ["Bash(rm -rf /)"] }
        }"#;
        let p = tmp_file("parse.json", json);
        let ad = ClaudeAdapter::default();
        let grants = ad.parse(&p, &ClassifyExtras::default()).unwrap();
        assert_eq!(grants.len(), 3);
        assert_eq!(grants.iter().filter(|g| g.is_deny).count(), 1);
        assert_eq!(grants.iter().filter(|g| !g.is_deny).count(), 2);
    }

    #[test]
    fn write_fixed_preserves_other_keys_and_deny() {
        let json = r#"{
            "model": "sonnet",
            "hooks": { "PreCompact": [] },
            "permissions": { "allow": ["Bash(git *)", "Bash(git status)"], "deny": ["Bash(sudo *)"] }
        }"#;
        let p = tmp_file("fix.json", json);
        let ad = ClaudeAdapter::default();
        let all = ad.parse(&p, &ClassifyExtras::default()).unwrap();
        // Keep only the broad rule (drop the subsumed "git status").
        let keep: Vec<Grant> = all
            .iter()
            .filter(|g| g.raw_rule == "Bash(git *)" || g.is_deny)
            .cloned()
            .collect();
        ad.write_fixed(&p, &keep).unwrap();

        // Backup created with ORIGINAL content.
        let bak = p.with_extension("json.bak");
        assert!(bak.exists());
        let bak_text = std::fs::read_to_string(&bak).unwrap();
        assert!(bak_text.contains("git status"));

        // Rewritten file: allow narrowed, other keys + deny preserved.
        let out: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(out["model"], "sonnet");
        assert!(out.get("hooks").is_some());
        let allow = out["permissions"]["allow"].as_array().unwrap();
        assert_eq!(allow.len(), 1);
        assert_eq!(allow[0], "Bash(git *)");
        let deny = out["permissions"]["deny"].as_array().unwrap();
        assert_eq!(deny.len(), 1);
        assert_eq!(deny[0], "Bash(sudo *)");
    }

    #[test]
    fn discover_finds_settings_files_and_skips_scratch() {
        let base = std::env::var("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let root = base.join(format!("bhote-agent-audit-disc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // A real settings file.
        std::fs::create_dir_all(root.join("proj/.claude")).unwrap();
        std::fs::write(
            root.join("proj/.claude/settings.local.json"),
            r#"{"permissions":{"allow":[]}}"#,
        )
        .unwrap();
        // One under /scratch/ — must be skipped.
        std::fs::create_dir_all(root.join("scratch/x/.claude")).unwrap();
        std::fs::write(
            root.join("scratch/x/.claude/settings.json"),
            r#"{"permissions":{"allow":[]}}"#,
        )
        .unwrap();

        let ad = ClaudeAdapter {
            workspace_root: root.clone(),
            home: None, // avoid touching real ~/.claude
        };
        let found = ad.discover();
        assert!(found.iter().any(|p| p.ends_with("proj/.claude/settings.local.json")));
        assert!(
            found.iter().all(|p| !p.to_string_lossy().contains("/scratch/")),
            "scratch subtree must be skipped"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
