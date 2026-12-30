//! Grant model + Claude rule-string parsing.
//!
//! Claude permission rules take the form `Tool(inner)` where
//! `Tool ∈ {Bash, Read, Write, Edit, Skill, WebFetch, WebSearch, ...}`.
//! Reads use a path form `Read(//path/**)`. Bare tool names (`WebSearch`) are
//! also valid.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::capability::{
    classify, CapKind, Capability, ClassifyExtras, PrivilegeClass,
};

/// A parsed rule + provenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub capability: Capability,
    pub raw_rule: String,
    pub privilege: PrivilegeClass,
    pub agent: String,
    pub source: PathBuf,
    /// Whether this rule came from a `deny[]` list (vs `allow[]`).
    #[serde(default)]
    pub is_deny: bool,
}

/// Map a Claude tool name to a [`CapKind`] + normalized verb.
fn tool_to_kind_verb(tool: &str) -> (CapKind, String) {
    let verb = tool.to_ascii_lowercase();
    let kind = match verb.as_str() {
        "bash" => CapKind::Tool,
        "read" | "glob" | "grep" | "ls" => CapKind::File,
        "write" | "edit" | "multiedit" | "notebookedit" => CapKind::File,
        "skill" => CapKind::Skill,
        "webfetch" | "websearch" => CapKind::Net,
        "task" => CapKind::Tool,
        // `mcp__server__tool` style names.
        _ if verb.starts_with("mcp__") => CapKind::Mcp,
        _ => CapKind::Tool,
    };
    (kind, verb)
}

/// Normalize a Claude `Read(//path/**)` path form to a plain absolute path.
///
/// Claude uses a double-slash prefix to denote an absolute filesystem path:
/// `Read(//workspace/**)` → `/workspace/**`.
fn normalize_path_target(target: &str) -> String {
    if let Some(rest) = target.strip_prefix("//") {
        format!("/{}", rest)
    } else {
        target.to_string()
    }
}

impl Grant {
    /// Parse one rule string into a [`Grant`], applying policy `extras` for
    /// classification.
    pub fn parse(
        rule: &str,
        agent: &str,
        source: PathBuf,
        is_deny: bool,
        extras: &ClassifyExtras,
    ) -> Grant {
        let rule = rule.trim();
        let (tool, inner) = split_rule(rule);
        let (kind, verb) = tool_to_kind_verb(&tool);

        let target = match kind {
            CapKind::File => normalize_path_target(&inner),
            _ => inner,
        };

        let capability = Capability::new(kind, verb, target);
        let privilege = classify(&capability, extras);

        Grant {
            capability,
            raw_rule: rule.to_string(),
            privilege,
            agent: agent.to_string(),
            source,
            is_deny,
        }
    }
}

/// Split a rule `Tool(inner)` into `("Tool", "inner")`. A bare rule with no
/// parens returns `(rule, "")`.
fn split_rule(rule: &str) -> (String, String) {
    if let Some(open) = rule.find('(')
        && rule.ends_with(')') {
            let tool = rule[..open].to_string();
            let inner = rule[open + 1..rule.len() - 1].to_string();
            return (tool, inner);
        }
    (rule.to_string(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_bash_git() {
        let extras = ClassifyExtras::default();
        let g = Grant::parse(
            "Bash(git *)",
            "claude",
            PathBuf::from("/x"),
            false,
            &extras,
        );
        assert_eq!(g.capability.kind, CapKind::Tool);
        assert_eq!(g.capability.verb, "bash");
        assert_eq!(g.capability.target, "git *");
        assert_eq!(g.raw_rule, "Bash(git *)");
        // Reconstruct the rule from parts.
        let reconstructed = format!("Bash({})", g.capability.target);
        assert_eq!(reconstructed, "Bash(git *)");
    }

    #[test]
    fn read_path_form_normalized() {
        let extras = ClassifyExtras::default();
        let g = Grant::parse(
            "Read(//workspace/**)",
            "claude",
            PathBuf::from("/x"),
            false,
            &extras,
        );
        assert_eq!(g.capability.kind, CapKind::File);
        assert_eq!(g.capability.verb, "read");
        assert_eq!(g.capability.target, "/workspace/**");
        assert_eq!(g.privilege, PrivilegeClass::Safe);
    }

    #[test]
    fn bare_tool_name() {
        let extras = ClassifyExtras::default();
        let g = Grant::parse("WebSearch", "claude", PathBuf::from("/x"), false, &extras);
        assert_eq!(g.capability.verb, "websearch");
        assert_eq!(g.capability.target, "");
    }
}
