//! Findings — Structured severity + BH-AGT-001..008 codes.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Parse a `--fail-on` value.
    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

/// A finding: a rule that violates policy or is redundant/dead/etc.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// e.g. `"BH-AGT-003"`.
    pub code: String,
    pub severity: Severity,
    pub agent: String,
    pub source: PathBuf,
    /// The offending rule string.
    pub rule: String,
    pub message: String,
    /// A suggested remediation (human-readable).
    pub suggest: String,
    /// True when a policy `accept[]` pattern acknowledges this rule: the finding
    /// is suppressed from the active set and the fail-on gate, but still tallied.
    #[serde(default)]
    pub accepted: bool,
}

impl Finding {
    pub fn new(
        code: &str,
        severity: Severity,
        agent: &str,
        source: PathBuf,
        rule: &str,
        message: impl Into<String>,
        suggest: impl Into<String>,
    ) -> Finding {
        Finding {
            code: code.to_string(),
            severity,
            agent: agent.to_string(),
            source,
            rule: rule.to_string(),
            message: message.into(),
            suggest: suggest.into(),
            accepted: false,
        }
    }
}
