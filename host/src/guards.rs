//! Shared finding shape for the agent-guard scanners
//! (`scan-injection` and `scan-destructive`).
//!
//! Both scanners use the same exit-code scheme:
//! `0` clean, `1` warnings (review manually), `2` hard-deny (refuse).

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Warn,
    Deny,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Warn => "WARN",
            Level::Deny => "DENY",
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            Level::Warn => "medium",
            Level::Deny => "critical",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub level: Level,
    /// Character offset of the match within the scanned content.
    pub offset: usize,
    /// 1-based line of the match.
    pub line: usize,
    /// Short stable token, e.g. `U+200B` or `recursive-delete-home`.
    pub kind: String,
    pub reason: String,
}

impl Finding {
    pub fn new(level: Level, content: &str, byte_offset: usize, kind: &str, reason: &str) -> Self {
        // Never slice inside a multibyte char: a caller-computed offset
        // that splits UTF-8 must degrade to the previous boundary, not
        // panic the scanner on hostile content.
        let mut end = byte_offset.min(content.len());
        while end > 0 && !content.is_char_boundary(end) {
            end -= 1;
        }
        let upto = &content[..end];
        Finding {
            level,
            offset: upto.chars().count(),
            line: upto.matches('\n').count() + 1,
            kind: kind.to_string(),
            reason: reason.to_string(),
        }
    }
}

/// Worst verdict over a set of findings, as a process exit code.
pub fn verdict(findings: &[Finding]) -> u8 {
    if findings.iter().any(|f| f.level == Level::Deny) {
        2
    } else if findings.is_empty() {
        0
    } else {
        1
    }
}

/// Print findings plus a summary to stderr (the scanners' human output;
/// `--json` output goes to stdout instead). Returns the exit code.
pub fn report(scanner: &str, findings: &[Finding], source: &str, quiet: bool) -> u8 {
    let deny = findings.iter().filter(|f| f.level == Level::Deny).count();
    let warn = findings.len() - deny;
    for f in findings {
        eprintln!(
            "  {}  {}:{} (line {})  {}  {}",
            f.level.label(),
            source,
            f.offset,
            f.line,
            f.kind,
            f.reason
        );
    }
    if deny > 0 {
        eprintln!(
            "\n  {scanner}: {deny} hard-deny match{} in {source} — refuse",
            if deny == 1 { "" } else { "es" }
        );
    } else if warn > 0 {
        eprintln!(
            "\n  {scanner}: {warn} warning{} in {source} — review manually",
            if warn == 1 { "" } else { "s" }
        );
    } else if !quiet {
        eprintln!("  {scanner}: clean — no indicators in {source}");
    }
    verdict(findings)
}

/// Render findings in bhote's inspectable report shape:
/// `{ ok, verdict, findings: [{ kind, severity, path, evidence, line, offset }] }`.
pub fn render_json(findings: &[Finding], source: &str) -> String {
    let code = verdict(findings);
    let items: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "kind": f.kind,
                "severity": f.level.severity(),
                "level": f.level,
                "path": source,
                "evidence": f.reason,
                "line": f.line,
                "offset": f.offset,
            })
        })
        .collect();
    let doc = serde_json::json!({
        "ok": code == 0,
        "verdict": match code { 2 => "deny", 1 => "warn", _ => "clean" },
        "exit_code": code,
        "finding_count": findings.len(),
        "findings": items,
    });
    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_string())
}

/// True when `path` looks like a tool/skill manifest, where extra
/// heuristics (shell command fields, egress URLs) apply.
pub fn looks_like_manifest(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base == "SKILL.md"
        || base == ".mcp.json"
        || path.ends_with(".json")
        || path.ends_with(".yaml")
        || path.ends_with(".yml")
}

/// Read a file as text; `Ok(None)` when it looks binary (NUL in the
/// first 8 KiB), mirroring the original scanners' skip behaviour.
pub fn read_text_file(path: &std::path::Path) -> std::io::Result<Option<String>> {
    let raw = std::fs::read(path)?;
    if raw[..raw.len().min(8192)].contains(&0) {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
}
