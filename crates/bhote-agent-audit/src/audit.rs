//! The three-layer audit: for a set of [`Grant`]s + a [`Policy`], produce
//! [`Finding`]s. Includes the redundancy/dead-path/tmp/dup detectors
//! (BH-AGT-003..006), which MUST be lossless.
//!
//! Losslessness contract (per DESIGN.md):
//! - BH-AGT-003 *subsumed*: a rule is subsumed only if another rule `Tool(prefix *)`
//!   in the SAME file has the same tool, ends in ` *`, and the candidate's inner
//!   starts with `prefix` (and is not itself that broader rule).
//! - BH-AGT-004 *dead-path*: fires only if the rule references at least one absolute
//!   `/home/nixp` or `/workspace` path AND every such path it references is
//!   missing on disk.
//! - BH-AGT-005 *tmp*: the rule references a `/tmp/` path.
//! - BH-AGT-006 *dup*: an exact duplicate raw rule earlier in the same file.

use std::path::Path;

use crate::capability::PrivilegeClass;
use crate::finding::{Finding, Severity};
use crate::grant::Grant;
use crate::policy::Policy;

/// A path-existence probe. Abstracted so tests can inject a fake filesystem
/// without touching disk.
pub trait PathProbe {
    fn exists(&self, path: &str) -> bool;
}

/// Real filesystem probe.
pub struct FsProbe;
impl PathProbe for FsProbe {
    fn exists(&self, path: &str) -> bool {
        // Strip a trailing glob so `/workspace/foo/**` probes `/workspace/foo`.
        let base = strip_glob_tail(path);
        Path::new(&base).exists()
    }
}

/// Strip a trailing `/**`, `/*`, `**`, or `*` from a path to get a probe base.
fn strip_glob_tail(path: &str) -> String {
    let mut p = path.to_string();
    for suffix in ["/**", "/*", "**", "*"] {
        if p.ends_with(suffix) {
            p.truncate(p.len() - suffix.len());
            break;
        }
    }
    // Trim a trailing slash left behind.
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    p
}

/// Extract absolute `/home/nixp...` or `/workspace...` path tokens from a raw
/// rule string. Used by the dead-path detector.
///
/// This scans whitespace/quote-delimited tokens and returns any that begin with
/// one of the two managed absolute roots. The Claude `//` path form is
/// normalized to a single leading slash.
pub fn extract_managed_paths(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    // Tokenize on shell-ish separators; keep it simple and conservative.
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '(' | ')' | '"' | '\'' | ',' | '=' | ':' => ' ',
            _ => c,
        })
        .collect();
    for tok in cleaned.split_whitespace() {
        let norm = if let Some(rest) = tok.strip_prefix("//") {
            format!("/{}", rest)
        } else {
            tok.to_string()
        };
        if is_managed_absolute(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Is this token an absolute path under a root we manage existence-checks for?
fn is_managed_absolute(tok: &str) -> bool {
    tok.starts_with("/home/nixp") || tok.starts_with("/workspace")
}

/// Run the full audit over `grants` (which may span multiple files) against
/// `policy`, using `probe` for path existence.
///
/// Grants are grouped by their `source` file so that subsumption / dup detection
/// is file-local (as the losslessness contract requires).
pub fn audit_grants<P: PathProbe>(
    grants: &[Grant],
    policy: &Policy,
    probe: &P,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let max = policy.max_privilege_class();

    // --- Per-grant policy checks (BH-AGT-001, BH-AGT-002, BH-AGT-007) ---
    for g in grants {
        // A deny[] rule is not a grant: it removes capability rather than
        // conferring it, so the over-grant checks below don't apply. Without
        // this skip, a hardening entry like deny `Bash(sudo *)` is reported as
        // a critical BH-AGT-001 — the exact opposite of what the file does.
        if g.is_deny {
            continue;
        }

        // BH-AGT-001: exceeds max privilege.
        if g.privilege > max {
            let sev = match g.privilege {
                PrivilegeClass::Dangerous => Severity::Critical,
                _ => Severity::High,
            };
            findings.push(Finding::new(
                "BH-AGT-001",
                sev,
                &g.agent,
                g.source.clone(),
                &g.raw_rule,
                format!(
                    "grant privilege '{}' exceeds max_privilege '{}'",
                    g.privilege.as_str(),
                    max.as_str()
                ),
                "review and narrow this grant, or raise max_privilege in policy",
            ));
        }

        // BH-AGT-002: matches a deny pattern.
        for pat in &policy.deny {
            if !pat.is_empty() && g.raw_rule.contains(pat.as_str()) {
                findings.push(Finding::new(
                    "BH-AGT-002",
                    Severity::High,
                    &g.agent,
                    g.source.clone(),
                    &g.raw_rule,
                    format!("rule matches policy deny pattern '{}'", pat),
                    "remove this rule or amend the policy deny list",
                ));
            }
        }

        // BH-AGT-007: unbounded wildcard over-grant.
        if is_unbounded_wildcard(g) {
            findings.push(Finding::new(
                "BH-AGT-007",
                Severity::High,
                &g.agent,
                g.source.clone(),
                &g.raw_rule,
                "unbounded wildcard silently over-grants",
                "replace with a bounded prefix, e.g. Bash(git *) instead of Bash(*)",
            ));
        }
    }

    // --- File-local structural checks (BH-AGT-003, BH-AGT-004, BH-AGT-005, BH-AGT-006) ---
    // Preserve input ordering within each file for "earlier in the file" checks.
    let mut order: Vec<&Path> = Vec::new();
    for g in grants {
        if !order.contains(&g.source.as_path()) {
            order.push(g.source.as_path());
        }
    }

    for src in order {
        let file_grants: Vec<&Grant> = grants
            .iter()
            .filter(|g| g.source.as_path() == src && !g.is_deny)
            .collect();

        // Broader wildcard rules present in THIS file, per tool: (tool, prefix).
        // A broader rule is `Tool(prefix *)` ending in " *".
        let mut broad: Vec<(String, String, &Grant)> = Vec::new();
        for g in &file_grants {
            if let Some(prefix) = wildcard_prefix(&g.raw_rule) {
                broad.push((tool_of(&g.raw_rule), prefix, g));
            }
        }

        let mut seen_raw: Vec<&str> = Vec::new();
        for g in &file_grants {
            // BH-AGT-006: exact duplicate of an earlier rule in the same file.
            if seen_raw.contains(&g.raw_rule.as_str()) {
                findings.push(Finding::new(
                    "BH-AGT-006",
                    Severity::Low,
                    &g.agent,
                    g.source.clone(),
                    &g.raw_rule,
                    "exact duplicate of an earlier rule in this file",
                    "remove the duplicate",
                ));
                // A dup is still eligible for other checks, but we continue to
                // let subsumption/tmp/dead-path also report if applicable.
            } else {
                seen_raw.push(g.raw_rule.as_str());
            }

            // BH-AGT-003: subsumed by a broader wildcard in the same file.
            if let Some(broader) = subsuming_rule(g, &broad) {
                findings.push(Finding::new(
                    "BH-AGT-003",
                    Severity::Low,
                    &g.agent,
                    g.source.clone(),
                    &g.raw_rule,
                    format!("redundant — already covered by broader rule '{}'", broader),
                    format!("remove; '{}' subsumes it", broader),
                ));
            }

            // BH-AGT-005: ephemeral /tmp/ one-off.
            if references_tmp(&g.raw_rule) {
                findings.push(Finding::new(
                    "BH-AGT-005",
                    Severity::Low,
                    &g.agent,
                    g.source.clone(),
                    &g.raw_rule,
                    "references an ephemeral /tmp/ path",
                    "remove; /tmp/ rules are one-offs that don't need to persist",
                ));
            }

            // BH-AGT-004: dead path — all referenced managed paths are missing.
            let managed = extract_managed_paths(&g.raw_rule);
            if !managed.is_empty() && managed.iter().all(|p| !probe.exists(p)) {
                findings.push(Finding::new(
                    "BH-AGT-004",
                    Severity::Low,
                    &g.agent,
                    g.source.clone(),
                    &g.raw_rule,
                    format!(
                        "dead path — none of the referenced paths exist: [{}]",
                        managed.join(", ")
                    ),
                    "remove; the paths this rule references no longer exist",
                ));
            }
        }
    }

    // --- BH-AGT-008: no deny block while require_deny_block (advisory) ---
    if policy.require_deny_block {
        // For each distinct file, if it has no deny grants, warn.
        let mut files: Vec<&Path> = Vec::new();
        for g in grants {
            if !files.contains(&g.source.as_path()) {
                files.push(g.source.as_path());
            }
        }
        for src in files {
            let has_deny = grants
                .iter()
                .any(|g| g.source.as_path() == src && g.is_deny);
            if !has_deny {
                let agent = grants
                    .iter()
                    .find(|g| g.source.as_path() == src)
                    .map(|g| g.agent.clone())
                    .unwrap_or_default();
                findings.push(Finding::new(
                    "BH-AGT-008",
                    Severity::Info,
                    &agent,
                    src.to_path_buf(),
                    "",
                    "no deny[] block present",
                    "add a permissions.deny[] block for defense in depth",
                ));
            }
        }
    }

    // --- Acknowledged exceptions: mark findings whose rule an accept[] pattern
    // covers. They stay in the list (for tallying) but are flagged `accepted` so
    // the caller can suppress them from the active set + fail-on gate. ---
    if !policy.accept.is_empty() {
        for f in &mut findings {
            if policy
                .accept
                .iter()
                .any(|a| !a.is_empty() && f.rule.contains(a.as_str()))
            {
                f.accepted = true;
            }
        }
    }

    findings
}

/// The set of finding codes the lossless fix strategy is allowed to drop.
pub const LOSSLESS_CODES: &[&str] = &["BH-AGT-003", "BH-AGT-004", "BH-AGT-005", "BH-AGT-006"];

/// Return the tool name of a `Tool(inner)` rule, or the whole rule if bare.
fn tool_of(raw: &str) -> String {
    match raw.find('(') {
        Some(i) => raw[..i].to_string(),
        None => raw.to_string(),
    }
}

/// If a rule is `Tool(prefix *)` ending in " *", return `prefix` (without the
/// trailing " *"). Otherwise `None`. A bare `Tool(*)` yields an empty prefix.
fn wildcard_prefix(raw: &str) -> Option<String> {
    let open = raw.find('(')?;
    if !raw.ends_with(')') {
        return None;
    }
    let inner = &raw[open + 1..raw.len() - 1];
    if inner == "*" {
        return Some(String::new());
    }
    if let Some(prefix) = inner.strip_suffix(" *") {
        return Some(prefix.to_string());
    }
    None
}

/// Return the raw rule of the broadest rule in `broad` (same file) that subsumes
/// `g`, if any. `g` is subsumed by `Tool(prefix *)` when:
///  - same tool name,
///  - `g` is not literally that broader rule,
///  - `g`'s inner starts with `prefix`.
///
/// A `Tool(*)` (empty prefix) subsumes every other rule of the same tool.
fn subsuming_rule<'a>(g: &Grant, broad: &'a [(String, String, &Grant)]) -> Option<&'a str> {
    let g_tool = tool_of(&g.raw_rule);
    let g_inner = inner_of(&g.raw_rule);
    for (tool, prefix, broader) in broad {
        if *tool != g_tool {
            continue;
        }
        // Don't let a rule subsume itself.
        if broader.raw_rule == g.raw_rule {
            continue;
        }
        // The candidate must not itself be the broader wildcard being compared.
        // (It can, however, be some OTHER wildcard subsumed by a broader one.)
        if g_inner.starts_with(prefix.as_str()) {
            return Some(&broader.raw_rule);
        }
    }
    None
}

/// Inner of a `Tool(inner)` rule, or "" for a bare rule.
fn inner_of(raw: &str) -> String {
    match raw.find('(') {
        Some(open) if raw.ends_with(')') => raw[open + 1..raw.len() - 1].to_string(),
        _ => String::new(),
    }
}

/// True if a grant is an unbounded wildcard: `Bash(*)`, `Bash(:*)`, `Read(//**)`,
/// or a bare tool inner of `*` / `**`.
fn is_unbounded_wildcard(g: &Grant) -> bool {
    let inner = inner_of(&g.raw_rule);
    matches!(
        inner.as_str(),
        "*" | ":*" | "**" | "/**" | "//**"
    )
}

/// Does the raw rule reference a `/tmp/` path?
fn references_tmp(raw: &str) -> bool {
    // Normalize `//tmp/` → `/tmp/`.
    let n = raw.replace("//tmp/", "/tmp/");
    n.contains("/tmp/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::ClassifyExtras;
    use std::collections::HashSet;
    use std::path::PathBuf;

    struct FakeFs {
        present: HashSet<String>,
    }
    impl PathProbe for FakeFs {
        fn exists(&self, path: &str) -> bool {
            let base = strip_glob_tail(path);
            self.present.contains(&base)
        }
    }

    fn grant(raw: &str, src: &str) -> Grant {
        Grant::parse(raw, "claude", PathBuf::from(src), false, &ClassifyExtras::default())
    }

    #[test]
    fn subsumption_git_status_under_git_star() {
        let grants = vec![
            grant("Bash(git *)", "/f"),
            grant("Bash(git status)", "/f"),
        ];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        let pra003: Vec<&Finding> = findings.iter().filter(|f| f.code == "BH-AGT-003").collect();
        assert_eq!(pra003.len(), 1, "exactly one subsumed rule");
        assert_eq!(pra003[0].rule, "Bash(git status)");
    }

    #[test]
    fn not_subsumed_different_tool() {
        // Read(git *) must NOT subsume Bash(git status): different tool.
        let grants = vec![
            grant("Read(git *)", "/f"),
            grant("Bash(git status)", "/f"),
        ];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        assert!(findings.iter().all(|f| f.code != "BH-AGT-003"));
    }

    #[test]
    fn not_subsumed_across_files() {
        let grants = vec![
            grant("Bash(git *)", "/a"),
            grant("Bash(git status)", "/b"),
        ];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        assert!(findings.iter().all(|f| f.code != "BH-AGT-003"));
    }

    #[test]
    fn dead_path_detector() {
        // References /workspace/gone which is missing → BH-AGT-004.
        let grants = vec![grant("Bash(cat /workspace/gone/file.txt)", "/f")];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        assert_eq!(findings.iter().filter(|f| f.code == "BH-AGT-004").count(), 1);
    }

    #[test]
    fn not_dead_when_path_exists() {
        let grants = vec![grant("Bash(cat /workspace/here.txt)", "/f")];
        let policy = Policy::default();
        let mut present = HashSet::new();
        present.insert("/workspace/here.txt".to_string());
        let fs = FakeFs { present };
        let findings = audit_grants(&grants, &policy, &fs);
        assert!(findings.iter().all(|f| f.code != "BH-AGT-004"));
    }

    #[test]
    fn not_dead_when_no_managed_paths() {
        // No /home/nixp or /workspace path → never BH-AGT-004.
        let grants = vec![grant("Bash(git status)", "/f")];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        assert!(findings.iter().all(|f| f.code != "BH-AGT-004"));
    }

    #[test]
    fn dead_only_if_all_paths_missing() {
        // One present, one missing → NOT dead (lossless).
        let grants = vec![grant(
            "Bash(diff /workspace/a.txt /workspace/b.txt)",
            "/f",
        )];
        let policy = Policy::default();
        let mut present = HashSet::new();
        present.insert("/workspace/a.txt".to_string());
        let fs = FakeFs { present };
        let findings = audit_grants(&grants, &policy, &fs);
        assert!(findings.iter().all(|f| f.code != "BH-AGT-004"));
    }

    #[test]
    fn duplicate_detector() {
        let grants = vec![
            grant("Bash(ls)", "/f"),
            grant("Bash(ls)", "/f"),
        ];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        assert_eq!(findings.iter().filter(|f| f.code == "BH-AGT-006").count(), 1);
    }

    #[test]
    fn tmp_detector() {
        let grants = vec![grant("Bash(cat /tmp/xyz)", "/f")];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        assert_eq!(findings.iter().filter(|f| f.code == "BH-AGT-005").count(), 1);
    }

    #[test]
    fn unbounded_wildcard() {
        let grants = vec![grant("Bash(*)", "/f")];
        let policy = Policy::default();
        let fs = FakeFs { present: HashSet::new() };
        let findings = audit_grants(&grants, &policy, &fs);
        assert_eq!(findings.iter().filter(|f| f.code == "BH-AGT-007").count(), 1);
    }

    #[test]
    fn deny_rules_are_not_grants() {
        // A deny[] entry hardens the file; it must never trip the over-grant
        // checks (BH-AGT-001 / BH-AGT-002 / BH-AGT-007) that read it as a capability.
        let deny = |raw: &str| {
            Grant::parse(
                raw,
                "claude",
                PathBuf::from("/f"),
                true,
                &ClassifyExtras::default(),
            )
        };
        let grants = vec![
            deny("Bash(sudo *)"),
            deny("Bash(rm -rf /*)"),
            deny("Bash(*)"),
            grant("Bash(ls -la)", "/f"),
        ];
        let mut policy = Policy::default();
        policy.deny.push("rm -rf".to_string());
        let findings = audit_grants(&grants, &policy, &FakeFs { present: HashSet::new() });
        for code in ["BH-AGT-001", "BH-AGT-002", "BH-AGT-007"] {
            assert!(
                findings.iter().all(|f| f.code != code),
                "{code} fired on a deny[] rule: {findings:?}"
            );
        }
    }

    #[test]
    fn accept_pattern_marks_finding_accepted() {
        // A dangerous sudo grant fires BH-AGT-001; an accept[] pattern covering it
        // marks the finding accepted (still present, but flagged for suppression).
        let grants = vec![grant("Bash(sudo -n ss -ltnp)", "/f")];
        let mut policy = Policy::default();
        let findings = audit_grants(&grants, &policy, &FakeFs { present: HashSet::new() });
        let f001: Vec<&Finding> = findings.iter().filter(|f| f.code == "BH-AGT-001").collect();
        assert_eq!(f001.len(), 1);
        assert!(!f001[0].accepted, "unaccepted by default");

        policy.accept.push("Bash(sudo -n ss -ltnp)".to_string());
        let findings = audit_grants(&grants, &policy, &FakeFs { present: HashSet::new() });
        let f001: Vec<&Finding> = findings.iter().filter(|f| f.code == "BH-AGT-001").collect();
        assert_eq!(f001.len(), 1, "still tallied");
        assert!(f001[0].accepted, "now acknowledged via accept[]");
    }
}
