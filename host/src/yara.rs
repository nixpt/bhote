//! Optional YARA-X bridge (`--features yara`): compile operator-supplied
//! YARA rules with the pure-Rust `yara-x` crate and scan files/directories,
//! emitting the standard bhote `{ ok, findings }` JSON report shape so the
//! output feeds `bhote report` and `--strict` CI gates unchanged.
//!
//! The default build excludes this module and the `yara-x` dependency
//! entirely; the zero-network Crush capsules are unaffected either way
//! (rules are local files, scanning is local, nothing is fetched).
//!
//! Fail-closed choices:
//! - any rule compile error aborts the scan (no partial ruleset),
//! - a missing `--rules` or target path is an error, not a skip,
//! - unreadable files and scan errors (e.g. timeout) become `high`
//!   findings instead of being silently passed over.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

/// Cap on pattern matches listed per finding, so a rule matching a
/// high-frequency string cannot flood the report.
const MAX_MATCHES_IN_EVIDENCE: usize = 8;

fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
}

fn collect_files(dir: &Path, keep: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("read directory {}", dir.display()))?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<_>>()?;
    entries.sort();
    for path in entries {
        let ft = fs::symlink_metadata(&path)
            .with_context(|| format!("stat {}", path.display()))?
            .file_type();
        if ft.is_dir() {
            collect_files(&path, keep, out)?;
        } else if (ft.is_file() || ft.is_symlink()) && keep(&path) {
            // Symlinked files are scanned through the link (a bundle can
            // hide a payload behind one); symlinked dirs are not recursed,
            // so link cycles cannot hang the walk.
            out.push(path);
        }
    }
    Ok(())
}

/// Expand `--rules` arguments (files, or directories searched recursively
/// for `*.yar`/`*.yara`) into a sorted rule-file list.
fn collect_rule_files(rules: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for r in rules {
        if r.is_dir() {
            let before = files.len();
            collect_files(r, &is_rule_file, &mut files)?;
            if files.len() == before {
                bail!("no .yar/.yara rule files found under {}", r.display());
            }
        } else if r.is_file() {
            files.push(r.clone());
        } else {
            bail!("rules path {} does not exist", r.display());
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        bail!("no YARA rule files given (pass --rules <file|dir>)");
    }
    Ok(files)
}

/// Expand target arguments (files, or directories walked recursively)
/// into a sorted file list.
fn collect_targets(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            collect_files(p, &|_| true, &mut files)?;
        } else if p.is_file() {
            files.push(p.clone());
        } else {
            bail!("target path {} does not exist", p.display());
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

/// Compile every rule file into one ruleset (single namespace, like the
/// `yara` CLI default, so rules may reference each other across files).
/// Any compile error aborts: a partially-loaded ruleset must never scan.
fn compile_rules(rule_files: &[PathBuf]) -> Result<Rules> {
    let mut compiler = Compiler::new();
    for f in rule_files {
        let src = fs::read_to_string(f).with_context(|| format!("read rules {}", f.display()))?;
        compiler
            .add_source(SourceCode::from(src.as_str()).with_origin(f.display().to_string()))
            .map_err(|e| anyhow::anyhow!("compile rules {}: {e}", f.display()))?;
    }
    for w in compiler.warnings() {
        eprintln!("bhote: yara warning: {w}");
    }
    Ok(compiler.build())
}

/// Severity for a match: the rule's `severity` metadata when it names a
/// known bhote level, otherwise `high` (a YARA hit is a gate-worthy
/// finding unless the rule author said otherwise).
fn severity_of<'r>(metadata: impl Iterator<Item = (&'r str, MetaValue<'r>)>) -> &'static str {
    for (key, value) in metadata {
        if key == "severity"
            && let MetaValue::String(s) = value
        {
            return match s.to_ascii_lowercase().as_str() {
                "critical" => "critical",
                "high" => "high",
                "medium" => "medium",
                "low" => "low",
                _ => "high",
            };
        }
    }
    "high"
}

/// Scan `paths` against the rules in `rules`, returning the bhote report
/// value: `{ ok, files_scanned, rules_files, findings }` where each match
/// is `{ kind: "yara_match", severity, path, evidence }`. `ok` is false
/// when any finding is `high`/`critical` (same rule as `bhote report`).
pub fn scan(rules: &[PathBuf], paths: &[PathBuf], timeout: Duration) -> Result<Value> {
    let rule_files = collect_rule_files(rules)?;
    let compiled = compile_rules(&rule_files)?;
    let targets = collect_targets(paths)?;

    let mut scanner = Scanner::new(&compiled);
    scanner.set_timeout(timeout);
    scanner.max_matches_per_pattern(MAX_MATCHES_IN_EVIDENCE + 1);

    let mut findings = Vec::new();
    for target in &targets {
        let results = match scanner.scan_file(target) {
            Ok(r) => r,
            Err(e) => {
                findings.push(json!({
                    "kind": "yara_scan_error",
                    "severity": "high",
                    "path": target,
                    "evidence": format!("yara-x scan failed: {e}"),
                }));
                continue;
            }
        };
        for rule in results.matching_rules() {
            let qualified = if rule.namespace() == "default" {
                rule.identifier().to_string()
            } else {
                format!("{}:{}", rule.namespace(), rule.identifier())
            };
            let mut matches = Vec::new();
            for pattern in rule.patterns() {
                for m in pattern.matches() {
                    if matches.len() < MAX_MATCHES_IN_EVIDENCE {
                        matches.push(format!("{}@{}", pattern.identifier(), m.range().start));
                    }
                }
            }
            let evidence = if matches.is_empty() {
                format!("rule `{qualified}` matched")
            } else {
                format!("rule `{qualified}` matched ({})", matches.join(", "))
            };
            findings.push(json!({
                "kind": "yara_match",
                "severity": severity_of(rule.metadata()),
                "path": target,
                "evidence": evidence,
            }));
        }
    }

    let ok = !findings.iter().any(|f| {
        matches!(
            f.get("severity").and_then(Value::as_str),
            Some("high" | "critical")
        )
    });
    Ok(json!({
        "ok": ok,
        "files_scanned": targets.len(),
        "rules_files": rule_files.len(),
        "findings": findings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("bhote-yara-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    const RULES: &str = r#"
rule suspicious_payload {
    meta:
        severity = "critical"
    strings:
        $a = "eval(atob("
    condition:
        $a
}
rule benign_marker {
    meta:
        severity = "low"
    strings:
        $b = "hello bhote"
    condition:
        $b
}
rule unrated {
    strings:
        $c = "machine-id"
    condition:
        $c
}
"#;

    #[test]
    fn scan_reports_matches_with_metadata_severity() {
        let base = temp_dir("match");
        let rules = base.join("rules.yar");
        fs::write(&rules, RULES).unwrap();
        let bundle = base.join("bundle");
        fs::create_dir_all(bundle.join("sub")).unwrap();
        fs::write(bundle.join("evil.js"), "x = eval(atob('zz'))").unwrap();
        fs::write(bundle.join("sub/clean.js"), "hello bhote").unwrap();
        fs::write(bundle.join("fp.js"), "read /etc/machine-id").unwrap();

        let report = scan(&[rules], &[bundle], Duration::from_secs(10)).unwrap();
        assert_eq!(report["files_scanned"], 3);
        assert_eq!(report["rules_files"], 1);
        assert_eq!(report["ok"], false);
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 3);
        let by_kind_sev: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| (f["kind"].as_str().unwrap(), f["severity"].as_str().unwrap()))
            .collect();
        assert!(by_kind_sev.contains(&("yara_match", "critical")));
        assert!(by_kind_sev.contains(&("yara_match", "low")));
        // No severity metadata defaults to high.
        assert!(by_kind_sev.contains(&("yara_match", "high")));
        let evil = findings
            .iter()
            .find(|f| f["severity"] == "critical")
            .unwrap();
        assert!(
            evil["evidence"]
                .as_str()
                .unwrap()
                .contains("suspicious_payload")
        );
        assert!(evil["evidence"].as_str().unwrap().contains("$a@"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clean_scan_is_ok_and_rules_dir_is_walked() {
        let base = temp_dir("clean");
        let rules_dir = base.join("rules");
        fs::create_dir_all(rules_dir.join("nested")).unwrap();
        fs::write(rules_dir.join("nested/a.yara"), RULES).unwrap();
        fs::write(rules_dir.join("ignore.txt"), "not a rule").unwrap();
        let target = base.join("clean.txt");
        fs::write(&target, "nothing to see here").unwrap();

        let report = scan(&[rules_dir], &[target], Duration::from_secs(10)).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["rules_files"], 1);
        assert!(report["findings"].as_array().unwrap().is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bad_rules_and_missing_paths_fail_closed() {
        let base = temp_dir("bad");
        let rules = base.join("broken.yar");
        fs::write(&rules, "rule broken { condition: nope }").unwrap();
        let target = base.join("f.txt");
        fs::write(&target, "x").unwrap();
        assert!(
            scan(
                &[rules],
                std::slice::from_ref(&target),
                Duration::from_secs(10)
            )
            .is_err()
        );
        assert!(
            scan(
                &[base.join("missing.yar")],
                std::slice::from_ref(&target),
                Duration::from_secs(10)
            )
            .is_err()
        );
        let good = base.join("good.yar");
        fs::write(&good, RULES).unwrap();
        assert!(
            scan(
                &[good],
                &[base.join("missing-target")],
                Duration::from_secs(10)
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&base);
    }
}
