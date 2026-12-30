//! CLI handlers for the ported workspace crates:
//! - `bhote-agent-audit` (AI-agent permission config audit & repair)
//! - `bhote-secrets` (zero-network secrets scanner & VCS hygiene)
//! - `bhote-posture` (declarative host-posture policy evaluator)

use anyhow::Result;
use bhote_agent_audit::ConfigAdapter;
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn cmd_agent_audit(
    home: Option<PathBuf>,
    policy_path: Option<PathBuf>,
    fix: bool,
    json: bool,
) -> Result<ExitCode> {
    let policy = bhote_agent_audit::Policy::resolve(policy_path.as_deref())?;
    let extras = bhote_agent_audit::extras_from(&policy);

    let adapters: Vec<Box<dyn ConfigAdapter>> = match home {
        Some(h) => vec![
            Box::new(bhote_agent_audit::ClaudeAdapter {
                workspace_root: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                home: Some(h.clone()),
            }),
            Box::new(bhote_agent_audit::CeceAdapter { home: Some(h.clone()) }),
            Box::new(bhote_agent_audit::OpencodeAdapter { home: Some(h) }),
        ],
        None => bhote_agent_audit::adapters(),
    };

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut all_grants = Vec::new();
    for adapter in &adapters {
        for path in adapter.discover() {
            if policy.excludes(&path) {
                continue;
            }
            let grants = adapter.parse(&path, &extras)?;
            files.push((adapter.agent().to_string(), path));
            all_grants.extend(grants);
        }
    }

    let probe = bhote_agent_audit::FsProbe;
    let findings = bhote_agent_audit::audit_grants(&all_grants, &policy, &probe);
    let active_findings: Vec<_> = findings.iter().filter(|f| !f.accepted).collect();

    let mut repaired = 0usize;
    if fix && !active_findings.is_empty() {
        let drop_set: HashSet<(PathBuf, String)> = active_findings
            .iter()
            .map(|f| (f.source.clone(), f.rule.clone()))
            .collect();
        for (agent, path) in &files {
            let keep: Vec<_> = all_grants
                .iter()
                .filter(|g| &g.source == path && !drop_set.contains(&(g.source.clone(), g.raw_rule.clone())))
                .cloned()
                .collect();
            let orig_count = all_grants.iter().filter(|g| &g.source == path).count();
            if keep.len() < orig_count
                && let Some(adapter) = adapters.iter().find(|a| a.agent() == agent)
            {
                adapter.write_fixed(path, &keep)?;
                repaired += orig_count - keep.len();
            }
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": active_findings.is_empty(),
                "files": files.len(),
                "grants": all_grants.len(),
                "repaired": repaired,
                "findings": findings,
            }))?
        );
    } else {
        println!(
            "agent-audit: {} file(s), {} grant(s), {} active finding(s){}",
            files.len(),
            all_grants.len(),
            active_findings.len(),
            if fix {
                format!(", {repaired} repaired")
            } else {
                String::new()
            }
        );
        for finding in &active_findings {
            println!(
                "  [{}] {} ({}) — {}",
                finding.code,
                finding.source.display(),
                finding.agent,
                finding.message
            );
        }
    }

    if active_findings.is_empty() || (fix && repaired > 0) {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

pub fn cmd_scan_secrets(path: PathBuf, vcs: bool, json: bool, strict: bool) -> Result<ExitCode> {
    let scanner = bhote_secrets::SecretsScanner::new();
    let scan = if path.is_file() {
        let findings = scanner.scan_file(&path, &path);
        bhote_secrets::SecretsScan {
            findings,
            too_large: Vec::new(),
            ceiling: 0,
        }
    } else {
        scanner.scan_directory_report(&path)
    };

    let vcs_findings = if vcs && path.is_dir() {
        bhote_secrets::VcsAuditor::new().audit(&path)
    } else {
        Vec::new()
    };

    let total = scan.findings.len() + vcs_findings.len();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": total == 0,
                "secrets": scan.findings,
                "incomplete_reason": scan.incomplete_reason(),
                "vcs": vcs_findings,
            }))?
        );
    } else {
        println!(
            "scan-secrets: {} secret finding(s), {} vcs finding(s)",
            scan.findings.len(),
            vcs_findings.len()
        );
        for f in &scan.findings {
            println!("  [{}] {}:{} — {}", f.rule_id, f.file, f.line, f.description);
        }
        for v in &vcs_findings {
            println!("  [{}] {} — {}", v.rule_id, v.file, v.description);
        }
    }

    if strict && total > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub fn cmd_posture(policy_dir: PathBuf, json: bool, strict: bool) -> Result<ExitCode> {
    let policies = bhote_posture::load_policy_dir(&policy_dir)?;
    let state = bhote_posture::SystemState::capture();
    let results = bhote_posture::check(&policies, &state);
    let failed = results.iter().filter(|r| !r.passed).count();

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": failed == 0,
                "policies": policies.len(),
                "checks": results.len(),
                "failed": failed,
                "results": results,
            }))?
        );
    } else {
        println!(
            "posture: {} policy file(s), {} check(s), {} failed",
            policies.len(),
            results.len(),
            failed
        );
        for r in &results {
            let status = if r.passed { "PASS" } else { "FAIL" };
            println!("  [{status}] ({}) {}", r.rule_kind, r.message);
        }
    }

    if strict && failed > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub fn cmd_observe(proc_root: PathBuf, json: bool, strict: bool) -> Result<ExitCode> {
    let source = bhote_observe::FsProcSource::new(&proc_root);
    let (tree, stats) = bhote_observe::build_tree_with_stats(&source)?;
    let findings = bhote_observe::verify(&tree, bhote_observe::EbpfProbeStatus::Inactive);
    let rollups = bhote_observe::compute_rollup(&tree);
    let activities = bhote_observe::group_activities(&rollups);

    let non_info = findings
        .iter()
        .filter(|f| !matches!(f.severity, bhote_observe::FindingSeverity::Info))
        .count();

    if json {
        let finding_rows: Vec<_> = findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "severity": format!("{:?}", f.severity).to_lowercase(),
                    "confidence": format!("{:?}", f.confidence).to_lowercase(),
                    "reason": f.reason,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": non_info == 0,
                "proc_root": proc_root,
                "processes": tree.processes.len(),
                "activities": activities.len(),
                "skipped_stat": stats.skipped_stat,
                "findings_count": findings.len(),
                "findings": finding_rows,
            }))?
        );
    } else {
        println!(
            "observe: {} process(es), {} activit(ies), {} verification finding(s) (skipped {})",
            tree.processes.len(),
            activities.len(),
            findings.len(),
            stats.skipped_stat
        );
        for f in &findings {
            println!("  [{:?}] {}", f.severity, f.reason);
        }
    }

    if strict && non_info > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}
