//! `bhote doctor` — probe Linux sandbox prerequisites and installed systemd
//! units, producing machine-readable (JSON) or human diagnostics.

use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const SCHEMA: &str = "bhote.doctor.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: String,
    pub status: Status,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub schema: &'static str,
    pub ok: bool,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone)]
pub struct Facts {
    pub os: String,
    pub arch: String,
    pub kernel: String,
    pub landlock: Result<u32, i32>,
    pub seccomp_supported: bool,
    pub max_user_namespaces: Option<u64>,
    pub unprivileged_userns_clone: Option<bool>,
    pub cgroup_controllers: Option<Vec<String>>,
    pub is_root: bool,
    pub current_exe: String,
    pub systemd_units: Vec<UnitAudit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnitAudit {
    pub path: String,
    pub kind: String,
    pub exists: bool,
    pub issues: Vec<String>,
}

fn check(id: &str, status: Status, summary: impl Into<String>, detail: Option<String>) -> Check {
    Check {
        id: id.to_string(),
        status,
        summary: summary.into(),
        detail,
    }
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_u64(path: &str) -> Option<u64> {
    read_trim(path)?.parse().ok()
}

fn read_bool_zero(path: &str) -> Option<bool> {
    match read_trim(path)?.as_str() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn is_root() -> bool {
    fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
}

fn cgroup_controllers() -> Option<Vec<String>> {
    let raw = read_trim("/sys/fs/cgroup/cgroup.controllers")?;
    Some(
        raw.split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>(),
    )
}

pub fn collect_facts() -> Facts {
    let kernel = read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".to_string());
    let current_exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "<unknown>".to_string());
    Facts {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel,
        landlock: zandbox::landlock::abi_version(),
        seccomp_supported: zandbox::seccomp::is_supported(),
        max_user_namespaces: read_u64("/proc/sys/user/max_user_namespaces"),
        unprivileged_userns_clone: read_bool_zero("/proc/sys/kernel/unprivileged_userns_clone"),
        cgroup_controllers: cgroup_controllers(),
        is_root: is_root(),
        current_exe,
        systemd_units: Vec::new(),
    }
}

pub fn evaluate(facts: &Facts) -> Vec<Check> {
    let mut checks = Vec::new();

    checks.push(check(
        "host",
        Status::Pass,
        format!("{} {} (kernel {})", facts.os, facts.arch, facts.kernel),
        Some(format!("bhote executable: {}", facts.current_exe)),
    ));

    match facts.landlock {
        Ok(abi) if abi >= 1 => {
            let features = match abi {
                1 => "basic read/write allowlists",
                2 => "basic + REFER",
                3 => "basic + REFER + TRUNCATE",
                _ => "newer ABI (unknown rights are handled conservatively)",
            };
            checks.push(check(
                "landlock",
                Status::Pass,
                format!("Landlock ABI v{abi} available"),
                Some(features.to_string()),
            ));
        }
        Ok(abi) => checks.push(check(
            "landlock",
            Status::Fail,
            format!("unexpected Landlock ABI version {abi}"),
            Some("strict profiles cannot enforce filesystem allowlists".to_string()),
        )),
        Err(38) => checks.push(check(
            "landlock",
            Status::Fail,
            "Landlock not built into this kernel (ENOSYS)",
            Some("upgrade to Linux >= 5.13 with CONFIG_SECURITY_LANDLOCK".to_string()),
        )),
        Err(95) => checks.push(check(
            "landlock",
            Status::Fail,
            "Landlock disabled at boot (EOPNOTSUPP)",
            Some("check the landlock LSM in kernel command line".to_string()),
        )),
        Err(e) => checks.push(check(
            "landlock",
            Status::Fail,
            format!("Landlock probe failed (errno {e})"),
            None,
        )),
    }

    // Wave 3 mask availability: Landlock allowlist exclusion is the
    // enforcement mechanism; normalize bind-mounts / UTS hostname and
    // netns MAC/gateway hiding are not available yet and are reported
    // as such rather than implied.
    match facts.landlock {
        Ok(abi) if abi >= 1 => checks.push(check(
            "fingerprint_mask",
            Status::Pass,
            "fingerprint-mask enforceable via Landlock read allowlist",
            Some(
                "normalize bind-mounts + UTS hostname pending a zandbox bind API (originals denied meanwhile); netns MAC/gateway hiding pending egress veth/nft wiring"
                    .to_string(),
            ),
        )),
        _ => checks.push(check(
            "fingerprint_mask",
            Status::Warn,
            "fingerprint-mask cannot be enforced without Landlock",
            Some("masked profiles will fail closed at launch".to_string()),
        )),
    }

    if facts.seccomp_supported {
        checks.push(check(
            "seccomp",
            Status::Pass,
            "seccomp syscall filtering available",
            None,
        ));
    } else {
        checks.push(check(
            "seccomp",
            Status::Fail,
            "seccomp unsupported or disabled",
            Some("CONFIG_SECCOMP / CONFIG_SECCOMP_FILTER required".to_string()),
        ));
    }

    let userns_unavailable = facts.max_user_namespaces == Some(0)
        || facts.unprivileged_userns_clone == Some(false);
    match (&facts.max_user_namespaces, &facts.unprivileged_userns_clone) {
        (None, None) => checks.push(check(
            "userns",
            Status::Warn,
            "user namespace sysctls not found; cannot determine availability",
            Some("strict zandbox profiles require unprivileged user namespaces for non-root runs".to_string()),
        )),
        (None, Some(true)) => checks.push(check(
            "userns",
            Status::Pass,
            "user namespaces reported enabled (unprivileged_userns_clone=1)",
            Some("max_user_namespaces not exposed by this kernel".to_string()),
        )),
        _ if userns_unavailable && !facts.is_root => checks.push(check(
            "userns",
            Status::Fail,
            "unprivileged user namespaces are disabled",
            Some(format!(
                "max_user_namespaces={:?}, unprivileged_userns_clone={:?}",
                facts.max_user_namespaces, facts.unprivileged_userns_clone
            )),
        )),
        _ if userns_unavailable && facts.is_root => checks.push(check(
            "userns",
            Status::Warn,
            "unprivileged user namespaces are disabled (root can still run)",
            Some(format!(
                "max_user_namespaces={:?}, unprivileged_userns_clone={:?}",
                facts.max_user_namespaces, facts.unprivileged_userns_clone
            )),
        )),
        (Some(max), _) => checks.push(check(
            "userns",
            Status::Pass,
            format!("user namespaces available (max {max})"),
            None,
        )),
        _ => checks.push(check(
            "userns",
            Status::Warn,
            "user namespace availability could not be determined",
            Some(format!(
                "max_user_namespaces={:?}, unprivileged_userns_clone={:?}",
                facts.max_user_namespaces, facts.unprivileged_userns_clone
            )),
        )),
    }

    match &facts.cgroup_controllers {
        Some(controllers) => {
            let wanted = ["cpu", "memory", "pids"];
            let missing: Vec<&str> = wanted
                .iter()
                .copied()
                .filter(|c| !controllers.iter().any(|x| x == c))
                .collect();
            if missing.is_empty() {
                checks.push(check(
                    "cgroup_v2",
                    Status::Pass,
                    "cgroup v2 mounted with cpu, memory, and pids controllers",
                    None,
                ));
            } else {
                checks.push(check(
                    "cgroup_v2",
                    Status::Warn,
                    format!("cgroup v2 missing controllers: {}", missing.join(", ")),
                    Some("cgroup limits are optional; profiles still enforce Landlock/seccomp".to_string()),
                ));
            }
        }
        None => checks.push(check(
            "cgroup_v2",
            Status::Warn,
            "cgroup v2 hierarchy not detected at /sys/fs/cgroup",
            Some("cgroup limits in profiles will be skipped or refused in strict mode".to_string()),
        )),
    }

    for unit in &facts.systemd_units {
        let id = format!("systemd:{}", unit.path);
        if !unit.exists {
            checks.push(check(
                &id,
                Status::Fail,
                format!("{} ({}) is missing", unit.path, unit.kind),
                None,
            ));
        } else if unit.issues.is_empty() {
            checks.push(check(
                &id,
                Status::Pass,
                format!("{} ({}) looks sane", unit.path, unit.kind),
                None,
            ));
        } else {
            checks.push(check(
                &id,
                Status::Fail,
                format!("{} ({}) has {} issue(s)", unit.path, unit.kind, unit.issues.len()),
                Some(unit.issues.join("; ")),
            ));
        }
    }

    checks
}

pub fn report(checks: Vec<Check>) -> DoctorReport {
    let pass = checks.iter().filter(|c| c.status == Status::Pass).count();
    let warn = checks.iter().filter(|c| c.status == Status::Warn).count();
    let fail = checks.iter().filter(|c| c.status == Status::Fail).count();
    DoctorReport {
        schema: SCHEMA,
        ok: fail == 0,
        pass,
        warn,
        fail,
        checks,
    }
}

pub fn to_json(doc: &DoctorReport) -> String {
    serde_json::to_string_pretty(doc).unwrap_or_else(|_| "{}".to_string())
}

pub fn render_text(doc: &DoctorReport) -> String {
    let mut out = String::new();
    for c in &doc.checks {
        let label = match c.status {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        };
        out.push_str(&format!("[{label}] {}: {}", c.id, c.summary));
        if let Some(detail) = &c.detail {
            out.push_str(&format!(" ({detail})"));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "doctor: {} pass, {} warn, {} fail — {}\n",
        doc.pass,
        doc.warn,
        doc.fail,
        if doc.ok { "healthy" } else { "UNHEALTHY" }
    ));
    out
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn executable_exists(path: &str) -> bool {
    let p = Path::new(path);
    match fs::metadata(p) {
        Ok(m) => {
            use std::os::unix::fs::PermissionsExt;
            m.is_file() && (m.permissions().mode() & 0o111 != 0)
        }
        Err(_) => false,
    }
}

fn audit_exec_start(path: &Path, line: &str, issues: &mut Vec<String>) {
    // systemd prefixes: "-" ignore failure, "@" argv0, ":" no env var
    // expansion, "+" full privileges.
    let cmd = line
        .trim()
        .trim_start_matches(['-', '@', ':', '+'])
        .trim();
    if cmd.is_empty() {
        issues.push(format!("{} has an empty ExecStart", path.display()));
        return;
    }
    let words = split_shell_words(cmd);
    let Some(first) = words.first() else {
        issues.push(format!("{} has an empty ExecStart", path.display()));
        return;
    };
    let mut executables = vec![first.clone()];
    if Path::new(first).file_name().and_then(|s| s.to_str()) == Some("sh")
        && words.len() >= 3
        && words[1] == "-c"
    {
        let inner = &words[2];
        let inner_words = split_shell_words(inner);
        if let Some(inner_exe) = inner_words.first()
            && Path::new(inner_exe).is_absolute()
        {
            executables.push(inner_exe.clone());
        }
    }
    for exe in executables {
        if !exe.starts_with('/') {
            // Relative commands rely on systemd's fixed PATH; validate the
            // common case via PATH lookup below.
            let found = std::env::var_os("PATH")
                .map(|p| {
                    std::env::split_paths(&p).any(|dir| {
                        let candidate = dir.join(&exe);
                        executable_exists(&candidate.to_string_lossy())
                    })
                })
                .unwrap_or(false);
            if !found {
                issues.push(format!("{}: executable `{exe}` not found on PATH", path.display()));
            }
        } else if !executable_exists(&exe) {
            issues.push(format!("{}: executable `{exe}` missing or not executable", path.display()));
        }
    }
}

fn audit_unit_file(path: &Path) -> UnitAudit {
    let kind = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("unit")
        .to_string();
    let display = path.display().to_string();
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            return UnitAudit {
                path: display,
                kind,
                exists: false,
                issues: vec![format!("unreadable: {e}")],
            };
        }
    };
    let mut issues = Vec::new();
    let mut has_service = false;
    let mut exec_starts = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line == "[Service]" {
            has_service = true;
        }
        if let Some(rest) = line.strip_prefix("ExecStart=") {
            exec_starts.push(rest.to_string());
        }
    }
    if kind == "service" {
        if !has_service {
            issues.push("missing [Service] section".to_string());
        }
        if exec_starts.is_empty() {
            issues.push("missing ExecStart=".to_string());
        }
        for line in &exec_starts {
            audit_exec_start(path, line, &mut issues);
        }
    }
    // Reject obvious unsafeties in service units: no NewPrivileges / etc. is
    // a hardening warning, not a correctness failure, so leave to operators.
    UnitAudit {
        path: display,
        kind,
        exists: true,
        issues,
    }
}

pub fn audit_systemd(dirs: &[PathBuf]) -> Vec<UnitAudit> {
    let mut paths = BTreeSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let is_bhote_unit = name.starts_with("bhote")
                && (name.ends_with(".service") || name.ends_with(".timer"));
            if is_bhote_unit && path.is_file() {
                paths.insert(path);
            }
        }
    }
    paths.into_iter().map(|p| audit_unit_file(&p)).collect()
}

pub fn default_systemd_dirs() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/etc/systemd/system"),
        PathBuf::from("/usr/lib/systemd/system"),
        PathBuf::from("/lib/systemd/system"),
    ]
}

pub fn run(systemd_dirs: &[PathBuf], json: bool, strict: bool) -> Result<(bool, String)> {
    let mut facts = collect_facts();
    facts.systemd_units = audit_systemd(systemd_dirs);
    let checks = evaluate(&facts);
    let doc = report(checks);
    let output = if json {
        to_json(&doc)
    } else {
        render_text(&doc)
    };
    let unhealthy = !doc.ok || (strict && doc.warn > 0);
    Ok((unhealthy, output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn healthy_facts() -> Facts {
        Facts {
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel: "6.8.0-test".into(),
            landlock: Ok(4),
            seccomp_supported: true,
            max_user_namespaces: Some(15000),
            unprivileged_userns_clone: Some(true),
            cgroup_controllers: Some(vec![
                "cpuset".into(),
                "cpu".into(),
                "io".into(),
                "memory".into(),
                "pids".into(),
            ]),
            is_root: false,
            current_exe: "/usr/local/bin/bhote".into(),
            systemd_units: Vec::new(),
        }
    }

    #[test]
    fn healthy_host_passes_all() {
        let checks = evaluate(&healthy_facts());
        assert!(checks.iter().all(|c| c.status == Status::Pass), "{checks:?}");
        assert!(checks.iter().any(|c| c.id == "fingerprint_mask"));
        let doc = report(checks);
        assert!(doc.ok);
        assert!(doc.fail == 0 && doc.warn == 0);
    }

    #[test]
    fn missing_landlock_and_seccomp_fail() {
        let mut facts = healthy_facts();
        facts.landlock = Err(38);
        facts.seccomp_supported = false;
        let checks = evaluate(&facts);
        assert_eq!(
            checks.iter().find(|c| c.id == "landlock").unwrap().status,
            Status::Fail
        );
        assert!(checks
            .iter()
            .find(|c| c.id == "landlock")
            .unwrap()
            .summary
            .contains("ENOSYS"));
        assert_eq!(
            checks.iter().find(|c| c.id == "seccomp").unwrap().status,
            Status::Fail
        );
        assert!(!report(checks).ok);
    }

    #[test]
    fn userns_disabled_fails_non_root_but_only_warns_root() {
        let mut facts = healthy_facts();
        facts.max_user_namespaces = Some(0);
        facts.unprivileged_userns_clone = Some(false);
        let non_root = evaluate(&facts);
        assert_eq!(
            non_root.iter().find(|c| c.id == "userns").unwrap().status,
            Status::Fail
        );
        facts.is_root = true;
        let root = evaluate(&facts);
        assert_eq!(
            root.iter().find(|c| c.id == "userns").unwrap().status,
            Status::Warn
        );
        assert!(report(root).ok);
    }

    #[test]
    fn missing_cgroup_and_userns_sysctls_are_warnings() {
        let mut facts = healthy_facts();
        facts.cgroup_controllers = None;
        facts.max_user_namespaces = None;
        facts.unprivileged_userns_clone = None;
        let checks = evaluate(&facts);
        assert_eq!(
            checks.iter().find(|c| c.id == "userns").unwrap().status,
            Status::Warn
        );
        assert_eq!(
            checks.iter().find(|c| c.id == "cgroup_v2").unwrap().status,
            Status::Warn
        );
        let doc = report(checks);
        assert!(doc.ok);
        assert_eq!(doc.warn, 2);
    }

    #[test]
    fn systemd_unit_audit_flags_missing_binary_and_execstart() {
        let dir = std::env::temp_dir().join(format!("bhote-doctor-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let good_bin = dir.join("bhote-bin");
        {
            let mut f = fs::File::create(&good_bin).unwrap();
            f.write_all(b"#!/bin/sh\n").unwrap();
            let mut perms = f.metadata().unwrap().permissions();
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o755);
            fs::set_permissions(&good_bin, perms).unwrap();
        }
        let good_unit = dir.join("bhote-good.service");
        fs::write(
            &good_unit,
            format!(
                "[Service]\nExecStart={} run --profile /etc/bhote/p.json\n",
                good_bin.display()
            ),
        )
        .unwrap();
        let bad_unit = dir.join("bhote-bad.service");
        fs::write(&bad_unit, "[Service]\nExecStart=/nonexistent/bhote scan\n").unwrap();
        let no_exec = dir.join("bhote-empty.service");
        fs::write(&no_exec, "[Unit]\nDescription=broken\n").unwrap();
        let timer = dir.join("bhote.timer");
        fs::write(&timer, "[Timer]\nOnCalendar=daily\n").unwrap();
        // Unrelated units must be ignored.
        fs::write(dir.join("other.service"), "[Service]\nExecStart=/nope\n").unwrap();

        let mut units = audit_systemd(std::slice::from_ref(&dir));
        units.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(units.len(), 4);
        let by_name = |name: &str| {
            units
                .iter()
                .find(|u| Path::new(&u.path).file_name().unwrap() == name)
                .unwrap()
        };
        assert!(by_name("bhote-good.service").issues.is_empty(), "{:?}", by_name("bhote-good.service"));
        assert!(by_name("bhote-bad.service")
            .issues
            .iter()
            .any(|i| i.contains("missing or not executable")));
        assert!(by_name("bhote-empty.service")
            .issues
            .iter()
            .any(|i| i.contains("ExecStart")));
        assert!(by_name("bhote.timer").issues.is_empty());

        let mut facts = healthy_facts();
        facts.systemd_units = units;
        let checks = evaluate(&facts);
        let doc = report(checks);
        assert!(!doc.ok);
        assert!(doc.fail >= 2);
        let text = render_text(&doc);
        assert!(text.contains("systemd:"));
        let json: serde_json::Value = serde_json::from_str(&to_json(&doc)).unwrap();
        assert_eq!(json["schema"], "bhote.doctor.v1");
        assert_eq!(json["ok"], false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_prefix_and_sh_c_exec_are_audited() {
        let mut issues = Vec::new();
        audit_exec_start(
            Path::new("test.service"),
            "-/bin/sh -c '/nonexistent/bhote pack --watch'",
            &mut issues,
        );
        assert!(issues
            .iter()
            .any(|i| i.contains("/nonexistent/bhote")));
        let mut ok_issues = Vec::new();
        audit_exec_start(
            Path::new("test.service"),
            "/bin/sh",
            &mut ok_issues,
        );
        assert!(ok_issues.is_empty(), "{ok_issues:?}");
    }
}
