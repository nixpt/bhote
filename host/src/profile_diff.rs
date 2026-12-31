//! Security-posture diff for emitted `bhote.zandbox_profile.v1` JSON profiles.
//!
//! The diff is intentionally semantic rather than textual: widening a profile
//! (more writable paths, less isolation, looser limits) is separated from
//! narrowing it so CI can gate on regressions while still showing benign
//! metadata changes.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;

const SCHEMA_V1: &str = "bhote.zandbox_profile.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub field: String,
    pub before: Value,
    pub after: Value,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub schema: &'static str,
    pub ok: bool,
    pub before_target: String,
    pub after_target: String,
    pub widened: Vec<Change>,
    pub narrowed: Vec<Change>,
    pub changed: Vec<Change>,
}

impl DiffReport {
    pub fn has_widening(&self) -> bool {
        !self.widened.is_empty()
    }
}

const KNOWN_FIELDS: &[&str] = &[
    "schema",
    "target",
    "min_zandbox_version",
    "advisory_avoid",
    "mode",
    "net_ns",
    "egress_mode",
    "allow_egress",
    "upload_warn_mb",
    "upload_limit_mb",
    "allow_unix_sockets",
    "readonly_root",
    "allow_read",
    "allow_write",
    "deny_read",
    "allow_exec",
    "seccomp",
    "drop_capabilities",
    "namespaces",
    "env_clear",
    "env_allow",
    "path_env",
    "cgroup",
    "fingerprint_mask",
];

fn str_list(obj: &Map<String, Value>, key: &str) -> Result<Vec<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("profile field `{key}` must contain strings"))
            })
            .collect(),
        Some(_) => bail!("profile field `{key}` must be an array"),
    }
}

fn bool_field(obj: &Map<String, Value>, key: &str) -> Result<bool> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => bail!("profile field `{key}` must be a boolean"),
    }
}

fn opt_u64(cg: &Map<String, Value>, key: &str) -> Result<Option<u64>> {
    match cg.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("cgroup.{key} must be a non-negative integer")),
    }
}

fn normalize_path(p: &str) -> String {
    let trimmed = p.trim();
    if trimmed.len() > 1 {
        trimmed.trim_end_matches('/').to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique(mut items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    items.retain(|item| seen.insert(item.clone()));
    items
}

fn path_widening(
    key: &str,
    before: &[String],
    after: &[String],
    widen_added: bool,
    reason: &'static str,
) -> (Vec<Change>, Vec<Change>) {
    let old: BTreeSet<String> = before.iter().map(|s| normalize_path(s)).collect();
    let new: BTreeSet<String> = after.iter().map(|s| normalize_path(s)).collect();
    let added = unique(new.difference(&old).cloned().collect());
    let removed = unique(old.difference(&new).cloned().collect());
    let (widen_list, narrow_list) = if widen_added {
        (added, removed)
    } else {
        (removed, added)
    };
    let mut widened = Vec::new();
    let mut narrowed = Vec::new();
    for item in widen_list {
        let (b, a) = if widen_added {
            (json!(false), json!(true))
        } else {
            (json!(true), json!(false))
        };
        widened.push(Change {
            field: key.to_string(),
            before: b,
            after: a,
            reason: format!("{reason}: {item}"),
        });
    }
    for item in narrow_list {
        let (b, a) = if widen_added {
            (json!(true), json!(false))
        } else {
            (json!(false), json!(true))
        };
        narrowed.push(Change {
            field: key.to_string(),
            before: b,
            after: a,
            reason: format!("{reason}: {item}"),
        });
    }
    (widened, narrowed)
}

fn seccomp_rank(mode: &str) -> Result<u8> {
    match mode {
        "off" | "none" => Ok(0),
        // zandbox's application set is the default one plus every socket
        // call, so it is the looser of the two.
        "application" => Ok(1),
        "default" => Ok(2),
        "strict" => Ok(3),
        other => bail!("unknown seccomp mode `{other}` in profile"),
    }
}

fn egress_rank(mode: &str) -> Result<u8> {
    match mode {
        "proxy_allowlist" => Ok(0),
        "isolated" => Ok(1),
        other => bail!("unknown egress_mode `{other}` in profile"),
    }
}

fn version_tuple(v: &str) -> Option<(u64, u64, u64)> {
    let mut parts = v.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn compare_field(
    key: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    widened: &mut Vec<Change>,
    narrowed: &mut Vec<Change>,
    changed: &mut Vec<Change>,
) -> Result<()> {
    let old_v = before.get(key).cloned().unwrap_or(Value::Null);
    let new_v = after.get(key).cloned().unwrap_or(Value::Null);
    if old_v == new_v {
        return Ok(());
    }
    macro_rules! push_widen {
        ($reason:expr) => {
            widened.push(Change {
                field: key.to_string(),
                before: old_v.clone(),
                after: new_v.clone(),
                reason: $reason,
            })
        };
    }
    macro_rules! push_narrow {
        ($reason:expr) => {
            narrowed.push(Change {
                field: key.to_string(),
                before: old_v.clone(),
                after: new_v.clone(),
                reason: $reason,
            })
        };
    }
    macro_rules! push_changed {
        ($reason:expr) => {
            changed.push(Change {
                field: key.to_string(),
                before: old_v.clone(),
                after: new_v.clone(),
                reason: $reason,
            })
        };
    }
    match key {
        "net_ns" => {
            let old_b = bool_field(before, key)?;
            let new_b = bool_field(after, key)?;
            match (old_b, new_b) {
                (true, false) => push_widen!("network namespace isolation disabled".into()),
                (false, true) => push_narrow!("network namespace isolation enabled".into()),
                _ => push_changed!("net_ns changed".into()),
            }
        }
        "readonly_root" => {
            let old_b = bool_field(before, key)?;
            let new_b = bool_field(after, key)?;
            match (old_b, new_b) {
                (true, false) => push_widen!("root filesystem is no longer read-only".into()),
                (false, true) => push_narrow!("root filesystem became read-only".into()),
                _ => push_changed!("readonly_root changed".into()),
            }
        }
        "env_clear" => {
            // Absent means scrubbed (the host defaults env_clear
            // to true), so absent -> false is a widening and
            // absent -> true is no change in posture.
            let old_b = before.get(key).and_then(Value::as_bool).unwrap_or(true);
            let new_b = after.get(key).and_then(Value::as_bool).unwrap_or(true);
            match (old_b, new_b) {
                (true, false) => push_widen!(
                    "environment scrub removed: child inherits the caller environment".into()
                ),
                (false, true) => push_narrow!("environment clearing enabled".into()),
                _ => {}
            }
        }
        "env_allow" => {
            // Declared passthroughs into the scrubbed child
            // environment: each addition re-opens one variable
            // (a fingerprint field when it is a known marker),
            // each removal narrows.
            let old_allow: BTreeSet<String> = str_list(before, key)?.into_iter().collect();
            let new_allow: BTreeSet<String> = str_list(after, key)?.into_iter().collect();
            for name in new_allow.difference(&old_allow) {
                let reason = if crate::env_scrub::is_fingerprint_env(name) {
                    format!("environment passthrough added (fingerprint field): {name}")
                } else {
                    format!("environment passthrough added: {name}")
                };
                widened.push(Change {
                    field: key.to_string(),
                    before: json!(false),
                    after: json!(true),
                    reason,
                });
            }
            for name in old_allow.difference(&new_allow) {
                narrowed.push(Change {
                    field: key.to_string(),
                    before: json!(true),
                    after: json!(false),
                    reason: format!("environment passthrough removed: {name}"),
                });
            }
        }
        "seccomp" => {
            let old_s = old_v.as_str().unwrap_or("default");
            let new_s = new_v.as_str().unwrap_or("default");
            let old_r = seccomp_rank(old_s)?;
            let new_r = seccomp_rank(new_s)?;
            match new_r.cmp(&old_r) {
                std::cmp::Ordering::Less => push_widen!("seccomp policy loosened".into()),
                std::cmp::Ordering::Greater => push_narrow!("seccomp policy tightened".into()),
                std::cmp::Ordering::Equal => push_changed!("seccomp mode changed".into()),
            }
        }
        "egress_mode" => {
            let old_s = old_v.as_str().unwrap_or("");
            let new_s = new_v.as_str().unwrap_or("");
            let old_r = egress_rank(old_s)?;
            let new_r = egress_rank(new_s)?;
            match new_r.cmp(&old_r) {
                std::cmp::Ordering::Less => push_widen!("egress allowlist proxying enabled".into()),
                std::cmp::Ordering::Greater => push_narrow!("egress isolated from network".into()),
                std::cmp::Ordering::Equal => push_changed!("egress_mode changed".into()),
            }
        }
        "allow_write" | "allow_read" | "allow_exec" => {
            let (w, n) = path_widening(
                key,
                &str_list(before, key)?,
                &str_list(after, key)?,
                true,
                "filesystem access added",
            );
            widened.extend(w);
            narrowed.extend(n);
        }
        "deny_read" => {
            let (w, n) = path_widening(
                key,
                &str_list(before, key)?,
                &str_list(after, key)?,
                false,
                "read denial removed",
            );
            widened.extend(w);
            narrowed.extend(n);
        }
        "allow_egress" => {
            let (w, n) = path_widening(
                key,
                &str_list(before, key)?,
                &str_list(after, key)?,
                true,
                "egress destination added",
            );
            widened.extend(w);
            narrowed.extend(n);
        }
        "upload_limit_mb" | "upload_warn_mb" => {
            // Absent means no limit, and the built-in warning size. Zero
            // turns the warning off.
            let is_limit = key == "upload_limit_mb";
            let effective = |obj: &Map<String, Value>| -> Result<u64> {
                let value = match obj.get(key) {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(v.as_u64().ok_or_else(|| {
                        anyhow::anyhow!("profile field `{key}` must be a non-negative integer")
                    })?),
                };
                Ok(match value {
                    None if is_limit => u64::MAX,
                    None => crate::egress_run::DEFAULT_WARN_MB,
                    Some(0) if !is_limit => u64::MAX,
                    Some(n) => n,
                })
            };
            let what = if is_limit { "limit" } else { "warning" };
            match effective(after)?.cmp(&effective(before)?) {
                std::cmp::Ordering::Greater => {
                    push_widen!(format!("upload {what} raised or removed"))
                }
                std::cmp::Ordering::Less => push_narrow!(format!("upload {what} added or lowered")),
                std::cmp::Ordering::Equal => {}
            }
        }
        "allow_unix_sockets" => match (bool_field(before, key)?, bool_field(after, key)?) {
            (false, true) => push_widen!(
                "Unix sockets allowed: a host service can send data past the allowlist".into()
            ),
            (true, false) => push_narrow!("Unix sockets refused".into()),
            _ => {}
        },
        "drop_capabilities" => {
            // Despite the name, this is the `keep` allowlist passed to
            // zandbox: an empty list drops every capability.
            let old_caps: BTreeSet<String> =
                str_list(before, key)?.into_iter().collect();
            let new_caps: BTreeSet<String> =
                str_list(after, key)?.into_iter().collect();
            for cap in new_caps.difference(&old_caps) {
                widened.push(Change {
                    field: key.to_string(),
                    before: json!(false),
                    after: json!(true),
                    reason: format!("capability no longer dropped: {cap}"),
                });
            }
            for cap in old_caps.difference(&new_caps) {
                narrowed.push(Change {
                    field: key.to_string(),
                    before: json!(true),
                    after: json!(false),
                    reason: format!("capability now dropped: {cap}"),
                });
            }
        }
        "namespaces" => {
            let old_ns: BTreeSet<String> = str_list(before, key)?.into_iter().collect();
            let new_ns: BTreeSet<String> = str_list(after, key)?.into_iter().collect();
            for ns in old_ns.difference(&new_ns) {
                widened.push(Change {
                    field: key.to_string(),
                    before: json!(true),
                    after: json!(false),
                    reason: format!("namespace isolation removed: {ns}"),
                });
            }
            for ns in new_ns.difference(&old_ns) {
                narrowed.push(Change {
                    field: key.to_string(),
                    before: json!(false),
                    after: json!(true),
                    reason: format!("namespace isolation added: {ns}"),
                });
            }
        }
        "cgroup" => {
            let old_cg = before.get(key).and_then(Value::as_object);
            let new_cg = after.get(key).and_then(Value::as_object);
            for limit in ["pids_max", "memory_max_mb", "cpu_quota_pct"] {
                let old_l = match old_cg {
                    Some(m) => opt_u64(m, limit)?,
                    None => None,
                };
                let new_l = match new_cg {
                    Some(m) => opt_u64(m, limit)?,
                    None => None,
                };
                if old_l == new_l {
                    continue;
                }
                match (old_l, new_l) {
                    (Some(o), Some(n)) if n > o => widened.push(Change {
                        field: format!("cgroup.{limit}"),
                        before: json!(o),
                        after: json!(n),
                        reason: "cgroup limit raised".into(),
                    }),
                    (None, Some(n)) => narrowed.push(Change {
                        field: format!("cgroup.{limit}"),
                        before: Value::Null,
                        after: json!(n),
                        reason: "cgroup limit added".into(),
                    }),
                    (Some(o), None) => widened.push(Change {
                        field: format!("cgroup.{limit}"),
                        before: json!(o),
                        after: Value::Null,
                        reason: "cgroup limit removed (unlimited)".into(),
                    }),
                    (Some(_), Some(_)) => narrowed.push(Change {
                        field: format!("cgroup.{limit}"),
                        before: json!(old_l),
                        after: json!(new_l),
                        reason: "cgroup limit lowered".into(),
                    }),
                    (None, None) => {}
                }
            }
        }
        "min_zandbox_version" => match (
            old_v.as_str().and_then(version_tuple),
            new_v.as_str().and_then(version_tuple),
        ) {
            (Some(o), Some(n)) if n < o => {
                push_widen!("minimum zandbox version lowered".into())
            }
            (Some(o), Some(n)) if n > o => {
                push_narrow!("minimum zandbox version raised".into())
            }
            _ => push_changed!("min_zandbox_version changed".into()),
        },
        "fingerprint_mask" => {
            // Absent fragment = unmasked. Removing the fragment or
            // disabling it, opting a mask out, or dropping normalize
            // widens; the reverse narrows.
            let frag = |obj: &Map<String, Value>| {
                obj.get(key).and_then(Value::as_object).cloned().unwrap_or_default()
            };
            let (old_f, new_f) = (frag(before), frag(after));
            let enabled = |f: &Map<String, Value>| {
                f.get("enabled").and_then(Value::as_bool).unwrap_or(false)
            };
            match (enabled(&old_f), enabled(&new_f)) {
                (true, false) => push_widen!("fingerprint mask disabled".into()),
                (false, true) => push_narrow!("fingerprint mask enabled".into()),
                _ => {}
            }
            if enabled(&old_f) && enabled(&new_f) {
                let normalize = |f: &Map<String, Value>| {
                    f.get("normalize").and_then(Value::as_bool).unwrap_or(true)
                };
                match (normalize(&old_f), normalize(&new_f)) {
                    (true, false) => {
                        push_widen!("fingerprint normalize originals no longer denied".into())
                    }
                    (false, true) => {
                        push_narrow!("fingerprint normalize originals now denied".into())
                    }
                    _ => {}
                }
                // opt_out added = mask removed (widen); opt_in added =
                // mask added (narrow). path_widening's widen_added
                // flag carries exactly that distinction.
                let list = |f: &Map<String, Value>, k: &str| -> Result<Vec<String>> {
                    match f.get(k) {
                        None | Some(Value::Null) => Ok(Vec::new()),
                        Some(Value::Array(items)) => items
                            .iter()
                            .map(|v| {
                                v.as_str().map(str::to_string).ok_or_else(|| {
                                    anyhow::anyhow!("fingerprint_mask.{k} must contain strings")
                                })
                            })
                            .collect(),
                        Some(_) => bail!("fingerprint_mask.{k} must be an array"),
                    }
                };
                let (w, n) = path_widening(
                    key,
                    &list(&old_f, "opt_out")?,
                    &list(&new_f, "opt_out")?,
                    true,
                    "fingerprint mask opted out",
                );
                widened.extend(w);
                narrowed.extend(n);
                let (w, n) = path_widening(
                    key,
                    &list(&old_f, "opt_in")?,
                    &list(&new_f, "opt_in")?,
                    false,
                    "fingerprint mask opt-in removed",
                );
                widened.extend(w);
                narrowed.extend(n);
            }
        }
        _ => push_changed!("metadata changed".into()),
    }
    Ok(())
}

pub fn diff_profiles(before: &Value, after: &Value) -> Result<DiffReport> {
    let before_obj = before
        .as_object()
        .context("before profile must be a JSON object")?;
    let after_obj = after
        .as_object()
        .context("after profile must be a JSON object")?;
    for (label, obj) in [("before", before_obj), ("after", after_obj)] {
        match obj.get("schema").and_then(Value::as_str) {
            Some(SCHEMA_V1) => {}
            Some(other) => {
                bail!("{label} profile has unsupported schema `{other}` (expected `{SCHEMA_V1}`)")
            }
            None => bail!("{label} profile is missing `schema` (expected `{SCHEMA_V1}`)"),
        }
    }
    let target = |obj: &Map<String, Value>| {
        obj.get("target")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>")
            .to_string()
    };
    let mut widened = Vec::new();
    let mut narrowed = Vec::new();
    let mut changed = Vec::new();
    for key in KNOWN_FIELDS {
        if *key == "schema" {
            continue;
        }
        compare_field(
            key,
            before_obj,
            after_obj,
            &mut widened,
            &mut narrowed,
            &mut changed,
        )?;
    }
    let mut extra: BTreeSet<String> = BTreeSet::new();
    for obj in [before_obj, after_obj] {
        for key in obj.keys() {
            if !KNOWN_FIELDS.contains(&key.as_str()) {
                extra.insert(key.clone());
            }
        }
    }
    for key in extra {
        let old_v = before_obj.get(&key).cloned().unwrap_or(Value::Null);
        let new_v = after_obj.get(&key).cloned().unwrap_or(Value::Null);
        if old_v != new_v {
            changed.push(Change {
                field: key,
                before: old_v,
                after: new_v,
                reason: "unrecognized field changed".into(),
            });
        }
    }
    Ok(DiffReport {
        schema: "bhote.profile_diff.v1",
        ok: widened.is_empty(),
        before_target: target(before_obj),
        after_target: target(after_obj),
        widened,
        narrowed,
        changed,
    })
}

pub fn load_and_diff(before_path: &std::path::Path, after_path: &std::path::Path) -> Result<DiffReport> {
    let before: Value = serde_json::from_str(
        &fs::read_to_string(before_path)
            .with_context(|| format!("read {}", before_path.display()))?,
    )
    .with_context(|| format!("parse {} as JSON", before_path.display()))?;
    let after: Value = serde_json::from_str(
        &fs::read_to_string(after_path)
            .with_context(|| format!("read {}", after_path.display()))?,
    )
    .with_context(|| format!("parse {} as JSON", after_path.display()))?;
    diff_profiles(&before, &after)
}

pub fn render_text(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "profile diff: {} -> {}\n",
        report.before_target, report.after_target
    ));
    out.push_str(&format!(
        "widened: {}  narrowed: {}  other changes: {}\n",
        report.widened.len(),
        report.narrowed.len(),
        report.changed.len()
    ));
    if report.widened.is_empty()
        && report.narrowed.is_empty()
        && report.changed.is_empty()
    {
        out.push_str("profiles are equivalent in security posture\n");
        return out;
    }
    for (label, changes) in [
        ("WIDENED", &report.widened),
        ("NARROWED", &report.narrowed),
        ("CHANGED", &report.changed),
    ] {
        if changes.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{label}:\n"));
        for c in changes {
            out.push_str(&format!(
                "  - {}: {} -> {} ({})\n",
                c.field, c.before, c.after, c.reason
            ));
        }
    }
    if report.ok {
        out.push_str("\nresult: ok (no widening)\n");
    } else {
        out.push_str("\nresult: WIDENED (security posture weakened)\n");
    }
    out
}

pub fn to_json(report: &DiffReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Value {
        json!({
            "schema": "bhote.zandbox_profile.v1",
            "min_zandbox_version": "0.2.0",
            "target": "demo",
            "mode": "app",
            "net_ns": true,
            "egress_mode": "isolated",
            "allow_egress": [],
            "readonly_root": true,
            "allow_write": ["/var/lib/demo"],
            "deny_read": ["/etc/machine-id"],
            "seccomp": "default",
            "drop_capabilities": [],
            "namespaces": ["pid", "ipc", "uts", "user", "mount", "net"],
            "env_clear": true,
            "env_allow": [],
            "path_env": "/usr/bin:/bin",
            "cgroup": {"pids_max": 128, "memory_max_mb": 512, "cpu_quota_pct": 100}
        })
    }

    #[test]
    fn identical_profiles_are_ok() {
        let r = diff_profiles(&base(), &base()).unwrap();
        assert!(r.ok);
        assert!(r.widened.is_empty());
        assert!(r.narrowed.is_empty());
        assert!(r.changed.is_empty());
    }

    #[test]
    fn detects_capability_and_egress_widening() {
        let before = base();
        let mut after = base();
        after["allow_egress"] = json!(["api.example.com:443"]);
        after["egress_mode"] = json!("proxy_allowlist");
        after["allow_write"] = json!(["/var/lib/demo", "/tmp"]);
        after["seccomp"] = json!("off");
        after["readonly_root"] = json!(false);
        after["drop_capabilities"] = json!(["CAP_NET_BIND_SERVICE"]);
        after["namespaces"] = json!(["pid", "user", "mount"]);
        after["deny_read"] = json!([]);
        after["cgroup"]["memory_max_mb"] = Value::Null;
        let r = diff_profiles(&before, &after).unwrap();
        assert!(!r.ok);
        let fields: BTreeSet<&str> = r.widened.iter().map(|c| c.field.as_str()).collect();
        for expect in [
            "allow_egress",
            "egress_mode",
            "allow_write",
            "seccomp",
            "readonly_root",
            "drop_capabilities",
            "namespaces",
            "deny_read",
        ] {
            assert!(fields.contains(expect), "missing widened field {expect}");
        }
        assert!(r.widened.iter().any(|c| c.field == "cgroup.memory_max_mb"));
        assert!(r.widened.iter().any(|c| c.reason.contains("api.example.com")));
    }

    #[test]
    fn tightening_is_narrowed_not_widened() {
        let before = base();
        let mut after = base();
        after["allow_egress"] = json!([]);
        after["allow_write"] = json!(["/var/lib/demo"]);
        after["seccomp"] = json!("strict");
        after["cgroup"]["pids_max"] = json!(64);
        after["namespaces"] = json!(["pid", "ipc", "uts", "user", "mount", "net"]);
        after["deny_read"] = json!(["/etc/machine-id", "/dev/tpm0"]);
        let r = diff_profiles(&before, &after).unwrap();
        assert!(r.ok);
        assert!(r.widened.is_empty());
        assert!(r.narrowed.iter().any(|c| c.field == "seccomp"));
        assert!(r.narrowed.iter().any(|c| c.field == "cgroup.pids_max"));
        assert!(r.narrowed.iter().any(|c| c.field == "deny_read"));
    }

    #[test]
    fn unknown_fields_and_metadata_are_changed_only() {
        let before = base();
        let mut after = base();
        after["target"] = json!("other");
        after["advisory_avoid"] = json!("GHSA-new");
        after["future_field"] = json!(1);
        let r = diff_profiles(&before, &after).unwrap();
        assert!(r.ok, "metadata changes must not count as widening");
        let fields: BTreeSet<&str> = r.changed.iter().map(|c| c.field.as_str()).collect();
        assert!(fields.contains("target"));
        assert!(fields.contains("advisory_avoid"));
        assert!(fields.contains("future_field"));
    }

    #[test]
    fn fingerprint_mask_changes_are_semantic() {
        let mut masked = base();
        masked["fingerprint_mask"] = json!({"enabled": true, "opt_out": [], "opt_in": ["drm-edid"]});
        // Adding the mask narrows.
        let r = diff_profiles(&base(), &masked).unwrap();
        assert!(r.ok, "{r:?}");
        assert!(r.narrowed.iter().any(|c| c.field == "fingerprint_mask"));
        // Removing it widens.
        let r = diff_profiles(&masked, &base()).unwrap();
        assert!(!r.ok);
        assert!(r.widened.iter().any(|c| c.reason.contains("disabled")));
        // Opting a mask out / dropping an opt-in / dropping normalize widens.
        let mut weaker = masked.clone();
        weaker["fingerprint_mask"] =
            json!({"enabled": true, "opt_out": ["dmi"], "opt_in": [], "normalize": false});
        let r = diff_profiles(&masked, &weaker).unwrap();
        assert!(!r.ok, "{r:?}");
        assert!(r.widened.iter().any(|c| c.reason.contains("opted out: dmi")));
        assert!(r.widened.iter().any(|c| c.reason.contains("opt-in removed: drm-edid")));
        assert!(r.widened.iter().any(|c| c.reason.contains("normalize")));
        // Reverse narrows and passes strict.
        let r = diff_profiles(&weaker, &masked).unwrap();
        assert!(r.ok, "{r:?}");
    }

    #[test]
    fn rejects_wrong_schema_and_bad_enums() {
        let mut bad = base();
        bad["schema"] = json!("bhote.zandbox_profile.v2");
        assert!(diff_profiles(&bad, &base()).is_err());
        let mut bad_seccomp = base();
        bad_seccomp["seccomp"] = json!("mystery");
        assert!(diff_profiles(&base(), &bad_seccomp).is_err());
    }

    #[test]
    fn lower_min_zandbox_version_is_widening() {
        let before = base();
        let mut after = base();
        after["min_zandbox_version"] = json!("0.1.9");
        let r = diff_profiles(&before, &after).unwrap();
        assert!(!r.ok);
        assert_eq!(r.widened[0].field, "min_zandbox_version");
    }

    #[test]
    fn env_scrub_removal_and_passthrough_are_widening() {
        // Removing the scrub (env_clear true -> false, or absent
        // -> false: absent defaults to scrubbed) widens.
        let mut after = base();
        after["env_clear"] = json!(false);
        let r = diff_profiles(&base(), &after).unwrap();
        assert!(!r.ok);
        assert!(r.widened.iter().any(|c| c.field == "env_clear"));
        let mut before = base();
        before.as_object_mut().unwrap().remove("env_clear");
        let r = diff_profiles(&before, &after).unwrap();
        assert!(r.widened.iter().any(|c| c.field == "env_clear"));
        // Absent -> explicit true is the same posture: no change.
        let r = diff_profiles(&before, &base()).unwrap();
        assert!(r.ok && r.widened.is_empty() && r.changed.is_empty());
        // Adding a passthrough widens; a fingerprint field is
        // named as such. Removing one narrows.
        let mut after = base();
        after["env_allow"] = json!(["TERM", "USER", "LC_MESSAGES"]);
        let r = diff_profiles(&base(), &after).unwrap();
        assert!(!r.ok);
        assert_eq!(
            r.widened.iter().filter(|c| c.field == "env_allow").count(),
            3
        );
        assert!(
            r.widened
                .iter()
                .any(|c| c.reason.contains("fingerprint field") && c.reason.contains("USER"))
        );
        let r = diff_profiles(&after, &base()).unwrap();
        assert!(r.ok);
        assert_eq!(
            r.narrowed.iter().filter(|c| c.field == "env_allow").count(),
            3
        );
    }

    #[test]
    fn text_and_json_render() {
        let mut after = base();
        after["allow_write"] = json!(["/var/lib/demo", "/etc"]);
        let r = diff_profiles(&base(), &after).unwrap();
        let text = render_text(&r);
        assert!(text.contains("WIDENED"));
        assert!(text.contains("/etc"));
        let parsed: Value = serde_json::from_str(&to_json(&r)).unwrap();
        assert_eq!(parsed["schema"], "bhote.profile_diff.v1");
        assert_eq!(parsed["ok"], false);
    }

    #[test]
    fn upload_and_socket_settings_widen_and_narrow() {
        let with = |fields: Value| {
            let mut p = base();
            for (k, v) in fields.as_object().unwrap() {
                p[k] = v.clone();
            }
            p
        };
        for (before, after) in [
            (json!({"upload_limit_mb": 10}), json!({"upload_limit_mb": 20})),
            (json!({"upload_limit_mb": 10}), json!({})),
            (json!({}), json!({"upload_warn_mb": 0})),
            (json!({"upload_warn_mb": 10}), json!({})),
            (json!({}), json!({"allow_unix_sockets": true})),
            // Same system calls plus sockets.
            (json!({"seccomp": "default"}), json!({"seccomp": "application"})),
        ] {
            let r = diff_profiles(&with(before.clone()), &with(after.clone())).unwrap();
            assert_eq!(r.widened.len(), 1, "{before} -> {after}: {r:?}");
            assert!(r.narrowed.is_empty());
            let r = diff_profiles(&with(after.clone()), &with(before.clone())).unwrap();
            assert_eq!(r.narrowed.len(), 1, "{after} -> {before}: {r:?}");
            assert!(r.widened.is_empty());
        }
        let bad = with(json!({"upload_limit_mb": "lots"}));
        assert!(diff_profiles(&base(), &bad).is_err());
    }
}
