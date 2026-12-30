//! Access classifier: genuine vs malicious from context, not one signal.
//! Input NDJSON events (bhote.access_event.v1), output NDJSON verdicts
//! (bhote.access_verdict.v1) with score 0..=100 and reasons.
//! Thresholds: <30 genuine, 30..70 suspicious, >=70 malicious.
//! Canary hit is decisive (>=90): decoys have no genuine reader.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::process::ExitCode;

pub const EVENT_SCHEMA: &str = "bhote.access_event.v1";

/// Unknown/misspelled fields are rejected, not silently defaulted: a typo
/// like `canary_hitt` must not become a false-clean verdict. `schema` is
/// required and must name this version (checked in `cmd_classify`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessEvent {
    pub schema: String,
    #[serde(default)] pub process: String,
    #[serde(default)] pub parent_process: String,
    #[serde(default)] pub lineage_known: bool,
    #[serde(default)] pub resource: String,
    #[serde(default)] pub declared_caps: Vec<String>,
    #[serde(default)] pub declared_purpose: String,
    #[serde(default)] pub purpose_matches_resource: bool,
    #[serde(default)] pub egress_after: bool,
    #[serde(default)] pub egress_allowlisted: bool,
    #[serde(default)] pub fingerprint_sweep_count: u32,
    #[serde(default)] pub hidden: bool,
    #[serde(default)] pub obfuscated: bool,
    #[serde(default)] pub canary_hit: bool,
    #[serde(default)] pub user_initiated: bool,
}

#[derive(Debug, Serialize)]
pub struct Verdict {
    pub schema: &'static str,
    pub process: String,
    pub parent_process: String,
    pub resource: String,
    pub score: u32,
    pub classification: &'static str,
    pub reasons: Vec<String>,
}

pub fn classify(ev: &AccessEvent) -> Verdict {
    let mut score: i32 = 0;
    let mut reasons = Vec::new();
    let mut add = |pts: i32, why: &str, reasons: &mut Vec<String>| {
        score += pts;
        reasons.push(format!("{why} ({pts:+})"));
    };
    if ev.canary_hit { add(90, "canary decoy accessed: no genuine reader", &mut reasons); }
    // Stable fingerprint sources (fingerprint.rs pack) plus secret
    // material. Category fields (os-release, locale) are deliberately
    // absent: they only matter via the sweep count.
    let sensitive = ["machine-id", "tpm", "dmi", "serial", "cookie", "token", "key",
        "boot_id", "edid", "power_supply", "efivars", "dm/uuid", "class/net",
        "driver/nvidia", "lockdown", "tracerpid"]
        .iter().any(|s| ev.resource.to_lowercase().contains(s));
    let declared = !ev.declared_caps.is_empty() || !ev.declared_purpose.is_empty();
    if sensitive && !declared { add(25, "sensitive resource, nothing declared", &mut reasons); }
    if declared && ev.purpose_matches_resource { add(-20, "declared purpose matches resource", &mut reasons); }
    if declared && !ev.purpose_matches_resource && sensitive {
        add(20, "declared purpose does not cover sensitive resource", &mut reasons);
    }
    if ev.egress_after && !ev.egress_allowlisted { add(30, "egress after access, not allowlisted", &mut reasons); }
    if ev.egress_after && ev.egress_allowlisted { add(-10, "egress allowlisted", &mut reasons); }
    if ev.fingerprint_sweep_count >= 5 {
        add(25, "fingerprint sweep: many identity sources", &mut reasons);
    } else if ev.fingerprint_sweep_count >= 2 {
        add(10, "multiple identity sources", &mut reasons);
    }
    if ev.hidden { add(15, "hidden access path", &mut reasons); }
    if ev.obfuscated { add(15, "obfuscated code path", &mut reasons); }
    if !ev.lineage_known { add(10, "process lineage unknown", &mut reasons); }
    if ev.user_initiated { add(-15, "user initiated", &mut reasons); }
    // Canary floor: decoys have no genuine reader, so genuine-looking
    // offsets (declared purpose, allowlisted egress, user initiated)
    // can never talk a canary hit below malicious.
    if ev.canary_hit && score < 90 {
        reasons.push(format!("canary floor: score raised {score} -> 90"));
        score = 90;
    }
    let score = score.clamp(0, 100) as u32;
    let classification = if score >= 70 { "malicious" } else if score >= 30 { "suspicious" } else { "genuine" };
    Verdict { schema: "bhote.access_verdict.v1", process: ev.process.clone(), parent_process: ev.parent_process.clone(),
        resource: ev.resource.clone(), score, classification, reasons }
}

pub fn fail_threshold(fail_on: &str) -> Result<u32> {
    match fail_on {
        "malicious" => Ok(70),
        "suspicious" => Ok(30),
        "never" => Ok(101),
        other => bail!("unknown --fail-on `{other}` (expected malicious|suspicious|never)"),
    }
}

pub fn cmd_classify(input: Option<std::path::PathBuf>, fail_on: String) -> Result<ExitCode> {
    // Validate before reading any events: a typo must fail loud, not
    // silently fall back to the malicious threshold and fail open.
    let threshold = fail_threshold(&fail_on)?;
    let reader: Box<dyn BufRead> = match &input {
        Some(p) => Box::new(std::io::BufReader::new(
            std::fs::File::open(p).with_context(|| format!("open {}", p.display()))?)),
        None => Box::new(std::io::BufReader::new(std::io::stdin())),
    };
    let mut worst = 0u32;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() { continue; }
        let ev: AccessEvent = serde_json::from_str(&line).context("parse access event")?;
        if ev.schema != EVENT_SCHEMA {
            bail!("unsupported access event schema `{}` (expected `{EVENT_SCHEMA}`)", ev.schema);
        }
        let v = classify(&ev);
        worst = worst.max(v.score);
        writeln!(out, "{}", serde_json::to_string(&v)?)?;
    }
    Ok(if worst >= threshold { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ev(json: &str) -> AccessEvent {
        // Inject the required schema into the compact test events.
        let with_schema = format!(r#"{{"schema":"bhote.access_event.v1",{}"#, &json[1..]);
        serde_json::from_str(&with_schema).unwrap()
    }
    #[test]
    fn genuine_declared_no_egress() {
        let v = classify(&ev(r#"{"process":"backup","resource":"/etc/machine-id","declared_caps":["fs.read"],"declared_purpose":"host identity for backup","purpose_matches_resource":true,"lineage_known":true,"user_initiated":true}"#));
        assert_eq!(v.classification, "genuine"); assert!(v.score < 30);
    }
    #[test]
    fn malicious_sweep_egress_hidden() {
        let v = classify(&ev(r#"{"process":"blob.js","resource":"/etc/machine-id","egress_after":true,"fingerprint_sweep_count":8,"hidden":true,"obfuscated":true}"#));
        assert_eq!(v.classification, "malicious"); assert!(v.score >= 70);
    }
    #[test]
    fn canary_decisive() {
        let v = classify(&ev(r#"{"process":"x","resource":"trap/machine-id","canary_hit":true,"lineage_known":true,"user_initiated":true}"#));
        assert_eq!(v.classification, "malicious");
    }
    #[test]
    fn suspicious_middle() {
        let v = classify(&ev(r#"{"process":"app","resource":"/sys/dmi/serial","egress_after":true,"lineage_known":true}"#));
        assert_eq!(v.classification, "suspicious");
    }

    #[test]
    fn canary_floor_beats_genuine_offsets() {
        // 90 -20 declared -10 allowlisted -15 user-initiated = 45 without
        // the floor; a canary hit must still land malicious at >=90.
        let v = classify(&ev(r#"{"process":"x","resource":"trap/machine-id","canary_hit":true,"declared_caps":["fs.read"],"declared_purpose":"identity","purpose_matches_resource":true,"egress_after":true,"egress_allowlisted":true,"lineage_known":true,"user_initiated":true}"#));
        assert!(v.score >= 90, "score {}", v.score);
        assert_eq!(v.classification, "malicious");
    }
    #[test]
    fn unknown_fail_on_rejected() {
        assert_eq!(fail_threshold("malicious").unwrap(), 70);
        assert_eq!(fail_threshold("suspicious").unwrap(), 30);
        assert_eq!(fail_threshold("never").unwrap(), 101);
        assert!(fail_threshold("suspicous").is_err());
        assert!(fail_threshold("").is_err());
    }
    #[test]
    fn unknown_or_missing_fields_rejected() {
        // Misspelled signal field: deny_unknown_fields.
        assert!(serde_json::from_str::<AccessEvent>(
            r#"{"schema":"bhote.access_event.v1","canary_hitt":true}"#).is_err());
        // Missing schema: required field.
        assert!(serde_json::from_str::<AccessEvent>(r#"{"process":"x"}"#).is_err());
    }

    #[test]
    fn new_stable_sources_are_sensitive() {
        // EDID read, nothing declared, lineage known: sensitive (+25)
        // alone lands suspicious once egress is added (+30).
        let v = classify(&ev(r#"{"process":"app","resource":"/sys/class/drm/card0/edid","egress_after":true,"lineage_known":true}"#));
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        // Category field alone is not sensitive.
        let v = classify(&ev(r#"{"process":"app","resource":"/etc/os-release","lineage_known":true}"#));
        assert_eq!(v.classification, "genuine", "{:?}", v.reasons);
        assert_eq!(v.score, 0);
    }
}
