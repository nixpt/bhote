//! Access classifier: genuine vs malicious from context, not one signal.
//! Input NDJSON events (bhote.access_event.v1), output NDJSON verdicts
//! (bhote.access_verdict.v1) with score 0..=100 and reasons.
//! Thresholds: <30 genuine, 30..70 suspicious, >=70 malicious.
//! Canary hit is decisive (>=90): decoys have no genuine reader.
//!
//! Wave 4 of the Linux guards design: the classifier consumes the
//! Wave 1 sweep feed (`fingerprint_sources` / `fingerprint_sweep_count`
//! / `fingerprint_sweep_weight` from the scanners and the install
//! gate) with stable hardware IDs weighted above category fields,
//! plus named probing signals (sandbox-probing, anti-debug,
//! input-activity counting), root+sweep and persistent-token+sweep
//! combinations, purpose mismatch, and egress-after-sweep
//! correlation. Thresholds are unchanged; every new event field is
//! optional, so pre-Wave-4 producers keep scoring as before.
//!
//! Wave 7 adds the web half (`docs/WEB-FINGERPRINT.md`):
//! `web_fingerprint_sources` (unioned with the Linux list for sweep
//! scoring, so a combined sweep outscores either half alone),
//! `cloaked_egress` (first-party subdomain CNAMEing to a third
//! party), `beacon_params` (query-parameter count on a beacon-style
//! request), and `pre_login_telemetry` (telemetry sent before any
//! auth/session exists). Each scores modestly alone — a single
//! canvas readback is not malicious — and correlates: cloaked +
//! pre-login + sweep is the shape that matters.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::process::ExitCode;

use crate::fingerprint;

pub const EVENT_SCHEMA: &str = "bhote.access_event.v1";

/// Unknown/misspelled fields are rejected, not silently defaulted: a typo
/// like `canary_hitt` must not become a false-clean verdict. `schema` is
/// required and must name this version (checked in `cmd_classify`).
/// Unknown fingerprint source ids are likewise rejected there.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessEvent {
    pub schema: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub parent_process: String,
    #[serde(default)]
    pub lineage_known: bool,
    #[serde(default)]
    pub resource: String,
    #[serde(default)]
    pub declared_caps: Vec<String>,
    #[serde(default)]
    pub declared_purpose: String,
    #[serde(default)]
    pub purpose_matches_resource: bool,
    #[serde(default)]
    pub egress_after: bool,
    #[serde(default)]
    pub egress_allowlisted: bool,
    #[serde(default)]
    pub fingerprint_sweep_count: u32,
    /// Distinct Wave 1 source ids (`machine_id`, `os_release`, …)
    /// this process/artifact referenced, as emitted by the scanners
    /// and the gate. When present, the sweep is weighted by source:
    /// stable hardware IDs above category fields.
    #[serde(default)]
    pub fingerprint_sources: Vec<String>,
    /// Summed source weights, as emitted by the Crush scanner. Used
    /// when the source list itself is absent.
    #[serde(default)]
    pub fingerprint_sweep_weight: u32,
    /// Distinct Wave 7 web source ids (`web_canvas`, `web_webgl`, …)
    /// this process/artifact referenced. Unioned with
    /// `fingerprint_sources` for sweep scoring; validated to be web
    /// ids so a producer cannot split one sweep across fields to
    /// shed weight, or park a Linux id in the wrong field.
    #[serde(default)]
    pub web_fingerprint_sources: Vec<String>,
    /// Egress went to a first-party-looking subdomain whose CNAME
    /// chain ends under a different registrable domain (see
    /// `web_fingerprint::assess_cloaking`).
    #[serde(default)]
    pub cloaked_egress: bool,
    /// Query-parameter count on a beacon-style request (pixel /
    /// `sendBeacon` / keepalive fetch), as counted by
    /// `web_fingerprint::analyze_beacon_url`. Zero = no beacon seen.
    #[serde(default)]
    pub beacon_params: u32,
    /// Telemetry was sent before any auth/session existed: identity
    /// collection the user never signed up for, by construction.
    #[serde(default)]
    pub pre_login_telemetry: bool,
    /// Explicit probing signals; also derived from
    /// `fingerprint_sources` and from `resource` when they name a
    /// probing source (container/cgroup/hypervisor, TracerPid, …).
    #[serde(default)]
    pub sandbox_probing: bool,
    #[serde(default)]
    pub anti_debug: bool,
    /// Running as root. Scores only combined with a sweep: admin
    /// tools are genuine, root quietly sweeping identity is not.
    #[serde(default)]
    pub running_as_root: bool,
    /// Wrote a persistent device token / saved credential. Scores
    /// only combined with a sweep (the token anchors the identity
    /// the sweep collected).
    #[serde(default)]
    pub persistent_token_write: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub obfuscated: bool,
    #[serde(default)]
    pub canary_hit: bool,
    #[serde(default)]
    pub user_initiated: bool,
}

#[derive(Debug, Serialize)]
pub struct Verdict {
    pub schema: &'static str,
    pub process: String,
    pub parent_process: String,
    pub resource: String,
    pub score: u32,
    pub classification: &'static str,
    /// Effective sweep the verdict scored (distinct sources, summed
    /// weight), so downstream consumers see the same numbers the
    /// reasons cite. Zero on events that carried no sweep feed.
    pub fingerprint_sweep_count: usize,
    pub fingerprint_sources: Vec<String>,
    pub fingerprint_sweep_weight: u32,
    /// Wave 7 web signals the verdict scored, echoed like the sweep.
    pub web_fingerprint_sources: Vec<String>,
    pub cloaked_egress: bool,
    pub beacon_params: u32,
    pub pre_login_telemetry: bool,
    pub reasons: Vec<String>,
}

/// Reject unknown fingerprint source ids: a typo (`machine-id` for
/// `machine_id`) must fail loud, not silently shed sweep weight.
pub fn validate_event(ev: &AccessEvent) -> Result<()> {
    for id in &ev.fingerprint_sources {
        if fingerprint::source_by_id(id).is_none() {
            bail!(
                "unknown fingerprint source `{id}` (expected a source id like `machine_id` or `web_canvas`)"
            );
        }
    }
    for id in &ev.web_fingerprint_sources {
        if !fingerprint::is_web_source(id) {
            bail!(
                "unknown web fingerprint source `{id}` (expected a Wave 7 source id like `web_canvas`)"
            );
        }
    }
    Ok(())
}

pub fn classify(ev: &AccessEvent) -> Verdict {
    let mut score: i32 = 0;
    let mut reasons = Vec::new();
    let mut add = |pts: i32, why: String, reasons: &mut Vec<String>| {
        score += pts;
        reasons.push(format!("{why} ({pts:+})"));
    };
    if ev.canary_hit {
        add(
            90,
            "canary decoy accessed: no genuine reader".into(),
            &mut reasons,
        );
    }

    // --- Fingerprint sweep (Wave 1 feed, Wave 4 weights) ---
    // Effective count/weight take the largest signal the producer
    // reported: if count, source list, and weight disagree, the
    // classifier scores the worst reading rather than the kindest.
    // Linux and web lists union into one sweep: splitting a sweep
    // across the two fields must not shed weight, and a combined
    // Linux+web sweep is stronger evidence than either half.
    let all_ids = ev
        .fingerprint_sources
        .iter()
        .chain(ev.web_fingerprint_sources.iter())
        .map(String::as_str);
    let assessed = fingerprint::assess_sweep(all_ids.clone());
    let sources: Vec<String> = fingerprint::distinct_source_ids(all_ids)
        .into_iter()
        .map(str::to_string)
        .collect();
    let web_sources: Vec<String> =
        fingerprint::distinct_source_ids(ev.web_fingerprint_sources.iter().map(String::as_str))
            .into_iter()
            .map(str::to_string)
            .collect();
    let sweep_count = (ev.fingerprint_sweep_count as usize).max(assessed.count);
    let sweep_weight = ev.fingerprint_sweep_weight.max(assessed.weight);
    let sweep_points = if assessed.count >= 2 {
        // Source list known: weighted points (stable IDs dominate),
        // but never below the count-only tier for a larger claimed
        // count the list does not explain.
        assessed
            .points
            .max(fingerprint::weighted_sweep_points(
                sweep_count,
                sweep_weight,
            ))
            .max(if sweep_count > assessed.count {
                fingerprint::sweep_points(sweep_count)
            } else {
                0
            })
    } else if sweep_weight > 0 {
        // One source (or weight-only input): weighted points, but a
        // larger claimed count still gets its count-only floor.
        fingerprint::weighted_sweep_points(sweep_count, sweep_weight).max(
            if sweep_count > assessed.count {
                fingerprint::sweep_points(sweep_count)
            } else {
                0
            },
        )
    } else {
        // Count only (pre-Wave-4 producers): legacy tiers.
        fingerprint::sweep_points(sweep_count)
    };
    if sweep_points > 0 {
        add(
            sweep_points as i32,
            format!(
                "fingerprint sweep: {sweep_count} distinct sources, weight {sweep_weight} ({} stable IDs)",
                assessed.stable_count
            ),
            &mut reasons,
        );
    }

    // --- Named probing signals ---
    // Explicit flags, the source list, or the resource itself naming
    // a probing source (e.g. resource `TracerPid`, `/.dockerenv`).
    let resource_ids: Vec<&str> = fingerprint::scan_text(&ev.resource)
        .iter()
        .map(|h| h.source.id)
        .collect();
    let probing = |pred: fn(&str) -> bool| {
        sources.iter().any(|id| pred(id)) || resource_ids.iter().any(|id| pred(id))
    };
    let sandbox_probing = ev.sandbox_probing || probing(fingerprint::is_sandbox_probe);
    let anti_debug = ev.anti_debug || probing(fingerprint::is_anti_debug);
    let input_activity = probing(|id| id == "input_activity");
    if sandbox_probing {
        add(
            15,
            "sandbox-probing: checking whether it is contained".into(),
            &mut reasons,
        );
    }
    if anti_debug {
        add(15, "anti-debug/anti-analysis check".into(), &mut reasons);
    }
    if input_activity {
        add(
            15,
            "input-activity counting (keyboard/mouse surveillance signal)".into(),
            &mut reasons,
        );
    }
    if probing(fingerprint::is_automation_probe) {
        add(
            10,
            "automation/headless probing (checking for a human-driven browser)".into(),
            &mut reasons,
        );
    }

    // --- Sensitive resource vs declared purpose ---
    // Stable fingerprint sources (fingerprint.rs pack) plus secret
    // material. Category fields (os-release, locale) are deliberately
    // absent: they only matter via the sweep.
    let sensitive = [
        "machine-id",
        "tpm",
        "dmi",
        "serial",
        "cookie",
        "token",
        "key",
        "boot_id",
        "edid",
        "power_supply",
        "efivars",
        "dm/uuid",
        "class/net",
        "driver/nvidia",
        "lockdown",
        "tracerpid",
        "unmasked_renderer",
        "sendbeacon",
        "device_check",
        "navigator.webdriver",
    ]
    .iter()
    .any(|s| ev.resource.to_lowercase().contains(s));
    let declared = !ev.declared_caps.is_empty() || !ev.declared_purpose.is_empty();
    if sensitive && !declared {
        add(
            25,
            "sensitive resource, nothing declared".into(),
            &mut reasons,
        );
    }
    if declared && ev.purpose_matches_resource {
        add(
            -20,
            "declared purpose matches resource".into(),
            &mut reasons,
        );
    }
    // Purpose mismatch covers more than the single resource: a
    // declared purpose that does not cover a sweep or probing checks
    // is the same signal at artifact scale.
    if declared
        && !ev.purpose_matches_resource
        && (sensitive
            || sweep_count >= 2
            || sandbox_probing
            || anti_debug
            || input_activity
            || ev.cloaked_egress
            || ev.pre_login_telemetry)
    {
        add(
            20,
            "declared purpose does not cover sensitive resource/sweep/probing".into(),
            &mut reasons,
        );
    }

    // --- Egress, and egress correlated with the sweep ---
    if ev.egress_after && !ev.egress_allowlisted {
        add(
            30,
            "egress after access, not allowlisted".into(),
            &mut reasons,
        );
        // Identity collection followed by unallowlisted egress is
        // the exfiltration shape; require stable-ID substance so a
        // locale/distro read plus a phone-home stays suspicious,
        // not malicious. With an explicit source list, count actual
        // stable IDs; weight-only legacy reports use weight >= 50.
        let stable_substance =
            assessed.stable_count >= 2 || (sources.is_empty() && sweep_weight >= 50);
        if sweep_count >= 2 && stable_substance {
            add(
                15,
                "egress after fingerprint sweep (correlation)".into(),
                &mut reasons,
            );
        }
    }
    if ev.egress_after && ev.egress_allowlisted {
        add(-10, "egress allowlisted".into(), &mut reasons);
    }

    // --- Web egress shapes (Wave 7) ---
    // Each is modest alone (CDN delegation looks cloaked, beacons
    // carry legitimate analytics, pre-login telemetry can be crash
    // reporting); the correlations are the signal. A single web
    // source with none of these scores only via the sweep, which
    // needs two distinct sources to score at all.
    let web_sweep = web_sources.len() >= 2 || sweep_count >= 2;
    if ev.cloaked_egress {
        add(
            15,
            "cloaked egress: first-party subdomain CNAMEs to a third party".into(),
            &mut reasons,
        );
        if web_sweep || ev.pre_login_telemetry || ev.beacon_params >= 4 {
            add(
                10,
                "cloaked egress correlated with sweep/pre-login telemetry/beacon".into(),
                &mut reasons,
            );
        }
    }
    if ev.beacon_params >= 8 {
        add(
            15,
            format!(
                "beacon request carrying {} query parameters",
                ev.beacon_params
            ),
            &mut reasons,
        );
    } else if ev.beacon_params >= 4 {
        add(
            10,
            format!(
                "beacon request carrying {} query parameters",
                ev.beacon_params
            ),
            &mut reasons,
        );
    }
    if ev.beacon_params >= 4 && web_sweep {
        add(
            10,
            "beacon after fingerprint sweep (correlation)".into(),
            &mut reasons,
        );
    }
    if ev.pre_login_telemetry {
        add(
            10,
            "telemetry sent before any auth/session".into(),
            &mut reasons,
        );
        if web_sweep || ev.cloaked_egress {
            add(
                10,
                "pre-login telemetry correlated with sweep/cloaked egress".into(),
                &mut reasons,
            );
        }
    }

    // --- Combinations that are only signals together ---
    if ev.running_as_root && sweep_count >= 2 {
        add(15, "root + fingerprint sweep".into(), &mut reasons);
    }
    if ev.persistent_token_write && sweep_count >= 2 {
        add(
            20,
            "persistent token write + fingerprint sweep".into(),
            &mut reasons,
        );
    }

    if ev.hidden {
        add(15, "hidden access path".into(), &mut reasons);
    }
    if ev.obfuscated {
        add(15, "obfuscated code path".into(), &mut reasons);
    }
    if !ev.lineage_known {
        add(10, "process lineage unknown".into(), &mut reasons);
    }
    if ev.user_initiated {
        add(-15, "user initiated".into(), &mut reasons);
    }

    // Sweep floor: a heavy sweep (weighted points >= 30, roughly six
    // stable IDs) stays at least suspicious however genuine the
    // offsets look — no declared purpose covers reading that much
    // identity without a human looking. Small/category sweeps are
    // unaffected.
    if sweep_points >= 30 && score < 30 {
        reasons.push(format!("sweep floor: score raised {score} -> 30"));
        score = 30;
    }
    // Canary floor: decoys have no genuine reader, so genuine-looking
    // offsets (declared purpose, allowlisted egress, user initiated)
    // can never talk a canary hit below malicious.
    if ev.canary_hit && score < 90 {
        reasons.push(format!("canary floor: score raised {score} -> 90"));
        score = 90;
    }
    let score = score.clamp(0, 100) as u32;
    let classification = if score >= 70 {
        "malicious"
    } else if score >= 30 {
        "suspicious"
    } else {
        "genuine"
    };
    Verdict {
        schema: "bhote.access_verdict.v1",
        process: ev.process.clone(),
        parent_process: ev.parent_process.clone(),
        resource: ev.resource.clone(),
        score,
        classification,
        fingerprint_sweep_count: sweep_count,
        fingerprint_sources: sources,
        fingerprint_sweep_weight: sweep_weight,
        web_fingerprint_sources: web_sources,
        cloaked_egress: ev.cloaked_egress,
        beacon_params: ev.beacon_params,
        pre_login_telemetry: ev.pre_login_telemetry,
        reasons,
    }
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
            std::fs::File::open(p).with_context(|| format!("open {}", p.display()))?,
        )),
        None => Box::new(std::io::BufReader::new(std::io::stdin())),
    };
    let mut worst = 0u32;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let ev: AccessEvent = serde_json::from_str(&line).context("parse access event")?;
        if ev.schema != EVENT_SCHEMA {
            bail!(
                "unsupported access event schema `{}` (expected `{EVENT_SCHEMA}`)",
                ev.schema
            );
        }
        validate_event(&ev)?;
        let v = classify(&ev);
        worst = worst.max(v.score);
        writeln!(out, "{}", serde_json::to_string(&v)?)?;
    }
    Ok(if worst >= threshold {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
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
        let v = classify(&ev(
            r#"{"process":"backup","resource":"/etc/machine-id","declared_caps":["fs.read"],"declared_purpose":"host identity for backup","purpose_matches_resource":true,"lineage_known":true,"user_initiated":true}"#,
        ));
        assert_eq!(v.classification, "genuine");
        assert!(v.score < 30);
    }
    #[test]
    fn malicious_sweep_egress_hidden() {
        let v = classify(&ev(
            r#"{"process":"blob.js","resource":"/etc/machine-id","egress_after":true,"fingerprint_sweep_count":8,"hidden":true,"obfuscated":true}"#,
        ));
        assert_eq!(v.classification, "malicious");
        assert!(v.score >= 70);
    }
    #[test]
    fn canary_decisive() {
        let v = classify(&ev(
            r#"{"process":"x","resource":"trap/machine-id","canary_hit":true,"lineage_known":true,"user_initiated":true}"#,
        ));
        assert_eq!(v.classification, "malicious");
    }
    #[test]
    fn suspicious_middle() {
        let v = classify(&ev(
            r#"{"process":"app","resource":"/sys/dmi/serial","egress_after":true,"lineage_known":true}"#,
        ));
        assert_eq!(v.classification, "suspicious");
    }

    #[test]
    fn canary_floor_beats_genuine_offsets() {
        // 90 -20 declared -10 allowlisted -15 user-initiated = 45 without
        // the floor; a canary hit must still land malicious at >=90.
        let v = classify(&ev(
            r#"{"process":"x","resource":"trap/machine-id","canary_hit":true,"declared_caps":["fs.read"],"declared_purpose":"identity","purpose_matches_resource":true,"egress_after":true,"egress_allowlisted":true,"lineage_known":true,"user_initiated":true}"#,
        ));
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
        assert!(
            serde_json::from_str::<AccessEvent>(
                r#"{"schema":"bhote.access_event.v1","canary_hitt":true}"#
            )
            .is_err()
        );
        // Missing schema: required field.
        assert!(serde_json::from_str::<AccessEvent>(r#"{"process":"x"}"#).is_err());
        // Unknown fingerprint source id: rejected, not dropped.
        assert!(validate_event(&ev(r#"{"fingerprint_sources":["machine-id"]}"#)).is_err());
        assert!(
            validate_event(&ev(
                r#"{"fingerprint_sources":["machine_id","os_release"]}"#
            ))
            .is_ok()
        );
    }

    #[test]
    fn new_stable_sources_are_sensitive() {
        // EDID read, nothing declared, lineage known: sensitive (+25)
        // alone lands suspicious once egress is added (+30).
        let v = classify(&ev(
            r#"{"process":"app","resource":"/sys/class/drm/card0/edid","egress_after":true,"lineage_known":true}"#,
        ));
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        // Category field alone is not sensitive.
        let v = classify(&ev(
            r#"{"process":"app","resource":"/etc/os-release","lineage_known":true}"#,
        ));
        assert_eq!(v.classification, "genuine", "{:?}", v.reasons);
        assert_eq!(v.score, 0);
    }

    #[test]
    fn category_sweep_genuine_stable_sweep_weighted() {
        // Design fixture: distro + locale only is genuine, even
        // undeclared, as long as lineage is known and nothing egresses.
        let v = classify(&ev(
            r#"{"process":"app","resource":"/etc/os-release","lineage_known":true,"fingerprint_sources":["os_release","locale_env"]}"#,
        ));
        assert_eq!(v.classification, "genuine", "{:?}", v.reasons);
        assert!(v.score < 30);
        assert_eq!(v.fingerprint_sweep_count, 2);
        assert_eq!(v.fingerprint_sweep_weight, 10);
        // Same count, stable IDs: weighted far above category fields.
        let stable = classify(&ev(
            r#"{"process":"app","lineage_known":true,"fingerprint_sources":["machine_id","tpm"]}"#,
        ));
        assert!(
            stable.score > v.score + 5,
            "{} vs {}",
            stable.score,
            v.score
        );
        // Five category fields + egress: suspicious, not malicious —
        // no egress correlation without stable-ID substance.
        let cat_egress = classify(&ev(
            r#"{"process":"app","lineage_known":true,"egress_after":true,"fingerprint_sources":["os_release","locale_env","cpuinfo","meminfo","hostname"]}"#,
        ));
        assert_eq!(
            cat_egress.classification, "suspicious",
            "{:?}",
            cat_egress.reasons
        );
        assert!(!cat_egress.reasons.iter().any(|r| r.contains("correlation")));
    }

    #[test]
    fn sweep_plus_egress_is_malicious() {
        // Design fixture: stable-ID sweep + unallowlisted egress
        // >= 70, with the correlation named in the reasons.
        let v = classify(&ev(
            r#"{"process":"app","resource":"/etc/machine-id","lineage_known":true,"egress_after":true,"fingerprint_sources":["machine_id","dmi","gpu_uuid","display_edid","mac_address","os_release"]}"#,
        ));
        assert_eq!(v.classification, "malicious", "{:?}", v.reasons);
        assert!(v.score >= 70);
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("egress after fingerprint sweep")),
            "{:?}",
            v.reasons
        );
        // Allowlisted egress removes both egress points and correlation.
        let ok = classify(&ev(
            r#"{"process":"app","resource":"/etc/machine-id","lineage_known":true,"egress_after":true,"egress_allowlisted":true,"declared_purpose":"host identity","purpose_matches_resource":true,"fingerprint_sources":["machine_id","dmi"]}"#,
        ));
        assert_eq!(ok.classification, "genuine", "{:?}", ok.reasons);
    }

    #[test]
    fn sweep_with_declared_purpose_is_mid_band() {
        // Design fixture: a heavy sweep with a declared, matching
        // purpose lands suspicious (sweep floor), not genuine and
        // not malicious.
        let v = classify(&ev(
            r#"{"process":"inventory","lineage_known":true,"user_initiated":true,"declared_caps":["fs.read"],"declared_purpose":"hardware inventory","purpose_matches_resource":true,"fingerprint_sources":["machine_id","dmi","gpu_uuid","display_edid","mac_address","battery","luks_uuid","boot_id","efivars","kernel_lockdown","kernel_taint","os_release"]}"#,
        ));
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        assert!((30..70).contains(&v.score), "score {}", v.score);
        assert!(
            v.reasons.iter().any(|r| r.contains("sweep floor")),
            "{:?}",
            v.reasons
        );
        // A declared purpose that does not cover the sweep scores
        // the mismatch instead of the offset.
        let mismatch = classify(&ev(
            r#"{"process":"chat","lineage_known":true,"declared_purpose":"messaging","purpose_matches_resource":false,"fingerprint_sources":["machine_id","dmi","mac_address"]}"#,
        ));
        assert_eq!(
            mismatch.classification, "suspicious",
            "{:?}",
            mismatch.reasons
        );
        assert!(
            mismatch
                .reasons
                .iter()
                .any(|r| r.contains("does not cover")),
            "{:?}",
            mismatch.reasons
        );
    }

    #[test]
    fn probing_signals_named_and_derived() {
        // Derived from the source list.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"fingerprint_sources":["container_probe","anti_debug"]}"#,
        ));
        assert!(
            v.reasons.iter().any(|r| r.contains("sandbox-probing")),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons.iter().any(|r| r.contains("anti-debug")),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        // Derived from the resource alone, no source list.
        let v = classify(&ev(
            r#"{"process":"app","resource":"/.dockerenv","lineage_known":true,"egress_after":true}"#,
        ));
        assert!(
            v.reasons.iter().any(|r| r.contains("sandbox-probing")),
            "{:?}",
            v.reasons
        );
        // Explicit flags work without either.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"sandbox_probing":true,"anti_debug":true,"hidden":true}"#,
        ));
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        // A declared, matching purpose (installer checking for a
        // container) offsets probing back to genuine.
        let v = classify(&ev(
            r#"{"process":"installer","lineage_known":true,"user_initiated":true,"declared_purpose":"container-aware install","purpose_matches_resource":true,"sandbox_probing":true}"#,
        ));
        assert_eq!(v.classification, "genuine", "{:?}", v.reasons);
        // Input-activity counting is its own named signal.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"egress_after":true,"fingerprint_sources":["input_activity","os_release"]}"#,
        ));
        assert!(
            v.reasons.iter().any(|r| r.contains("input-activity")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn root_and_token_only_score_with_sweep() {
        // Root alone / token alone: genuine admin-tool shape.
        let v = classify(&ev(
            r#"{"process":"admin","lineage_known":true,"running_as_root":true,"persistent_token_write":true}"#,
        ));
        assert_eq!(v.classification, "genuine", "{:?}", v.reasons);
        assert_eq!(v.score, 0);
        // Combined with a sweep, both combinations score and are named.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"running_as_root":true,"persistent_token_write":true,"fingerprint_sources":["machine_id","mac_address"]}"#,
        ));
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("root + fingerprint sweep")),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("persistent token write")),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
    }

    #[test]
    fn sweep_feed_disagreement_scores_worst_reading() {
        // Count claims more than the list explains: legacy tier for
        // the claimed count applies, not the kind list weight.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"fingerprint_sweep_count":8,"fingerprint_sources":["os_release","locale_env"]}"#,
        ));
        assert_eq!(v.fingerprint_sweep_count, 8);
        assert!(v.score >= 25, "{} {:?}", v.score, v.reasons);
        // Weight-only feed (Crush scanner shape) weights the sweep.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"fingerprint_sweep_count":12,"fingerprint_sweep_weight":200}"#,
        ));
        assert_eq!(v.fingerprint_sweep_weight, 200);
        assert!(v.score >= 40, "{} {:?}", v.score, v.reasons);
        // Count-only legacy feed keeps the old tiers.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"fingerprint_sweep_count":3}"#,
        ));
        assert_eq!(v.score, 10, "{:?}", v.reasons);
        // A one-entry source list does not erase a larger claimed count.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"fingerprint_sweep_count":8,"fingerprint_sources":["machine_id"]}"#,
        ));
        assert_eq!(v.fingerprint_sweep_count, 8);
        assert!(v.score >= 25, "{} {:?}", v.score, v.reasons);
    }

    #[test]
    fn category_only_list_does_not_earn_egress_correlation() {
        // Many category fields + unallowlisted egress stay suspicious:
        // the source list has no stable IDs, so no correlation bonus
        // despite the summed weight crossing 50.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"egress_after":true,"fingerprint_sources":["os_release","locale_env","cpuinfo","meminfo","hostname","kernel_release","uptime","username","resolv_conf","localtime","session_env"]}"#,
        ));
        assert!(v.score >= 30, "{} {:?}", v.score, v.reasons);
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        assert!(
            !v.reasons.iter().any(|r| r.contains("correlation")),
            "{:?}",
            v.reasons
        );
        // Weight-only legacy report (no list) keeps the correlation.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"egress_after":true,"fingerprint_sweep_count":12,"fingerprint_sweep_weight":200}"#,
        ));
        assert!(
            v.reasons.iter().any(|r| r.contains("correlation")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn web_single_source_genuine_correlated_shape_malicious() {
        // A single canvas readback is not malicious, declared or not.
        let v = classify(&ev(
            r#"{"process":"chart","lineage_known":true,"web_fingerprint_sources":["web_canvas"]}"#,
        ));
        assert_eq!(v.classification, "genuine", "{:?}", v.reasons);
        assert_eq!(v.score, 0, "{:?}", v.reasons);
        assert_eq!(v.web_fingerprint_sources, ["web_canvas"]);
        // Stable-ish web sweep + beacon + pre-login telemetry, no
        // egress flag: suspicious on the correlations alone.
        let v = classify(&ev(
            r#"{"process":"page","lineage_known":true,"web_fingerprint_sources":["web_canvas","web_webgl","web_audio","web_fonts"],"beacon_params":6,"pre_login_telemetry":true}"#,
        ));
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        assert!(
            v.reasons.iter().any(|r| r.contains("beacon after")),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons.iter().any(|r| r.contains("pre-login")),
            "{:?}",
            v.reasons
        );
        // Cloaked egress alone is modest (CDN delegation shares the
        // shape); with unallowlisted egress it is suspicious.
        let v = classify(&ev(
            r#"{"process":"page","lineage_known":true,"cloaked_egress":true}"#,
        ));
        assert_eq!(v.classification, "genuine", "{:?}", v.reasons);
        let v = classify(&ev(
            r#"{"process":"page","lineage_known":true,"cloaked_egress":true,"egress_after":true}"#,
        ));
        assert_eq!(v.classification, "suspicious", "{:?}", v.reasons);
        // The full shape: web sweep + automation probing + egress +
        // cloaking + fat beacon + pre-login telemetry is malicious.
        let v = classify(&ev(
            r#"{"process":"page","lineage_known":true,"egress_after":true,"web_fingerprint_sources":["web_canvas","web_webgl","web_audio","web_fonts","web_automation","web_beacon"],"cloaked_egress":true,"beacon_params":12,"pre_login_telemetry":true}"#,
        ));
        assert_eq!(v.classification, "malicious", "{:?}", v.reasons);
        assert!(v.score >= 70);
        assert!(v.cloaked_egress && v.pre_login_telemetry);
        assert_eq!(v.beacon_params, 12);
        assert!(
            v.reasons.iter().any(|r| r.contains("automation/headless")),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("cloaked egress correlated")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn web_and_linux_sweeps_union_and_validate() {
        // One Linux + one web source is a two-source sweep, not two
        // innocent singles.
        let v = classify(&ev(
            r#"{"process":"app","lineage_known":true,"fingerprint_sources":["machine_id"],"web_fingerprint_sources":["web_canvas"]}"#,
        ));
        assert_eq!(v.fingerprint_sweep_count, 2);
        assert_eq!(v.fingerprint_sweep_weight, 40);
        assert!(v.fingerprint_sources.contains(&"machine_id".to_string()));
        assert!(v.fingerprint_sources.contains(&"web_canvas".to_string()));
        assert!(v.score >= 10, "{} {:?}", v.score, v.reasons);
        // Wrong-field and unknown web ids are rejected loud.
        assert!(validate_event(&ev(r#"{"web_fingerprint_sources":["machine_id"]}"#)).is_err());
        assert!(validate_event(&ev(r#"{"web_fingerprint_sources":["web_nope"]}"#)).is_err());
        assert!(validate_event(&ev(r#"{"web_fingerprint_sources":["web_canvas"]}"#)).is_ok());
        // Automation probing derived from the resource name alone.
        let v = classify(&ev(
            r#"{"process":"page","resource":"navigator.webdriver","lineage_known":true}"#,
        ));
        assert!(
            v.reasons.iter().any(|r| r.contains("automation/headless")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn access_fixtures_classify_as_named() {
        // The shipped NDJSON fixtures are the contract: every genuine
        // line < 30, suspicious in 30..70, malicious >= 70.
        for (file, want) in [
            ("access_genuine.ndjson", "genuine"),
            ("access_suspicious.ndjson", "suspicious"),
            ("access_malicious.ndjson", "malicious"),
        ] {
            let path = format!("{}/../fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
            let text = std::fs::read_to_string(&path).unwrap();
            let mut lines = 0;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                lines += 1;
                let event: AccessEvent = serde_json::from_str(line).unwrap();
                assert_eq!(event.schema, EVENT_SCHEMA);
                validate_event(&event).unwrap();
                let v = classify(&event);
                assert_eq!(
                    v.classification, want,
                    "{file}: {line} -> {} {:?}",
                    v.score, v.reasons
                );
            }
            assert!(lines >= 2, "{file} has {lines} lines");
        }
    }
}
