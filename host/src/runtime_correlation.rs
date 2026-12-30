//! Runtime correlation (Wave 8): per-PID fingerprint-sweep
//! accumulation over a sliding time window, escalated by what the
//! same process does next — egress, input-device access, cloaked or
//! beacon egress, pre-login telemetry, a persistent-token write, or
//! a canary hit. See `docs/RUNTIME-CORRELATION.md`.
//!
//! The static waves ask what an artifact *references*; this wave
//! asks what a running process *did*, in order, inside one window.
//! Producers are runtime observers (the fanotify `watch`, the eBPF
//! ring-buffer bridge in `ebpf.rs` behind the `ebpf` feature, or any
//! NDJSON emitter); this core is deliberately not feature-gated, so
//! the default build compiles and tests it and `bhote correlate`
//! works unprivileged over recorded events. Live observation is the
//! privileged part and stays with the producers: no producer, no
//! events, no alerts — correlation never fabricates a clean bill
//! from silence, it only scores what it is fed, and malformed or
//! unattributable input fails loud instead of shedding weight.
//!
//! Scoring mirrors `bhote classify`: the accumulated per-PID state
//! is scored through the same classifier (same sweep weights, same
//! 30/70 suspicious/malicious thresholds), plus two runtime floors
//! classify cannot express because it sees one event, not a window:
//! an observed sweep alone is at least suspicious, and an observed
//! sweep corroborated inside the window by unallowlisted egress,
//! input access, cloaked egress, a fat beacon, or pre-login
//! telemetry is malicious. General indicators only: sources and
//! behavior, no company or product targeting.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use crate::classify::{self, AccessEvent};
use crate::fingerprint;

pub const EVENT_SCHEMA: &str = "bhote.runtime_event.v1";
pub const ALERT_SCHEMA: &str = "bhote.runtime_correlation.v1";

/// Default accumulation window: identity reads and the egress that
/// exfiltrates them are usually seconds apart; five minutes also
/// catches slow-drip collection without remembering a process
/// forever.
pub const DEFAULT_WINDOW_SECS: f64 = 300.0;

/// Fail-closed bound on tracked PIDs. Past this the producer is
/// either broken or flooding; erroring beats silently dropping the
/// state that would have convicted a sweep.
pub const MAX_TRACKED_PIDS: usize = 65_536;

/// Egress hosts named in one alert (the count still reports all).
const MAX_ALERT_HOSTS: usize = 16;

/// Event kinds a producer may emit. `fingerprint_read` is the only
/// kind that adds sweep sources; the rest corroborate (or, for
/// `process_exit`, retire the PID so reuse starts clean).
pub const KINDS: &[&str] = &[
    "fingerprint_read",
    "egress",
    "cloaked_egress",
    "beacon",
    "pre_login_telemetry",
    "input_access",
    "persistent_token_write",
    "canary_hit",
    "process_exit",
];

/// One runtime event (`bhote.runtime_event.v1`). Unknown or
/// misspelled fields are rejected, not silently defaulted — the
/// same fail-closed rule as `classify`. `schema` is optional for
/// producers that predate it, but when present it must name this
/// version. `ts` is seconds (epoch or monotonic, producer's choice,
/// as long as it is consistent and non-decreasing per PID); when
/// absent the event inherits the previous event's timestamp, so a
/// timestamp-less stream accumulates as one window.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeEvent {
    #[serde(default)]
    pub schema: Option<String>,
    pub pid: u32,
    #[serde(default)]
    pub ts: Option<f64>,
    pub kind: String,
    /// Fingerprint source id (`machine_id`, `web_canvas`, …) for
    /// `fingerprint_read`. Validated against the shared table.
    #[serde(default)]
    pub source: Option<String>,
    /// Path read, for `fingerprint_read` producers that observe
    /// paths (fanotify/eBPF) rather than source ids. Attributed
    /// through the same needle table the scanners use.
    #[serde(default)]
    pub path: Option<String>,
    /// Egress destination host/IP for egress-shaped kinds.
    #[serde(default)]
    pub host: Option<String>,
    /// Process name (comm), echoed in alerts. Latest wins.
    #[serde(default)]
    pub comm: Option<String>,
    /// Owning uid; 0 feeds classify's root+sweep combination.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Query-parameter count for `beacon` events.
    #[serde(default)]
    pub beacon_params: u32,
    /// This egress destination is operator-allowlisted: it neither
    /// corroborates a sweep nor scores as unallowlisted egress.
    #[serde(default)]
    pub allowlisted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub schema: &'static str,
    pub ok: bool,
    pub kind: &'static str,
    pub severity: &'static str,
    pub classification: &'static str,
    pub score: u32,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    pub ts: f64,
    pub window_secs: f64,
    pub fingerprint_sources: Vec<String>,
    pub fingerprint_sweep_count: usize,
    pub fingerprint_sweep_weight: u32,
    pub stable_id_count: usize,
    /// Corroborating signal kinds present in the window
    /// (`egress`, `input_access`, `cloaked_egress`, …).
    pub signals: Vec<&'static str>,
    pub egress_hosts: Vec<String>,
    pub egress_host_count: usize,
    pub beacon_params: u32,
    pub reasons: Vec<String>,
    pub evidence: String,
}

#[derive(Debug, Clone)]
struct Signal {
    kind: &'static str,
    ts: f64,
    host: Option<String>,
    beacon_params: u32,
    allowlisted: bool,
}

#[derive(Debug, Default)]
struct PidState {
    comm: Option<String>,
    uid: Option<u32>,
    last_ts: f64,
    /// Source id -> last read timestamp inside the window.
    sources: HashMap<&'static str, f64>,
    signals: Vec<Signal>,
    /// Highest classification level already alerted for the current
    /// episode (0 genuine, 1 suspicious, 2 malicious). Reset when
    /// the window drains back below it, so a later re-escalation
    /// alerts again instead of being swallowed as a duplicate.
    alerted_level: u8,
}

pub struct Correlator {
    window_secs: f64,
    pids: HashMap<u32, PidState>,
    last_ts: f64,
}

impl Correlator {
    pub fn new(window_secs: f64) -> Result<Self> {
        if !window_secs.is_finite() || window_secs <= 0.0 {
            bail!("window must be a positive number of seconds, got {window_secs}");
        }
        Ok(Self {
            window_secs,
            pids: HashMap::new(),
            last_ts: 0.0,
        })
    }

    #[cfg(test)]
    pub fn tracked_pids(&self) -> usize {
        self.pids.len()
    }

    /// Ingest one event; returns an alert when this event escalates
    /// its PID to a classification level not yet alerted in the
    /// current episode. Malformed events (unknown kind/source,
    /// unattributable fingerprint read, backwards timestamp, PID
    /// flood) are errors, never silently dropped.
    pub fn ingest(&mut self, ev: &RuntimeEvent) -> Result<Option<Alert>> {
        if let Some(schema) = &ev.schema
            && schema != EVENT_SCHEMA
        {
            bail!("unsupported runtime event schema `{schema}` (expected `{EVENT_SCHEMA}`)");
        }
        if ev.pid == 0 {
            bail!("runtime event pid must be non-zero");
        }
        let kind: &'static str =
            KINDS
                .iter()
                .copied()
                .find(|k| *k == ev.kind)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "unknown runtime event kind `{}` (expected one of {})",
                        ev.kind,
                        KINDS.join("|")
                    )
                })?;
        // Validate a named source on any kind: a typo must fail
        // loud wherever the producer put it.
        let named_source = match &ev.source {
            Some(id) => Some(fingerprint::source_by_id(id).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown fingerprint source `{id}` (expected a source id like `machine_id` or `web_canvas`)"
                )
            })?),
            None => None,
        };
        let ts = match ev.ts {
            Some(ts) if ts.is_finite() && ts >= 0.0 => ts,
            Some(ts) => bail!("runtime event ts must be finite and >= 0, got {ts}"),
            None => self.last_ts,
        };
        self.last_ts = self.last_ts.max(ts);

        if kind == "process_exit" {
            // PID reuse must not inherit the dead process's sweep.
            self.pids.remove(&ev.pid);
            return Ok(None);
        }
        if !self.pids.contains_key(&ev.pid) && self.pids.len() >= MAX_TRACKED_PIDS {
            bail!(
                "tracking {MAX_TRACKED_PIDS} pids already; refusing new pid {} (producer flood or missing process_exit events)",
                ev.pid
            );
        }
        let state = self.pids.entry(ev.pid).or_default();
        if ts < state.last_ts {
            bail!(
                "runtime event ts {ts} goes backwards for pid {} (last {})",
                ev.pid,
                state.last_ts
            );
        }
        state.last_ts = ts;
        if ev.comm.is_some() {
            state.comm.clone_from(&ev.comm);
        }
        if ev.uid.is_some() {
            state.uid = ev.uid;
        }

        if kind == "fingerprint_read" {
            let mut attributed: Vec<&'static str> = Vec::new();
            if let Some(source) = named_source {
                attributed.push(source.id);
            }
            if let Some(path) = &ev.path {
                for hit in fingerprint::scan_text(path) {
                    if !attributed.contains(&hit.source.id) {
                        attributed.push(hit.source.id);
                    }
                }
            }
            if attributed.is_empty() {
                bail!(
                    "fingerprint_read for pid {} names no known source (source={:?} path={:?}); refusing to shed it silently",
                    ev.pid,
                    ev.source,
                    ev.path
                );
            }
            for id in attributed {
                state.sources.insert(id, ts);
            }
        } else {
            state.signals.push(Signal {
                kind,
                ts,
                host: ev.host.clone(),
                beacon_params: ev.beacon_params,
                allowlisted: ev.allowlisted,
            });
        }

        // Prune to the sliding window before scoring: reads older
        // than the window no longer corroborate anything.
        let cutoff = ts - self.window_secs;
        state.sources.retain(|_, read_ts| *read_ts >= cutoff);
        state.signals.retain(|s| s.ts >= cutoff);

        Ok(self.evaluate(ev.pid, ts))
    }

    fn evaluate(&mut self, pid: u32, ts: f64) -> Option<Alert> {
        let state = self.pids.get_mut(&pid)?;
        let source_ids: Vec<&str> = fingerprint::distinct_source_ids(state.sources.keys().copied());
        let sweep = fingerprint::assess_sweep(source_ids.iter().copied());
        let has = |kind: &str| state.signals.iter().any(|s| s.kind == kind);
        let egress_unallowlisted = state
            .signals
            .iter()
            .any(|s| matches!(s.kind, "egress" | "cloaked_egress" | "beacon") && !s.allowlisted);
        let egress_allowlisted_only = !egress_unallowlisted
            && state
                .signals
                .iter()
                .any(|s| matches!(s.kind, "egress" | "cloaked_egress" | "beacon"));
        let beacon_params = state
            .signals
            .iter()
            .filter(|s| s.kind == "beacon")
            .map(|s| s.beacon_params)
            .max()
            .unwrap_or(0);
        let canary = has("canary_hit");
        let input_access = has("input_access");
        let cloaked = has("cloaked_egress");
        let pre_login = has("pre_login_telemetry");
        let token_write = has("persistent_token_write");

        // Score the accumulated window through classify, so runtime
        // and static verdicts share weights and thresholds.
        let access = AccessEvent {
            schema: classify::EVENT_SCHEMA.to_string(),
            process: state.comm.clone().unwrap_or_default(),
            lineage_known: true,
            egress_after: egress_unallowlisted || egress_allowlisted_only,
            egress_allowlisted: egress_allowlisted_only,
            fingerprint_sources: source_ids.iter().map(|s| s.to_string()).collect(),
            cloaked_egress: cloaked,
            beacon_params,
            pre_login_telemetry: pre_login,
            running_as_root: state.uid == Some(0),
            persistent_token_write: token_write,
            canary_hit: canary,
            ..AccessEvent::default()
        };
        let verdict = classify::classify(&access);
        let mut score = verdict.score;
        let mut reasons = verdict.reasons;
        if input_access && sweep.count >= 2 {
            // classify's input-activity weight, applied to observed
            // input-device access next to a sweep.
            score = score.saturating_add(15).min(100);
            reasons.push(
                "input-device access alongside fingerprint sweep (runtime correlation) (+15)"
                    .to_string(),
            );
        }

        // A sweep, as opposed to a couple of reads: enough distinct
        // sources with real weight, or several stable IDs. Five
        // category fields (weight 25) deliberately do not qualify.
        let is_sweep = (sweep.count >= 4 && sweep.weight >= 40) || sweep.stable_count >= 3;
        let corroborated =
            egress_unallowlisted || input_access || cloaked || beacon_params >= 4 || pre_login;
        if is_sweep && corroborated && score < 70 {
            reasons.push(format!(
                "runtime floor: observed sweep ({} sources, {} stable IDs) corroborated in-window raised {score} -> 70",
                sweep.count, sweep.stable_count
            ));
            score = 70;
        } else if is_sweep && score < 30 {
            reasons.push(format!(
                "runtime floor: observed sweep ({} sources, {} stable IDs) raised {score} -> 30",
                sweep.count, sweep.stable_count
            ));
            score = 30;
        }
        let classification = if score >= 70 {
            "malicious"
        } else if score >= 30 {
            "suspicious"
        } else {
            "genuine"
        };
        let level = match classification {
            "malicious" => 2,
            "suspicious" => 1,
            _ => 0,
        };

        // Correlation needs identity context: egress or input access
        // alone is the egress/input guards' job, not an alert here.
        // A canary hit needs no context — decoys have no reader.
        let identity_context = is_sweep || sweep.count >= 2 || canary;
        if !identity_context || level == 0 {
            if level < state.alerted_level {
                state.alerted_level = level;
            }
            return None;
        }
        if level <= state.alerted_level {
            return None;
        }
        state.alerted_level = level;

        let kind = if canary {
            "runtime_canary_hit"
        } else if cloaked && is_sweep {
            "runtime_sweep_cloaked_egress"
        } else if input_access && is_sweep {
            "runtime_sweep_input_access"
        } else if egress_unallowlisted && is_sweep {
            "runtime_sweep_egress"
        } else if is_sweep {
            "runtime_fingerprint_sweep"
        } else {
            "runtime_correlation"
        };
        let mut signals: Vec<&'static str> = Vec::new();
        for s in &state.signals {
            if !signals.contains(&s.kind) {
                signals.push(s.kind);
            }
        }
        let mut egress_hosts: Vec<String> = Vec::new();
        for s in &state.signals {
            if let Some(host) = &s.host
                && !egress_hosts.contains(host)
            {
                egress_hosts.push(host.clone());
            }
        }
        let egress_host_count = egress_hosts.len();
        egress_hosts.truncate(MAX_ALERT_HOSTS);
        let evidence = format!(
            "pid {} read {} distinct fingerprint sources ({} stable IDs, weight {}) within {:.0}s{}",
            pid,
            sweep.count,
            sweep.stable_count,
            sweep.weight,
            self.window_secs,
            if signals.is_empty() {
                String::new()
            } else {
                format!("; corroborating signals: {}", signals.join(", "))
            }
        );
        Some(Alert {
            schema: ALERT_SCHEMA,
            ok: false,
            kind,
            severity: if classification == "malicious" {
                "high"
            } else {
                "medium"
            },
            classification,
            score,
            pid,
            comm: state.comm.clone(),
            ts,
            window_secs: self.window_secs,
            fingerprint_sources: source_ids.iter().map(|s| s.to_string()).collect(),
            fingerprint_sweep_count: sweep.count,
            fingerprint_sweep_weight: sweep.weight,
            stable_id_count: sweep.stable_count,
            signals,
            egress_hosts,
            egress_host_count,
            beacon_params,
            reasons,
            evidence,
        })
    }
}

/// `bhote correlate`: NDJSON runtime events in (file or stdin),
/// NDJSON `bhote.runtime_correlation.v1` alerts out, one per
/// escalation. Exit follows classify's `--fail-on` convention;
/// `--strict` is fail-on-suspicious (any alert exits 1).
pub fn cmd_correlate(
    input: Option<std::path::PathBuf>,
    window_secs: f64,
    fail_on: String,
    strict: bool,
) -> Result<ExitCode> {
    // Validate before reading any events: a typo must fail loud,
    // not silently fall back and fail open.
    let threshold = if strict {
        30
    } else {
        classify::fail_threshold(&fail_on)?
    };
    let mut correlator = Correlator::new(window_secs)?;
    let reader: Box<dyn BufRead> = match &input {
        Some(p) => Box::new(std::io::BufReader::new(
            std::fs::File::open(p).with_context(|| format!("open {}", p.display()))?,
        )),
        None => Box::new(std::io::BufReader::new(std::io::stdin())),
    };
    let mut worst = 0u32;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for (idx, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let ev: RuntimeEvent = serde_json::from_str(&line)
            .with_context(|| format!("parse runtime event line {}", idx + 1))?;
        if let Some(alert) = correlator
            .ingest(&ev)
            .with_context(|| format!("runtime event line {}", idx + 1))?
        {
            worst = worst.max(alert.score);
            writeln!(out, "{}", serde_json::to_string(&alert)?)?;
        }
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

    fn ev(json: &str) -> RuntimeEvent {
        serde_json::from_str(json).unwrap()
    }

    fn feed(c: &mut Correlator, lines: &[&str]) -> Vec<Alert> {
        lines
            .iter()
            .filter_map(|l| c.ingest(&ev(l)).unwrap())
            .collect()
    }

    const SWEEP: &[&str] = &[
        r#"{"pid":42,"ts":100,"kind":"fingerprint_read","source":"machine_id","comm":"app"}"#,
        r#"{"pid":42,"ts":101,"kind":"fingerprint_read","path":"/sys/class/dmi/id/product_serial"}"#,
        r#"{"pid":42,"ts":102,"kind":"fingerprint_read","path":"/sys/class/net/eth0/address"}"#,
        r#"{"pid":42,"ts":103,"kind":"fingerprint_read","source":"gpu_uuid"}"#,
    ];

    #[test]
    fn sweep_alone_suspicious_then_egress_malicious() {
        let mut c = Correlator::new(300.0).unwrap();
        let alerts = feed(&mut c, SWEEP);
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].classification, "suspicious");
        assert_eq!(alerts[0].kind, "runtime_fingerprint_sweep");
        assert_eq!(alerts[0].schema, ALERT_SCHEMA);
        // Three stable IDs already trip the sweep floor; the
        // fourth read is the same level and does not re-alert.
        assert_eq!(alerts[0].fingerprint_sweep_count, 3);
        assert_eq!(alerts[0].stable_id_count, 3);
        // Path attribution went through the shared needle table.
        assert!(alerts[0].fingerprint_sources.contains(&"dmi".to_string()));
        assert!(
            alerts[0]
                .fingerprint_sources
                .contains(&"mac_address".to_string())
        );
        // Re-reads at the same level do not re-alert.
        assert!(
            feed(
                &mut c,
                &[r#"{"pid":42,"ts":104,"kind":"fingerprint_read","source":"machine_id"}"#]
            )
            .is_empty()
        );
        // Egress inside the window escalates to malicious, once.
        let alerts = feed(
            &mut c,
            &[r#"{"pid":42,"ts":110,"kind":"egress","host":"collector.example"}"#],
        );
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].classification, "malicious");
        assert_eq!(alerts[0].kind, "runtime_sweep_egress");
        assert!(alerts[0].score >= 70);
        assert_eq!(alerts[0].egress_hosts, ["collector.example"]);
        assert!(
            feed(
                &mut c,
                &[r#"{"pid":42,"ts":111,"kind":"egress","host":"collector.example"}"#]
            )
            .is_empty()
        );
    }

    #[test]
    fn input_and_cloaked_corroborate_category_sweep_does_not() {
        // Sweep + input-device access: malicious.
        let mut c = Correlator::new(300.0).unwrap();
        feed(&mut c, SWEEP);
        let alerts = feed(
            &mut c,
            &[r#"{"pid":42,"ts":110,"kind":"input_access","path":"/dev/input/event3"}"#],
        );
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].classification, "malicious");
        assert_eq!(alerts[0].kind, "runtime_sweep_input_access");

        // Sweep + cloaked egress: malicious, cloaked kind wins.
        let mut c = Correlator::new(300.0).unwrap();
        feed(&mut c, SWEEP);
        let alerts = feed(
            &mut c,
            &[r#"{"pid":42,"ts":110,"kind":"cloaked_egress","host":"metrics.example"}"#],
        );
        assert_eq!(alerts[0].classification, "malicious");
        assert_eq!(alerts[0].kind, "runtime_sweep_cloaked_egress");

        // Five category fields + egress: no sweep floor, classify
        // score only — suspicious at most, never malicious.
        let mut c = Correlator::new(300.0).unwrap();
        let alerts = feed(
            &mut c,
            &[
                r#"{"pid":7,"ts":0,"kind":"fingerprint_read","source":"os_release"}"#,
                r#"{"pid":7,"ts":1,"kind":"fingerprint_read","source":"locale_env"}"#,
                r#"{"pid":7,"ts":2,"kind":"fingerprint_read","source":"cpuinfo"}"#,
                r#"{"pid":7,"ts":3,"kind":"fingerprint_read","source":"meminfo"}"#,
                r#"{"pid":7,"ts":4,"kind":"fingerprint_read","source":"hostname"}"#,
                r#"{"pid":7,"ts":5,"kind":"egress","host":"updates.example"}"#,
            ],
        );
        assert!(
            alerts.iter().all(|a| a.classification != "malicious"),
            "{alerts:?}"
        );
    }

    #[test]
    fn window_expiry_and_pid_reuse_reset() {
        // Reads spread past the window never accumulate into a sweep.
        let mut c = Correlator::new(60.0).unwrap();
        let alerts = feed(
            &mut c,
            &[
                r#"{"pid":9,"ts":0,"kind":"fingerprint_read","source":"machine_id"}"#,
                r#"{"pid":9,"ts":100,"kind":"fingerprint_read","source":"dmi"}"#,
                r#"{"pid":9,"ts":200,"kind":"fingerprint_read","source":"gpu_uuid"}"#,
                r#"{"pid":9,"ts":300,"kind":"fingerprint_read","source":"mac_address"}"#,
                r#"{"pid":9,"ts":301,"kind":"egress","host":"collector.example"}"#,
            ],
        );
        assert!(alerts.is_empty(), "{alerts:?}");

        // After the window drains, a fresh sweep alerts again
        // (episode reset), and process_exit clears state outright.
        let mut c = Correlator::new(60.0).unwrap();
        assert_eq!(feed(&mut c, SWEEP).len(), 1);
        let later: Vec<String> = SWEEP
            .iter()
            .map(|l| l.replace("\"ts\":10", "\"ts\":90"))
            .collect();
        let refs: Vec<&str> = later.iter().map(String::as_str).collect();
        assert_eq!(feed(&mut c, &refs).len(), 1, "re-escalation alerts again");
        feed(&mut c, &[r#"{"pid":42,"ts":1000,"kind":"process_exit"}"#]);
        assert_eq!(c.tracked_pids(), 0);
        let alerts = feed(
            &mut c,
            &[r#"{"pid":42,"ts":1001,"kind":"egress","host":"collector.example"}"#],
        );
        assert!(alerts.is_empty(), "reused pid inherits nothing: {alerts:?}");
    }

    #[test]
    fn no_identity_context_no_alert_allowlisted_egress_no_corroboration() {
        // Egress / input alone: other guards' job.
        let mut c = Correlator::new(300.0).unwrap();
        let alerts = feed(
            &mut c,
            &[
                r#"{"pid":5,"ts":0,"kind":"egress","host":"example.com"}"#,
                r#"{"pid":5,"ts":1,"kind":"input_access"}"#,
                r#"{"pid":5,"ts":2,"kind":"fingerprint_read","source":"os_release"}"#,
            ],
        );
        assert!(alerts.is_empty(), "{alerts:?}");

        // Sweep + allowlisted egress stays suspicious.
        let mut c = Correlator::new(300.0).unwrap();
        feed(&mut c, SWEEP);
        let alerts = feed(
            &mut c,
            &[
                r#"{"pid":42,"ts":110,"kind":"egress","host":"inventory.example","allowlisted":true}"#,
            ],
        );
        assert!(
            alerts.is_empty(),
            "no escalation past suspicious: {alerts:?}"
        );
    }

    #[test]
    fn canary_decisive_and_beacon_prelogin_correlate() {
        let mut c = Correlator::new(300.0).unwrap();
        let alerts = feed(&mut c, &[r#"{"pid":3,"ts":0,"kind":"canary_hit"}"#]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].classification, "malicious");
        assert_eq!(alerts[0].kind, "runtime_canary_hit");
        assert!(alerts[0].score >= 90);

        // Web sweep + fat beacon + pre-login telemetry: malicious.
        let mut c = Correlator::new(300.0).unwrap();
        let alerts = feed(
            &mut c,
            &[
                r#"{"pid":8,"ts":0,"kind":"fingerprint_read","source":"web_canvas"}"#,
                r#"{"pid":8,"ts":1,"kind":"fingerprint_read","source":"web_webgl"}"#,
                r#"{"pid":8,"ts":2,"kind":"fingerprint_read","source":"web_audio"}"#,
                r#"{"pid":8,"ts":3,"kind":"fingerprint_read","source":"web_fonts"}"#,
                r#"{"pid":8,"ts":4,"kind":"beacon","host":"metrics.example","beacon_params":9}"#,
                r#"{"pid":8,"ts":5,"kind":"pre_login_telemetry","host":"metrics.example"}"#,
            ],
        );
        let last = alerts.last().expect("alerts");
        assert_eq!(last.classification, "malicious", "{alerts:?}");
        assert_eq!(last.beacon_params, 9);
    }

    #[test]
    fn malformed_events_fail_loud() {
        let mut c = Correlator::new(300.0).unwrap();
        // Unknown kind, unknown source, unattributable read, wrong
        // schema, pid 0, backwards ts: all errors, none dropped.
        for bad in [
            r#"{"pid":1,"kind":"teleport"}"#,
            r#"{"pid":1,"kind":"fingerprint_read","source":"machine-id"}"#,
            r#"{"pid":1,"kind":"fingerprint_read","path":"/tmp/notes.txt"}"#,
            r#"{"pid":1,"kind":"fingerprint_read"}"#,
            r#"{"schema":"bhote.runtime_event.v2","pid":1,"kind":"egress"}"#,
            r#"{"pid":0,"kind":"egress"}"#,
        ] {
            assert!(c.ingest(&ev(bad)).is_err(), "accepted {bad}");
        }
        // Misspelled field: deny_unknown_fields at parse time.
        assert!(
            serde_json::from_str::<RuntimeEvent>(r#"{"pid":1,"kind":"egress","hostt":"x"}"#)
                .is_err()
        );
        c.ingest(&ev(r#"{"pid":1,"ts":10,"kind":"egress"}"#))
            .unwrap();
        assert!(
            c.ingest(&ev(r#"{"pid":1,"ts":9,"kind":"egress"}"#))
                .is_err(),
            "backwards ts accepted"
        );
        assert!(Correlator::new(0.0).is_err());
        assert!(Correlator::new(f64::NAN).is_err());
    }

    #[test]
    fn per_pid_isolation_and_timestampless_stream() {
        // Two pids each reading half a sweep: neither alerts; the
        // sweep is per-process, not per-host.
        let mut c = Correlator::new(300.0).unwrap();
        let alerts = feed(
            &mut c,
            &[
                r#"{"pid":1,"kind":"fingerprint_read","source":"machine_id"}"#,
                r#"{"pid":2,"kind":"fingerprint_read","source":"dmi"}"#,
                r#"{"pid":1,"kind":"fingerprint_read","source":"gpu_uuid"}"#,
                r#"{"pid":2,"kind":"fingerprint_read","source":"mac_address"}"#,
                r#"{"pid":1,"kind":"egress","host":"a.example"}"#,
                r#"{"pid":2,"kind":"egress","host":"b.example"}"#,
            ],
        );
        assert!(
            alerts.iter().all(|a| a.classification != "malicious"),
            "{alerts:?}"
        );
        // Timestamp-less events inherit the last ts and accumulate
        // as one window (pid 1 + two more sources = sweep).
        let alerts = feed(
            &mut c,
            &[
                r#"{"pid":1,"kind":"fingerprint_read","source":"dmi"}"#,
                r#"{"pid":1,"kind":"fingerprint_read","source":"mac_address"}"#,
            ],
        );
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].classification, "malicious");
    }

    #[test]
    fn shipped_fixture_escalates_suspicious_then_malicious() {
        // fixtures/runtime_correlation.ndjson is the contract:
        // sweep alone suspicious, then egress malicious, same pid.
        let path = format!(
            "{}/../fixtures/runtime_correlation.ndjson",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap();
        let mut c = Correlator::new(DEFAULT_WINDOW_SECS).unwrap();
        let mut alerts = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if let Some(alert) = c.ingest(&ev(line)).unwrap() {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 2, "{alerts:?}");
        assert_eq!(alerts[0].classification, "suspicious");
        assert_eq!(alerts[1].classification, "malicious");
        assert_eq!(alerts[0].pid, alerts[1].pid);
    }
}
