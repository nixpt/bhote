//! Optional eBPF ring-buffer drain + per-PID threshold policy bridge.
//!
//! Powered by `bpf-ringbuf-drain` (`RingBufDrain`, `parse_copy`) and
//! `pid-event-policy` (`PidPolicy`, `Thresholds`, `Decision`).
//!
//! Wave 8: correlation event kinds (fingerprint reads, egress,
//! input access, …) feed the always-compiled runtime-correlation
//! core (`runtime_correlation.rs`), in both `--eval` NDJSON and the
//! pinned ring buffer. Threshold kinds keep their one-shot policy.
//! See `docs/RUNTIME-CORRELATION.md` for the wire kinds and the
//! privilege boundary: opening a pinned map needs whatever
//! privilege the producer required; an unprivileged open fails
//! loud, never as a silent empty watch.

use anyhow::{Context, Result, bail};
use aya::maps::{Map, MapData, ring_buf::RingBuf};
use bpf_ringbuf_drain::{RingBufDrain, parse_copy};
use pid_event_policy::{Decision, PidPolicy, PidStats, Thresholds};
use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crate::fingerprint;
use crate::runtime_correlation::{Correlator, RuntimeEvent};

pub const EVENT_KIND_FAULT: u32 = 1;
pub const EVENT_KIND_READ_BYTES: u32 = 2;
pub const EVENT_KIND_WRITE_BYTES: u32 = 3;
/// Wave 8 correlation kinds. For `EVENT_KIND_FINGERPRINT_READ`,
/// `value` is the index into `fingerprint::SOURCES`; for
/// `EVENT_KIND_BEACON`, `value` is the query-parameter count; other
/// correlation kinds ignore `value`.
pub const EVENT_KIND_FINGERPRINT_READ: u32 = 4;
pub const EVENT_KIND_EGRESS: u32 = 5;
pub const EVENT_KIND_CLOAKED_EGRESS: u32 = 6;
pub const EVENT_KIND_BEACON: u32 = 7;
pub const EVENT_KIND_PRE_LOGIN_TELEMETRY: u32 = 8;
pub const EVENT_KIND_INPUT_ACCESS: u32 = 9;
pub const EVENT_KIND_PERSISTENT_TOKEN_WRITE: u32 = 10;
pub const EVENT_KIND_CANARY_HIT: u32 = 11;
pub const EVENT_KIND_PROCESS_EXIT: u32 = 12;

/// Wire-format event emitted by a BPF ring buffer (`#[repr(C)]`, all bit patterns valid).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, bytemuck::AnyBitPattern)]
pub struct BpfPidEvent {
    pub pid: u32,
    pub kind: u32,
    pub value: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProcessStats {
    pub page_faults: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

impl PidStats for ProcessStats {
    fn page_faults(&self) -> u64 {
        self.page_faults
    }

    fn read_bytes(&self) -> u64 {
        self.read_bytes
    }

    fn write_bytes(&self) -> u64 {
        self.write_bytes
    }
}

pub struct ProcessPolicyTracker {
    policy: PidPolicy<u32, ProcessStats>,
    correlator: Correlator,
}

impl ProcessPolicyTracker {
    #[cfg(test)]
    pub fn new(fault_threshold: u64, read_threshold_bytes: u64) -> Self {
        Self::with_window(
            fault_threshold,
            read_threshold_bytes,
            crate::runtime_correlation::DEFAULT_WINDOW_SECS,
        )
        .expect("default correlation window is valid")
    }

    pub fn with_window(
        fault_threshold: u64,
        read_threshold_bytes: u64,
        window_secs: f64,
    ) -> Result<Self> {
        Ok(Self {
            policy: PidPolicy::new(Thresholds {
                page_faults: fault_threshold,
                read_bytes: read_threshold_bytes,
            }),
            correlator: Correlator::new(window_secs)?,
        })
    }

    /// Feed one correlation-shaped runtime event (from `--eval`
    /// NDJSON) into the Wave 8 correlator.
    pub fn ingest_runtime(&mut self, ev: &RuntimeEvent) -> Result<Option<Value>> {
        Ok(self
            .correlator
            .ingest(ev)?
            .map(serde_json::to_value)
            .transpose()?)
    }

    /// Feed one ring-buffer event into the correlator. Threshold
    /// kinds return `None` here (they go through `ingest_event`);
    /// correlation kinds return the alert JSON when they escalate.
    /// An out-of-range fingerprint source index is a producer bug
    /// and alerts as such instead of being dropped.
    pub fn ingest_correlated(&mut self, ev: BpfPidEvent, ts: f64) -> Option<Value> {
        let (kind, source, beacon_params) = match ev.kind {
            EVENT_KIND_FINGERPRINT_READ => {
                match fingerprint::SOURCES.get(ev.value as usize) {
                    Some(source) => ("fingerprint_read", Some(source.id.to_string()), 0),
                    None => {
                        return Some(serde_json::json!({
                            "schema": "bhote.runtime_correlation.v1",
                            "ok": false,
                            "kind": "runtime_unknown_source_index",
                            "severity": "high",
                            "classification": "suspicious",
                            "score": 30,
                            "pid": ev.pid,
                            "ts": ts,
                            "evidence": format!(
                                "pid {} fingerprint_read with out-of-range source index {} (table has {} sources)",
                                ev.pid,
                                ev.value,
                                fingerprint::SOURCES.len()
                            ),
                        }));
                    }
                }
            }
            EVENT_KIND_EGRESS => ("egress", None, 0),
            EVENT_KIND_CLOAKED_EGRESS => ("cloaked_egress", None, 0),
            EVENT_KIND_BEACON => ("beacon", None, ev.value.min(u32::MAX as u64) as u32),
            EVENT_KIND_PRE_LOGIN_TELEMETRY => ("pre_login_telemetry", None, 0),
            EVENT_KIND_INPUT_ACCESS => ("input_access", None, 0),
            EVENT_KIND_PERSISTENT_TOKEN_WRITE => ("persistent_token_write", None, 0),
            EVENT_KIND_CANARY_HIT => ("canary_hit", None, 0),
            EVENT_KIND_PROCESS_EXIT => ("process_exit", None, 0),
            _ => return None,
        };
        let runtime = RuntimeEvent {
            pid: ev.pid,
            ts: Some(ts),
            kind: kind.to_string(),
            source,
            beacon_params,
            ..RuntimeEvent::default()
        };
        match self.correlator.ingest(&runtime) {
            Ok(Some(alert)) => serde_json::to_value(alert).ok(),
            Ok(None) => None,
            // Correlator errors here are producer bugs (backwards
            // ts, pid flood); surface them as alerts, never drop.
            Err(err) => Some(serde_json::json!({
                "schema": "bhote.runtime_correlation.v1",
                "ok": false,
                "kind": "runtime_correlation_error",
                "severity": "high",
                "classification": "suspicious",
                "score": 30,
                "pid": ev.pid,
                "ts": ts,
                "evidence": format!("correlation ingest failed for pid {}: {err:#}", ev.pid),
            })),
        }
    }

    pub fn ingest_event(&mut self, ev: BpfPidEvent) -> Option<Value> {
        let st = self
            .policy
            .get_or_insert_with(ev.pid, ProcessStats::default);
        match ev.kind {
            EVENT_KIND_FAULT => {
                st.page_faults = st.page_faults.saturating_add(ev.value.max(1));
            }
            EVENT_KIND_READ_BYTES => {
                st.read_bytes = st.read_bytes.saturating_add(ev.value);
            }
            EVENT_KIND_WRITE_BYTES => {
                st.write_bytes = st.write_bytes.saturating_add(ev.value);
            }
            _ => return None,
        }
        let snapshot = *st;
        let decision = self.policy.decide(ev.pid)?;
        let (kind, reason) = match decision {
            Decision::PromoteByFaults => (
                "ebpf_pid_fault_threshold",
                format!(
                    "pid {} crossed page-fault threshold ({} >= {})",
                    ev.pid,
                    snapshot.page_faults,
                    self.policy.thresholds().page_faults
                ),
            ),
            Decision::PromoteByReadBytes => (
                "ebpf_pid_read_threshold",
                format!(
                    "pid {} crossed read-bytes threshold ({} >= {})",
                    ev.pid,
                    snapshot.read_bytes,
                    self.policy.thresholds().read_bytes
                ),
            ),
        };
        Some(serde_json::json!({
            "schema": "bhote.ebpf_event.v1",
            "ok": false,
            "kind": kind,
            "severity": "high",
            "pid": ev.pid,
            "page_faults": snapshot.page_faults,
            "read_bytes": snapshot.read_bytes,
            "write_bytes": snapshot.write_bytes,
            "evidence": reason,
        }))
    }

    #[cfg(test)]
    pub fn ingest_bytes(&mut self, raw: &[u8]) -> Option<Value> {
        let ev = parse_copy::<BpfPidEvent>(raw)?;
        self.ingest_event(ev)
    }

    #[cfg(test)]
    pub fn reset_pid(&mut self, pid: u32) {
        self.policy.reset_decision(pid);
    }
}

#[derive(Debug, Deserialize)]
struct NdjsonPidEvent {
    pid: u32,
    kind: String,
    #[serde(default = "default_one")]
    value: u64,
}

fn default_one() -> u64 {
    1
}

pub fn eval_ndjson(
    input: &str,
    fault_threshold: u64,
    read_threshold_bytes: u64,
    strict: bool,
    window_secs: f64,
) -> Result<ExitCode> {
    let raw = if input == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        buf
    } else {
        fs::read_to_string(input).with_context(|| format!("read {input}"))?
    };

    let mut tracker =
        ProcessPolicyTracker::with_window(fault_threshold, read_threshold_bytes, window_secs)?;
    let mut triggered = 0usize;
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Peek at the kind: threshold kinds keep the pid-event
        // shape, Wave 8 correlation kinds carry the runtime-event
        // shape (source/path/host/ts) into the correlator.
        let peek: Value = serde_json::from_str(trimmed)
            .with_context(|| format!("parse NDJSON line {}", idx + 1))?;
        let kind_name = peek.get("kind").and_then(Value::as_str).unwrap_or("");
        if crate::runtime_correlation::KINDS.contains(&kind_name) {
            let ev: RuntimeEvent = serde_json::from_value(peek)
                .with_context(|| format!("parse runtime event line {}", idx + 1))?;
            if let Some(alert) = tracker
                .ingest_runtime(&ev)
                .with_context(|| format!("runtime event line {}", idx + 1))?
            {
                triggered += 1;
                println!("{}", serde_json::to_string(&alert)?);
            }
            continue;
        }
        let rec: NdjsonPidEvent = serde_json::from_value(peek)
            .with_context(|| format!("parse NDJSON line {}", idx + 1))?;
        let kind = match rec.kind.as_str() {
            "fault" | "page_fault" => EVENT_KIND_FAULT,
            "read" | "read_bytes" => EVENT_KIND_READ_BYTES,
            "write" | "write_bytes" => EVENT_KIND_WRITE_BYTES,
            other => bail!("unknown event kind `{other}` on line {}", idx + 1),
        };
        if let Some(alert) = tracker.ingest_event(BpfPidEvent {
            pid: rec.pid,
            kind,
            value: rec.value,
        }) {
            triggered += 1;
            println!("{}", serde_json::to_string(&alert)?);
        }
    }

    Ok(if strict && triggered > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

pub fn watch_pinned_ringbuf(
    map_pin: &Path,
    fault_threshold: u64,
    read_threshold_bytes: u64,
    duration_secs: Option<u64>,
    strict: bool,
    window_secs: f64,
) -> Result<ExitCode> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build tokio runtime for ebpf-watch")?;

    let triggered = rt.block_on(async move {
        let map_data = MapData::from_pin(map_pin)
            .with_context(|| format!("open pinned BPF map {}", map_pin.display()))?;
        let ring = RingBuf::try_from(Map::RingBuf(map_data))
            .with_context(|| format!("map {} is not a BPF RingBuf", map_pin.display()))?;
        let mut drain = RingBufDrain::new(ring)
            .with_context(|| format!("register RingBufDrain on {}", map_pin.display()))?;

        let mut tracker = ProcessPolicyTracker::with_window(
            fault_threshold,
            read_threshold_bytes,
            window_secs,
        )?;
        let mut alerts = 0usize;
        let started = Instant::now();
        let deadline = duration_secs.map(|s| Instant::now() + Duration::from_secs(s));

        loop {
            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    break;
                }
                let rem = dl - now;
                match tokio::time::timeout(
                    rem,
                    drain.wait_and_drain(
                        parse_copy::<BpfPidEvent>,
                        |ev| {
                            let ts = started.elapsed().as_secs_f64();
                            for alert in [
                                tracker.ingest_event(ev),
                                tracker.ingest_correlated(ev, ts),
                            ]
                            .into_iter()
                            .flatten()
                            {
                                alerts += 1;
                                if let Ok(line) = serde_json::to_string(&alert) {
                                    println!("{line}");
                                }
                            }
                        },
                    ),
                )
                .await
                {
                    Ok(res) => res.context("ringbuf wait_and_drain failed")?,
                    Err(_) => break,
                }
            } else {
                drain
                    .wait_and_drain(
                        parse_copy::<BpfPidEvent>,
                        |ev| {
                            let ts = started.elapsed().as_secs_f64();
                            for alert in [
                                tracker.ingest_event(ev),
                                tracker.ingest_correlated(ev, ts),
                            ]
                            .into_iter()
                            .flatten()
                            {
                                alerts += 1;
                                if let Ok(line) = serde_json::to_string(&alert) {
                                    println!("{line}");
                                }
                            }
                        },
                    )
                    .await
                    .context("ringbuf wait_and_drain failed")?;
            }
        }
        Ok::<usize, anyhow::Error>(alerts)
    })?;

    Ok(if strict && triggered > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_event(pid: u32, kind: u32, value: u64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16);
        buf.extend_from_slice(&pid.to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&value.to_ne_bytes());
        buf
    }

    #[test]
    fn parse_copy_and_one_shot_fault_policy() {
        let mut tracker = ProcessPolicyTracker::new(3, 1024);
        let raw1 = encode_event(4242, EVENT_KIND_FAULT, 2);
        assert!(tracker.ingest_bytes(&raw1).is_none());

        let raw2 = encode_event(4242, EVENT_KIND_FAULT, 1);
        let alert = tracker.ingest_bytes(&raw2).expect("threshold crossed");
        assert_eq!(alert["kind"], "ebpf_pid_fault_threshold");
        assert_eq!(alert["pid"], 4242);
        assert_eq!(alert["page_faults"], 3);

        // One-shot: subsequent fault events for same PID return None until reset.
        assert!(tracker.ingest_bytes(&raw2).is_none());

        tracker.reset_pid(4242);
        let again = tracker.ingest_bytes(&raw2).expect("fires after reset");
        assert_eq!(again["page_faults"], 5);
    }

    #[test]
    fn read_bytes_threshold_triggers_promote_by_read_bytes() {
        let mut tracker = ProcessPolicyTracker::new(u64::MAX, 4096);
        let mut raw = encode_event(77, EVENT_KIND_READ_BYTES, 4096);
        // Trailing bytes ignored by bpf_ringbuf_drain::parse_copy
        raw.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        let alert = tracker.ingest_bytes(&raw).expect("read threshold crossed");
        assert_eq!(alert["kind"], "ebpf_pid_read_threshold");
        assert_eq!(alert["read_bytes"], 4096);
    }

    #[test]
    fn ringbuf_correlation_kinds_escalate_sweep_then_egress() {
        // Wire kinds 4.. feed the Wave 8 correlator: source index
        // into fingerprint::SOURCES for reads, plain kinds after.
        let idx = |id: &str| {
            fingerprint::SOURCES
                .iter()
                .position(|s| s.id == id)
                .unwrap() as u64
        };
        let mut tracker = ProcessPolicyTracker::new(u64::MAX, u64::MAX);
        let mut alerts = Vec::new();
        for (i, id) in ["machine_id", "dmi", "gpu_uuid", "mac_address"]
            .iter()
            .enumerate()
        {
            let ev = BpfPidEvent {
                pid: 42,
                kind: EVENT_KIND_FINGERPRINT_READ,
                value: idx(id),
            };
            if let Some(alert) = tracker.ingest_correlated(ev, i as f64) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0]["classification"], "suspicious");
        assert_eq!(alerts[0]["kind"], "runtime_fingerprint_sweep");
        let egress = BpfPidEvent {
            pid: 42,
            kind: EVENT_KIND_EGRESS,
            value: 0,
        };
        let alert = tracker.ingest_correlated(egress, 10.0).expect("malicious");
        assert_eq!(alert["classification"], "malicious");
        assert_eq!(alert["kind"], "runtime_sweep_egress");
        // Out-of-range source index alerts instead of dropping.
        let bad = BpfPidEvent {
            pid: 42,
            kind: EVENT_KIND_FINGERPRINT_READ,
            value: 9999,
        };
        let alert = tracker.ingest_correlated(bad, 11.0).expect("unknown source");
        assert_eq!(alert["kind"], "runtime_unknown_source_index");
        // Threshold kinds are not correlation events.
        let fault = BpfPidEvent {
            pid: 42,
            kind: EVENT_KIND_FAULT,
            value: 1,
        };
        assert!(tracker.ingest_correlated(fault, 12.0).is_none());
    }

    #[test]
    fn ndjson_eval_pipeline_triggers_strict_exit() {
        let base = std::env::temp_dir().join(format!("bhote-ebpf-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let path = base.join("events.ndjson");
        fs::write(
            &path,
            "{\"pid\":100,\"kind\":\"read\",\"value\":2048}\n{\"pid\":100,\"kind\":\"read\",\"value\":2048}\n",
        )
        .unwrap();

        let code = eval_ndjson(path.to_str().unwrap(), 1000, 4096, true, 300.0).unwrap();
        assert_eq!(code, ExitCode::from(1));
        let _ = fs::remove_dir_all(&base);
    }
}
