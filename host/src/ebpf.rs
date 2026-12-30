//! Optional eBPF ring-buffer drain + per-PID threshold policy bridge.
//!
//! Powered by `bpf-ringbuf-drain` (`RingBufDrain`, `parse_copy`) and
//! `pid-event-policy` (`PidPolicy`, `Thresholds`, `Decision`).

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

pub const EVENT_KIND_FAULT: u32 = 1;
pub const EVENT_KIND_READ_BYTES: u32 = 2;
pub const EVENT_KIND_WRITE_BYTES: u32 = 3;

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
}

impl ProcessPolicyTracker {
    pub fn new(fault_threshold: u64, read_threshold_bytes: u64) -> Self {
        Self {
            policy: PidPolicy::new(Thresholds {
                page_faults: fault_threshold,
                read_bytes: read_threshold_bytes,
            }),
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
) -> Result<ExitCode> {
    let raw = if input == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        buf
    } else {
        fs::read_to_string(input).with_context(|| format!("read {input}"))?
    };

    let mut tracker = ProcessPolicyTracker::new(fault_threshold, read_threshold_bytes);
    let mut triggered = 0usize;
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: NdjsonPidEvent = serde_json::from_str(trimmed)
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

        let mut tracker = ProcessPolicyTracker::new(fault_threshold, read_threshold_bytes);
        let mut alerts = 0usize;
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
                            if let Some(alert) = tracker.ingest_event(ev) {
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
                            if let Some(alert) = tracker.ingest_event(ev) {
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

        let code = eval_ndjson(path.to_str().unwrap(), 1000, 4096, true).unwrap();
        assert_eq!(code, ExitCode::from(1));
        let _ = fs::remove_dir_all(&base);
    }
}
