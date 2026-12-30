//! OBS: CPU% over the poll interval and process runtime.
//!
//! Lifetime tick totals say what a process has *ever* burned, not what it is burning *now*;
//! a rate needs two samples. [`CpuSampler`] keeps the previous sample keyed by
//! `(pid, start_time)` so a recycled pid is a brand-new process (warming up), never a spike or
//! a negative delta. The first sample for any process is `None` ("warming up") — never `0`.
//!
//! `cpu_pct` is top-style: `Δ(utime+stime) / CLK_TCK / Δwall × 100`, so `2600.0` means 26 busy
//! cores; divide by [`RateSnapshot::ncpu`] for a share of the host. The core reads no clock:
//! the caller supplies a monotonic `now_ms`, which keeps this fixture-testable.

use std::collections::BTreeMap;

use super::types::ProcTree;

/// The conventional USER_HZ; used only when `sysconf(_SC_CLK_TCK)` fails.
const FALLBACK_CLK_TCK: u64 = 100;

/// Clock ticks per second as the kernel reports `utime`/`stime`/`starttime` (USER_HZ).
pub fn clk_tck() -> u64 {
    // SAFETY: sysconf with a valid name has no memory-safety preconditions.
    let raw = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if raw > 0 {
        raw as u64
    } else {
        FALLBACK_CLK_TCK
    }
}

/// Online CPU count, `1` when it cannot be determined.
pub fn online_cpus() -> u32 {
    // SAFETY: sysconf with a valid name has no memory-safety preconditions.
    let raw = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if raw > 0 {
        raw as u32
    } else {
        1
    }
}

/// Parse the first field of `/proc/uptime` (seconds since boot).
pub fn parse_uptime_secs(raw: &str) -> Option<f64> {
    let value: f64 = raw.split_whitespace().next()?.parse().ok()?;
    (value.is_finite() && value >= 0.0).then_some(value)
}

/// Process runtime in whole seconds: `uptime - start_time`. `None` when either input is
/// missing or the start lies in the future (clock skew between two reads).
pub fn runtime_secs(start_ticks: u64, uptime_secs: f64, clk_tck: u64) -> Option<u64> {
    if clk_tck == 0 {
        return None;
    }
    let started = start_ticks as f64 / clk_tck as f64;
    (uptime_secs >= started).then_some((uptime_secs - started) as u64)
}

/// One process's rate fields. Both are `None` when they cannot be measured honestly.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProcRate {
    /// `None` = warming up (first sight of this `(pid, start_time)`), identity unknown, or no
    /// positive wall interval between the samples.
    pub cpu_pct: Option<f64>,
    /// Seconds since the process started, from `/proc/uptime` and the stat start time.
    pub runtime_secs: Option<u64>,
}

/// The result of one [`CpuSampler::observe`] call.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RateSnapshot {
    pub by_pid: BTreeMap<u32, ProcRate>,
    /// Wall milliseconds between this sample and the previous one; `None` on the first sample.
    pub interval_ms: Option<u64>,
    pub clk_tck: u64,
    pub ncpu: u32,
}

impl RateSnapshot {
    pub fn cpu_pct(&self, pid: u32) -> Option<f64> {
        self.by_pid.get(&pid).and_then(|r| r.cpu_pct)
    }

    pub fn runtime_secs(&self, pid: u32) -> Option<u64> {
        self.by_pid.get(&pid).and_then(|r| r.runtime_secs)
    }

    /// `true` while no previous sample existed to diff against (CPU% is all-`None`).
    pub fn warming_up(&self) -> bool {
        self.interval_ms.is_none()
    }
}

/// Keeps the previous sample so each [`observe`](Self::observe) can produce CPU%.
#[derive(Debug, Clone)]
pub struct CpuSampler {
    clk_tck: u64,
    ncpu: u32,
    /// `(pid, start_time_ticks) -> utime+stime` at the previous sample.
    prev: BTreeMap<(u32, u64), u64>,
    prev_ms: Option<u64>,
}

impl Default for CpuSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuSampler {
    /// A sampler using this host's `CLK_TCK` and online CPU count.
    pub fn new() -> Self {
        Self::with_clock(clk_tck(), online_cpus())
    }

    /// A sampler with explicit constants (fixtures pin `100` / `4` so results are exact).
    pub fn with_clock(clk_tck: u64, ncpu: u32) -> Self {
        Self {
            clk_tck: clk_tck.max(1),
            ncpu: ncpu.max(1),
            prev: BTreeMap::new(),
            prev_ms: None,
        }
    }

    /// Fold in one tree snapshot taken at monotonic `now_ms`. `uptime_secs` (from
    /// `/proc/uptime`) feeds runtime; pass `None` when unavailable.
    pub fn observe(
        &mut self,
        tree: &ProcTree,
        uptime_secs: Option<f64>,
        now_ms: u64,
    ) -> RateSnapshot {
        let dt_ms = match self.prev_ms {
            Some(prev) if now_ms > prev => Some(now_ms - prev),
            _ => None,
        };
        let mut by_pid = BTreeMap::new();
        let mut next = BTreeMap::new();
        for (pid, info) in &tree.processes {
            let ticks = info.cpu_time_ticks();
            let start = info.identity.start_time_ticks.as_ref().copied();
            let mut rate = ProcRate {
                cpu_pct: None,
                runtime_secs: match (start, uptime_secs) {
                    (Some(start), Some(up)) => runtime_secs(start, up, self.clk_tck),
                    _ => None,
                },
            };
            if let Some(start) = start {
                // Identity-gated: a pid whose start time changed is a different process, so it
                // finds no previous entry here and stays warming up.
                if let (Some(&before), Some(dt_ms)) = (self.prev.get(&(*pid, start)), dt_ms) {
                    // A counter that went backwards under the same key cannot be measured
                    // honestly: re-baseline (stored below) and report unknown, never 0.
                    if ticks >= before {
                        let delta = (ticks - before) as f64;
                        let wall = dt_ms as f64 / 1000.0;
                        rate.cpu_pct = Some(delta / self.clk_tck as f64 / wall * 100.0);
                    }
                }
                next.insert((*pid, start), ticks);
            }
            by_pid.insert(*pid, rate);
        }
        match dt_ms {
            // A non-advancing clock keeps the older baseline rather than diffing over zero.
            None if self.prev_ms.is_some() => {
                for (k, v) in next {
                    self.prev.entry(k).or_insert(v);
                }
            }
            _ => {
                self.prev = next;
                self.prev_ms = Some(now_ms);
            }
        }
        RateSnapshot {
            by_pid,
            interval_ms: dt_ms,
            clk_tck: self.clk_tck,
            ncpu: self.ncpu,
        }
    }
}

/// Per-activity (cgroup) CPU%: the sum of its processes' measured CPU%. `None` for a cgroup
/// with no measured process — warming up, not zero.
pub fn activity_cpu_pct(tree: &ProcTree, rates: &RateSnapshot) -> BTreeMap<String, Option<f64>> {
    let mut out: BTreeMap<String, Option<f64>> = BTreeMap::new();
    for (pid, info) in &tree.processes {
        let slot = out.entry(info.cgroup.clone()).or_insert(None);
        if let Some(pct) = rates.cpu_pct(*pid) {
            *slot = Some(slot.unwrap_or(0.0) + pct);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_parses_first_field_only() {
        assert_eq!(parse_uptime_secs("5000.25 99999.00\n"), Some(5000.25));
        assert_eq!(parse_uptime_secs(""), None);
        assert_eq!(parse_uptime_secs("nan 1"), None);
    }

    #[test]
    fn runtime_is_uptime_minus_start() {
        assert_eq!(runtime_secs(500, 5000.0, 100), Some(4995));
        assert_eq!(runtime_secs(600_000, 5000.0, 100), None); // start in the future
        assert_eq!(runtime_secs(1, 1.0, 0), None);
    }
}
