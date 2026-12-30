//! Health scoring — "is everything okay?" at the top, per-subsystem status below it.
//!
//! CPU and Memory come from `/proc/stat` / `/proc/meminfo`. Disk (root FS capacity), Network
//! (`/proc/net/dev` deltas), Temperature (hwmon), and GPU (best-effort DRM busy%) use the same
//! [`ProcSource`] seam. Missing sensors stay [`Status::Unavailable`] — never fabricated.

mod parse;
mod types;

pub use types::{
    HealthReport, Status, Subsystem, SubsystemHealth, Thresholds, CPU_THRESHOLDS, DISK_THRESHOLDS,
    GPU_THRESHOLDS, MEMORY_THRESHOLDS, NETWORK_ERR_CRITICAL_AT, NETWORK_ERR_WARN_AT,
    TEMP_THRESHOLDS,
};

use std::io;
use std::time::Instant;

use parse::{parse_cpu_ticks, parse_fs_usage, parse_meminfo, parse_net_dev, CpuTicks, NetCounters};

use crate::proc_tree::ProcSource;

/// Computes [`HealthReport`]s over time. Holds previous CPU/Network samples (needed for
/// two-sample deltas) — construct one per polling loop and keep calling [`Self::sample`].
#[derive(Debug, Default)]
pub struct HealthEngine {
    prev_cpu: Option<CpuTicks>,
    prev_net: Option<(NetCounters, Instant)>,
}

impl HealthEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one sample from `source`. Returns `Err` only if a required source read fails hard
    /// (e.g. fixture root missing). Per-subsystem parse/probe failures degrade to
    /// `Unavailable` for that subsystem.
    pub fn sample<S: ProcSource + ?Sized>(&mut self, source: &S) -> io::Result<HealthReport> {
        let cpu = self.sample_cpu(source)?;
        let memory = sample_memory(source)?;
        let disk = sample_disk(source)?;
        let network = self.sample_network(source)?;
        let gpu = sample_gpu(source)?;
        let temperature = sample_temperature(source)?;
        let subsystems = vec![cpu, memory, disk, network, gpu, temperature];
        let aggregate = aggregate_status(&subsystems);
        Ok(HealthReport {
            subsystems,
            aggregate,
        })
    }

    fn sample_cpu<S: ProcSource + ?Sized>(&mut self, source: &S) -> io::Result<SubsystemHealth> {
        let raw = source.proc_stat_all()?;
        let Some(ticks) = parse_cpu_ticks(&raw) else {
            return Ok(SubsystemHealth {
                subsystem: Subsystem::Cpu,
                status: Status::Unavailable,
                detail: "/proc/stat aggregate line unparsable".to_string(),
            });
        };

        let prev = self.prev_cpu.replace(ticks);
        let Some(prev) = prev else {
            return Ok(SubsystemHealth {
                subsystem: Subsystem::Cpu,
                status: Status::WarmingUp,
                detail: "waiting for a second sample".to_string(),
            });
        };

        let total_delta = ticks.total.saturating_sub(prev.total);
        let idle_delta = ticks.idle.saturating_sub(prev.idle);
        let pct = if total_delta == 0 {
            0.0
        } else {
            let busy_delta = total_delta.saturating_sub(idle_delta) as f64;
            (busy_delta / total_delta as f64) * 100.0
        };

        Ok(SubsystemHealth {
            subsystem: Subsystem::Cpu,
            status: CPU_THRESHOLDS.classify(pct),
            detail: format!("{pct:.1}%"),
        })
    }

    fn sample_network<S: ProcSource + ?Sized>(
        &mut self,
        source: &S,
    ) -> io::Result<SubsystemHealth> {
        let raw = match source.net_dev() {
            Ok(r) => r,
            Err(e) => {
                return Ok(SubsystemHealth {
                    subsystem: Subsystem::Network,
                    status: Status::Unavailable,
                    detail: format!("/proc/net/dev unreadable: {e}"),
                });
            }
        };
        let Some(counters) = parse_net_dev(&raw) else {
            return Ok(SubsystemHealth {
                subsystem: Subsystem::Network,
                status: Status::Unavailable,
                detail: "/proc/net/dev unparsable".to_string(),
            });
        };

        let now = Instant::now();
        let prev = self.prev_net.replace((counters, now));
        let Some((prev, prev_t)) = prev else {
            return Ok(SubsystemHealth {
                subsystem: Subsystem::Network,
                status: Status::WarmingUp,
                detail: "waiting for a second sample".to_string(),
            });
        };

        let elapsed = now
            .saturating_duration_since(prev_t)
            .as_secs_f64()
            .max(1e-6);
        let rx_delta = counters.rx_bytes.saturating_sub(prev.rx_bytes) as f64;
        let tx_delta = counters.tx_bytes.saturating_sub(prev.tx_bytes) as f64;
        let rx_mib_s = (rx_delta / elapsed) / (1024.0 * 1024.0);
        let tx_mib_s = (tx_delta / elapsed) / (1024.0 * 1024.0);
        let err_delta = counters
            .errs
            .saturating_sub(prev.errs)
            .saturating_add(counters.drop.saturating_sub(prev.drop));

        let status = if err_delta >= NETWORK_ERR_CRITICAL_AT {
            Status::Critical
        } else if err_delta >= NETWORK_ERR_WARN_AT {
            Status::Warning
        } else {
            Status::Healthy
        };

        Ok(SubsystemHealth {
            subsystem: Subsystem::Network,
            status,
            detail: format!("↓{rx_mib_s:.2} ↑{tx_mib_s:.2} MiB/s · errs+drops {err_delta}"),
        })
    }
}

fn sample_memory<S: ProcSource + ?Sized>(source: &S) -> io::Result<SubsystemHealth> {
    let raw = source.meminfo()?;
    let Some(mem) = parse_meminfo(&raw) else {
        return Ok(SubsystemHealth {
            subsystem: Subsystem::Memory,
            status: Status::Unavailable,
            detail: "/proc/meminfo missing MemTotal/MemAvailable".to_string(),
        });
    };
    if mem.total_kb == 0 {
        return Ok(SubsystemHealth {
            subsystem: Subsystem::Memory,
            status: Status::Unavailable,
            detail: "MemTotal is 0".to_string(),
        });
    }

    let used_kb = mem.total_kb.saturating_sub(mem.available_kb) as f64;
    let pct = (used_kb / mem.total_kb as f64) * 100.0;

    Ok(SubsystemHealth {
        subsystem: Subsystem::Memory,
        status: MEMORY_THRESHOLDS.classify(pct),
        detail: format!("{pct:.1}%"),
    })
}

fn sample_disk<S: ProcSource + ?Sized>(source: &S) -> io::Result<SubsystemHealth> {
    let raw = match source.fs_usage() {
        Ok(r) => r,
        Err(e) => {
            return Ok(SubsystemHealth {
                subsystem: Subsystem::Disk,
                status: Status::Unavailable,
                detail: format!("fs usage unreadable: {e}"),
            });
        }
    };
    let Some(fs) = parse_fs_usage(&raw) else {
        return Ok(SubsystemHealth {
            subsystem: Subsystem::Disk,
            status: Status::Unavailable,
            detail: "fs usage missing TotalKb/AvailableKb".to_string(),
        });
    };
    if fs.total_kb == 0 {
        return Ok(SubsystemHealth {
            subsystem: Subsystem::Disk,
            status: Status::Unavailable,
            detail: "TotalKb is 0".to_string(),
        });
    }
    let used_kb = fs.total_kb.saturating_sub(fs.available_kb) as f64;
    let pct = (used_kb / fs.total_kb as f64) * 100.0;
    let free_mib = fs.available_kb as f64 / 1024.0;
    Ok(SubsystemHealth {
        subsystem: Subsystem::Disk,
        status: DISK_THRESHOLDS.classify(pct),
        detail: format!("{pct:.1}% used · {free_mib:.0} MiB free"),
    })
}

fn sample_temperature<S: ProcSource + ?Sized>(source: &S) -> io::Result<SubsystemHealth> {
    let temps = match source.hwmon_temp_inputs() {
        Ok(t) => t,
        Err(e) => {
            return Ok(SubsystemHealth {
                subsystem: Subsystem::Temperature,
                status: Status::Unavailable,
                detail: format!("hwmon unreadable: {e}"),
            });
        }
    };
    let Some(&max_mdeg) = temps.iter().max() else {
        return Ok(SubsystemHealth {
            subsystem: Subsystem::Temperature,
            status: Status::Unavailable,
            detail: "no hwmon temp*_input sensors".to_string(),
        });
    };
    let celsius = max_mdeg as f64 / 1000.0;
    Ok(SubsystemHealth {
        subsystem: Subsystem::Temperature,
        status: TEMP_THRESHOLDS.classify(celsius),
        detail: format!("{celsius:.1}°C"),
    })
}

fn sample_gpu<S: ProcSource + ?Sized>(source: &S) -> io::Result<SubsystemHealth> {
    match source.gpu_busy_percent() {
        Ok(Some(pct)) => {
            let pct = pct as f64;
            Ok(SubsystemHealth {
                subsystem: Subsystem::Gpu,
                status: GPU_THRESHOLDS.classify(pct),
                detail: format!("{pct:.0}% busy"),
            })
        }
        Ok(None) => Ok(SubsystemHealth {
            subsystem: Subsystem::Gpu,
            status: Status::Unavailable,
            detail: "no DRM gpu_busy_percent node".to_string(),
        }),
        Err(e) => Ok(SubsystemHealth {
            subsystem: Subsystem::Gpu,
            status: Status::Unavailable,
            detail: format!("gpu sysfs unreadable: {e}"),
        }),
    }
}

fn severity(status: Status) -> Option<u8> {
    match status {
        Status::Healthy => Some(0),
        Status::Warning => Some(1),
        Status::Critical => Some(2),
        Status::Unavailable | Status::WarmingUp => None,
    }
}

fn aggregate_status(subsystems: &[SubsystemHealth]) -> Status {
    subsystems
        .iter()
        .filter_map(|s| severity(s.status).map(|sev| (sev, s.status)))
        .max_by_key(|(sev, _)| *sev)
        .map(|(_, status)| status)
        .unwrap_or(Status::WarmingUp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeSource {
        stat: Option<String>,
        meminfo: Option<String>,
        net_dev: Option<String>,
        fs_usage: Option<String>,
        temps_mdeg: Vec<u32>,
        gpu_busy: Option<u32>,
        temps_err: bool,
        gpu_err: bool,
    }

    impl ProcSource for FakeSource {
        fn pids(&self) -> io::Result<Vec<u32>> {
            Ok(Vec::new())
        }
        fn stat(&self, _pid: u32) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn status(&self, _pid: u32) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn cgroup(&self, _pid: u32) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn proc_stat_all(&self) -> io::Result<String> {
            self.stat
                .clone()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn meminfo(&self) -> io::Result<String> {
            self.meminfo
                .clone()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn net_dev(&self) -> io::Result<String> {
            self.net_dev
                .clone()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn fs_usage(&self) -> io::Result<String> {
            self.fs_usage
                .clone()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn hwmon_temp_inputs(&self) -> io::Result<Vec<u32>> {
            if self.temps_err {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok(self.temps_mdeg.clone())
            }
        }
        fn gpu_busy_percent(&self) -> io::Result<Option<u32>> {
            if self.gpu_err {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok(self.gpu_busy)
            }
        }
    }

    fn stat_line(user: u64, idle: u64, iowait: u64) -> String {
        format!("cpu  {user} 0 0 {idle} {iowait} 0 0 0 0 0\n")
    }

    fn meminfo(total_kb: u64, available_kb: u64) -> String {
        format!("MemTotal:  {total_kb} kB\nMemAvailable:  {available_kb} kB\n")
    }

    fn fs_usage(total_kb: u64, available_kb: u64) -> String {
        format!("TotalKb: {total_kb}\nAvailableKb: {available_kb}\n")
    }

    fn net_dev(rx: u64, tx: u64, errs: u64, drop: u64) -> String {
        format!(
            "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  eth0: {rx} 0 {errs} {drop} 0 0 0 0 {tx} 0 0 0 0 0 0 0\n"
        )
    }

    fn healthy_base() -> FakeSource {
        FakeSource {
            stat: Some(stat_line(100, 800, 0)),
            meminfo: Some(meminfo(1000, 500)),
            fs_usage: Some(fs_usage(1000, 500)),
            net_dev: Some(net_dev(0, 0, 0, 0)),
            temps_mdeg: vec![45_000],
            gpu_busy: Some(10),
            ..Default::default()
        }
    }

    #[test]
    fn cpu_threshold_boundaries() {
        assert_eq!(CPU_THRESHOLDS.classify(69.9), Status::Healthy);
        assert_eq!(CPU_THRESHOLDS.classify(70.0), Status::Warning);
        assert_eq!(CPU_THRESHOLDS.classify(89.9), Status::Warning);
        assert_eq!(CPU_THRESHOLDS.classify(90.0), Status::Critical);
    }

    #[test]
    fn memory_threshold_boundaries() {
        assert_eq!(MEMORY_THRESHOLDS.classify(69.9), Status::Healthy);
        assert_eq!(MEMORY_THRESHOLDS.classify(70.0), Status::Warning);
        assert_eq!(MEMORY_THRESHOLDS.classify(89.9), Status::Warning);
        assert_eq!(MEMORY_THRESHOLDS.classify(90.0), Status::Critical);
    }

    #[test]
    fn first_cpu_sample_is_warming_up() {
        let mut engine = HealthEngine::new();
        let report = engine.sample(&healthy_base()).unwrap();
        assert_eq!(
            report.subsystem(Subsystem::Cpu).unwrap().status,
            Status::WarmingUp
        );
        assert_eq!(
            report.subsystem(Subsystem::Memory).unwrap().status,
            Status::Healthy
        );
        assert_eq!(
            report.subsystem(Subsystem::Network).unwrap().status,
            Status::WarmingUp
        );
    }

    #[test]
    fn second_cpu_sample_computes_real_delta() {
        let mut engine = HealthEngine::new();
        engine.sample(&healthy_base()).unwrap();
        let mut src = healthy_base();
        src.stat = Some(stat_line(200, 800, 0));
        let report = engine.sample(&src).unwrap();
        let cpu = report.subsystem(Subsystem::Cpu).unwrap();
        assert_eq!(cpu.status, Status::Critical);
        assert_eq!(cpu.detail, "100.0%");
    }

    #[test]
    fn disk_temp_gpu_report_real_levels() {
        let report = HealthEngine::new().sample(&healthy_base()).unwrap();
        let disk = report.subsystem(Subsystem::Disk).unwrap();
        assert_eq!(disk.status, Status::Healthy);
        assert!(disk.detail.contains("50.0% used"), "{}", disk.detail);

        let temp = report.subsystem(Subsystem::Temperature).unwrap();
        assert_eq!(temp.status, Status::Healthy);
        assert_eq!(temp.detail, "45.0°C");

        let gpu = report.subsystem(Subsystem::Gpu).unwrap();
        assert_eq!(gpu.status, Status::Healthy);
        assert_eq!(gpu.detail, "10% busy");
    }

    #[test]
    fn missing_sensors_are_unavailable_not_fabricated() {
        let src = FakeSource {
            stat: Some(stat_line(100, 800, 0)),
            meminfo: Some(meminfo(1000, 500)),
            fs_usage: None,
            net_dev: None,
            temps_mdeg: vec![],
            gpu_busy: None,
            ..Default::default()
        };
        let report = HealthEngine::new().sample(&src).unwrap();
        assert_eq!(
            report.subsystem(Subsystem::Disk).unwrap().status,
            Status::Unavailable
        );
        assert_eq!(
            report.subsystem(Subsystem::Network).unwrap().status,
            Status::Unavailable
        );
        assert_eq!(
            report.subsystem(Subsystem::Temperature).unwrap().status,
            Status::Unavailable
        );
        assert_eq!(
            report.subsystem(Subsystem::Gpu).unwrap().status,
            Status::Unavailable
        );
    }

    #[test]
    fn network_error_delta_raises_warning() {
        let mut engine = HealthEngine::new();
        let mut src = healthy_base();
        src.net_dev = Some(net_dev(1000, 1000, 0, 0));
        engine.sample(&src).unwrap();
        src.net_dev = Some(net_dev(2000, 2000, 5, 0));
        let report = engine.sample(&src).unwrap();
        assert_eq!(
            report.subsystem(Subsystem::Network).unwrap().status,
            Status::Warning
        );
    }

    #[test]
    fn unavailable_does_not_wash_out_a_real_critical() {
        let mut engine = HealthEngine::new();
        let mut src = FakeSource {
            stat: Some(stat_line(0, 800, 0)),
            meminfo: Some(meminfo(1000, 900)),
            fs_usage: None,
            net_dev: None,
            temps_mdeg: vec![],
            gpu_busy: None,
            ..Default::default()
        };
        engine.sample(&src).unwrap();
        src.stat = Some(stat_line(800, 800, 0));
        let report = engine.sample(&src).unwrap();
        assert_eq!(
            report.subsystem(Subsystem::Cpu).unwrap().status,
            Status::Critical
        );
        assert_eq!(report.aggregate, Status::Critical);
    }

    #[test]
    fn aggregate_is_healthy_when_everything_observable_is_healthy() {
        let mut engine = HealthEngine::new();
        let mut src = healthy_base();
        src.stat = Some(stat_line(0, 800, 0));
        src.meminfo = Some(meminfo(1000, 900));
        src.fs_usage = Some(fs_usage(1000, 900));
        engine.sample(&src).unwrap();
        src.stat = Some(stat_line(10, 890, 0));
        let report = engine.sample(&src).unwrap();
        assert_eq!(report.aggregate, Status::Healthy);
    }

    #[test]
    fn aggregate_is_warming_up_before_any_observable_reading_exists() {
        let src = FakeSource {
            stat: Some(stat_line(100, 800, 0)),
            meminfo: Some("garbage, no MemTotal/MemAvailable fields\n".to_string()),
            ..Default::default()
        };
        let report = HealthEngine::new().sample(&src).unwrap();
        assert_eq!(
            report.subsystem(Subsystem::Cpu).unwrap().status,
            Status::WarmingUp
        );
        assert_eq!(
            report.subsystem(Subsystem::Memory).unwrap().status,
            Status::Unavailable
        );
        assert_eq!(report.aggregate, Status::WarmingUp);
    }
}
