use std::fmt;

/// The subsystems M2 reports on. CPU and Memory are backed by real `/proc` data; the other
/// four have no data source in this codebase yet (see the module docs) and always report
/// [`Status::Unavailable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subsystem {
    Cpu,
    Memory,
    Disk,
    Network,
    Gpu,
    Temperature,
}

impl fmt::Display for Subsystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Subsystem::Cpu => "CPU",
            Subsystem::Memory => "Memory",
            Subsystem::Disk => "Disk",
            Subsystem::Network => "Network",
            Subsystem::Gpu => "GPU",
            Subsystem::Temperature => "Temperature",
        };
        f.write_str(name)
    }
}

/// A subsystem's health at one sample. Ordered worst-to-best is deliberately NOT derived here
/// (`Ord`) — [`Status::Unavailable`] and [`Status::WarmingUp`] aren't comparable to a real
/// reading on a "worse/better" axis, they mean "no opinion yet". `crate::health::aggregate`
/// implements the actual worst-of combination rule explicitly instead of leaning on a
/// possibly-misleading derived ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Below the subsystem's warning threshold.
    Healthy,
    /// At or above the warning threshold, below the critical threshold.
    Warning,
    /// At or above the critical threshold.
    Critical,
    /// No data source available for this subsystem on this host/build (e.g. no hwmon, no
    /// DRM busy node). Never fabricated as `Healthy`.
    Unavailable,
    /// A real data source exists but this is the first sample, so there's no prior snapshot
    /// to delta against yet (CPU only — Memory is a level and never warms up).
    WarmingUp,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Status::Healthy => "🟢",
            Status::Warning => "🟡",
            Status::Critical => "🔴",
            Status::Unavailable => "⚪ Unavailable",
            Status::WarmingUp => "⚪ WarmingUp",
        };
        f.write_str(s)
    }
}

/// One subsystem's reading at a sample: its status plus a human-readable detail string (e.g.
/// `"42.3%"`, or a reason when `Unavailable`).
#[derive(Debug, Clone, PartialEq)]
pub struct SubsystemHealth {
    pub subsystem: Subsystem,
    pub status: Status,
    pub detail: String,
}

impl SubsystemHealth {
    #[allow(dead_code)] // kept for callers that need an explicit Unavailable construction
    pub(super) fn unavailable(subsystem: Subsystem) -> Self {
        SubsystemHealth {
            subsystem,
            status: Status::Unavailable,
            detail: "no data source on this build".to_string(),
        }
    }
}

/// A full sample across every subsystem, plus the derived aggregate.
#[derive(Debug, Clone, PartialEq)]
pub struct HealthReport {
    pub subsystems: Vec<SubsystemHealth>,
    pub aggregate: Status,
}

impl HealthReport {
    pub fn subsystem(&self, subsystem: Subsystem) -> Option<&SubsystemHealth> {
        self.subsystems.iter().find(|s| s.subsystem == subsystem)
    }

    /// OBS: why the aggregate is what it is, for the top bar. The aggregate is the worst
    /// observable subsystem, so a Warning/Critical names the subsystems at that level with
    /// their readings (`CPU 96.5%, Memory 91.0%`); Healthy says every observable subsystem is
    /// healthy; WarmingUp (nothing observable yet) says so.
    pub fn aggregate_reason(&self) -> String {
        match self.aggregate {
            Status::Warning | Status::Critical => self
                .subsystems
                .iter()
                .filter(|s| s.status == self.aggregate)
                .map(|s| format!("{} {}", s.subsystem, s.detail))
                .collect::<Vec<_>>()
                .join(", "),
            Status::Healthy => {
                let observed = self
                    .subsystems
                    .iter()
                    .filter(|s| s.status == Status::Healthy)
                    .count();
                format!("all {observed} observable subsystems healthy")
            }
            Status::WarmingUp | Status::Unavailable => "waiting for a second sample".to_string(),
        }
    }
}

/// Named percentage boundaries for mapping a `0.0..=100.0` reading to a [`Status`].
/// `warn_at`/`critical_at` are both inclusive lower bounds: a value >= `critical_at` is
/// [`Status::Critical`], >= `warn_at` (and < `critical_at`) is [`Status::Warning`], otherwise
/// [`Status::Healthy`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub warn_at: f64,
    pub critical_at: f64,
}

impl Thresholds {
    pub fn classify(&self, pct: f64) -> Status {
        if pct >= self.critical_at {
            Status::Critical
        } else if pct >= self.warn_at {
            Status::Warning
        } else {
            Status::Healthy
        }
    }
}

/// CPU thresholds: 🟢 <70%, 🟡 70–89.99%, 🔴 >=90%. Matches the ticket's own example numbers
/// (OBS.md) and the conventional `top`/`htop` "sustained high CPU" bar — round numbers
/// chosen as a reasonable default, not derived from measurement; revisit with real telemetry
/// once bhote-observe has users.
pub const CPU_THRESHOLDS: Thresholds = Thresholds {
    warn_at: 70.0,
    critical_at: 90.0,
};

/// Memory thresholds: same 70/90 shape as CPU. `MemAvailable` (what this crate reads — see
/// `health::parse::MemInfo`) already excludes reclaimable page cache/slab, so unlike a naive
/// `MemFree`-based reading it doesn't need a more conservative bar to avoid false positives
/// from normal disk-cache growth; the CPU shape is a reasonable starting default here too.
pub const MEMORY_THRESHOLDS: Thresholds = Thresholds {
    warn_at: 70.0,
    critical_at: 90.0,
};

/// Root filesystem used-% thresholds: same 70/90 shape as Memory.
pub const DISK_THRESHOLDS: Thresholds = Thresholds {
    warn_at: 70.0,
    critical_at: 90.0,
};

/// GPU busy-% thresholds: same 70/90 shape as CPU.
pub const GPU_THRESHOLDS: Thresholds = Thresholds {
    warn_at: 70.0,
    critical_at: 90.0,
};

/// Temperature (°C) thresholds: warn at 70°C, critical at 90°C — conventional CPU/SoC bar,
/// not derived from measurement; revisit with real telemetry.
pub const TEMP_THRESHOLDS: Thresholds = Thresholds {
    warn_at: 70.0,
    critical_at: 90.0,
};

/// Network error+drop delta in one poll window: 0 → Healthy, 1..99 → Warning, ≥100 → Critical.
pub const NETWORK_ERR_WARN_AT: u64 = 1;
pub const NETWORK_ERR_CRITICAL_AT: u64 = 100;
