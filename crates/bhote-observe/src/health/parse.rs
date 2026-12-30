//! Parsing for the system-wide `/proc` files this module reads. Kept free of I/O — every
//! function here takes an already-read `&str` (or pre-collected values) and returns parsed
//! data or `None`, mirroring `crate::proc_tree::parse`'s style.

/// The aggregate CPU tick counters from `/proc/stat`'s first line (`man 5 proc`, field order:
/// user nice system idle iowait irq softirq steal guest guest_nice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CpuTicks {
    /// Sum of every field on the line — the denominator for a utilization percentage.
    pub total: u64,
    /// `idle + iowait` — the standard `top`/`uptime` definition of "not doing work". iowait
    /// is folded in here (not treated as busy) because a CPU blocked on I/O isn't executing
    /// instructions, matching how `top` computes `%Cpu(s)`.
    pub idle: u64,
}

/// Parse the aggregate `cpu  ...` line out of `/proc/stat` — NOT a per-core `cpuN` line.
/// Looks for the first line whose first whitespace-separated token is exactly `cpu`.
pub(crate) fn parse_cpu_ticks(raw: &str) -> Option<CpuTicks> {
    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        if fields.next()? != "cpu" {
            continue;
        }
        let values: Vec<u64> = fields.filter_map(|f| f.parse().ok()).collect();
        // idle (index 3) and iowait (index 4) among user/nice/system/idle/iowait/irq/...
        let idle = values.get(3).copied()?;
        let iowait = values.get(4).copied().unwrap_or(0);
        let total: u64 = values.iter().sum();
        return Some(CpuTicks {
            total,
            idle: idle + iowait,
        });
    }
    None
}

/// `MemTotal` and `MemAvailable` (both in kB) out of `/proc/meminfo`. `MemAvailable` (not
/// `MemFree`) is the kernel's own estimate of memory available for new allocations without
/// swapping — it already accounts for reclaimable page cache/slab, which `MemFree` doesn't.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemInfo {
    pub total_kb: u64,
    pub available_kb: u64,
}

pub(crate) fn parse_meminfo(raw: &str) -> Option<MemInfo> {
    let mut total_kb = None;
    let mut available_kb = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next()?.parse().ok();
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available_kb = rest.split_whitespace().next()?.parse().ok();
        }
    }
    Some(MemInfo {
        total_kb: total_kb?,
        available_kb: available_kb?,
    })
}

/// Root filesystem capacity from the fixture-friendly `fs_usage` text (or live-synthesized
/// equivalent): `TotalKb:` / `AvailableKb:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FsUsage {
    pub total_kb: u64,
    pub available_kb: u64,
}

pub(crate) fn parse_fs_usage(raw: &str) -> Option<FsUsage> {
    let mut total_kb = None;
    let mut available_kb = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("TotalKb:") {
            total_kb = rest.split_whitespace().next()?.parse().ok();
        } else if let Some(rest) = line.strip_prefix("AvailableKb:") {
            available_kb = rest.split_whitespace().next()?.parse().ok();
        }
    }
    Some(FsUsage {
        total_kb: total_kb?,
        available_kb: available_kb?,
    })
}

/// Aggregated `/proc/net/dev` counters across all non-`lo` interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct NetCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub errs: u64,
    pub drop: u64,
}

/// Sum interface counters from `/proc/net/dev`. Skips the `lo` loopback interface so local
/// chatter doesn't inflate throughput. Returns `None` if no data lines parse.
pub(crate) fn parse_net_dev(raw: &str) -> Option<NetCounters> {
    let mut acc = NetCounters::default();
    let mut any = false;
    for line in raw.lines() {
        let line = line.trim();
        if !line.contains(':') || line.starts_with("Inter-") || line.starts_with("face") {
            continue;
        }
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let vals: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|f| f.parse().ok())
            .collect();
        // Receive: bytes packets errs drop ... | Transmit: bytes packets errs drop ...
        // indices: 0=rx_bytes, 2=rx_errs, 3=rx_drop, 8=tx_bytes, 10=tx_errs, 11=tx_drop
        if vals.len() < 12 {
            continue;
        }
        any = true;
        acc.rx_bytes = acc.rx_bytes.saturating_add(vals[0]);
        acc.errs = acc.errs.saturating_add(vals[2]);
        acc.drop = acc.drop.saturating_add(vals[3]);
        acc.tx_bytes = acc.tx_bytes.saturating_add(vals[8]);
        acc.errs = acc.errs.saturating_add(vals[10]);
        acc.drop = acc.drop.saturating_add(vals[11]);
    }
    any.then_some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aggregate_cpu_line_ignoring_percore_lines() {
        let raw = "cpu  100 0 50 800 20 0 0 0 0 0\ncpu0 50 0 25 400 10 0 0 0 0 0\n";
        let ticks = parse_cpu_ticks(raw).unwrap();
        assert_eq!(ticks.total, 100 + 50 + 800 + 20);
        assert_eq!(ticks.idle, 800 + 20);
    }

    #[test]
    fn cpu_line_missing_is_none() {
        assert!(parse_cpu_ticks("intr 0\nctxt 0\n").is_none());
    }

    #[test]
    fn parses_meminfo_total_and_available() {
        let raw = "MemTotal:        7845668 kB\nMemFree:          193452 kB\nMemAvailable:    3985560 kB\n";
        let mem = parse_meminfo(raw).unwrap();
        assert_eq!(mem.total_kb, 7845668);
        assert_eq!(mem.available_kb, 3985560);
    }

    #[test]
    fn meminfo_missing_field_is_none() {
        assert!(parse_meminfo("MemTotal:        7845668 kB\n").is_none());
    }

    #[test]
    fn parses_fs_usage() {
        let fs = parse_fs_usage("TotalKb: 1000\nAvailableKb: 250\n").unwrap();
        assert_eq!(fs.total_kb, 1000);
        assert_eq!(fs.available_kb, 250);
    }

    #[test]
    fn parses_net_dev_skipping_loopback() {
        let raw = "Inter-| Receive | Transmit\n face |bytes packets errs drop|bytes packets errs drop\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 100 2 1 0 0 0 0 0 50 3 0 2 0 0 0 0\n";
        let net = parse_net_dev(raw).unwrap();
        assert_eq!(net.rx_bytes, 100);
        assert_eq!(net.tx_bytes, 50);
        assert_eq!(net.errs, 1);
        assert_eq!(net.drop, 2);
    }
}
