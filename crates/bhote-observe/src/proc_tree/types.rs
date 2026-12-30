use std::collections::BTreeMap;

use super::identity::ProcessIdentity;

/// One process's attributes at snapshot time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub rss_kb: u64,
    pub utime: u64,
    pub stime: u64,
    /// The cgroup v2 path this process is attributed to. Read directly from
    /// `/proc/[pid]/cgroup` when possible; otherwise inherited from the nearest ancestor
    /// (by PPID chain) whose cgroup IS readable — see `resolve_cgroup` in `mod.rs`. Falls
    /// back to [`UNKNOWN_CGROUP`] if no ancestor in the snapshot has one either.
    pub cgroup: String,
    /// Best-effort immutable identity captured with this snapshot. Individual fields explicitly
    /// record when `/proc` made them unavailable.
    pub identity: ProcessIdentity,
    /// OBS: per-process I/O counters from `/proc/[pid]/io`, when readable. `None` means
    /// the file was unreadable (permission, exited mid-walk) — never a fabricated zero.
    pub process_io: Option<ProcessIo>,
}

/// OBS: one mapping from `/proc/[pid]/maps`. A process whose maps file is unreadable
/// (permission boundary, exited mid-walk) simply has no `MemoryMap`s at all — the caller
/// preserves that as an honest "unavailable", never a fabricated empty map set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryMap {
    /// First byte address of the region (inclusive).
    pub start: u64,
    /// Last byte address of the region (exclusive).
    pub end: u64,
    /// The permission+flag characters (`r--p`), kept verbatim from the kernel.
    pub perms: String,
    /// File offset of the mapping within its object.
    pub offset: u64,
    /// Mapped object path. Empty for anonymous regions (heap/stack/anon mmap) — the
    /// display layer labels those `[anon]`.
    pub pathname: String,
}

/// OBS: one group of a per-activity maps rollup — all mappings of the same object
/// (`pathname`, or the empty-string anonymous group) summed across the activity's members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryMapRollup {
    /// The mapped object path (empty = anonymous).
    pub pathname: String,
    /// How many regions this object accounts for.
    pub region_count: u64,
    /// Sum of region sizes (`end - start`) in bytes.
    pub total_bytes: u64,
}

/// Per-process I/O counters from `/proc/[pid]/io` (OBS). All counters are cumulative
/// since the process started; they are NOT a rate.
///
/// `read_bytes`/`write_bytes` are kernel-accounted storage I/O (the `rchar`/`wchar`
/// counterparts count page-cache hits). `cancelled_write_bytes` is negative-accounted work
/// that never hit the disk (e.g. truncated writes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessIo {
    /// Bytes read from storage, including page cache.
    pub rchar: u64,
    /// Bytes written to storage, including page cache.
    pub wchar: u64,
    /// Bytes actually read from storage (kernel-accounted, excludes page-cache hits).
    pub read_bytes: u64,
    /// Bytes actually written to storage (kernel-accounted, excludes page-cache hits).
    pub write_bytes: u64,
    /// Bytes "written" then cancelled (e.g. truncated) before reaching the disk.
    pub cancelled_write_bytes: u64,
}

/// Placeholder cgroup path for a process whose own cgroup file was unreadable and whose
/// PPID chain (within this snapshot) never reached one either.
pub const UNKNOWN_CGROUP: &str = "<unknown>";

impl ProcessInfo {
    /// `utime + stime`, in clock ticks (as reported by `/proc/[pid]/stat` — not converted to
    /// wall-clock time; that needs `sysconf(_SC_CLK_TCK)`, deliberately out of scope for the
    /// naive M0 rollup).
    pub fn cpu_time_ticks(&self) -> u64 {
        self.utime + self.stime
    }
}

/// An in-memory process tree: parent/child links via PPID, not a flat PID list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcTree {
    /// Every process in the snapshot, keyed by PID.
    pub processes: BTreeMap<u32, ProcessInfo>,
    /// `ppid -> [child pids]`, for processes whose parent is also present in this snapshot.
    pub children: BTreeMap<u32, Vec<u32>>,
    /// PIDs whose PPID is NOT present in this snapshot (the snapshot's boundary — e.g. PID 1
    /// whose PPID 0 has no `/proc/0`, or any process whose parent already exited).
    pub roots: Vec<u32>,
    /// eBPF-derived per-PID signal (M1 / OBS) — extends this same tree rather than
    /// building a parallel structure. Always present (even with the `ebpf` feature off, or
    /// the eBPF program fail-soft-disabled at runtime) — just empty in that case. Keeping
    /// this field unconditional (not `#[cfg(feature = "ebpf")]`) means `ProcTree`'s shape
    /// doesn't change across feature flags, so M0's own construction/tests need no
    /// feature-specific variant.
    pub ebpf_signals: BTreeMap<u32, EbpfSignal>,
}

/// eBPF-derived signal for one PID, folded in by `attribute_exec_event` (M1 / OBS) as
/// `sched_process_exec` events are drained from the ring buffer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EbpfSignal {
    /// Number of `sched_process_exec` events observed for this PID.
    pub exec_count: u64,
    /// Observation window supplied by the caller when this signal was attributed. Legacy
    /// attribution leaves this unset; verification must not pair an unstamped signal with a
    /// procfs snapshot because the two may belong to different windows.
    pub observation_id: Option<u64>,
    /// Most recent `comm` from an eBPF exec event — may differ from
    /// `ProcessInfo::comm`'s procfs-derived value if the process re-exec'd since the last
    /// `/proc` poll.
    pub last_comm: Option<String>,
    /// `true` if this PID was observed via eBPF but has NO matching entry in
    /// `ProcTree::processes` — i.e. a process that exec'd and exited between two `/proc`
    /// polls. This is the exact visibility gap M1 exists to close (see the ROADMAP's M1
    /// problem statement / OBS's "Problem" section).
    pub proc_invisible: bool,
}

/// A naive per-cgroup resource rollup: summed RSS, summed CPU time, process count, and
/// (OBS) summed I/O bytes. "Naive" per the ticket wording — no shared-memory
/// de-duplication, no kernel-thread attribution (that's M1's eBPF job).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupRollup {
    pub cgroup: String,
    pub process_count: u64,
    pub rss_kb_total: u64,
    pub cpu_ticks_total: u64,
    /// OBS: summed kernel-accounted read bytes across processes with a readable
    /// `/proc/[pid]/io`. Processes whose io file was unreadable contribute nothing.
    pub io_read_bytes_total: u64,
    /// OBS: summed kernel-accounted write bytes, same honesty rule as the read total.
    pub io_write_bytes_total: u64,
    /// OBS: `false` when NO process in this cgroup had a readable `/proc/[pid]/io` —
    /// consumers must not display a fabricated `0 B`; they may show a "no data" marker.
    pub io_measured: bool,
}
