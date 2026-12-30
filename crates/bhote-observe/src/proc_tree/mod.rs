//! M0 — the ownership-graph MVP: walk a `/proc`-shaped source, build a parent/child process
//! tree, attribute each process to its cgroup v2 path, and compute a naive per-cgroup
//! resource rollup. No eBPF, no root required — see `.jagent/planning/tickets/OBS.md`.
//!
//! M1 (OBS) extends the same `ProcTree` with eBPF-derived signal (`attribute_exec_event`,
//! `ProcTree::ebpf_signals`) rather than building a parallel structure — see `crate::ebpf`
//! (behind the `ebpf` feature) for the ring-buffer load/drain side.

mod display;
mod identity;
mod owner;
mod parse;
mod rate;
mod safety;
mod source;
mod types;

pub use display::{display_comm, DisplayComm};
pub use identity::{
    IdentityComparison, IdentityField, IdentityFieldKind, ProcessIdentity, ProcessIdentityKey,
};
pub use owner::{
    resolve_owners, rollup_owners, AgentSource, Owner, OwnerResolution, OwnerRollup, OwnerRollups,
    PaneMap, PaneRecord, SessionRecord, SessionRegistry, SessionSource, UNOWNED,
};
pub use parse::parse_process_maps;
pub use rate::{
    activity_cpu_pct, clk_tck, online_cpus, parse_uptime_secs, runtime_secs, CpuSampler, ProcRate,
    RateSnapshot,
};
pub use safety::{safety_score, SafetyLevel, SafetyReason, SafetyScore};
pub use source::{FsProcSource, ProcSource};
pub use types::{
    CgroupRollup, EbpfSignal, MemoryMap, MemoryMapRollup, ProcTree, ProcessInfo, ProcessIo,
    UNKNOWN_CGROUP,
};

use std::collections::{BTreeMap, HashSet};
use std::io;

use parse::{parse_cgroup_v2, parse_process_io, parse_stat, parse_uid, parse_vm_rss_kb};

/// Walk `source`, parse every readable PID, link parent/child via PPID, and attribute each
/// process to a cgroup. Returns an error only for a source-level failure (e.g. the root
/// directory itself doesn't exist) — a single PID vanishing mid-walk is tolerated, same as
/// `ps`/`top` tolerate it against a live `/proc`.
pub fn build_tree<S: ProcSource + ?Sized>(source: &S) -> io::Result<ProcTree> {
    build_tree_with_stats(source).map(|(tree, _)| tree)
}

/// What a tree walk could not read (OBS): honest "skipped" accounting, never a silent
/// drop. A pid that exited mid-walk, a stat that was unreadable at a permission boundary, or a
/// malformed stat line is counted here; none of them needs root and none is fatal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeStats {
    /// Pids that were listed but whose `/proc/[pid]/stat` could not be read or parsed.
    pub skipped_stat: usize,
}

/// [`build_tree`] plus the [`TreeStats`] of what the walk skipped.
pub fn build_tree_with_stats<S: ProcSource + ?Sized>(
    source: &S,
) -> io::Result<(ProcTree, TreeStats)> {
    let pids = source.pids()?;
    let mut stats = TreeStats::default();

    struct Parsed {
        ppid: u32,
        comm: String,
        utime: u64,
        stime: u64,
        rss_kb: u64,
        identity: ProcessIdentity,
        process_io: Option<ProcessIo>,
    }

    // Pass 1: parse stat/status for every PID we can still read.
    let mut parsed: BTreeMap<u32, Parsed> = BTreeMap::new();
    let mut ppid_of: BTreeMap<u32, u32> = BTreeMap::new();
    for pid in pids {
        let stat = match source.stat(pid) {
            Ok(s) => s,
            // Exited mid-walk or unreadable at a permission boundary: counted, never fatal.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                stats.skipped_stat += 1;
                continue;
            }
            Err(e) => return Err(e),
        };
        let Some(fields) = parse_stat(&stat) else {
            // malformed/unreadable stat line -- skip rather than fail the whole walk
            stats.skipped_stat += 1;
            continue;
        };
        let status = source.status(pid).ok();
        let rss_kb = status.as_deref().and_then(parse_vm_rss_kb).unwrap_or(0);
        let uid = status
            .as_deref()
            .and_then(parse_uid)
            .map(IdentityField::available)
            .unwrap_or_else(|| IdentityField::unavailable("/proc status Uid field unavailable"));
        let executable = source
            .exe(pid)
            .map(|path| IdentityField::available(path.to_string_lossy().into_owned()))
            .unwrap_or_else(|_| IdentityField::unavailable("/proc exe link unavailable"));
        let start_time_ticks = fields
            .start_time_ticks
            .map(IdentityField::available)
            .unwrap_or_else(|| IdentityField::unavailable("/proc stat start time unavailable"));
        let identity = ProcessIdentity {
            start_time_ticks,
            executable,
            uid,
        };
        // OBS: best-effort per-process I/O counters. Unreadable => None (no fabricated zeros).
        let process_io = source
            .process_io(pid)
            .ok()
            .as_deref()
            .and_then(parse_process_io);

        ppid_of.insert(pid, fields.ppid);
        parsed.insert(
            pid,
            Parsed {
                ppid: fields.ppid,
                comm: fields.comm,
                utime: fields.utime,
                stime: fields.stime,
                rss_kb,
                identity: identity.clone(),
                process_io,
            },
        );
    }

    // Pass 2: cgroup attribution (direct read, PPID-chain fallback for transient processes).
    let mut processes: BTreeMap<u32, ProcessInfo> = BTreeMap::new();
    for (pid, p) in &parsed {
        let cgroup = resolve_cgroup(source, *pid, &ppid_of);
        processes.insert(
            *pid,
            ProcessInfo {
                pid: *pid,
                ppid: p.ppid,
                comm: p.comm.clone(),
                rss_kb: p.rss_kb,
                utime: p.utime,
                stime: p.stime,
                cgroup,
                identity: p.identity.clone(),
                process_io: p.process_io,
            },
        );
    }

    // Pass 3: link children, find roots (PPID not present in this snapshot).
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut roots = Vec::new();
    for (pid, info) in &processes {
        if processes.contains_key(&info.ppid) {
            children.entry(info.ppid).or_default().push(*pid);
        } else {
            roots.push(*pid);
        }
    }
    roots.sort_unstable();

    Ok((
        ProcTree {
            processes,
            children,
            roots,
            ebpf_signals: BTreeMap::new(),
        },
        stats,
    ))
}

/// Fold one eBPF `sched_process_exec` event into `tree`'s `ebpf_signals` (M1 / OBS).
///
/// Pure, synchronous, and has no dependency on `aya`/`tokio`/the ring buffer — the `ebpf`
/// feature's drain loop (`crate::ebpf`) calls this per drained event, but the function
/// itself is exercised directly by unit tests with synthetic events, no live ring buffer or
/// root required.
pub fn attribute_exec_event(tree: &mut ProcTree, pid: u32, comm: String) {
    attribute_exec_event_in_window(tree, pid, comm, None);
}

/// Fold one eBPF exec event into a specific observation window. Verification only accepts
/// signals stamped with the same window as the procfs snapshot; `None` intentionally represents
/// the legacy/runtime path until its coordinator supplies a window ID.
pub fn attribute_exec_event_in_window(
    tree: &mut ProcTree,
    pid: u32,
    comm: String,
    observation_id: Option<u64>,
) {
    let signal = tree.ebpf_signals.entry(pid).or_default();
    if signal.observation_id != observation_id {
        // A signal is evidence for one observation window only. Do not carry counters or
        // `last_comm` from an earlier window into a later finding.
        signal.exec_count = 0;
        signal.last_comm = None;
    }
    signal.exec_count += 1;
    signal.last_comm = Some(comm);
    signal.observation_id = observation_id;
    signal.proc_invisible = !tree.processes.contains_key(&pid);
}

/// Attribute `pid` to a cgroup: read its own `/proc/[pid]/cgroup` directly; if that fails
/// (transient process, permission race), walk up the PPID chain within this snapshot to the
/// nearest ancestor whose cgroup IS readable. Falls back to [`UNKNOWN_CGROUP`] if the chain
/// runs off the snapshot's edge without finding one.
fn resolve_cgroup<S: ProcSource + ?Sized>(
    source: &S,
    pid: u32,
    ppid_of: &BTreeMap<u32, u32>,
) -> String {
    if let Some(cg) = source.cgroup(pid).ok().and_then(|s| parse_cgroup_v2(&s)) {
        return cg;
    }

    let mut visited = HashSet::new();
    visited.insert(pid);
    let mut cur = pid;
    while let Some(&ppid) = ppid_of.get(&cur) {
        if !visited.insert(ppid) {
            break; // cycle guard -- shouldn't happen on a real proc tree, but don't hang if it did
        }
        if let Some(cg) = source.cgroup(ppid).ok().and_then(|s| parse_cgroup_v2(&s)) {
            return cg;
        }
        cur = ppid;
    }

    UNKNOWN_CGROUP.to_string()
}

/// Sum RSS, CPU time, process count, and (OBS) I/O bytes per cgroup path. Naive by
/// design (ticket wording): no de-duplication of shared memory, no kernel-thread attribution.
///
/// I/O honesty: only processes whose `/proc/[pid]/io` was readable contribute; a cgroup where
/// NO process had a readable io file reports `io_measured: false` so consumers never display a
/// fabricated `0 B`.
/// OBS: group a set of per-process [`MemoryMap`]s by mapped object and sum region
/// counts and bytes. Anonymous regions (empty `pathname`) form their own group — the
/// display layer labels it `[anon]`. Order is not guaranteed; callers sort for display.
pub fn rollup_memory_maps(maps: &[MemoryMap]) -> Vec<MemoryMapRollup> {
    use std::collections::BTreeMap;
    let mut by_path: BTreeMap<&str, MemoryMapRollup> = BTreeMap::new();
    for map in maps {
        let entry = by_path
            .entry(map.pathname.as_str())
            .or_insert(MemoryMapRollup {
                pathname: map.pathname.clone(),
                region_count: 0,
                total_bytes: 0,
            });
        entry.region_count = entry.region_count.saturating_add(1);
        entry.total_bytes = entry
            .total_bytes
            .saturating_add(map.end.saturating_sub(map.start));
    }
    // Largest total bytes first — the drill's display order (the anonymous group sorts by
    // its own size like any other object, never pinned to the top or bottom).
    let mut rollups: Vec<MemoryMapRollup> = by_path.into_values().collect();
    rollups.sort_by_key(|r| std::cmp::Reverse(r.total_bytes));
    rollups
}

pub fn compute_rollup(tree: &ProcTree) -> Vec<CgroupRollup> {
    let mut by_cgroup: BTreeMap<String, CgroupRollup> = BTreeMap::new();
    for info in tree.processes.values() {
        let entry = by_cgroup
            .entry(info.cgroup.clone())
            .or_insert_with(|| CgroupRollup {
                cgroup: info.cgroup.clone(),
                process_count: 0,
                rss_kb_total: 0,
                cpu_ticks_total: 0,
                io_read_bytes_total: 0,
                io_write_bytes_total: 0,
                io_measured: false,
            });
        entry.process_count += 1;
        entry.rss_kb_total += info.rss_kb;
        entry.cpu_ticks_total += info.cpu_time_ticks();
        if let Some(io) = &info.process_io {
            entry.io_read_bytes_total += io.read_bytes;
            entry.io_write_bytes_total += io.write_bytes;
            entry.io_measured = true;
        }
    }
    // BTreeMap iterates in key (cgroup path) order -- deterministic output for free.
    by_cgroup.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// An in-memory `ProcSource` for tree/rollup-level unit tests that don't need real
    /// files on disk -- fixture-file coverage lives in `tests/proc_tree.rs`.
    #[derive(Default)]
    struct FakeProcSource {
        stat: HashMap<u32, String>,
        status: HashMap<u32, String>,
        cgroup: HashMap<u32, String>,
    }

    impl ProcSource for FakeProcSource {
        fn pids(&self) -> io::Result<Vec<u32>> {
            let mut pids: Vec<u32> = self.stat.keys().copied().collect();
            pids.sort_unstable();
            Ok(pids)
        }
        fn exe(&self, _pid: u32) -> io::Result<std::path::PathBuf> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn stat(&self, pid: u32) -> io::Result<String> {
            self.stat
                .get(&pid)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn status(&self, pid: u32) -> io::Result<String> {
            self.status
                .get(&pid)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn cgroup(&self, pid: u32) -> io::Result<String> {
            self.cgroup
                .get(&pid)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn proc_stat_all(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn meminfo(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn net_dev(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn fs_usage(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn hwmon_temp_inputs(&self) -> io::Result<Vec<u32>> {
            Ok(Vec::new())
        }
        fn gpu_busy_percent(&self) -> io::Result<Option<u32>> {
            Ok(None)
        }
    }

    fn stat_line(pid: u32, ppid: u32, utime: u64, stime: u64) -> String {
        format!("{pid} (proc{pid}) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 {utime} {stime} 0 0 20 0 1 0 0 0 0 0")
    }

    #[test]
    fn links_parent_child_and_finds_roots() {
        let mut src = FakeProcSource::default();
        src.stat.insert(1, stat_line(1, 0, 10, 5)); // ppid 0 not present -> root
        src.stat.insert(2, stat_line(2, 1, 1, 1));
        src.stat.insert(3, stat_line(3, 2, 1, 1));
        src.cgroup.insert(1, "0::/\n".into());
        src.cgroup.insert(2, "0::/\n".into());
        src.cgroup.insert(3, "0::/\n".into());

        let tree = build_tree(&src).unwrap();
        assert_eq!(tree.roots, vec![1]);
        assert_eq!(tree.children.get(&1), Some(&vec![2]));
        assert_eq!(tree.children.get(&2), Some(&vec![3]));
        assert_eq!(tree.processes.len(), 3);
    }

    #[test]
    fn falls_back_to_ppid_cgroup_when_own_cgroup_unreadable() {
        let mut src = FakeProcSource::default();
        src.stat.insert(1, stat_line(1, 0, 0, 0));
        src.stat.insert(2, stat_line(2, 1, 0, 0)); // pid 2's own cgroup file missing
        src.cgroup.insert(1, "0::/user.slice\n".into());
        // no cgroup entry for pid 2

        let tree = build_tree(&src).unwrap();
        assert_eq!(tree.processes[&2].cgroup, "/user.slice");
    }

    #[test]
    fn unknown_cgroup_when_fallback_chain_exhausted() {
        let mut src = FakeProcSource::default();
        src.stat.insert(5, stat_line(5, 0, 0, 0)); // ppid 0 not in snapshot, no cgroup file

        let tree = build_tree(&src).unwrap();
        assert_eq!(tree.processes[&5].cgroup, UNKNOWN_CGROUP);
    }

    #[test]
    fn missing_pid_between_listing_and_read_is_skipped_not_fatal() {
        // pids() lists a pid whose stat() 404s -- simulates the process exiting mid-walk.
        struct FlakySource;
        impl ProcSource for FlakySource {
            fn pids(&self) -> io::Result<Vec<u32>> {
                Ok(vec![1, 2])
            }
            fn exe(&self, _pid: u32) -> io::Result<std::path::PathBuf> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
            fn stat(&self, pid: u32) -> io::Result<String> {
                if pid == 1 {
                    Ok(stat_line(1, 0, 1, 1))
                } else {
                    Err(io::Error::from(io::ErrorKind::NotFound))
                }
            }
            fn status(&self, _pid: u32) -> io::Result<String> {
                Ok(String::new())
            }
            fn cgroup(&self, _pid: u32) -> io::Result<String> {
                Ok("0::/\n".to_string())
            }
            fn proc_stat_all(&self) -> io::Result<String> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
            fn meminfo(&self) -> io::Result<String> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
            fn net_dev(&self) -> io::Result<String> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
            fn fs_usage(&self) -> io::Result<String> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
            fn hwmon_temp_inputs(&self) -> io::Result<Vec<u32>> {
                Ok(Vec::new())
            }
            fn gpu_busy_percent(&self) -> io::Result<Option<u32>> {
                Ok(None)
            }
        }

        let tree = build_tree(&FlakySource).unwrap();
        assert_eq!(tree.processes.len(), 1);
        assert!(tree.processes.contains_key(&1));
    }

    #[test]
    fn rollup_memory_maps_groups_by_pathname_and_sums_bytes() {
        let maps = vec![
            MemoryMap {
                start: 0x1000,
                end: 0x2000,
                perms: "r-xp".into(),
                offset: 0,
                pathname: "/lib/libc.so.6".into(),
            },
            MemoryMap {
                start: 0x2000,
                end: 0x3000,
                perms: "r--p".into(),
                offset: 0x1000,
                pathname: "/lib/libc.so.6".into(),
            },
            MemoryMap {
                start: 0x3000,
                end: 0x4000,
                perms: "r-xp".into(),
                offset: 0,
                pathname: "/lib/ld-linux.so.2".into(),
            },
            MemoryMap {
                start: 0x4000,
                end: 0x5000,
                perms: "rw-p".into(),
                offset: 0,
                pathname: String::new(),
            },
            MemoryMap {
                start: 0x5000,
                end: 0x6000,
                perms: "rw-p".into(),
                offset: 0,
                pathname: String::new(),
            },
        ];
        let rollups = rollup_memory_maps(&maps);
        let libc = rollups
            .iter()
            .find(|r| r.pathname == "/lib/libc.so.6")
            .unwrap();
        assert_eq!(libc.region_count, 2);
        assert_eq!(libc.total_bytes, 0x2000);
        let anon = rollups.iter().find(|r| r.pathname.is_empty()).unwrap();
        assert_eq!(anon.region_count, 2);
        assert_eq!(anon.total_bytes, 0x2000);
        assert_eq!(rollups.len(), 3);
    }

    #[test]
    fn rollup_sums_per_cgroup() {
        let mut src = FakeProcSource::default();
        src.stat.insert(1, stat_line(1, 0, 100, 50));
        src.stat.insert(2, stat_line(2, 1, 10, 5));
        src.status
            .insert(1, "Name:\tsystemd\nVmRSS:\t   1000 kB\n".into());
        src.status
            .insert(2, "Name:\tbash\nVmRSS:\t   200 kB\n".into());
        src.cgroup.insert(1, "0::/\n".into());
        src.cgroup.insert(2, "0::/user.slice\n".into());

        let tree = build_tree(&src).unwrap();
        let rollup = compute_rollup(&tree);

        assert_eq!(rollup.len(), 2);
        let root = rollup.iter().find(|r| r.cgroup == "/").unwrap();
        assert_eq!(root.process_count, 1);
        assert_eq!(root.rss_kb_total, 1000);
        assert_eq!(root.cpu_ticks_total, 150);

        let user = rollup.iter().find(|r| r.cgroup == "/user.slice").unwrap();
        assert_eq!(user.process_count, 1);
        assert_eq!(user.rss_kb_total, 200);
        assert_eq!(user.cpu_ticks_total, 15);
    }

    // --- M1 (OBS): attribute_exec_event ---------------------------------------------

    #[test]
    fn attribute_exec_event_marks_known_pid_visible() {
        let mut src = FakeProcSource::default();
        src.stat.insert(1, stat_line(1, 0, 0, 0));
        src.cgroup.insert(1, "0::/\n".into());
        let mut tree = build_tree(&src).unwrap();

        attribute_exec_event(&mut tree, 1, "bash".to_string());

        let signal = tree.ebpf_signals.get(&1).unwrap();
        assert_eq!(signal.exec_count, 1);
        assert_eq!(signal.last_comm.as_deref(), Some("bash"));
        assert!(
            !signal.proc_invisible,
            "pid 1 is in tree.processes -- must not be flagged invisible"
        );
    }

    #[test]
    fn attribute_exec_event_flags_proc_invisible_process() {
        // A pid the eBPF tracepoint saw exec, but that never showed up in a /proc poll --
        // the short-lived-process gap M1 exists to close.
        let mut tree = build_tree(&FakeProcSource::default()).unwrap();

        attribute_exec_event(&mut tree, 4242, "short-lived".to_string());

        let signal = tree.ebpf_signals.get(&4242).unwrap();
        assert_eq!(signal.exec_count, 1);
        assert!(
            signal.proc_invisible,
            "pid absent from tree.processes -- must be flagged invisible"
        );
        // The M0 tree itself is untouched -- attribution extends ebpf_signals, not processes.
        assert!(!tree.processes.contains_key(&4242));
    }

    #[test]
    fn attribute_exec_event_accumulates_across_multiple_execs() {
        let mut tree = build_tree(&FakeProcSource::default()).unwrap();

        attribute_exec_event(&mut tree, 7, "first".to_string());
        attribute_exec_event(&mut tree, 7, "second".to_string());

        let signal = tree.ebpf_signals.get(&7).unwrap();
        assert_eq!(
            signal.exec_count, 2,
            "re-exec of the same pid should accumulate"
        );
        assert_eq!(
            signal.last_comm.as_deref(),
            Some("second"),
            "last_comm should reflect the most recent exec"
        );
    }
}
