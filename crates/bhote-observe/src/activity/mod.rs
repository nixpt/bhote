//! M2/OBS activities plus OBS's conservative semantic projection helpers.
//!
//! Activities remain cgroup rollups. OBS adds labels only when a small, explicit process-name
//! heuristic has enough evidence; otherwise the existing path-derived cgroup label is retained.

use crate::proc_tree::{CgroupRollup, ProcTree, ProcessIdentityKey, UNKNOWN_CGROUP};

/// One activity: a cgroup's rollup plus a friendlier display label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activity {
    pub label: String,
    pub cgroup: String,
    pub process_count: u64,
    pub rss_kb_total: u64,
    pub cpu_ticks_total: u64,
    /// OBS: summed kernel-accounted read bytes (processes with a readable `/proc/[pid]/io`
    /// only — unreadable files contribute nothing).
    pub io_read_bytes_total: u64,
    /// OBS: summed kernel-accounted write bytes, same honesty rule as the read total.
    pub io_write_bytes_total: u64,
    /// OBS: `false` when NO process in this cgroup had a readable `/proc/[pid]/io` —
    /// consumers must not render a fabricated `0 B`.
    pub io_measured: bool,
}

/// Result of the OBS semantic label pass. `heuristic` makes the evidence limit visible to
/// callers; `false` means the label is only the cgroup fallback and claims no workflow semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticActivityLabel {
    pub label: String,
    pub heuristic: bool,
}

/// A deterministic activity ranking. `cpu_ticks_delta` (OBS) and the two I/O deltas
/// (OBS) are present only when the current activity can be matched to at least one process
/// with a known, unchanged OBS start-time identity AND — for the I/O pair — a readable
/// `/proc/[pid]/io` in BOTH samples (a missing sample is not a zero).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityRanking {
    pub activity: Activity,
    pub cpu_ticks_delta: Option<u64>,
    /// OBS: summed kernel-accounted read-byte delta across identity-matched, both-measured
    /// processes. `None` when no such process matched (no previous sample, identity changed,
    /// or io unreadable in either sample) — never a fabricated 0.
    pub io_read_bytes_delta: Option<u64>,
    /// OBS: summed kernel-accounted write-byte delta, same honesty rule as the read pair.
    pub io_write_bytes_delta: Option<u64>,
}

/// Group `rollups` into activities, sorted by RSS descending (ties by cgroup path).
pub fn group_activities(rollups: &[CgroupRollup]) -> Vec<Activity> {
    let mut activities: Vec<Activity> = rollups
        .iter()
        .map(|r| Activity {
            label: fallback_label(&r.cgroup),
            cgroup: r.cgroup.clone(),
            process_count: r.process_count,
            rss_kb_total: r.rss_kb_total,
            cpu_ticks_total: r.cpu_ticks_total,
            io_read_bytes_total: r.io_read_bytes_total,
            io_write_bytes_total: r.io_write_bytes_total,
            io_measured: r.io_measured,
        })
        .collect();
    sort_by_rss(&mut activities);
    activities
}

/// Rank current activities using a previous `ProcTree` when available.
///
/// With no previous tree, or for a cgroup whose process identities cannot be matched, ranking
/// falls back to current RSS. CPU is deliberately kept in raw clock ticks: normalizing to percent
/// would require caller-owned elapsed time and clock-tick metadata that this projection does not
/// own. Unknown identities never produce a delta.
pub fn rank_activities(current: &ProcTree, previous: Option<&ProcTree>) -> Vec<ActivityRanking> {
    let rollups = crate::proc_tree::compute_rollup(current);
    let mut rankings = rollups
        .into_iter()
        .map(|rollup| {
            let activity = Activity {
                label: fallback_label(&rollup.cgroup),
                cgroup: rollup.cgroup.clone(),
                process_count: rollup.process_count,
                rss_kb_total: rollup.rss_kb_total,
                cpu_ticks_total: rollup.cpu_ticks_total,
                io_read_bytes_total: rollup.io_read_bytes_total,
                io_write_bytes_total: rollup.io_write_bytes_total,
                io_measured: rollup.io_measured,
            };
            let cpu_delta =
                previous.and_then(|old| cpu_delta_for_cgroup(current, old, &rollup.cgroup));
            let io_delta =
                previous.and_then(|old| io_delta_for_cgroup(current, old, &rollup.cgroup));
            ActivityRanking {
                activity,
                cpu_ticks_delta: cpu_delta,
                io_read_bytes_delta: io_delta.map(|(read, _)| read),
                io_write_bytes_delta: io_delta.map(|(_, write)| write),
            }
        })
        .collect::<Vec<_>>();

    rankings.sort_by(|a, b| match (a.cpu_ticks_delta, b.cpu_ticks_delta) {
        (Some(a_delta), Some(b_delta)) => b_delta
            .cmp(&a_delta)
            .then_with(|| b.activity.rss_kb_total.cmp(&a.activity.rss_kb_total))
            .then_with(|| a.activity.cgroup.cmp(&b.activity.cgroup)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b
            .activity
            .rss_kb_total
            .cmp(&a.activity.rss_kb_total)
            .then_with(|| a.activity.cgroup.cmp(&b.activity.cgroup)),
    });
    rankings
}

/// Return a conservative semantic label for one cgroup's process names.
///
/// Only the explicit `cargo` + compiler pair is recognized. A lone process, arbitrary cgroup
/// name, or partial match receives the existing cgroup label, preventing a name heuristic from
/// being presented as proof of a workflow.
pub fn semantic_activity_label(cgroup: &str, comms: &[&str]) -> SemanticActivityLabel {
    let has_cargo = comms.contains(&"cargo");
    let has_compiler = comms
        .iter()
        .any(|comm| matches!(*comm, "rustc" | "rustdoc" | "cc" | "gcc" | "clang" | "ld"));
    if has_cargo && has_compiler {
        SemanticActivityLabel {
            label: "Compile workspace".into(),
            heuristic: true,
        }
    } else {
        SemanticActivityLabel {
            label: fallback_label(cgroup),
            heuristic: false,
        }
    }
}

fn cpu_delta_for_cgroup(current: &ProcTree, previous: &ProcTree, cgroup: &str) -> Option<u64> {
    let mut matched = 0usize;
    let mut delta = 0u64;
    for (pid, current_info) in &current.processes {
        if current_info.cgroup != cgroup {
            continue;
        }
        let Some(previous_info) = previous.processes.get(pid) else {
            continue;
        };
        if previous_info.cgroup != current_info.cgroup
            || current_info.identity.key() == ProcessIdentityKey::Unknown
            || previous_info.identity.key() == ProcessIdentityKey::Unknown
            || current_info.identity.key() != previous_info.identity.key()
        {
            continue;
        }
        matched += 1;
        let current_ticks = current_info.cpu_time_ticks();
        let previous_ticks = previous_info.cpu_time_ticks();
        delta = delta.saturating_add(current_ticks.saturating_sub(previous_ticks));
    }
    (matched > 0).then_some(delta)
}

/// Two-sample I/O delta for one cgroup: the OBS sibling of [`cpu_delta_for_cgroup`], with
/// the same identity gate plus the OBS honesty rule — a process must have a readable
/// `/proc/[pid]/io` in BOTH samples or it contributes nothing (a missing sample is not a zero).
/// Returns `(read_bytes_delta, write_bytes_delta)` only when at least one process matched.
fn io_delta_for_cgroup(
    current: &ProcTree,
    previous: &ProcTree,
    cgroup: &str,
) -> Option<(u64, u64)> {
    let mut matched = 0usize;
    let mut read_delta = 0u64;
    let mut write_delta = 0u64;
    for (pid, current_info) in &current.processes {
        if current_info.cgroup != cgroup {
            continue;
        }
        let Some(previous_info) = previous.processes.get(pid) else {
            continue;
        };
        if previous_info.cgroup != current_info.cgroup
            || current_info.identity.key() == ProcessIdentityKey::Unknown
            || previous_info.identity.key() == ProcessIdentityKey::Unknown
            || current_info.identity.key() != previous_info.identity.key()
        {
            continue;
        }
        let (Some(current_io), Some(previous_io)) =
            (&current_info.process_io, &previous_info.process_io)
        else {
            continue;
        };
        matched += 1;
        read_delta =
            read_delta.saturating_add(current_io.read_bytes.saturating_sub(previous_io.read_bytes));
        write_delta = write_delta.saturating_add(
            current_io
                .write_bytes
                .saturating_sub(previous_io.write_bytes),
        );
    }
    (matched > 0).then_some((read_delta, write_delta))
}

fn sort_by_rss(activities: &mut [Activity]) {
    activities.sort_by(|a, b| {
        b.rss_kb_total
            .cmp(&a.rss_kb_total)
            .then_with(|| a.cgroup.cmp(&b.cgroup))
    });
}

fn fallback_label(cgroup: &str) -> String {
    if cgroup == UNKNOWN_CGROUP {
        return "unknown".to_string();
    }
    let trimmed = cgroup.trim_end_matches('/');
    if trimmed.is_empty() {
        return "root".to_string();
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_tree::{IdentityField, ProcessIdentity, ProcessInfo};

    fn rollup(cgroup: &str, rss_kb: u64, ticks: u64) -> CgroupRollup {
        CgroupRollup {
            cgroup: cgroup.to_string(),
            process_count: 1,
            rss_kb_total: rss_kb,
            cpu_ticks_total: ticks,
            io_read_bytes_total: 0,
            io_write_bytes_total: 0,
            io_measured: false,
        }
    }

    fn process(pid: u32, start: Option<u64>, cgroup: &str, utime: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: 0,
            comm: "worker".into(),
            rss_kb: 100,
            utime,
            stime: 0,
            cgroup: cgroup.into(),
            identity: ProcessIdentity {
                start_time_ticks: start
                    .map(IdentityField::available)
                    .unwrap_or_else(|| IdentityField::unavailable("test")),
                executable: IdentityField::unavailable("test"),
                uid: IdentityField::unavailable("test"),
            },
            process_io: None,
        }
    }

    fn process_with_io(
        pid: u32,
        start: Option<u64>,
        cgroup: &str,
        read_bytes: u64,
        write_bytes: u64,
    ) -> ProcessInfo {
        let mut info = process(pid, start, cgroup, 0);
        info.process_io = Some(crate::proc_tree::ProcessIo {
            rchar: 0,
            wchar: 0,
            read_bytes,
            write_bytes,
            cancelled_write_bytes: 0,
        });
        info
    }

    fn io_ranking(
        cgroup: &str,
        current: &ProcTree,
        previous: Option<&ProcTree>,
    ) -> ActivityRanking {
        rank_activities(current, previous)
            .into_iter()
            .find(|ranking| ranking.activity.cgroup == cgroup)
            .unwrap_or_else(|| panic!("no ranking for {cgroup}"))
    }

    #[test]
    fn labels_root_unknown_and_last_path_segment() {
        assert_eq!(fallback_label("/"), "root");
        assert_eq!(fallback_label(UNKNOWN_CGROUP), "unknown");
        assert_eq!(fallback_label("/user.slice/session.scope"), "session.scope");
    }

    #[test]
    fn groups_and_sorts_by_rss_descending() {
        let activities = group_activities(&[
            rollup("/system.slice/sshd.service", 100, 999_999),
            rollup("/init.scope", 5000, 10),
            rollup("/user.slice/session-1.scope", 2000, 500),
        ]);
        assert_eq!(activities[0].label, "init.scope");
        assert_eq!(activities[1].label, "session-1.scope");
    }

    #[test]
    fn semantic_label_requires_cargo_and_compiler() {
        assert_eq!(
            semantic_activity_label("/build.scope", &["cargo", "rustc"]),
            SemanticActivityLabel {
                label: "Compile workspace".into(),
                heuristic: true
            }
        );
        assert_eq!(
            semantic_activity_label("/build.scope", &["cargo"]),
            SemanticActivityLabel {
                label: "build.scope".into(),
                heuristic: false
            }
        );
    }

    #[test]
    fn ranks_by_known_identity_cpu_delta() {
        let mut previous = ProcTree::default();
        previous
            .processes
            .insert(1, process(1, Some(10), "/slow", 10));
        previous
            .processes
            .insert(2, process(2, Some(20), "/fast", 10));
        let mut current = ProcTree::default();
        current
            .processes
            .insert(1, process(1, Some(10), "/slow", 11));
        current
            .processes
            .insert(2, process(2, Some(20), "/fast", 50));
        let ranked = rank_activities(&current, Some(&previous));
        assert_eq!(ranked[0].activity.cgroup, "/fast");
        assert_eq!(ranked[0].cpu_ticks_delta, Some(40));
        assert_eq!(ranked[1].cpu_ticks_delta, Some(1));
    }

    #[test]
    fn unknown_or_new_identity_falls_back_to_rss() {
        let mut previous = ProcTree::default();
        previous.processes.insert(1, process(1, None, "/small", 10));
        let mut current = ProcTree::default();
        current.processes.insert(1, process(1, None, "/small", 50));
        current
            .processes
            .insert(2, process(2, Some(20), "/large", 1));
        current.processes.get_mut(&2).unwrap().rss_kb = 1000;
        let ranked = rank_activities(&current, Some(&previous));
        assert_eq!(ranked[0].activity.cgroup, "/large");
        assert_eq!(ranked[0].cpu_ticks_delta, None);
    }

    #[test]
    fn io_delta_sums_both_measured_identity_matched_processes() {
        let mut previous = ProcTree::default();
        previous
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 1000, 500));
        previous
            .processes
            .insert(2, process_with_io(2, Some(20), "/build", 2000, 1000));
        let mut current = ProcTree::default();
        current
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 3000, 900));
        current
            .processes
            .insert(2, process_with_io(2, Some(20), "/build", 2500, 1200));
        let ranking = io_ranking("/build", &current, Some(&previous));
        // pid 1: read +2000, write +400; pid 2: read +500, write +200.
        assert_eq!(ranking.io_read_bytes_delta, Some(2500));
        assert_eq!(ranking.io_write_bytes_delta, Some(600));
    }

    #[test]
    fn io_delta_is_none_without_a_previous_sample() {
        let mut current = ProcTree::default();
        current
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 3000, 900));
        let ranking = io_ranking("/build", &current, None);
        assert_eq!(ranking.io_read_bytes_delta, None);
        assert_eq!(ranking.io_write_bytes_delta, None);
        assert_eq!(ranking.cpu_ticks_delta, None);
    }

    #[test]
    fn io_delta_unmeasured_in_either_sample_contributes_nothing() {
        // pid 1 has io in both samples (a real delta); pid 2 has io only in the current
        // sample (unreadable before) and must contribute nothing — a missing sample is not a
        // zero, and the cgroup is still measured because pid 1 matched.
        let mut previous = ProcTree::default();
        previous
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 1000, 500));
        previous
            .processes
            .insert(2, process(2, Some(20), "/build", 0)); // no io
        let mut current = ProcTree::default();
        current
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 3000, 900));
        current
            .processes
            .insert(2, process_with_io(2, Some(20), "/build", 50, 60));
        let ranking = io_ranking("/build", &current, Some(&previous));
        assert_eq!(ranking.io_read_bytes_delta, Some(2000)); // pid 1 only
        assert_eq!(ranking.io_write_bytes_delta, Some(400)); // pid 1 only
    }

    #[test]
    fn io_delta_all_unmeasured_cgroup_is_none() {
        // No process in the cgroup has io in both samples: pid 1 has io in neither, pid 2's
        // identity is unknown. Nothing matched → no fabricated 0 delta.
        let mut previous = ProcTree::default();
        previous
            .processes
            .insert(1, process(1, Some(10), "/build", 0));
        let mut current = ProcTree::default();
        current
            .processes
            .insert(1, process(1, Some(10), "/build", 0));
        current.processes.insert(2, process(2, None, "/build", 0));
        let ranking = io_ranking("/build", &current, Some(&previous));
        assert_eq!(ranking.io_read_bytes_delta, None);
        assert_eq!(ranking.io_write_bytes_delta, None);
    }

    #[test]
    fn io_delta_identity_change_yields_no_delta() {
        // Same pid, but the OBS start-time identity changed between samples: this is a
        // process replacement, not the same process — the delta must be None, not a guess.
        let mut previous = ProcTree::default();
        previous
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 1000, 500));
        let mut current = ProcTree::default();
        current
            .processes
            .insert(1, process_with_io(1, Some(99), "/build", 3000, 900));
        let ranking = io_ranking("/build", &current, Some(&previous));
        assert_eq!(ranking.io_read_bytes_delta, None);
        assert_eq!(ranking.io_write_bytes_delta, None);
        assert_eq!(ranking.cpu_ticks_delta, None);
    }

    #[test]
    fn io_delta_counter_shrink_saturates_to_zero() {
        // Cumulative counters can only grow; a shrink (process replaced mid-window, or a
        // counter reset) must saturate to 0, never produce a negative delta.
        let mut previous = ProcTree::default();
        previous
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 5000, 9000));
        let mut current = ProcTree::default();
        current
            .processes
            .insert(1, process_with_io(1, Some(10), "/build", 3000, 7000));
        let ranking = io_ranking("/build", &current, Some(&previous));
        assert_eq!(ranking.io_read_bytes_delta, Some(0));
        assert_eq!(ranking.io_write_bytes_delta, Some(0));
    }
}
