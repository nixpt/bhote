//! OBS: bounded, replayable observation timeline.
//!
//! The timeline is a read-oriented projection of already-collected core observations. It owns no
//! I/O, clocks, or collectors: callers provide monotonic observation windows and snapshots. This
//! keeps replay tests deterministic and ensures unavailable sources become explicit gaps rather
//! than fabricated activity.

use std::collections::{BTreeMap, VecDeque};

use crate::health::{HealthReport, Status, Subsystem};
use crate::proc_tree::{IdentityComparison, IdentityFieldKind, ProcTree, ProcessIdentityKey};
use crate::verify::{
    Finding, FindingConfidence, FindingKey, FindingSubject, ObservationWindow, SourceState,
    SourceStates,
};

/// A source represented in timeline provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimelineSource {
    Procfs,
    Cgroup,
    Ebpf,
    Health,
    Verification,
}

/// Subject attached to a timeline event. Process identity is retained when available.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimelineSubject {
    Process {
        pid: u32,
        identity: ProcessIdentityKey,
    },
    Subsystem(Subsystem),
    Finding(FindingKey),
    System,
}

/// Typed event payload. Details remain structured so a future TUI/exporter need not parse prose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimelineEventKind {
    ProcessDiscovered {
        pid: u32,
        comm: String,
    },
    ProcessVanished {
        pid: u32,
        comm: String,
    },
    IdentityChanged {
        pid: u32,
        previous: ProcessIdentityKey,
        current: ProcessIdentityKey,
        changed_fields: Vec<IdentityFieldKind>,
    },
    Exec {
        pid: u32,
        comm: Option<String>,
        exec_count: u64,
    },
    HealthTransition {
        subsystem: Subsystem,
        from: Option<Status>,
        to: Status,
    },
    FindingObserved {
        key: FindingKey,
        severity: crate::verify::FindingSeverity,
        confidence: FindingConfidence,
    },
    FindingResolved {
        key: FindingKey,
    },
    SourceGap {
        source: TimelineSource,
        state: SourceState,
    },
}

/// One event with caller-supplied monotonic time and source provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub timestamp_ms: u64,
    pub observation_id: u64,
    pub source: TimelineSource,
    pub subject: TimelineSubject,
    pub kind: TimelineEventKind,
}

impl TimelineEvent {
    pub fn new(
        window: ObservationWindow,
        source: TimelineSource,
        subject: TimelineSubject,
        kind: TimelineEventKind,
    ) -> Self {
        Self {
            timestamp_ms: window.timestamp_ms(),
            observation_id: window.id,
            source,
            subject,
            kind,
        }
    }
}

/// A complete input snapshot for [`diff_snapshots`].
#[derive(Debug, Clone, PartialEq)]
pub struct TimelineSnapshot {
    pub window: ObservationWindow,
    pub tree: ProcTree,
    pub health: Option<HealthReport>,
    pub findings: Vec<Finding>,
    pub sources: SourceStates,
}

impl TimelineSnapshot {
    pub fn new(
        window: ObservationWindow,
        tree: ProcTree,
        health: Option<HealthReport>,
        findings: Vec<Finding>,
        sources: SourceStates,
    ) -> Self {
        Self {
            window,
            tree,
            health,
            findings,
            sources,
        }
    }
}

/// A bounded in-memory event history. No persistence or background task is involved.
#[derive(Debug, Clone)]
pub struct Timeline {
    capacity: usize,
    events: VecDeque<TimelineEvent>,
    dropped_events: u64,
}

impl Timeline {
    pub const fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            events: VecDeque::new(),
            dropped_events: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub const fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    pub fn push(&mut self, event: TimelineEvent) {
        if self.capacity == 0 {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return;
        }
        if self.events.len() == self.capacity {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(event);
    }

    pub fn extend<I>(&mut self, events: I)
    where
        I: IntoIterator<Item = TimelineEvent>,
    {
        for event in events {
            self.push(event);
        }
    }

    /// Return events in insertion order. The returned vector is a snapshot and cannot mutate the
    /// retained history.
    pub fn events(&self) -> Vec<TimelineEvent> {
        self.events.iter().cloned().collect()
    }

    /// Return retained events at or after a monotonic timestamp.
    pub fn events_since(&self, timestamp_ms: u64) -> Vec<TimelineEvent> {
        self.events
            .iter()
            .filter(|event| event.timestamp_ms >= timestamp_ms)
            .cloned()
            .collect()
    }
}

impl Default for Timeline {
    fn default() -> Self {
        Self::with_capacity(256)
    }
}

/// Produce a deterministic event diff between two observation snapshots.
///
/// `previous == None` is a replay bootstrap: all current processes and current eBPF signals are
/// emitted as discovered/exec events, while health transitions use `None` as the prior status.
/// A PID whose identity changes is represented as a vanished old subject plus a newly discovered
/// current subject; PID/name alone never silently joins two identities.
pub fn diff_snapshots(
    previous: Option<&TimelineSnapshot>,
    current: &TimelineSnapshot,
) -> Vec<TimelineEvent> {
    let mut events = Vec::new();
    let previous_processes = previous
        .map(|snapshot| &snapshot.tree.processes)
        .cloned()
        .unwrap_or_default();

    for (pid, info) in &current.tree.processes {
        let current_identity = info.identity.key();
        let same_process = previous_processes
            .get(pid)
            .is_some_and(|old| identity_matches(&old.identity, &info.identity));
        if !same_process {
            events.push(TimelineEvent::new(
                current.window,
                TimelineSource::Procfs,
                TimelineSubject::Process {
                    pid: *pid,
                    identity: current_identity,
                },
                TimelineEventKind::ProcessDiscovered {
                    pid: *pid,
                    comm: info.comm.clone(),
                },
            ));
        }
    }

    if let Some(previous) = previous {
        for (pid, old) in &previous.tree.processes {
            let Some(new) = current.tree.processes.get(pid) else {
                events.push(TimelineEvent::new(
                    current.window,
                    TimelineSource::Procfs,
                    TimelineSubject::Process {
                        pid: *pid,
                        identity: old.identity.key(),
                    },
                    TimelineEventKind::ProcessVanished {
                        pid: *pid,
                        comm: old.comm.clone(),
                    },
                ));
                continue;
            };
            let same_process = identity_matches(&old.identity, &new.identity);
            if !same_process {
                events.push(TimelineEvent::new(
                    current.window,
                    TimelineSource::Procfs,
                    TimelineSubject::Process {
                        pid: *pid,
                        identity: old.identity.key(),
                    },
                    TimelineEventKind::ProcessVanished {
                        pid: *pid,
                        comm: old.comm.clone(),
                    },
                ));
            }
            if let IdentityComparison::Changed { changed_fields } =
                old.identity.compare(&new.identity)
            {
                events.push(TimelineEvent::new(
                    current.window,
                    TimelineSource::Procfs,
                    TimelineSubject::Process {
                        pid: *pid,
                        identity: new.identity.key(),
                    },
                    TimelineEventKind::IdentityChanged {
                        pid: *pid,
                        previous: old.identity.key(),
                        current: new.identity.key(),
                        changed_fields,
                    },
                ));
            }
        }
    }

    append_exec_events(previous, current, &mut events);
    append_health_events(previous, current, &mut events);
    append_finding_events(previous, current, &mut events);
    append_source_gaps(current, &mut events);

    // Event order is part of the replay contract: timestamp, semantic kind, then subject/key.
    events.sort_by(|a, b| {
        a.timestamp_ms
            .cmp(&b.timestamp_ms)
            .then_with(|| event_rank(&a.kind).cmp(&event_rank(&b.kind)))
            .then_with(|| a.subject.cmp(&b.subject))
    });
    events
}

fn identity_matches(
    previous: &crate::proc_tree::ProcessIdentity,
    current: &crate::proc_tree::ProcessIdentity,
) -> bool {
    match (previous.key(), current.key()) {
        (ProcessIdentityKey::StartTime(old), ProcessIdentityKey::StartTime(new)) => old == new,
        // An unavailable start time is explicitly non-stable. Even identical fallback fields do
        // not prove that a PID persisted, so replay emits a vanished/discovered pair instead.
        _ => false,
    }
}

fn append_exec_events(
    previous: Option<&TimelineSnapshot>,
    current: &TimelineSnapshot,
    events: &mut Vec<TimelineEvent>,
) {
    for (pid, signal) in &current.tree.ebpf_signals {
        let changed = previous
            .and_then(|snapshot| snapshot.tree.ebpf_signals.get(pid))
            .is_none_or(|old| old != signal);
        if !changed {
            continue;
        }
        let identity = current
            .tree
            .processes
            .get(pid)
            .map(|info| info.identity.key())
            .unwrap_or(ProcessIdentityKey::Unknown);
        events.push(TimelineEvent::new(
            current.window,
            TimelineSource::Ebpf,
            TimelineSubject::Process {
                pid: *pid,
                identity,
            },
            TimelineEventKind::Exec {
                pid: *pid,
                comm: signal.last_comm.clone(),
                exec_count: signal.exec_count,
            },
        ));
    }
}

fn append_health_events(
    previous: Option<&TimelineSnapshot>,
    current: &TimelineSnapshot,
    events: &mut Vec<TimelineEvent>,
) {
    let Some(health) = current.health.as_ref() else {
        return;
    };
    let old_by_subsystem = previous
        .and_then(|snapshot| snapshot.health.as_ref())
        .map(|report| {
            report
                .subsystems
                .iter()
                .map(|item| (item.subsystem, item.status))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    for item in &health.subsystems {
        let from = old_by_subsystem.get(&item.subsystem).copied();
        if from != Some(item.status) {
            events.push(TimelineEvent::new(
                current.window,
                TimelineSource::Health,
                TimelineSubject::Subsystem(item.subsystem),
                TimelineEventKind::HealthTransition {
                    subsystem: item.subsystem,
                    from,
                    to: item.status,
                },
            ));
        }
    }
}

fn append_finding_events(
    previous: Option<&TimelineSnapshot>,
    current: &TimelineSnapshot,
    events: &mut Vec<TimelineEvent>,
) {
    let current_by_key = current
        .findings
        .iter()
        .map(|finding| (finding.key(), finding))
        .collect::<BTreeMap<_, _>>();
    let previous_by_key = previous
        .map(|snapshot| {
            snapshot
                .findings
                .iter()
                .map(|finding| (finding.key(), finding))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();

    for (key, finding) in &current_by_key {
        if !previous_by_key.contains_key(key) {
            events.push(TimelineEvent::new(
                current.window,
                TimelineSource::Verification,
                finding_subject(finding, key),
                TimelineEventKind::FindingObserved {
                    key: key.clone(),
                    severity: finding.severity,
                    confidence: finding.confidence,
                },
            ));
        }
    }
    for key in previous_by_key.keys() {
        if !current_by_key.contains_key(key) {
            events.push(TimelineEvent::new(
                current.window,
                TimelineSource::Verification,
                TimelineSubject::Finding(key.clone()),
                TimelineEventKind::FindingResolved { key: key.clone() },
            ));
        }
    }
}

fn finding_subject(finding: &Finding, key: &FindingKey) -> TimelineSubject {
    match finding.subject {
        FindingSubject::Process { pid, identity } => TimelineSubject::Process { pid, identity },
        FindingSubject::Capsule { .. } | FindingSubject::System => {
            TimelineSubject::Finding(key.clone())
        }
    }
}

fn append_source_gaps(current: &TimelineSnapshot, events: &mut Vec<TimelineEvent>) {
    let sources = [
        (TimelineSource::Procfs, current.sources.procfs),
        (TimelineSource::Cgroup, current.sources.cgroup),
        (TimelineSource::Ebpf, current.sources.ebpf),
    ];
    for (source, state) in sources {
        if !state.is_active() {
            events.push(TimelineEvent::new(
                current.window,
                source,
                TimelineSubject::System,
                TimelineEventKind::SourceGap { source, state },
            ));
        }
    }
    match current.health.as_ref() {
        None => {
            let state = SourceState::Unavailable {
                reason: "health report unavailable for this observation",
            };
            events.push(TimelineEvent::new(
                current.window,
                TimelineSource::Health,
                TimelineSubject::System,
                TimelineEventKind::SourceGap {
                    source: TimelineSource::Health,
                    state,
                },
            ));
        }
        Some(report) => {
            for item in &report.subsystems {
                if item.status == Status::Unavailable {
                    events.push(TimelineEvent::new(
                        current.window,
                        TimelineSource::Health,
                        TimelineSubject::Subsystem(item.subsystem),
                        TimelineEventKind::SourceGap {
                            source: TimelineSource::Health,
                            state: SourceState::Unavailable {
                                reason: "health subsystem unavailable",
                            },
                        },
                    ));
                }
            }
        }
    }
}

fn event_rank(kind: &TimelineEventKind) -> u8 {
    match kind {
        TimelineEventKind::ProcessVanished { .. } => 0,
        TimelineEventKind::ProcessDiscovered { .. } => 1,
        TimelineEventKind::IdentityChanged { .. } => 2,
        TimelineEventKind::Exec { .. } => 3,
        TimelineEventKind::HealthTransition { .. } => 3,
        TimelineEventKind::FindingObserved { .. } => 4,
        TimelineEventKind::FindingResolved { .. } => 5,
        TimelineEventKind::SourceGap { .. } => 6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_tree::{EbpfSignal, IdentityField, ProcessIdentity, ProcessInfo};
    use crate::verify::{FindingConfidence, FindingKind, FindingSeverity};

    fn identity(start: u64) -> ProcessIdentity {
        ProcessIdentity {
            start_time_ticks: IdentityField::available(start),
            executable: IdentityField::unavailable("test"),
            uid: IdentityField::unavailable("test"),
        }
    }

    fn tree(processes: &[(u32, u64, &str)]) -> ProcTree {
        ProcTree {
            processes: processes
                .iter()
                .map(|(pid, start, comm)| {
                    (
                        *pid,
                        ProcessInfo {
                            pid: *pid,
                            ppid: 0,
                            comm: (*comm).into(),
                            rss_kb: 0,
                            utime: 0,
                            stime: 0,
                            cgroup: "/".into(),
                            identity: identity(*start),
                            process_io: None,
                        },
                    )
                })
                .collect(),
            ..ProcTree::default()
        }
    }

    fn sources() -> SourceStates {
        SourceStates::procfs_and_cgroup_active(SourceState::Active)
    }

    fn snapshot(id: u64, tree: ProcTree) -> TimelineSnapshot {
        TimelineSnapshot::new(
            ObservationWindow::new(id, id * 10, id * 10),
            tree,
            None,
            Vec::new(),
            sources(),
        )
    }

    #[test]
    fn timeline_evicts_oldest_and_counts_drops() {
        let window = ObservationWindow::new(1, 0, 1);
        let event = |pid| {
            TimelineEvent::new(
                window,
                TimelineSource::Procfs,
                TimelineSubject::Process {
                    pid,
                    identity: ProcessIdentityKey::StartTime(pid as u64),
                },
                TimelineEventKind::ProcessDiscovered {
                    pid,
                    comm: "x".into(),
                },
            )
        };
        let mut timeline = Timeline::with_capacity(2);
        timeline.push(event(1));
        timeline.push(event(2));
        timeline.push(event(3));
        assert_eq!(timeline.dropped_events(), 1);
        assert_eq!(
            timeline
                .events()
                .iter()
                .map(|event| event.subject.clone())
                .collect::<Vec<_>>(),
            vec![
                TimelineSubject::Process {
                    pid: 2,
                    identity: ProcessIdentityKey::StartTime(2),
                },
                TimelineSubject::Process {
                    pid: 3,
                    identity: ProcessIdentityKey::StartTime(3),
                }
            ]
        );
    }

    #[test]
    fn zero_capacity_counts_every_dropped_event() {
        let mut timeline = Timeline::with_capacity(0);
        timeline.push(TimelineEvent::new(
            ObservationWindow::new(1, 0, 0),
            TimelineSource::Procfs,
            TimelineSubject::System,
            TimelineEventKind::SourceGap {
                source: TimelineSource::Procfs,
                state: SourceState::Starting,
            },
        ));
        assert_eq!(timeline.dropped_events(), 1);
        assert!(timeline.events().is_empty());
    }

    #[test]
    fn diff_emits_discovered_vanished_and_identity_replacement() {
        let old = snapshot(1, tree(&[(1, 10, "old"), (2, 20, "gone")]));
        let new = snapshot(2, tree(&[(1, 11, "new"), (3, 30, "added")]));
        let events = diff_snapshots(Some(&old), &new);
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::ProcessVanished { pid: 1, .. }
        )));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::ProcessDiscovered { pid: 1, .. }
        )));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::IdentityChanged {
                pid: 1,
                previous: ProcessIdentityKey::StartTime(10),
                current: ProcessIdentityKey::StartTime(11),
                ..
            }
        )));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::ProcessVanished { pid: 2, .. }
        )));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::ProcessDiscovered { pid: 3, .. }
        )));
    }

    #[test]
    fn diff_emits_exec_and_source_gap_without_fabricating_health() {
        let mut current_tree = tree(&[(1, 10, "init")]);
        current_tree.ebpf_signals.insert(
            1,
            EbpfSignal {
                exec_count: 2,
                observation_id: Some(2),
                last_comm: Some("init".into()),
                proc_invisible: false,
            },
        );
        let current = TimelineSnapshot::new(
            ObservationWindow::new(2, 20, 30),
            current_tree,
            None,
            Vec::new(),
            SourceStates::procfs_and_cgroup_active(SourceState::Unavailable {
                reason: "attach denied",
            }),
        );
        let events = diff_snapshots(None, &current);
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::Exec {
                pid: 1,
                exec_count: 2,
                ..
            }
        )));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::SourceGap {
                source: TimelineSource::Ebpf,
                ..
            }
        )));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::SourceGap {
                source: TimelineSource::Health,
                ..
            }
        )));
    }

    #[test]
    fn unknown_identity_is_not_joined_between_snapshots() {
        let unknown = || ProcessIdentity {
            start_time_ticks: IdentityField::unavailable("race"),
            executable: IdentityField::unavailable("permission"),
            uid: IdentityField::unavailable("permission"),
        };
        let old = ProcTree {
            processes: [(
                7,
                ProcessInfo {
                    pid: 7,
                    ppid: 0,
                    comm: "old".into(),
                    rss_kb: 0,
                    utime: 0,
                    stime: 0,
                    cgroup: "/".into(),
                    identity: unknown(),
                    process_io: None,
                },
            )]
            .into_iter()
            .collect(),
            ..ProcTree::default()
        };
        let new = ProcTree {
            processes: [(
                7,
                ProcessInfo {
                    pid: 7,
                    ppid: 0,
                    comm: "new".into(),
                    rss_kb: 0,
                    utime: 0,
                    stime: 0,
                    cgroup: "/".into(),
                    identity: unknown(),
                    process_io: None,
                },
            )]
            .into_iter()
            .collect(),
            ..ProcTree::default()
        };
        let events = diff_snapshots(Some(&snapshot(1, old)), &snapshot(2, new));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::ProcessVanished { pid: 7, .. }
        )));
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::ProcessDiscovered { pid: 7, .. }
        )));
    }

    #[test]
    fn diff_emits_unknown_finding_lifecycles_without_coalescing() {
        let mut finding = Finding {
            kind: FindingKind::UnknownCgroup {
                pid: 7,
                comm: "old".into(),
            },
            subject: FindingSubject::Process {
                pid: 7,
                identity: ProcessIdentityKey::Unknown,
            },
            evidence: Vec::new(),
            sources: sources(),
            observation: ObservationWindow::new(1, 0, 10),
            severity: FindingSeverity::Warning,
            confidence: FindingConfidence::Medium,
            reason: "unknown identity".into(),
        };
        let old = snapshot(1, tree(&[(7, 10, "old")]));
        let mut old =
            TimelineSnapshot::new(old.window, old.tree, None, vec![finding.clone()], sources());
        finding.observation = ObservationWindow::new(2, 20, 30);
        let new = TimelineSnapshot::new(
            ObservationWindow::new(2, 20, 30),
            tree(&[(7, 11, "new")]),
            None,
            vec![finding],
            sources(),
        );
        let events = diff_snapshots(Some(&old), &new);
        assert!(events
            .iter()
            .any(|event| matches!(event.kind, TimelineEventKind::FindingResolved { .. })));
        assert!(events
            .iter()
            .any(|event| matches!(event.kind, TimelineEventKind::FindingObserved { .. })));
        old.findings.clear();
    }

    #[test]
    fn diff_emits_health_transition_and_finding_resolution() {
        let health_old = HealthReport {
            subsystems: vec![crate::health::SubsystemHealth {
                subsystem: Subsystem::Cpu,
                status: Status::Healthy,
                detail: "10%".into(),
            }],
            aggregate: Status::Healthy,
        };
        let health_new = HealthReport {
            subsystems: vec![crate::health::SubsystemHealth {
                subsystem: Subsystem::Cpu,
                status: Status::Warning,
                detail: "80%".into(),
            }],
            aggregate: Status::Warning,
        };
        let old = TimelineSnapshot::new(
            ObservationWindow::new(1, 0, 10),
            tree(&[(1, 10, "init")]),
            Some(health_old),
            Vec::new(),
            sources(),
        );
        let finding = Finding {
            kind: FindingKind::UnknownCgroup {
                pid: 1,
                comm: "init".into(),
            },
            subject: FindingSubject::Process {
                pid: 1,
                identity: ProcessIdentityKey::StartTime(10),
            },
            evidence: Vec::new(),
            sources: sources(),
            observation: old.window,
            severity: FindingSeverity::Warning,
            confidence: FindingConfidence::Medium,
            reason: "test".into(),
        };
        let old_with_finding = TimelineSnapshot::new(
            old.window,
            old.tree.clone(),
            old.health.clone(),
            vec![finding],
            old.sources,
        );
        let new = TimelineSnapshot::new(
            ObservationWindow::new(2, 20, 30),
            tree(&[(1, 10, "init")]),
            Some(health_new),
            Vec::new(),
            sources(),
        );
        let events = diff_snapshots(Some(&old_with_finding), &new);
        assert!(events.iter().any(|event| matches!(
            event.kind,
            TimelineEventKind::HealthTransition {
                subsystem: Subsystem::Cpu,
                from: Some(Status::Healthy),
                to: Status::Warning,
            }
        )));
        assert!(events
            .iter()
            .any(|event| matches!(event.kind, TimelineEventKind::FindingResolved { .. })));
    }
}
