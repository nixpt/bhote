//! OBS: a bounded, read-only graph projection over existing observations.
//!
//! This module deliberately does not collect data or replace [`crate::ProcTree`]. It turns one
//! procfs/cgroup/eBPF snapshot into deterministic nodes and provenance-carrying edges. Missing
//! evidence remains missing: the projection never invents kernel ownership or causal edges.

use std::collections::{BTreeMap, BTreeSet};

use crate::activity::{rank_activities, semantic_activity_label, ActivityRanking};
use crate::health::{HealthReport, Status, Subsystem};
use crate::proc_tree::{ProcTree, ProcessIdentityKey};
use crate::timeline::{TimelineEvent, TimelineEventKind, TimelineSource};
use crate::verify::{ObservationId, ObservationWindow};

/// Stable graph identity. Known process start times are stable across projections; unknown
/// identities are explicitly scoped to the observation so a reused PID cannot silently join.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntityId {
    Process {
        pid: u32,
        identity: ProcessIdentityKey,
        observation_id: Option<ObservationId>,
    },
    Activity {
        cgroup: String,
    },
    Exec {
        pid: u32,
        identity: ProcessIdentityKey,
        observation_id: ObservationId,
        ordinal: u64,
    },
    Identity {
        pid: u32,
        identity: ProcessIdentityKey,
        observation_id: ObservationId,
    },
    Subsystem(Subsystem),
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityKind {
    Process {
        pid: u32,
        comm: String,
        cgroup: String,
        identity: ProcessIdentityKey,
    },
    Activity {
        cgroup: String,
        label: String,
        heuristic: bool,
    },
    Exec {
        pid: u32,
        comm: Option<String>,
        exec_count: u64,
    },
    Identity {
        pid: u32,
        identity: ProcessIdentityKey,
    },
    Subsystem {
        subsystem: Subsystem,
        status: Status,
    },
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphEntity {
    pub id: EntityId,
    pub kind: EntityKind,
}

/// The only edge kinds emitted by the first graph slice. In particular, there are no socket,
/// IRQ, kworker, GPU-queue, or per-activity I/O edges because no collector supplies those facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphEdgeKind {
    ParentOf,
    MemberOf,
    Identity,
    ExecObserved,
    HealthReported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphProvenance {
    pub source: TimelineSource,
    pub observation_id: ObservationId,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphEdge {
    pub from: EntityId,
    pub to: EntityId,
    pub kind: GraphEdgeKind,
    pub provenance: GraphProvenance,
}

/// Input to a projection. Timeline events are optional context; direct fields remain authoritative
/// for process, health, and eBPF data.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphSnapshot {
    pub window: ObservationWindow,
    pub tree: ProcTree,
    pub health: Option<HealthReport>,
    pub timeline: Vec<TimelineEvent>,
    /// OBS: optional previous snapshot's tree, enabling identity-gated two-sample
    /// deltas (CPU ticks, I/O bytes) on the activity rankings the projection sorts by.
    /// `None` degrades to current-snapshot-only ranking — never a fabricated delta.
    pub previous_tree: Option<ProcTree>,
}

impl GraphSnapshot {
    pub fn new(window: ObservationWindow, tree: ProcTree) -> Self {
        Self {
            window,
            tree,
            health: None,
            timeline: Vec::new(),
            previous_tree: None,
        }
    }

    pub fn with_health(mut self, health: HealthReport) -> Self {
        self.health = Some(health);
        self
    }

    pub fn with_timeline(mut self, timeline: Vec<TimelineEvent>) -> Self {
        self.timeline = timeline;
        self
    }

    pub fn with_previous_tree(mut self, previous: ProcTree) -> Self {
        self.previous_tree = Some(previous);
        self
    }
}

/// Hard bounds applied independently to process, activity, exec, and edge output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphLimits {
    pub max_processes: usize,
    pub max_activities: usize,
    pub max_exec_events: usize,
    pub max_edges: usize,
}

impl Default for GraphLimits {
    fn default() -> Self {
        Self {
            max_processes: 4096,
            max_activities: 1024,
            max_exec_events: 4096,
            max_edges: 16_384,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GraphDropCounts {
    pub processes: usize,
    pub activities: usize,
    pub exec_events: usize,
    pub edges: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GraphProjection {
    pub window: ObservationWindow,
    pub entities: Vec<GraphEntity>,
    pub edges: Vec<GraphEdge>,
    pub drops: GraphDropCounts,
}

impl GraphProjection {
    pub fn build(snapshot: &GraphSnapshot, limits: GraphLimits) -> Self {
        let mut entities = BTreeMap::<EntityId, EntityKind>::new();
        let mut edges = Vec::new();
        let mut drops = GraphDropCounts::default();
        let selected_processes = snapshot
            .tree
            .processes
            .iter()
            .take(limits.max_processes)
            .collect::<Vec<_>>();
        let selected_pids = selected_processes
            .iter()
            .map(|(pid, _)| **pid)
            .collect::<BTreeSet<_>>();
        let mut process_ids = BTreeMap::new();

        for (pid, process) in &selected_processes {
            let id = process_id(**pid, process.identity.key(), snapshot.window.id);
            process_ids.insert(**pid, id.clone());
            entities.insert(
                id.clone(),
                EntityKind::Process {
                    pid: **pid,
                    comm: process.comm.clone(),
                    cgroup: process.cgroup.clone(),
                    identity: process.identity.key(),
                },
            );
            let activity_id = EntityId::Activity {
                cgroup: process.cgroup.clone(),
            };
            let label = semantic_activity_label_for_cgroup(&snapshot.tree, &process.cgroup);
            entities
                .entry(activity_id.clone())
                .or_insert(EntityKind::Activity {
                    cgroup: process.cgroup.clone(),
                    label: label.label,
                    heuristic: label.heuristic,
                });
            add_edge(
                &mut edges,
                limits.max_edges,
                &mut drops.edges,
                id.clone(),
                activity_id,
                GraphEdgeKind::MemberOf,
                provenance(
                    TimelineSource::Cgroup,
                    snapshot.window.id,
                    "procfs cgroup attribution",
                ),
            );
            let identity_id = EntityId::Identity {
                pid: **pid,
                identity: process.identity.key(),
                observation_id: snapshot.window.id,
            };
            entities
                .entry(identity_id.clone())
                .or_insert(EntityKind::Identity {
                    pid: **pid,
                    identity: process.identity.key(),
                });
            add_edge(
                &mut edges,
                limits.max_edges,
                &mut drops.edges,
                id,
                identity_id,
                GraphEdgeKind::Identity,
                provenance(
                    TimelineSource::Procfs,
                    snapshot.window.id,
                    "OBS process identity snapshot",
                ),
            );
        }

        for (pid, process) in &selected_processes {
            let Some(child_id) = process_ids.get(pid) else {
                continue;
            };
            if let Some(parent_id) = process_ids.get(&process.ppid) {
                add_edge(
                    &mut edges,
                    limits.max_edges,
                    &mut drops.edges,
                    parent_id.clone(),
                    child_id.clone(),
                    GraphEdgeKind::ParentOf,
                    provenance(TimelineSource::Procfs, snapshot.window.id, "PPID link"),
                );
            }
        }
        drops.processes = snapshot
            .tree
            .processes
            .len()
            .saturating_sub(selected_pids.len());

        let rankings = rank_activities(&snapshot.tree, snapshot.previous_tree.as_ref());
        let mut activity_ids = entities
            .iter()
            .filter_map(|(id, kind)| {
                matches!(kind, EntityKind::Activity { .. }).then_some(id.clone())
            })
            .collect::<Vec<_>>();
        activity_ids.sort_by(|a, b| activity_rank_cmp(a, b, &rankings));
        for id in activity_ids.iter().skip(limits.max_activities) {
            entities.remove(id);
        }
        drops.activities = activity_ids.len().saturating_sub(limits.max_activities);
        edges.retain(|edge| entities.contains_key(&edge.from) && entities.contains_key(&edge.to));

        let mut exec_count = 0;
        for (pid, signal) in &snapshot.tree.ebpf_signals {
            if exec_count >= limits.max_exec_events {
                drops.exec_events += 1;
                continue;
            }
            let identity = snapshot
                .tree
                .processes
                .get(pid)
                .map(|p| p.identity.key())
                .unwrap_or(ProcessIdentityKey::Unknown);
            let exec_id = EntityId::Exec {
                pid: *pid,
                identity,
                observation_id: snapshot.window.id,
                ordinal: signal.exec_count,
            };
            entities.insert(
                exec_id.clone(),
                EntityKind::Exec {
                    pid: *pid,
                    comm: signal.last_comm.clone(),
                    exec_count: signal.exec_count,
                },
            );
            let process_id = process_id(*pid, identity, snapshot.window.id);
            let from = if entities.contains_key(&process_id) {
                process_id
            } else {
                EntityId::System
            };
            entities
                .entry(EntityId::System)
                .or_insert(EntityKind::System);
            add_edge(
                &mut edges,
                limits.max_edges,
                &mut drops.edges,
                from,
                exec_id,
                GraphEdgeKind::ExecObserved,
                provenance(
                    TimelineSource::Ebpf,
                    signal.observation_id.unwrap_or(snapshot.window.id),
                    format!(
                        "sched_process_exec signal{}",
                        timeline_exec_detail(&snapshot.timeline, *pid, snapshot.window.id)
                            .map(|detail| format!("; {detail}"))
                            .unwrap_or_default()
                    ),
                ),
            );
            exec_count += 1;
        }

        if let Some(health) = &snapshot.health {
            entities
                .entry(EntityId::System)
                .or_insert(EntityKind::System);
            for item in &health.subsystems {
                let subsystem_id = EntityId::Subsystem(item.subsystem);
                entities.insert(
                    subsystem_id.clone(),
                    EntityKind::Subsystem {
                        subsystem: item.subsystem,
                        status: item.status,
                    },
                );
                add_edge(
                    &mut edges,
                    limits.max_edges,
                    &mut drops.edges,
                    EntityId::System,
                    subsystem_id,
                    GraphEdgeKind::HealthReported,
                    provenance(
                        TimelineSource::Health,
                        snapshot.window.id,
                        item.detail.clone(),
                    ),
                );
            }
        }

        let mut entity_list = entities
            .into_iter()
            .map(|(id, kind)| GraphEntity { id, kind })
            .collect::<Vec<_>>();
        entity_list.sort_by(|a, b| a.id.cmp(&b.id));
        Self {
            window: snapshot.window,
            entities: entity_list,
            edges,
            drops,
        }
    }

    pub fn entity(&self, id: &EntityId) -> Option<&GraphEntity> {
        self.entities.iter().find(|entity| &entity.id == id)
    }
}
fn timeline_exec_detail(
    events: &[TimelineEvent],
    pid: u32,
    observation_id: ObservationId,
) -> Option<String> {
    events.iter().find_map(|event| match &event.kind {
        TimelineEventKind::Exec {
            pid: event_pid,
            comm,
            exec_count,
        } if *event_pid == pid
            && event.observation_id == observation_id
            && event.source == TimelineSource::Ebpf =>
        {
            Some(format!("timeline exec_count={exec_count} comm={comm:?}"))
        }
        _ => None,
    })
}

fn process_id(pid: u32, identity: ProcessIdentityKey, observation_id: ObservationId) -> EntityId {
    EntityId::Process {
        pid,
        identity,
        observation_id: (identity == ProcessIdentityKey::Unknown).then_some(observation_id),
    }
}

fn provenance(
    source: TimelineSource,
    observation_id: ObservationId,
    detail: impl Into<String>,
) -> GraphProvenance {
    GraphProvenance {
        source,
        observation_id,
        detail: detail.into(),
    }
}

fn add_edge(
    edges: &mut Vec<GraphEdge>,
    limit: usize,
    dropped: &mut usize,
    from: EntityId,
    to: EntityId,
    kind: GraphEdgeKind,
    provenance: GraphProvenance,
) {
    if edges.len() >= limit {
        *dropped = dropped.saturating_add(1);
        return;
    }
    edges.push(GraphEdge {
        from,
        to,
        kind,
        provenance,
    });
}

fn semantic_activity_label_for_cgroup(
    tree: &ProcTree,
    cgroup: &str,
) -> crate::activity::SemanticActivityLabel {
    let comms = tree
        .processes
        .values()
        .filter(|process| process.cgroup == cgroup)
        .map(|process| process.comm.as_str())
        .collect::<Vec<_>>();
    semantic_activity_label(cgroup, &comms)
}

fn activity_rank_cmp(
    a: &EntityId,
    b: &EntityId,
    rankings: &[ActivityRanking],
) -> std::cmp::Ordering {
    fn path(id: &EntityId) -> &str {
        match id {
            EntityId::Activity { cgroup } => cgroup.as_str(),
            _ => "",
        }
    }
    let rank = |id: &EntityId| {
        rankings
            .iter()
            .find(|item| item.activity.cgroup == path(id))
    };
    match (rank(a), rank(b)) {
        (Some(left), Some(right)) => match (left.cpu_ticks_delta, right.cpu_ticks_delta) {
            (Some(left_delta), Some(right_delta)) => right_delta
                .cmp(&left_delta)
                .then_with(|| right.activity.rss_kb_total.cmp(&left.activity.rss_kb_total))
                .then_with(|| path(a).cmp(path(b))),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => right
                .activity
                .rss_kb_total
                .cmp(&left.activity.rss_kb_total)
                .then_with(|| path(a).cmp(path(b))),
        },
        _ => path(a).cmp(path(b)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_tree::{EbpfSignal, IdentityField, ProcessIdentity, ProcessInfo};

    fn process(pid: u32, ppid: u32, start: Option<u64>, cgroup: &str, comm: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            comm: comm.into(),
            rss_kb: 100,
            utime: 10,
            stime: 2,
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

    fn snapshot(tree: ProcTree) -> GraphSnapshot {
        GraphSnapshot::new(ObservationWindow::new(9, 80, 100), tree)
    }

    #[test]
    fn projection_emits_typed_edges_and_conservative_entities() {
        let mut tree = ProcTree::default();
        tree.processes.insert(
            1,
            process(1, 0, Some(10), "/user.slice/build.scope", "cargo"),
        );
        tree.processes.insert(
            2,
            process(2, 1, Some(20), "/user.slice/build.scope", "rustc"),
        );
        tree.ebpf_signals.insert(
            2,
            EbpfSignal {
                exec_count: 1,
                observation_id: Some(9),
                last_comm: Some("rustc".into()),
                proc_invisible: false,
            },
        );
        let projection = GraphProjection::build(&snapshot(tree), GraphLimits::default());
        assert!(projection.entities.iter().any(|e| matches!(
            e.kind,
            EntityKind::Activity {
                heuristic: true,
                ..
            }
        )));
        assert!(projection
            .edges
            .iter()
            .any(|e| e.kind == GraphEdgeKind::ParentOf
                && e.provenance.source == TimelineSource::Procfs));
        assert!(projection
            .edges
            .iter()
            .any(|e| e.kind == GraphEdgeKind::MemberOf
                && e.provenance.source == TimelineSource::Cgroup));
        assert!(projection
            .edges
            .iter()
            .any(|e| e.kind == GraphEdgeKind::ExecObserved
                && e.provenance.source == TimelineSource::Ebpf));
        assert!(!projection
            .edges
            .iter()
            .any(|e| e.kind == GraphEdgeKind::HealthReported));
    }

    #[test]
    fn unknown_process_id_is_scoped_to_observation() {
        let mut tree = ProcTree::default();
        tree.processes.insert(7, process(7, 0, None, "/", "worker"));
        let projection = GraphProjection::build(&snapshot(tree), GraphLimits::default());
        let id = projection
            .entities
            .iter()
            .find_map(|entity| match entity.id {
                EntityId::Process {
                    pid: 7,
                    identity: ProcessIdentityKey::Unknown,
                    observation_id,
                } => Some(observation_id),
                _ => None,
            });
        assert_eq!(id, Some(Some(9)));
    }

    #[test]
    fn limits_are_hard_and_report_drops() {
        let mut tree = ProcTree::default();
        for pid in 1..=3 {
            tree.processes.insert(
                pid,
                process(pid, 0, Some(pid as u64), &format!("/cg/{pid}"), "worker"),
            );
        }
        let projection = GraphProjection::build(
            &snapshot(tree),
            GraphLimits {
                max_processes: 1,
                max_activities: 1,
                max_exec_events: 0,
                max_edges: 1,
            },
        );
        assert!(
            projection
                .entities
                .iter()
                .filter(|e| matches!(e.kind, EntityKind::Process { .. }))
                .count()
                <= 1
        );
        assert!(projection.edges.len() <= 1);
        assert!(projection.drops.processes >= 2);
    }
}
