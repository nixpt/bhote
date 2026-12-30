use std::collections::BTreeMap;

use bhote_observe::{
    EntityId, EntityKind, GraphEdgeKind, GraphLimits, GraphProjection, GraphSnapshot, ProcTree,
    ProcessIdentity, ProcessIdentityKey, ProcessInfo, TimelineSource,
};
use bhote_observe::{IdentityField, ObservationWindow};

fn process(pid: u32, ppid: u32, start: Option<u64>, cgroup: &str, comm: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        comm: comm.into(),
        rss_kb: 100,
        utime: 5,
        stime: 1,
        cgroup: cgroup.into(),
        process_io: None,
        identity: ProcessIdentity {
            start_time_ticks: start
                .map(IdentityField::available)
                .unwrap_or_else(|| IdentityField::unavailable("fixture")),
            executable: IdentityField::unavailable("fixture"),
            uid: IdentityField::unavailable("fixture"),
        },
    }
}

fn snapshot(tree: ProcTree) -> GraphSnapshot {
    GraphSnapshot::new(ObservationWindow::new(42, 100, 200), tree)
}

#[test]
fn graph_projection_has_only_evidence_backed_relationships() {
    let mut tree = ProcTree {
        processes: BTreeMap::from([
            (1, process(1, 0, Some(10), "/build.scope", "cargo")),
            (2, process(2, 1, Some(20), "/build.scope", "rustc")),
        ]),
        ..ProcTree::default()
    };
    tree.ebpf_signals.insert(
        2,
        bhote_observe::EbpfSignal {
            exec_count: 2,
            observation_id: Some(42),
            last_comm: Some("rustc".into()),
            proc_invisible: false,
        },
    );
    let projection = GraphProjection::build(&snapshot(tree), GraphLimits::default());

    assert!(projection.entities.iter().any(|entity| matches!(
        entity.kind,
        EntityKind::Activity { ref label, heuristic: true, .. } if label == "Compile workspace"
    )));
    assert!(projection
        .edges
        .iter()
        .any(|edge| edge.kind == GraphEdgeKind::ParentOf
            && edge.provenance.source == TimelineSource::Procfs));
    assert!(projection
        .edges
        .iter()
        .any(|edge| edge.kind == GraphEdgeKind::MemberOf
            && edge.provenance.source == TimelineSource::Cgroup));
    assert!(projection
        .edges
        .iter()
        .any(|edge| edge.kind == GraphEdgeKind::ExecObserved
            && edge.provenance.source == TimelineSource::Ebpf));
    assert!(projection
        .edges
        .iter()
        .all(|edge| !matches!(edge.kind, GraphEdgeKind::ParentOf if edge.provenance.source != TimelineSource::Procfs)));
}

#[test]
fn unknown_process_ids_are_observation_scoped() {
    let tree = ProcTree {
        processes: BTreeMap::from([(7, process(7, 0, None, "/", "worker"))]),
        ..ProcTree::default()
    };
    let projection = GraphProjection::build(&snapshot(tree), GraphLimits::default());
    assert!(projection.entities.iter().any(|entity| {
        entity.id
            == (EntityId::Process {
                pid: 7,
                identity: ProcessIdentityKey::Unknown,
                observation_id: Some(42),
            })
    }));
}

#[test]
fn zero_limits_drop_all_bounded_output() {
    let tree = ProcTree {
        processes: BTreeMap::from([
            (1, process(1, 0, Some(1), "/a", "a")),
            (2, process(2, 0, Some(2), "/b", "b")),
        ]),
        ..ProcTree::default()
    };
    let projection = GraphProjection::build(
        &snapshot(tree),
        GraphLimits {
            max_processes: 0,
            max_activities: 0,
            max_exec_events: 0,
            max_edges: 0,
        },
    );
    assert!(projection
        .entities
        .iter()
        .all(|entity| !matches!(entity.kind, EntityKind::Process { .. })));
    assert!(projection.edges.is_empty());
    assert_eq!(projection.drops.processes, 2);
}
