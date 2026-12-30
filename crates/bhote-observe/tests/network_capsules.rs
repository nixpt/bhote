//! Public OBS Network capability-use collector tests. These use the repository socket +
//! capsule + procfs fixtures and require no root, no netlink support, and no wall clock: the
//! full pipeline (fixture `SocketSource` → `ProcSource` fd walk → `correlate_inodes` →
//! `collect_network_capability_uses` → `verify_capsule_capabilities`) runs on fixture data,
//! exactly like the rest of bhote-observe's test suite.

use std::path::PathBuf;

use bhote_observe::{
    attribute_processes, build_tree, collect_network_capability_uses, correlate_inodes,
    inode_to_pid, socket_source_state, verify_capsule_capabilities, CapsuleCapability,
    CapsuleSource, EvidenceSource, FindingKind, FindingSubject, FsCapsuleSource, FsProcSource,
    FsSocketSource, ObservationContext, ObservationWindow, SocketSource, SourceState, SourceStates,
};

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn capsule_fixture_source() -> FsCapsuleSource {
    FsCapsuleSource::new(fixture_root().join("tests/fixtures/capsules"))
}

fn proc_source() -> FsProcSource {
    FsProcSource::new(fixture_root().join("tests/fixtures/proc"))
}

fn socket_fixture_source() -> FsSocketSource {
    FsSocketSource::new(fixture_root().join("tests/fixtures/sockets"))
}

/// The fixture tree with the current window's socket records correlated onto it — the exact
/// input shape a live caller (netlink dump + fd walk) would hand the collector.
fn correlated_sockets() -> (bhote_observe::ProcTree, Vec<bhote_observe::SocketRecord>) {
    let source = proc_source();
    let tree = build_tree(&source).unwrap();
    let pids: Vec<u32> = tree.processes.keys().copied().collect();
    let owners = inode_to_pid(&source, &pids);
    let sockets = socket_fixture_source().sockets().unwrap();
    (tree, correlate_inodes(&sockets, &owners))
}

fn active_socket_context(id: u64, at: u64) -> ObservationContext {
    ObservationContext::with_sources(
        ObservationWindow::new(id, at.saturating_sub(10), at),
        SourceStates::procfs_and_cgroup_active(SourceState::Active)
            .with_capsule(SourceState::Active)
            .with_socket(SourceState::Active),
    )
}

#[test]
fn fixture_sockets_attribute_to_capsules_and_feed_the_predicate() {
    let (tree, sockets) = correlated_sockets();
    let capsules = capsule_fixture_source().capsules().unwrap();
    let attributed = attribute_processes(&tree, &capsules);

    // Fixture facts: inode 5000 -> pid 100 (browser scope), 5001 -> pid 200 (sshd, no
    // capsule), 5002 -> no owner anywhere. Only the browser socket can produce a record.
    let uses = collect_network_capability_uses(&sockets, &attributed);
    assert_eq!(uses.len(), 1, "{uses:?}");
    assert_eq!(uses[0].capsule_id, "browser");
    assert_eq!(uses[0].capability, CapsuleCapability::Network);
    assert_eq!(uses[0].detail, "TCP connection to 93.184.216.34:80");

    // browser declared network: the cross-check finds no mismatch.
    let findings = verify_capsule_capabilities(&capsules, &uses, &active_socket_context(1, 100));
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn undeclared_network_use_emits_mismatch_finding_end_to_end() {
    let (tree, sockets) = correlated_sockets();
    // compiler declared exec + filesystem only. Map it to the browser scope so it owns the
    // inode-5000 socket (attribution is data, not truth), making that a Network use it never
    // declared.
    let compiler = bhote_observe::CapsuleInfo {
        id: "compiler".into(),
        declared_capabilities: [CapsuleCapability::Exec].into_iter().collect(),
        cgroup: Some("/user.slice/user-1000.slice/session-1.scope".into()),
    };
    let attributed = attribute_processes(&tree, std::slice::from_ref(&compiler));

    let uses = collect_network_capability_uses(&sockets, &attributed);
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].capsule_id, "compiler");

    let context = active_socket_context(2, 200);
    let findings = verify_capsule_capabilities(std::slice::from_ref(&compiler), &uses, &context);
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert!(matches!(
        &finding.kind,
        FindingKind::CapsuleCapabilityMismatch {
            capsule_id,
            capability: CapsuleCapability::Network,
            detail,
        } if capsule_id == "compiler" && detail == "TCP connection to 93.184.216.34:80"
    ));
    assert_eq!(
        finding.subject,
        FindingSubject::Capsule {
            id: "compiler".into()
        }
    );
    assert_eq!(finding.observation, context.window);
    assert_eq!(finding.evidence.len(), 1);
    assert_eq!(finding.evidence[0].source, EvidenceSource::Capsule);
    assert_eq!(finding.sources.socket, SourceState::Active);
}

#[test]
fn inactive_socket_source_keeps_the_cross_check_dormant() {
    let (tree, sockets) = correlated_sockets();
    let capsules = capsule_fixture_source().capsules().unwrap();
    let attributed = attribute_processes(&tree, &capsules);

    // The caller-side dual-source gate: an absent socket source maps to Unavailable and the
    // collector is simply never called — no records, no findings, nothing fabricated.
    let socket_read = FsSocketSource::new("/definitely/not/sockets").sockets();
    assert_eq!(
        socket_source_state(&socket_read),
        SourceState::Unavailable {
            reason: "per-process socket observation unavailable"
        }
    );
    let uses = if socket_source_state(&socket_read).is_active() {
        collect_network_capability_uses(&sockets, &attributed)
    } else {
        Vec::new()
    };
    assert!(uses.is_empty());

    let context = ObservationContext::with_sources(
        ObservationWindow::new(3, 0, 10),
        SourceStates::procfs_and_cgroup_active(SourceState::Active)
            .with_capsule(SourceState::Active)
            .with_socket(SourceState::Unavailable {
                reason: "per-process socket observation unavailable",
            }),
    );
    assert!(
        verify_capsule_capabilities(&capsules, &uses, &context).is_empty(),
        "inactive socket source must not fabricate"
    );
}
