//! Public OBS verification contract tests. These use the repository procfs fixture and do not
//! require root, a live eBPF attach, or a wall clock.

use std::path::PathBuf;

use bhote_observe::{
    attribute_exec_event_in_window, build_tree, DeduplicatedFinding, EvidenceRef, EvidenceSource,
    Finding, FindingConfidence, FindingDeduplicator, FindingKind, FindingSeverity, FindingSubject,
    ObservationContext, ObservationWindow, ProcessIdentityKey, SourceState,
};

fn fixture_tree() -> bhote_observe::ProcTree {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        
        .join("tests/fixtures/proc");
    build_tree(&bhote_observe::FsProcSource::new(root)).unwrap()
}

fn mismatch(pid: u32, at: u64, detail: &str) -> Finding {
    let observation = ObservationWindow::new(at, at, at);
    Finding {
        kind: FindingKind::CommMismatch {
            pid,
            proc_comm: "procfs".into(),
            ebpf_comm: "ebpf".into(),
        },
        subject: FindingSubject::Process {
            pid,
            identity: ProcessIdentityKey::StartTime(10_000 + pid as u64),
        },
        evidence: vec![EvidenceRef {
            source: EvidenceSource::Ebpf,
            observation_id: observation.id,
            detail: detail.into(),
        }],
        sources: bhote_observe::SourceStates::procfs_and_cgroup_active(SourceState::Active),
        observation,
        severity: FindingSeverity::Warning,
        confidence: FindingConfidence::Medium,
        reason: "test mismatch".into(),
    }
}

#[test]
fn unavailable_ebpf_is_explicit_and_does_not_create_a_mismatch() {
    let tree = fixture_tree();
    let context = ObservationContext::new(
        ObservationWindow::new(12, 100, 110),
        SourceState::Unavailable {
            reason: "test stub",
        },
    );
    let findings = bhote_observe::verify_with_context(&tree, &context);

    let skipped = findings
        .iter()
        .find(|finding| matches!(finding.kind, FindingKind::EbpfChecksSkipped { .. }))
        .expect("unavailable eBPF must be represented");
    assert_eq!(skipped.observation.id, 12);
    assert_eq!(
        skipped.sources.ebpf,
        SourceState::Unavailable {
            reason: "test stub"
        }
    );
    assert!(findings
        .iter()
        .all(|finding| !matches!(finding.kind, FindingKind::EbpfSeenProcMissing { .. })));
}

#[test]
fn active_mismatch_retains_procfs_and_ebpf_evidence() {
    let mut tree = fixture_tree();
    attribute_exec_event_in_window(&mut tree, 100, "different-comm".into(), Some(13));
    let context =
        ObservationContext::new(ObservationWindow::new(13, 200, 220), SourceState::Active);
    let findings = bhote_observe::verify_with_context(&tree, &context);
    let mismatch = findings
        .iter()
        .find(|finding| matches!(finding.kind, FindingKind::CommMismatch { pid: 100, .. }))
        .expect("active comm mismatch should be reported");

    assert_eq!(
        mismatch.subject,
        FindingSubject::Process {
            pid: 100,
            identity: ProcessIdentityKey::StartTime(12400),
        }
    );
    assert_eq!(mismatch.observation, context.window);
    assert_eq!(mismatch.evidence.len(), 2);
    assert!(mismatch
        .evidence
        .iter()
        .any(|evidence| evidence.source == EvidenceSource::Procfs));
    assert!(mismatch
        .evidence
        .iter()
        .any(|evidence| evidence.source == EvidenceSource::Ebpf));
}

#[test]
fn deduplication_is_bounded_and_keeps_latest_public_evidence() {
    let mut deduplicator = FindingDeduplicator::with_limits(25, 2);
    let first: DeduplicatedFinding = deduplicator.observe(mismatch(7, 100, "first"));
    let repeated = deduplicator.observe(mismatch(7, 120, "latest"));
    assert!(!first.duplicate);
    assert!(repeated.duplicate);
    assert_eq!(repeated.first_seen_ms, 100);
    assert_eq!(repeated.last_seen_ms, 120);
    assert_eq!(repeated.occurrence_count, 2);
    assert_eq!(repeated.finding.evidence[0].detail, "latest");

    deduplicator.observe(mismatch(8, 130, "other"));
    deduplicator.observe(mismatch(9, 140, "evict oldest"));
    assert_eq!(deduplicator.retained().len(), 2);
    assert!(deduplicator
        .retained()
        .iter()
        .all(|record| record.finding.observation.id != 7));
}

#[test]
fn unknown_identity_is_not_coalesced_across_observation_windows() {
    let mut deduplicator = FindingDeduplicator::with_limits(25, 4);
    let mut first = mismatch(7, 100, "first");
    first.subject = FindingSubject::Process {
        pid: 7,
        identity: ProcessIdentityKey::Unknown,
    };
    let mut second = mismatch(7, 120, "second");
    second.subject = FindingSubject::Process {
        pid: 7,
        identity: ProcessIdentityKey::Unknown,
    };

    assert!(!deduplicator.observe(first).duplicate);
    assert!(!deduplicator.observe(second).duplicate);
    assert_eq!(deduplicator.retained().len(), 2);
}
