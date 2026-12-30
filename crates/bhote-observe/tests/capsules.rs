//! Public OBS capsule cross-check tests. These use the repository capsule and procfs
//! fixtures and do not require root, a live capsule runtime host, or a wall clock.

use std::path::PathBuf;

use bhote_observe::{
    attribute_processes, build_tree, capsule_source_state, collect_exec_capability_uses,
    verify_capsule_capabilities, CapsuleCapability, CapsuleSource, EvidenceSource, FindingKind,
    FindingSubject, FsCapsuleSource, FsProcSource, ObservationContext, ObservationWindow,
    ObservedCapabilityUse, SourceState, SourceStates,
};

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn capsule_fixture_source() -> FsCapsuleSource {
    FsCapsuleSource::new(fixture_root().join("tests/fixtures/capsules"))
}

fn proc_tree() -> bhote_observe::ProcTree {
    build_tree(&FsProcSource::new(
        fixture_root().join("tests/fixtures/proc"),
    ))
    .unwrap()
}

fn active_context(id: u64, at: u64) -> ObservationContext {
    ObservationContext::with_sources(
        ObservationWindow::new(id, at.saturating_sub(10), at),
        SourceStates::procfs_and_cgroup_active(SourceState::Active)
            .with_capsule(SourceState::Active),
    )
}

#[test]
fn fixture_source_reads_declared_capsules() {
    let capsules = capsule_fixture_source().capsules().unwrap();
    assert_eq!(capsules.len(), 2);
    let compiler = capsules
        .iter()
        .find(|c| c.id == "compiler")
        .expect("compiler capsule");
    assert!(compiler
        .declared_capabilities
        .contains(&CapsuleCapability::Exec));
    assert!(!compiler
        .declared_capabilities
        .contains(&CapsuleCapability::Network));
    assert_eq!(compiler.cgroup.as_deref(), Some("/build.scope"));
}

#[test]
fn capsule_source_state_maps_absent_to_unavailable_and_broken_to_failed() {
    let missing = FsCapsuleSource::new("/definitely/not/capsules").capsules();
    assert_eq!(
        capsule_source_state(&missing),
        SourceState::Unavailable {
            reason: "no capsule metadata source present"
        }
    );

    let broken =
        FsCapsuleSource::new(fixture_root().join("tests/fixtures/capsules-broken")).capsules();
    assert_eq!(
        capsule_source_state(&broken),
        SourceState::Failed {
            reason: "capsule metadata read failed"
        }
    );

    let ok = capsule_fixture_source().capsules();
    assert_eq!(capsule_source_state(&ok), SourceState::Active);
}

#[test]
fn attribute_processes_maps_capsules_to_fixture_pids() {
    let tree = proc_tree();
    let capsules = capsule_fixture_source().capsules().unwrap();
    let attributed = bhote_observe::attribute_processes(&tree, &capsules);

    // browser -> session-1.scope: fixture pids 100, 101, 103 (102 has no own cgroup file but
    // inherits 101's scope via the PPID fallback, so it also belongs).
    assert_eq!(attributed["browser"], vec![100, 101, 102, 103]);
    // compiler -> /build.scope has no fixture processes.
    assert!(attributed["compiler"].is_empty());
}

#[test]
fn matching_declared_capability_produces_no_finding() {
    let capsules = capsule_fixture_source().capsules().unwrap();
    let observed = vec![ObservedCapabilityUse {
        capsule_id: "browser".into(),
        capability: CapsuleCapability::Network,
        detail: "3 TLS connections".into(),
    }];
    let findings = verify_capsule_capabilities(&capsules, &observed, &active_context(1, 100));
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn undeclared_capability_use_emits_typed_finding() {
    let capsules = capsule_fixture_source().capsules().unwrap();
    let observed = vec![ObservedCapabilityUse {
        capsule_id: "browser".into(),
        capability: CapsuleCapability::Exec, // browser only declared network + gpu
        detail: "spawned /bin/sh".into(),
    }];
    let context = active_context(2, 200);
    let findings = verify_capsule_capabilities(&capsules, &observed, &context);
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert!(matches!(
        &finding.kind,
        FindingKind::CapsuleCapabilityMismatch {
            capsule_id,
            capability: CapsuleCapability::Exec,
            detail,
        } if capsule_id == "browser" && detail == "spawned /bin/sh"
    ));
    assert_eq!(
        finding.subject,
        FindingSubject::Capsule {
            id: "browser".into()
        }
    );
    assert_eq!(finding.observation, context.window);
    assert_eq!(finding.evidence.len(), 1);
    assert_eq!(finding.evidence[0].source, EvidenceSource::Capsule);
    assert_eq!(finding.sources.capsule, SourceState::Active);
}

#[test]
fn unknown_capsule_id_is_skipped_not_fabricated() {
    let capsules = capsule_fixture_source().capsules().unwrap();
    let observed = vec![ObservedCapabilityUse {
        capsule_id: "ghost".into(), // no declaration
        capability: CapsuleCapability::Network,
        detail: "unknown".into(),
    }];
    let findings = verify_capsule_capabilities(&capsules, &observed, &active_context(3, 300));
    assert!(findings.is_empty());
}

#[test]
fn inactive_capsule_source_never_emits_mismatch() {
    let capsules = capsule_fixture_source().capsules().unwrap();
    let observed = vec![ObservedCapabilityUse {
        capsule_id: "browser".into(),
        capability: CapsuleCapability::Exec,
        detail: "spawned /bin/sh".into(),
    }];
    let context = ObservationContext::with_sources(
        ObservationWindow::new(4, 0, 10),
        SourceStates::procfs_and_cgroup_active(SourceState::Active).with_capsule(
            SourceState::Unavailable {
                reason: "no capsule metadata source present",
            },
        ),
    );
    let findings = verify_capsule_capabilities(&capsules, &observed, &context);
    assert!(
        findings.is_empty(),
        "absent capsule source must not fabricate"
    );
}

#[test]
fn exec_capability_uses_attribute_fixture_execs_to_capsules() {
    let mut tree = proc_tree();
    // Browser's session-1.scope owns fixture pids 100/101/103 (102 inherits via PPID).
    bhote_observe::attribute_exec_event_in_window(&mut tree, 100, "chrome".into(), Some(50));
    bhote_observe::attribute_exec_event_in_window(&mut tree, 103, "sh".into(), Some(50));

    let capsules = capsule_fixture_source().capsules().unwrap();
    let attributed = attribute_processes(&tree, &capsules);
    let uses = collect_exec_capability_uses(&tree, &attributed, 50);
    assert_eq!(uses.len(), 2);
    assert!(uses
        .iter()
        .all(|u| u.capsule_id == "browser" && u.capability == CapsuleCapability::Exec));
    let details: Vec<&str> = uses.iter().map(|u| u.detail.as_str()).collect();
    assert!(details.contains(&"exec'd chrome"));
    assert!(details.contains(&"exec'd sh"));
}

#[test]
fn undeclared_exec_in_fixture_capsule_emits_mismatch_finding() {
    let mut tree = proc_tree();
    // browser declared network+gpu only — an exec is undeclared capability use.
    bhote_observe::attribute_exec_event_in_window(&mut tree, 100, "chrome".into(), Some(51));

    let capsules = capsule_fixture_source().capsules().unwrap();
    let attributed = attribute_processes(&tree, &capsules);
    let uses = collect_exec_capability_uses(&tree, &attributed, 51);
    let context = active_context(51, 510);
    let findings = verify_capsule_capabilities(&capsules, &uses, &context);
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert!(matches!(
        &finding.kind,
        FindingKind::CapsuleCapabilityMismatch {
            capsule_id,
            capability: CapsuleCapability::Exec,
            detail,
        } if capsule_id == "browser" && detail == "exec'd chrome"
    ));
    assert_eq!(
        finding.subject,
        FindingSubject::Capsule {
            id: "browser".into()
        }
    );
    assert_eq!(finding.observation, context.window);
    assert_eq!(finding.evidence[0].source, EvidenceSource::Capsule);
}

#[test]
fn exec_in_unattributed_pid_produces_no_record() {
    let mut tree = proc_tree();
    // pid 200 lives in /system.slice/sshd.service — attributed to no capsule.
    bhote_observe::attribute_exec_event_in_window(&mut tree, 200, "sshd".into(), Some(52));
    let capsules = capsule_fixture_source().capsules().unwrap();
    let attributed = attribute_processes(&tree, &capsules);
    let uses = collect_exec_capability_uses(&tree, &attributed, 52);
    assert!(uses.is_empty());
}

#[test]
fn declared_exec_capability_produces_no_finding_end_to_end() {
    let mut tree = proc_tree();
    // compiler declared exec+filesystem and maps to /build.scope. Give it a member PID by
    // tagging pid 1's exec — but pid 1 lives in /init.scope, so instead reuse pid 200's
    // slot: build a synthetic attribution where compiler owns a pid that exec'd.
    //
    // Simplest honest version: compiler owns fixture pid 100 per an explicit cgroup mapping
    // to the browser scope — attribution is data, not truth — then an exec is declared use.
    let compiler = bhote_observe::CapsuleInfo {
        id: "compiler".into(),
        declared_capabilities: [CapsuleCapability::Exec].into_iter().collect(),
        cgroup: Some("/user.slice/user-1000.slice/session-1.scope".into()),
    };
    bhote_observe::attribute_exec_event_in_window(&mut tree, 100, "cc".into(), Some(53));

    let attributed = attribute_processes(&tree, std::slice::from_ref(&compiler));
    let uses = collect_exec_capability_uses(&tree, &attributed, 53);
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].capsule_id, "compiler");

    let context = active_context(53, 530);
    assert!(
        verify_capsule_capabilities(std::slice::from_ref(&compiler), &uses, &context).is_empty()
    );
}

#[test]
fn repeated_undeclared_use_deduplicates_on_capsule_identity() {
    let capsules = capsule_fixture_source().capsules().unwrap();
    let mut dedup = bhote_observe::FindingDeduplicator::with_limits(50, 4);
    let observed = || {
        vec![ObservedCapabilityUse {
            capsule_id: "compiler".into(),
            capability: CapsuleCapability::Network, // compiler declared exec + filesystem only
            detail: "outbound connection".into(),
        }]
    };
    let first = dedup.observe(
        verify_capsule_capabilities(&capsules, &observed(), &active_context(5, 100))
            .pop()
            .unwrap(),
    );
    let repeated = dedup.observe(
        verify_capsule_capabilities(&capsules, &observed(), &active_context(6, 140))
            .pop()
            .unwrap(),
    );
    assert!(!first.duplicate);
    assert!(repeated.duplicate);
    assert_eq!(repeated.occurrence_count, 2);
    assert_eq!(dedup.retained().len(), 1);
}
