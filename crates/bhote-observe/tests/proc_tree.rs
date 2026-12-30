//! Integration test: build a tree + rollup against the on-disk fixture at
//! `tests/fixtures/proc/` (repo root) instead of the real `/proc`. Requires no root and no
//! live system -- see `.jagent/planning/tickets/OBS.md`'s success criteria.

use std::path::PathBuf;
use bhote_observe::{
    build_tree, compute_rollup, parse_process_maps, rollup_memory_maps, FsProcSource, ProcSource,
    UNKNOWN_CGROUP,
};

fn fixture_source() -> FsProcSource {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        
        .join("tests/fixtures/proc");
    assert!(root.is_dir(), "fixture dir missing: {}", root.display());
    FsProcSource::new(root)
}

#[test]
fn builds_parent_child_tree_from_fixtures() {
    let tree = build_tree(&fixture_source()).unwrap();

    assert_eq!(tree.processes.len(), 6, "expected all 6 fixture pids");

    // pid 1 (systemd)'s ppid (0) isn't in the snapshot -> it's the only root.
    assert_eq!(tree.roots, vec![1]);

    // 1 -> {100, 200}
    let mut children_of_1 = tree.children.get(&1).cloned().unwrap();
    children_of_1.sort_unstable();
    assert_eq!(children_of_1, vec![100, 200]);

    // 100 -> {101, 103}
    let mut children_of_100 = tree.children.get(&100).cloned().unwrap();
    children_of_100.sort_unstable();
    assert_eq!(children_of_100, vec![101, 103]);

    // 101 -> {102}
    assert_eq!(tree.children.get(&101), Some(&vec![102]));

    // leaves have no entry in `children`
    assert!(!tree.children.contains_key(&102));
    assert!(!tree.children.contains_key(&103));
    assert!(!tree.children.contains_key(&200));
}

#[test]
fn attributes_cgroups_directly_and_via_ppid_fallback() {
    let tree = build_tree(&fixture_source()).unwrap();

    assert_eq!(tree.processes[&1].cgroup, "/init.scope");
    assert_eq!(
        tree.processes[&100].cgroup,
        "/user.slice/user-1000.slice/session-1.scope"
    );
    assert_eq!(tree.processes[&200].cgroup, "/system.slice/sshd.service");

    // pid 102 has no /proc/102/cgroup fixture file -- must inherit its parent's (pid 101,
    // which itself matches pid 100's cgroup) via the PPID-chain fallback.
    assert_eq!(
        tree.processes[&102].cgroup,
        "/user.slice/user-1000.slice/session-1.scope"
    );
    assert_ne!(tree.processes[&102].cgroup, UNKNOWN_CGROUP);
}

#[test]
fn parses_comm_with_literal_parens() {
    let tree = build_tree(&fixture_source()).unwrap();
    assert_eq!(tree.processes[&103].comm, "(sd-pam)");
}

#[test]
fn rollup_matches_expected_sums_per_cgroup() {
    let tree = build_tree(&fixture_source()).unwrap();
    let rollup = compute_rollup(&tree);

    let by_path = |path: &str| rollup.iter().find(|r| r.cgroup == path).unwrap().clone();

    let init = by_path("/init.scope");
    assert_eq!(init.process_count, 1);
    assert_eq!(init.rss_kb_total, 1024);
    assert_eq!(init.cpu_ticks_total, 120 + 45);

    // session cgroup carries pids 100, 101, 102 (fallback), 103
    let session = by_path("/user.slice/user-1000.slice/session-1.scope");
    assert_eq!(session.process_count, 4);
    assert_eq!(session.rss_kb_total, 2048 + 8192 + 65536 + 512);
    assert_eq!(
        session.cpu_ticks_total,
        (50 + 10) + (500 + 200) + (3000 + 800) + (5 + 2)
    );

    let sshd = by_path("/system.slice/sshd.service");
    assert_eq!(sshd.process_count, 1);
    assert_eq!(sshd.rss_kb_total, 4096);
    assert_eq!(sshd.cpu_ticks_total, 20 + 5);

    // exactly 3 cgroups total in this fixture snapshot
    assert_eq!(rollup.len(), 3);
}

#[test]
fn reads_and_parses_fixture_maps_files_honestly() {
    let source = fixture_source();

    // pid 100 (bash) has a maps file: libc's three regions roll up into one group.
    let raw = source.maps(100).expect("pid 100 maps must be readable");
    let maps = parse_process_maps(&raw).expect("maps must parse");
    assert!(maps.iter().any(|m| m.pathname == "/usr/bin/bash"));
    assert!(maps.iter().any(|m| m.pathname == "[stack]"));
    let rollups = rollup_memory_maps(&maps);
    let libc = rollups
        .iter()
        .find(|r| r.pathname == "/usr/lib/x86_64-linux-gnu/libc.so.6")
        .expect("libc must be present in the rollup");
    assert_eq!(libc.region_count, 3);
    assert_eq!(libc.total_bytes, 3 * 0x100000);

    // pids 101 and 1 have NO maps file: the read fails — honest unavailability, never a
    // fabricated empty map set (the same fail-soft rule as the io fixture).
    assert!(source.maps(101).is_err());
    assert!(source.maps(1).is_err());
}
