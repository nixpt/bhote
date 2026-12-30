//! OBS integration test: `/proc/[pid]/io` fixtures sum into per-cgroup I/O totals on the
//! rollup, and unreadable io files contribute nothing (no fabricated zeros).
//!
//! Fixture layout: pids 100 and 200 carry `io` files; every other fixture pid does not —
//! exactly the honesty case the ticket demands.

use bhote_observe::{build_tree, compute_rollup, rank_activities, FsProcSource, ProcessIo};

fn fixture_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        
        .join("tests/fixtures")
}

fn tree() -> bhote_observe::ProcTree {
    build_tree(&FsProcSource::new(fixture_root().join("proc"))).expect("fixture tree builds")
}

fn rollup_for(tree: &bhote_observe::ProcTree, cgroup: &str) -> bhote_observe::CgroupRollup {
    compute_rollup(tree)
        .into_iter()
        .find(|r| r.cgroup == cgroup)
        .unwrap_or_else(|| panic!("no rollup for {cgroup}"))
}

#[test]
fn io_totals_roll_up_per_cgroup() {
    let tree = tree();

    // pid 100: read_bytes=67108864, write_bytes=33554432 → the user session scope total.
    let user = rollup_for(&tree, "/user.slice/user-1000.slice/session-1.scope");
    assert!(user.io_measured, "pid 100 has a readable io file");
    assert_eq!(user.io_read_bytes_total, 67_108_864);
    assert_eq!(user.io_write_bytes_total, 33_554_432);

    // pid 200: read_bytes=1024, write_bytes=2048 → sshd.service.
    let sshd = rollup_for(&tree, "/system.slice/sshd.service");
    assert!(sshd.io_measured, "pid 200 has a readable io file");
    assert_eq!(sshd.io_read_bytes_total, 1024);
    assert_eq!(sshd.io_write_bytes_total, 2048);
}

#[test]
fn cgroup_with_no_readable_io_is_honestly_unmeasured() {
    let tree = tree();

    // pid 1 (init.scope) has NO io fixture file — its cgroup must not show a fabricated 0 B.
    let init = rollup_for(&tree, "/init.scope");
    assert!(
        !init.io_measured,
        "no process in /init.scope has a readable io file"
    );
    assert_eq!(init.io_read_bytes_total, 0);
    assert_eq!(init.io_write_bytes_total, 0);
}

/// OBS: two-sample I/O deltas across fixture-rooted trees. Identity comes from the
/// real fixture (`/proc/100/stat` carries a start time); the delta is the counter growth.
#[test]
fn io_deltas_reflect_counter_growth_between_snapshots() {
    // Previous sample: the fixture as-is. Current sample: pid 100 grew its counters.
    let previous = tree();
    let mut current = tree();
    let pid_100 = current.processes.get_mut(&100).expect("fixture pid 100");
    pid_100.process_io = Some(ProcessIo {
        read_bytes: 67_108_864 + 4096,
        write_bytes: 33_554_432 + 2048,
        ..ProcessIo::default()
    });

    let rankings = rank_activities(&current, Some(&previous));
    let user = rankings
        .iter()
        .find(|r| r.activity.cgroup == "/user.slice/user-1000.slice/session-1.scope")
        .expect("user session scope ranking");
    assert!(user.activity.io_measured);
    assert_eq!(user.io_read_bytes_delta, Some(4096));
    assert_eq!(user.io_write_bytes_delta, Some(2048));
}

#[test]
fn io_deltas_identical_fixtures_are_honest_zero_and_unmeasured_cgroup_is_none() {
    let previous = tree();
    let current = tree();
    let rankings = rank_activities(&current, Some(&previous));

    // Both samples readable with identical counters → a real, measured delta of 0.
    let user = rankings
        .iter()
        .find(|r| r.activity.cgroup == "/user.slice/user-1000.slice/session-1.scope")
        .expect("user session scope ranking");
    assert_eq!(user.io_read_bytes_delta, Some(0));
    assert_eq!(user.io_write_bytes_delta, Some(0));

    // /init.scope has no readable io in either sample → no delta, never a fabricated 0.
    let init = rankings
        .iter()
        .find(|r| r.activity.cgroup == "/init.scope")
        .expect("init.scope ranking");
    assert!(!init.activity.io_measured);
    assert_eq!(init.io_read_bytes_delta, None);
    assert_eq!(init.io_write_bytes_delta, None);
}
