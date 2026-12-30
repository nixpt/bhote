//! Public OBS per-process network observation tests. These use the repository socket
//! table + proc fixtures and require no root, no netlink support, and no wall clock: the
//! full seam (fixture `SocketSource` → `ProcSource` fd walk → `correlate_inodes`) is
//! exercised with fixture data, exactly like the rest of bhote-observe's test suite.

use std::path::PathBuf;

use bhote_observe::{
    build_tree, correlate_inodes, inode_to_pid, socket_source_state, FsProcSource, FsSocketSource,
    ProcSource, SocketProtocol, SocketRecord, SocketSource, SocketState, SourceState,
};

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_proc_source() -> FsProcSource {
    FsProcSource::new(fixture_root().join("tests/fixtures/proc"))
}

fn fixture_socket_source() -> FsSocketSource {
    FsSocketSource::new(fixture_root().join("tests/fixtures/sockets"))
}

#[test]
fn fixture_socket_source_reads_the_table() {
    let sockets = fixture_socket_source().sockets().unwrap();
    assert_eq!(sockets.len(), 3);
    assert_eq!(sockets[0].protocol, SocketProtocol::Tcp);
    assert_eq!(sockets[0].local.to_string(), "10.0.0.5:443");
    assert_eq!(sockets[0].state, SocketState::Established);
    assert_eq!(sockets[0].inode, 5000);
    assert_eq!(sockets[1].protocol, SocketProtocol::Tcp6);
    assert_eq!(sockets[1].state, SocketState::Listening);
    assert_eq!(sockets[1].inode, 5001);
    assert_eq!(sockets[2].protocol, SocketProtocol::Udp);
    assert_eq!(sockets[2].state, SocketState::Other);
    assert_eq!(sockets[2].inode, 5002);
}

#[test]
fn socket_source_state_maps_absent_and_broken_honestly() {
    let missing = FsSocketSource::new("/definitely/not/sockets").sockets();
    assert_eq!(
        socket_source_state(&missing),
        SourceState::Unavailable {
            reason: "per-process socket observation unavailable"
        }
    );

    // `sockets-broken` exists but its `table` fails to parse -- a real source failure.
    let broken =
        FsSocketSource::new(fixture_root().join("tests/fixtures/sockets-broken")).sockets();
    assert_eq!(
        socket_source_state(&broken),
        SourceState::Failed {
            reason: "per-process socket observation failed"
        }
    );

    let ok = fixture_socket_source().sockets();
    assert_eq!(socket_source_state(&ok), SourceState::Active);
}

#[test]
fn fd_walk_finds_socket_inodes_and_ignores_non_sockets() {
    let source = fixture_proc_source();
    // pid 100 has fd 3 -> socket:[5000] and fd 4 -> pipe:[999] (ignored).
    assert_eq!(source.socket_fd_inodes(100).unwrap(), vec![5000]);
    // pid 200 has fd 5 -> socket:[5001].
    assert_eq!(source.socket_fd_inodes(200).unwrap(), vec![5001]);
    // pid 1 has no fd directory in the fixture.
    assert!(source.socket_fd_inodes(1).is_err());
}

#[test]
fn correlation_attributes_sockets_to_fixture_pids_end_to_end() {
    let source = fixture_proc_source();
    let tree = build_tree(&source).unwrap();
    let pids: Vec<u32> = tree.processes.keys().copied().collect();
    let owners = inode_to_pid(&source, &pids);

    // inode 5000 -> pid 100, 5001 -> pid 200; 5002 has no owner anywhere.
    assert_eq!(owners.get(&5000), Some(&100));
    assert_eq!(owners.get(&5001), Some(&200));
    assert_eq!(owners.get(&5002), None);

    let sockets = fixture_socket_source().sockets().unwrap();
    let correlated = correlate_inodes(&sockets, &owners);
    assert_eq!(correlated.len(), 3);
    assert_eq!(correlated[0].owner_pid, Some(100));
    assert_eq!(correlated[1].owner_pid, Some(200));
    assert_eq!(correlated[2].owner_pid, None);
}

#[test]
fn record_carries_no_fabricated_owner() {
    let sockets = fixture_socket_source().sockets().unwrap();
    assert!(sockets.iter().all(|s: &SocketRecord| s.owner_pid.is_none()));
}
