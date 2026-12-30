//! OBS: per-process network observation seam — the prerequisite for a Network
//! capability collector.
//!
//! bhote-observe's only network observation before this module was the **aggregate** `/proc/net/dev`
//! byte rate ([`crate::health`]), which carries no process identity. This module makes
//! per-socket observation observable: a [`SocketSource`] reads the kernel socket table
//! (live: netlink `inet_diag` behind the optional `netlink` feature; tests: a fixture text
//! table), and [`correlate_inodes`] attributes each socket's inode to an owning PID through
//! the [`crate::ProcSource`] fd walk (`/proc/[pid]/fd/*` → `socket:[inode]`, the same
//! technique `ss`/`lsof` use).
//!
//! The whole feature is strictly additive and fail-soft: no netlink support, no permission,
//! or an absent source maps to [`crate::verify::SourceState::Unavailable`], and sockets with
//! no attributable PID keep `owner_pid: None` — never a fabricated owner.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::proc_tree::ProcSource;
use crate::verify::SourceState;

pub mod resolve;

pub use resolve::{
    AsyncHostResolver, FixtureHostResolver, HostResolver, NullHostResolver, SystemHostResolver,
};

/// Which inet protocol family a socket record belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketProtocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl SocketProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tcp6 => "tcp6",
            Self::Udp => "udp",
            Self::Udp6 => "udp6",
        }
    }
}

/// Coarse socket state, folded from the raw `inet_diag` TCP state byte. The first slice only
/// needs "does a connection exist", so the eleven TCP states collapse to these three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketState {
    /// `TCP_ESTABLISHED`.
    Established,
    /// `TCP_LISTEN`.
    Listening,
    /// Any other state (`SYN_SENT`, `TIME_WAIT`, `CLOSE`, …).
    Other,
}

impl SocketState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Established => "established",
            Self::Listening => "listening",
            Self::Other => "other",
        }
    }
}

/// One socket as observed by the kernel socket table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketRecord {
    pub protocol: SocketProtocol,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: SocketState,
    /// Kernel socket inode — the join key for `/proc/[pid]/fd` correlation.
    pub inode: u64,
    /// Owning PID once [`correlate_inodes`] has joined the fd walk. `None` means the socket
    /// is observable but not attributable — never a fabricated owner.
    pub owner_pid: Option<u32>,
}

/// Source of the kernel socket table, mirroring the [`crate::ProcSource`] seam: everything
/// above this trait talks to "a socket table", never to netlink or files directly.
pub trait SocketSource {
    /// All sockets currently visible to this source, without process attribution (owners are
    /// attached later by [`correlate_inodes`]). Callers must tolerate failure: an absent or
    /// unsupported source maps to `SourceState::Unavailable` via [`socket_source_state`].
    fn sockets(&self) -> io::Result<Vec<SocketRecord>>;
}

/// Filesystem-backed [`SocketSource`] reading a fixture text table — one socket per line:
///
/// ```text
/// tcp 127.0.0.1:8080 0.0.0.0:0 listening 4242
/// udp6 [::1]:53 [::]:0 other 4243
/// ```
///
/// Fields: `protocol local remote state inode` (`#` comments and blank lines allowed). The
/// live equivalent is [`netlink::NetlinkSocketSource`] (behind the `netlink` feature).
pub struct FsSocketSource {
    root: PathBuf,
}

impl FsSocketSource {
    /// A socket-table tree rooted at an arbitrary directory (fixtures in tests).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl SocketSource for FsSocketSource {
    fn sockets(&self) -> io::Result<Vec<SocketRecord>> {
        let raw = std::fs::read_to_string(self.root.join("table"))?;
        parse_table(&raw)
    }
}

/// One record per non-comment, non-blank line of the fixture table format.
fn parse_table(raw: &str) -> io::Result<Vec<SocketRecord>> {
    let mut records = Vec::new();
    for (index, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let protocol = fields
            .next()
            .ok_or_else(|| bad_line(index, "missing protocol"))?;
        let local = fields
            .next()
            .ok_or_else(|| bad_line(index, "missing local addr"))?;
        let remote = fields
            .next()
            .ok_or_else(|| bad_line(index, "missing remote addr"))?;
        let state = fields
            .next()
            .ok_or_else(|| bad_line(index, "missing state"))?;
        let inode = fields
            .next()
            .ok_or_else(|| bad_line(index, "missing inode"))?;

        let protocol = match protocol {
            "tcp" => SocketProtocol::Tcp,
            "tcp6" => SocketProtocol::Tcp6,
            "udp" => SocketProtocol::Udp,
            "udp6" => SocketProtocol::Udp6,
            other => return Err(bad_line(index, &format!("unknown protocol {other:?}"))),
        };
        let local: SocketAddr = local
            .parse()
            .map_err(|_| bad_line(index, &format!("bad local addr {local:?}")))?;
        let remote: SocketAddr = remote
            .parse()
            .map_err(|_| bad_line(index, &format!("bad remote addr {remote:?}")))?;
        let state = match state {
            "established" => SocketState::Established,
            "listening" => SocketState::Listening,
            "other" => SocketState::Other,
            other => return Err(bad_line(index, &format!("unknown state {other:?}"))),
        };
        let inode: u64 = inode
            .parse()
            .map_err(|_| bad_line(index, &format!("bad inode {inode:?}")))?;
        records.push(SocketRecord {
            protocol,
            local,
            remote,
            state,
            inode,
            owner_pid: None,
        });
    }
    Ok(records)
}

fn bad_line(index: usize, message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("socket table line {}: {message}", index + 1),
    )
}

/// OBS: one connection as the Network drill shows it — the correlated record plus its
/// resolved remote host. `remote_host` is `None` when the address is unresolved (lookup
/// failed, never attempted, or the remote is the unspecified "any" address) — never a
/// fabricated hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRow {
    pub protocol: SocketProtocol,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub remote_host: Option<String>,
    pub state: SocketState,
    pub owner_pid: Option<u32>,
}

/// OBS: one activity's connections, projected from the correlated socket table. The drill
/// shows the activity's connection rows grouped by remote host, but the honest observation is
/// the full record list — hosts are rendered from it, never the other way around.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityConnections {
    pub cgroup: String,
    /// Total records attributed to this activity.
    pub total: usize,
    /// Counts by coarse socket state, for the summary line.
    pub by_state: BTreeMap<SocketState, usize>,
    /// The activity's connection rows (correlated, remote-host-resolved).
    pub connections: Vec<ConnectionRow>,
}

/// OBS: the whole-table connections projection — per-activity groups plus an honest count
/// of records that could not be attributed to any activity (no owner pid, or the owner is not
/// in the tree) — surfaced, never silently dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionsProjection {
    pub activities: Vec<ActivityConnections>,
    /// Sockets whose owner could not be attributed.
    pub unattributed: usize,
}

/// Project the correlated socket table into per-activity connection groups (OBS):
/// `owner_pid` → cgroup via the tree's pid→cgroup map, grouped by activity, with counts by
/// state. Remote hosts are resolved through the injected [`HostResolver`] seam (fixture in
/// tests, async+system live) — a failed or absent lookup yields `None` (renders `unresolved`),
/// never a fabricated hostname. The unspecified "any" address (`0.0.0.0`/`::`) is not a
/// remote host, so it is never queued for resolution.
///
/// Pure with respect to I/O: takes the tree's pid→cgroup map and the resolver as inputs.
pub fn project_connections(
    sockets: &[SocketRecord],
    pid_to_cgroup: &BTreeMap<u32, String>,
    resolver: &mut dyn HostResolver,
) -> ConnectionsProjection {
    let mut by_cgroup: BTreeMap<String, Vec<ConnectionRow>> = BTreeMap::new();
    let mut unattributed = 0usize;
    for socket in sockets {
        let row = ConnectionRow {
            protocol: socket.protocol,
            local: socket.local,
            remote: socket.remote,
            remote_host: match socket.owner_pid {
                // Only resolve remote hosts we can actually attribute to an activity — an
                // unattributed socket's host is moot (it belongs to no drill row).
                Some(_) if !socket.remote.ip().is_unspecified() => {
                    resolver.reverse_lookup(socket.remote.ip())
                }
                _ => None,
            },
            state: socket.state,
            owner_pid: socket.owner_pid,
        };
        match socket.owner_pid.and_then(|pid| pid_to_cgroup.get(&pid)) {
            Some(cgroup) => by_cgroup.entry(cgroup.clone()).or_default().push(row),
            None => unattributed += 1,
        }
    }
    let mut activities: Vec<ActivityConnections> = by_cgroup
        .into_iter()
        .map(|(cgroup, connections)| {
            let mut by_state: BTreeMap<SocketState, usize> = BTreeMap::new();
            for row in &connections {
                *by_state.entry(row.state).or_insert(0) += 1;
            }
            ActivityConnections {
                total: connections.len(),
                by_state,
                connections,
                cgroup,
            }
        })
        .collect();
    // Most connections first — the drill's ranking.
    activities.sort_by_key(|a| std::cmp::Reverse(a.total));
    ConnectionsProjection {
        activities,
        unattributed,
    }
}

/// Map a [`SocketSource`] read result to a verification [`SourceState`], mirroring
/// `capsule_source_state`: success → `Active`; an absent/unsupported/permission-denied source
/// → `Unavailable` (the source simply isn't available on this host); any other failure →
/// `Failed`. Absence is never a fabricated observation.
pub fn socket_source_state(result: &io::Result<Vec<SocketRecord>>) -> SourceState {
    match result {
        Ok(_) => SourceState::Active,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::Unsupported
                    | io::ErrorKind::PermissionDenied
            ) =>
        {
            SourceState::Unavailable {
                reason: "per-process socket observation unavailable",
            }
        }
        Err(_) => SourceState::Failed {
            reason: "per-process socket observation failed",
        },
    }
}

/// Build an inode→PID map from a [`ProcSource`] fd walk, skipping PIDs whose fd walk fails
/// (permission denied, or the PID exited mid-walk) and inodes claimed by more than one PID
/// (a socket FD inherited across `fork()` — genuinely ambiguous, so no owner is guessed).
/// Pure with respect to the socket table; the fd reads happen here, so tests use a fixture
/// [`crate::proc_tree::FsProcSource`].
pub fn inode_to_pid(source: &dyn ProcSource, pids: &[u32]) -> BTreeMap<u64, u32> {
    let mut map: BTreeMap<u64, u32> = BTreeMap::new();
    let mut ambiguous: Vec<u64> = Vec::new();
    for &pid in pids {
        let Ok(inodes) = source.socket_fd_inodes(pid) else {
            continue;
        };
        for inode in inodes {
            if let Some(previous) = map.insert(inode, pid)
                && previous != pid && !ambiguous.contains(&inode) {
                    ambiguous.push(inode);
                }
        }
    }
    for inode in ambiguous {
        map.remove(&inode);
    }
    map
}

/// Join a socket table against an inode→PID map, attaching `owner_pid` to every record whose
/// inode has an owner. Pure: takes the inode→PID map as input, so it is testable with zero
/// I/O. Sockets with no owner keep `owner_pid: None` — an honest observation, never a
/// fabricated one.
pub fn correlate_inodes(
    sockets: &[SocketRecord],
    inode_to_pid: &BTreeMap<u64, u32>,
) -> Vec<SocketRecord> {
    sockets
        .iter()
        .map(|socket| SocketRecord {
            owner_pid: inode_to_pid.get(&socket.inode).copied(),
            ..socket.clone()
        })
        .collect()
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn fixture_table_parses_one_record_per_line() {
        let raw = "\
# comment
tcp 127.0.0.1:8080 0.0.0.0:0 listening 4242

udp6 [::1]:53 [::]:0 other 4243
";
        let records = parse_table(raw).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].protocol, SocketProtocol::Tcp);
        assert_eq!(records[0].local.to_string(), "127.0.0.1:8080");
        assert_eq!(records[0].remote.to_string(), "0.0.0.0:0");
        assert_eq!(records[0].state, SocketState::Listening);
        assert_eq!(records[0].inode, 4242);
        assert_eq!(records[0].owner_pid, None);
        assert_eq!(records[1].protocol, SocketProtocol::Udp6);
        assert_eq!(records[1].local.to_string(), "[::1]:53");
        assert_eq!(records[1].state, SocketState::Other);
    }

    #[test]
    fn fixture_table_rejects_unknown_fields() {
        assert!(parse_table("tcp 127.0.0.1:1 0.0.0.0:0 listening nope").is_err());
        assert!(parse_table("icmp 127.0.0.1:1 0.0.0.0:0 listening 1").is_err());
        assert!(parse_table("tcp 127.0.0.1:1 0.0.0.0:0 weird 1").is_err());
        assert!(parse_table("tcp 127.0.0.1:1 0.0.0.0:0 listening").is_err());
    }

    #[test]
    fn correlate_attaches_owners_and_leaves_unknown_none() {
        let sockets = vec![
            SocketRecord {
                protocol: SocketProtocol::Tcp,
                local: "127.0.0.1:1".parse().unwrap(),
                remote: "0.0.0.0:0".parse().unwrap(),
                state: SocketState::Listening,
                inode: 100,
                owner_pid: None,
            },
            SocketRecord {
                protocol: SocketProtocol::Tcp,
                local: "127.0.0.1:2".parse().unwrap(),
                remote: "0.0.0.0:0".parse().unwrap(),
                state: SocketState::Listening,
                inode: 200,
                owner_pid: None,
            },
        ];
        let owners: BTreeMap<u64, u32> = [(100, 42)].into_iter().collect();
        let correlated = correlate_inodes(&sockets, &owners);
        assert_eq!(correlated[0].owner_pid, Some(42));
        assert_eq!(correlated[1].owner_pid, None);
    }

    #[test]
    fn socket_source_state_maps_read_results_honestly() {
        assert_eq!(socket_source_state(&Ok(vec![])), SourceState::Active);
        assert_eq!(
            socket_source_state(&Err(io::Error::from(io::ErrorKind::NotFound))),
            SourceState::Unavailable {
                reason: "per-process socket observation unavailable"
            }
        );
        assert_eq!(
            socket_source_state(&Err(io::Error::from(io::ErrorKind::Unsupported))),
            SourceState::Unavailable {
                reason: "per-process socket observation unavailable"
            }
        );
        assert_eq!(
            socket_source_state(&Err(io::Error::from(io::ErrorKind::PermissionDenied))),
            SourceState::Unavailable {
                reason: "per-process socket observation unavailable"
            }
        );
        assert_eq!(
            socket_source_state(&Err(io::Error::from(io::ErrorKind::Other))),
            SourceState::Failed {
                reason: "per-process socket observation failed"
            }
        );
    }

    /// An in-memory `ProcSource` whose only observable is the fd-inode walk, for `inode_to_pid`
    /// tests that must not touch shared fixture files (unit-test isolation; the on-disk fd
    /// walk is covered by `tests/sockets.rs`).
    #[derive(Default)]
    struct FakeFdSource {
        fd_inodes: HashMap<u32, Vec<u64>>,
    }

    impl ProcSource for FakeFdSource {
        fn pids(&self) -> io::Result<Vec<u32>> {
            let mut pids: Vec<u32> = self.fd_inodes.keys().copied().collect();
            pids.sort_unstable();
            Ok(pids)
        }
        fn stat(&self, _pid: u32) -> io::Result<String> {
            Ok(String::new())
        }
        fn status(&self, _pid: u32) -> io::Result<String> {
            Ok(String::new())
        }
        fn cgroup(&self, _pid: u32) -> io::Result<String> {
            Ok("0::/\n".to_string())
        }
        fn proc_stat_all(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn meminfo(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn net_dev(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn fs_usage(&self) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        fn hwmon_temp_inputs(&self) -> io::Result<Vec<u32>> {
            Ok(Vec::new())
        }
        fn gpu_busy_percent(&self) -> io::Result<Option<u32>> {
            Ok(None)
        }
        fn socket_fd_inodes(&self, pid: u32) -> io::Result<Vec<u64>> {
            self.fd_inodes
                .get(&pid)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    #[test]
    fn shared_inode_across_fork_is_ambiguous_and_attributed_to_none() {
        // Simulate a socket FD inherited across fork(): pid 103 holds inode 5002, pid 100
        // does not -- still a unique owner, so it attributes.
        let mut source = FakeFdSource::default();
        source.fd_inodes.insert(100, vec![5000]);
        source.fd_inodes.insert(103, vec![5002]);

        let owners = inode_to_pid(&source, &[100, 103]);
        assert_eq!(owners.get(&5002), Some(&103));

        // Now give pid 100 the same inode: genuinely ambiguous -- no owner is guessed.
        source.fd_inodes.insert(100, vec![5000, 5002]);
        let owners = inode_to_pid(&source, &[100, 103]);
        assert_eq!(owners.get(&5002), None);
    }

    #[test]
    fn inode_to_pid_skips_pids_with_unwalkable_fd_dirs() {
        // A pid whose fd walk fails (permission denied / exited mid-walk) is "no sockets
        // attributable", not an error -- and must not poison the rest of the walk.
        let mut source = FakeFdSource::default();
        source.fd_inodes.insert(100, vec![5000]);

        let owners = inode_to_pid(&source, &[100, 4242]);
        assert_eq!(owners.get(&5000), Some(&100));
    }

    fn fixture_records() -> Vec<SocketRecord> {
        vec![
            SocketRecord {
                protocol: SocketProtocol::Tcp,
                local: "10.0.0.5:443".parse().unwrap(),
                remote: "93.184.216.34:80".parse().unwrap(),
                state: SocketState::Established,
                inode: 5000,
                owner_pid: Some(100),
            },
            SocketRecord {
                protocol: SocketProtocol::Tcp6,
                local: "[::1]:8080".parse().unwrap(),
                remote: "[::]:0".parse().unwrap(), // unspecified "any" -- not a remote host
                state: SocketState::Listening,
                inode: 5001,
                owner_pid: Some(200),
            },
            // No owner: unattributed, counted not dropped.
            SocketRecord {
                protocol: SocketProtocol::Udp,
                local: "0.0.0.0:5353".parse().unwrap(),
                remote: "0.0.0.0:0".parse().unwrap(),
                state: SocketState::Other,
                inode: 5002,
                owner_pid: None,
            },
        ]
    }

    #[test]
    fn project_connections_groups_by_activity_and_resolves_remote_hosts() {
        let pid_to_cgroup: BTreeMap<u32, String> = [
            (
                100,
                "/user.slice/user-1000.slice/session-1.scope".to_string(),
            ),
            (200, "/system.slice/sshd.service".to_string()),
        ]
        .into_iter()
        .collect();
        let mut resolver =
            resolve::FixtureHostResolver::new([("93.184.216.34".parse().unwrap(), "example.com")]);

        let projection = project_connections(&fixture_records(), &pid_to_cgroup, &mut resolver);

        // The attributed socket resolves; the unattributed socket is counted, not dropped.
        assert_eq!(projection.unattributed, 1);
        assert_eq!(projection.activities.len(), 2);

        let session = projection
            .activities
            .iter()
            .find(|a| a.cgroup == "/user.slice/user-1000.slice/session-1.scope")
            .unwrap();
        assert_eq!(session.total, 1);
        assert_eq!(session.by_state.get(&SocketState::Established), Some(&1));
        assert_eq!(
            session.connections[0].remote_host.as_deref(),
            Some("example.com")
        );
        assert_eq!(session.connections[0].owner_pid, Some(100));

        // The listening socket's "any" remote is never queued for resolution -- it has no
        // remote host, so it must not render "unresolved" (nothing was unresolved).
        let sshd = projection
            .activities
            .iter()
            .find(|a| a.cgroup == "/system.slice/sshd.service")
            .unwrap();
        assert_eq!(sshd.total, 1);
        assert_eq!(sshd.by_state.get(&SocketState::Listening), Some(&1));
        assert_eq!(sshd.connections[0].remote_host, None);
    }

    #[test]
    fn project_connections_ranks_most_connections_first() {
        let pid_to_cgroup: BTreeMap<u32, String> =
            [(100, "/a.scope".into()), (200, "/b.scope".into())]
                .into_iter()
                .collect();
        let mut resolver = resolve::NullHostResolver;
        // Two sockets for /a.scope, one for /b.scope -- /a.scope must rank first.
        let mut records = vec![
            SocketRecord {
                protocol: SocketProtocol::Tcp,
                local: "127.0.0.1:1".parse().unwrap(),
                remote: "1.1.1.1:443".parse().unwrap(),
                state: SocketState::Established,
                inode: 1,
                owner_pid: Some(100),
            },
            SocketRecord {
                protocol: SocketProtocol::Tcp,
                local: "127.0.0.1:2".parse().unwrap(),
                remote: "1.1.1.2:443".parse().unwrap(),
                state: SocketState::Established,
                inode: 2,
                owner_pid: Some(100),
            },
        ];
        records.push(SocketRecord {
            protocol: SocketProtocol::Udp,
            local: "127.0.0.1:3".parse().unwrap(),
            remote: "1.1.1.3:53".parse().unwrap(),
            state: SocketState::Other,
            inode: 3,
            owner_pid: Some(200),
        });

        let projection = project_connections(&records, &pid_to_cgroup, &mut resolver);
        assert_eq!(projection.activities[0].cgroup, "/a.scope");
        assert_eq!(projection.activities[0].total, 2);
        assert_eq!(projection.activities[1].cgroup, "/b.scope");
    }

    #[test]
    fn project_connections_resolves_unresolved_remotes_to_none_not_fabrication() {
        let pid_to_cgroup: BTreeMap<u32, String> = [(100, "/a.scope".into())].into_iter().collect();
        // A fixture resolver that knows nothing about this address: honest unresolved.
        let mut resolver = resolve::FixtureHostResolver::new([]);
        let projection = project_connections(&fixture_records(), &pid_to_cgroup, &mut resolver);
        let session = &projection.activities[0];
        assert_eq!(session.connections[0].remote_host, None);
    }
}
