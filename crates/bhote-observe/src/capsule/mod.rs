//! OBS/OBS/OBS: capsule runtime capsule declared-capability cross-checks — the optional
//! bonus signal.
//!
//! A capsule declares its capabilities up front (network, filesystem, GPU, …). This module
//! models that declaration ([`CapsuleInfo`]), the seam for reading it ([`CapsuleSource`]), the
//! typed record of observed capability use ([`ObservedCapabilityUse`]), process attribution
//! through the existing cgroup tree ([`attribute_processes`]), and the collectors that turn
//! real observations into typed capability-use records: OBS's
//! [`collect_exec_capability_uses`] (from the eBPF exec signals) and OBS's
//! [`collect_network_capability_uses`] (from the per-process socket table). The verification
//! predicate that turns declared-vs-observed mismatches into findings lives in `crate::verify`;
//! this module stays pure data + an I/O seam, mirroring the `proc_tree::ProcSource` pattern.
//!
//! The whole feature is strictly additive: with no capsule metadata present, callers map the
//! source to [`crate::verify::SourceState::Unavailable`] and nothing changes for vanilla Linux.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use crate::proc_tree::ProcTree;
use crate::socket::{SocketRecord, SocketState};
use crate::verify::ObservationId;

/// Capabilities a capsule may declare. Closed enum = the contract; unknown names are never
/// silently accepted by the metadata parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapsuleCapability {
    Network,
    Filesystem,
    Gpu,
    Exec,
}

impl CapsuleCapability {
    /// Canonical lowercase name used by fixture/live metadata files.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Filesystem => "filesystem",
            Self::Gpu => "gpu",
            Self::Exec => "exec",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "network" => Some(Self::Network),
            "filesystem" => Some(Self::Filesystem),
            "gpu" => Some(Self::Gpu),
            "exec" => Some(Self::Exec),
            _ => None,
        }
    }
}

/// Declared metadata for one capsule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsuleInfo {
    /// Stable identifier supplied by the capsule metadata source.
    pub id: String,
    /// Capabilities the capsule declared up front. The set is the cross-check contract.
    pub declared_capabilities: BTreeSet<CapsuleCapability>,
    /// Explicit capsule→cgroup mapping when the source provides one. Attribution is never
    /// guessed; `None` means the capsule is not attributed to any processes.
    pub cgroup: Option<String>,
}

/// One observed capability use, supplied by a per-capsule capability-use collector (OBS
/// provides the `Exec` one via [`collect_exec_capability_uses`]). This is the typed input the
/// verification predicate consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedCapabilityUse {
    pub capsule_id: String,
    pub capability: CapsuleCapability,
    /// Human-readable evidence detail, e.g. "3 HTTPS connections to 203.0.113.7".
    pub detail: String,
}

/// Source of declared capsule metadata, mirroring [`crate::ProcSource`].
///
/// Callers must tolerate failure: a missing source is an explicit [`io::ErrorKind::NotFound`]
/// (→ `Unavailable`), and malformed metadata is `InvalidData` (→ `Failed`). Absence is never a
/// fabricated finding.
pub trait CapsuleSource {
    /// All capsules with declared metadata from this source.
    fn capsules(&self) -> io::Result<Vec<CapsuleInfo>>;
}

/// Filesystem-backed [`CapsuleSource`] — either the real capsule runtime declaration directory
/// ([`FsCapsuleSource::live`]) or synthetic fixture trees ([`FsCapsuleSource::new`]).
///
/// Layout: each immediate subdirectory is one capsule (directory name = capsule id) containing
/// a `capabilities` file (one capability name per line) and an optional `cgroup` file giving
/// the explicit capsule→cgroup mapping. An unknown capability name or a missing/unreadable
/// `capabilities` file makes the whole source read fail (`InvalidData`).
pub struct FsCapsuleSource {
    root: PathBuf,
}

impl FsCapsuleSource {
    /// A capsule metadata tree rooted at an arbitrary directory (fixtures in tests).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The live capsule runtime capsule declaration directory. Absent on vanilla Linux → the read
    /// returns `NotFound` and callers map it to `SourceState::Unavailable`; bhote-observe never treats
    /// that as a mismatch.
    pub fn live() -> Self {
        Self::new("/run/bhote/capsules")
    }
}

impl CapsuleSource for FsCapsuleSource {
    fn capsules(&self) -> io::Result<Vec<CapsuleInfo>> {
        let mut capsules = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            capsules.push(read_capsule(&entry.path())?);
        }
        capsules.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(capsules)
    }
}

fn read_capsule(dir: &Path) -> io::Result<CapsuleInfo> {
    let id = dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_string();
    let raw = std::fs::read_to_string(dir.join("capabilities"))?;
    let mut declared = BTreeSet::new();
    for line in raw.lines() {
        let name = line.trim();
        if name.is_empty() {
            continue;
        }
        let Some(capability) = CapsuleCapability::parse(name) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("capsule {id}: unknown capability {name:?}"),
            ));
        };
        declared.insert(capability);
    }
    let cgroup = match std::fs::read_to_string(dir.join("cgroup")) {
        Ok(raw) => Some(raw.trim().to_string()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    Ok(CapsuleInfo {
        id,
        declared_capabilities: declared,
        cgroup,
    })
}

/// Attribute processes to capsules through the existing cgroup tree.
///
/// A process belongs to a capsule when its cgroup equals the capsule's declared cgroup or
/// lives under it (`/a/b` matches `/a/b` and `/a/b/c`, not `/a/bc`). Only capsules with an
/// explicit cgroup mapping participate; attribution is never inferred from names or timing.
/// Returns capsule id → sorted member PIDs.
pub fn attribute_processes(
    tree: &ProcTree,
    capsules: &[CapsuleInfo],
) -> BTreeMap<String, Vec<u32>> {
    let mut attributed = BTreeMap::new();
    for capsule in capsules {
        let Some(prefix) = &capsule.cgroup else {
            continue;
        };
        let mut pids: Vec<u32> = tree
            .processes
            .iter()
            .filter(|(_, info)| cgroup_matches(&info.cgroup, prefix))
            .map(|(pid, _)| *pid)
            .collect();
        pids.sort_unstable();
        attributed.insert(capsule.id.clone(), pids);
    }
    attributed
}

fn cgroup_matches(process_cgroup: &str, prefix: &str) -> bool {
    if !process_cgroup.starts_with(prefix) {
        return false;
    }
    process_cgroup.len() == prefix.len()
        || process_cgroup.as_bytes().get(prefix.len()) == Some(&b'/')
}

/// OBS: collect `Exec` capability-use records from the current observation window's eBPF
/// exec signals.
///
/// Consumes the per-PID `sched_process_exec` signals OBS already folded into
/// `tree.ebpf_signals` — no I/O, no new probes — plus the capsule attribution map from
/// [`attribute_processes`]. Only signals stamped with `observation_id` participate (the same
/// provenance rule `crate::verify` applies to `check_ebpf_signal`: an unstamped signal or one
/// from another window belongs to a different snapshot and must not be paired with this one).
/// Every attributed exec yields one [`ObservedCapabilityUse`] with capability
/// [`CapsuleCapability::Exec`] and a human-readable `exec'd <comm>` detail.
///
/// Honesty rules: execs whose PID is not attributed to any capsule produce no record, and a
/// PID attributed to **more than one** capsule (cgroup prefix overlap — e.g. capsules mapped
/// to `/a` and `/a/b` both claim a pid in `/a/b`) is ambiguous, so it is skipped rather than
/// cross-checked against one arbitrary declared set. Never a fabricated use.
pub fn collect_exec_capability_uses(
    tree: &ProcTree,
    attributed: &BTreeMap<String, Vec<u32>>,
    observation_id: ObservationId,
) -> Vec<ObservedCapabilityUse> {
    // Reverse the attribution map (capsule → PIDs) so each exec signal can be looked up
    // directly: PID → capsule id, excluding PIDs claimed by more than one capsule (shared
    // with the network collector via [`pid_to_capsule_map`]).
    let pid_to_capsule = pid_to_capsule_map(attributed);

    let mut uses = Vec::new();
    for (pid, signal) in &tree.ebpf_signals {
        if signal.observation_id != Some(observation_id) {
            continue;
        }
        let Some(capsule_id) = pid_to_capsule.get(pid) else {
            continue;
        };
        let detail = match &signal.last_comm {
            Some(comm) => format!("exec'd {comm}"),
            None => "exec'd (comm unavailable)".to_string(),
        };
        uses.push(ObservedCapabilityUse {
            capsule_id: (*capsule_id).to_string(),
            capability: CapsuleCapability::Exec,
            detail,
        });
    }
    uses
}

/// Reverse the capsule→PIDs attribution map into PID→capsule, excluding PIDs claimed by more
/// than one capsule.
///
/// Both collectors ([`collect_exec_capability_uses`], [`collect_network_capability_uses`])
/// look observations up by owner PID; the exclusion is the same honesty rule in both: a PID
/// claimed by overlapping cgroup prefixes (e.g. capsules mapped to `/a` and `/a/b` both claim
/// a pid in `/a/b`) must not be cross-checked against one arbitrary declared set, so it is
/// dropped from the map entirely.
fn pid_to_capsule_map(attributed: &BTreeMap<String, Vec<u32>>) -> BTreeMap<u32, &str> {
    let mut pid_to_capsule: BTreeMap<u32, &str> = BTreeMap::new();
    let mut ambiguous: BTreeSet<u32> = BTreeSet::new();
    for (capsule_id, pids) in attributed {
        for pid in pids {
            if let Some(previous) = pid_to_capsule.insert(*pid, capsule_id)
                && previous != capsule_id.as_str() {
                    ambiguous.insert(*pid);
                }
        }
    }
    for pid in &ambiguous {
        pid_to_capsule.remove(pid);
    }
    pid_to_capsule
}

/// OBS: collect `Network` capability-use records from the current observation window's
/// per-process socket observations.
///
/// Consumes the correlated socket records from [`crate::socket::correlate_inodes`] (where
/// `owner_pid` is already attached via the `/proc/[pid]/fd` inode walk) plus the capsule
/// attribution map from [`attribute_processes`]. Socket dumps are point-in-time, so the caller
/// supplies only the current window's records — there is no per-record stamp to filter on.
/// Every socket whose owner PID is attributed to a capsule yields one
/// [`ObservedCapabilityUse`] with capability [`CapsuleCapability::Network`] and a
/// human-readable detail (e.g. `"TCP connection to 203.0.113.7:443"`).
///
/// Honesty rules mirror [`collect_exec_capability_uses`]: a socket with `owner_pid: None`
/// (unattributable, or the OBS fork-ambiguity case) produces no record; an owner PID not
/// attributed to any capsule produces no record; and a PID attributed to more than one capsule
/// is skipped rather than cross-checked against one arbitrary declared set. Never a fabricated
/// use.
pub fn collect_network_capability_uses(
    sockets: &[SocketRecord],
    attributed: &BTreeMap<String, Vec<u32>>,
) -> Vec<ObservedCapabilityUse> {
    let pid_to_capsule = pid_to_capsule_map(attributed);
    let mut uses = Vec::new();
    for socket in sockets {
        let Some(pid) = socket.owner_pid else {
            continue;
        };
        let Some(capsule_id) = pid_to_capsule.get(&pid) else {
            continue;
        };
        let protocol = socket.protocol.as_str().to_uppercase();
        let detail = match socket.state {
            SocketState::Listening => format!("{protocol} listening on {}", socket.local),
            SocketState::Established => format!("{protocol} connection to {}", socket.remote),
            // Neutral for every folded "other" state (TIME_WAIT/CLOSE TCP, bound UDP, ...).
            SocketState::Other => format!("{protocol} socket {}->{}", socket.local, socket.remote),
        };
        uses.push(ObservedCapabilityUse {
            capsule_id: (*capsule_id).to_string(),
            capability: CapsuleCapability::Network,
            detail,
        });
    }
    uses
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_tree::{ProcTree, ProcessInfo};
    use crate::socket::SocketProtocol;
    use std::net::SocketAddr;

    fn tree(processes: &[(u32, &str)]) -> ProcTree {
        ProcTree {
            processes: processes
                .iter()
                .map(|(pid, cgroup)| {
                    (
                        *pid,
                        ProcessInfo {
                            pid: *pid,
                            ppid: 0,
                            comm: "x".into(),
                            rss_kb: 0,
                            utime: 0,
                            stime: 0,
                            cgroup: (*cgroup).into(),
                            identity: crate::proc_tree::ProcessIdentity {
                                start_time_ticks: crate::proc_tree::IdentityField::unavailable("t"),
                                executable: crate::proc_tree::IdentityField::unavailable("t"),
                                uid: crate::proc_tree::IdentityField::unavailable("t"),
                            },
                            process_io: None,
                        },
                    )
                })
                .collect(),
            ..ProcTree::default()
        }
    }

    fn capsule(id: &str, capabilities: &[CapsuleCapability], cgroup: Option<&str>) -> CapsuleInfo {
        CapsuleInfo {
            id: id.into(),
            declared_capabilities: capabilities.iter().copied().collect(),
            cgroup: cgroup.map(str::to_string),
        }
    }

    #[test]
    fn parses_canonical_capability_names() {
        assert_eq!(
            CapsuleCapability::parse("network"),
            Some(CapsuleCapability::Network)
        );
        assert_eq!(
            CapsuleCapability::parse("  gpu  "),
            Some(CapsuleCapability::Gpu)
        );
        assert_eq!(CapsuleCapability::parse("NETWORK"), None);
        assert_eq!(CapsuleCapability::parse("docker"), None);
        assert_eq!(CapsuleCapability::Network.as_str(), "network");
    }

    #[test]
    fn attribution_matches_exact_and_descendant_cgroups_only() {
        let tree = tree(&[
            (1, "/build.scope"),
            (2, "/build.scope/child"),
            (3, "/build.scopeX"),
            (4, "/other.scope"),
        ]);
        let capsules = vec![capsule(
            "compiler",
            &[CapsuleCapability::Exec],
            Some("/build.scope"),
        )];
        let attributed = attribute_processes(&tree, &capsules);
        assert_eq!(attributed["compiler"], vec![1, 2]);
    }

    #[test]
    fn attribution_skips_capsules_without_cgroup_mapping() {
        let tree = tree(&[(1, "/build.scope")]);
        let capsules = vec![capsule("unmapped", &[CapsuleCapability::Exec], None)];
        assert!(attribute_processes(&tree, &capsules).is_empty());
    }

    #[test]
    fn fixture_source_reads_capsules_from_disk() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/capsules");
        let capsules = FsCapsuleSource::new(&root).capsules().unwrap();
        let ids: Vec<&str> = capsules.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["browser", "compiler"]);
        let compiler = &capsules[1];
        assert!(compiler
            .declared_capabilities
            .contains(&CapsuleCapability::Exec));
        assert_eq!(compiler.cgroup.as_deref(), Some("/build.scope"));
    }

    #[test]
    fn missing_root_is_not_found() {
        let source = FsCapsuleSource::new("/definitely/not/a/capsule/dir");
        assert_eq!(
            source.capsules().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn unknown_capability_fails_the_whole_read() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/capsules-broken");
        let err = FsCapsuleSource::new(&root).capsules().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("unknown capability"), "{err}");
    }

    fn attributed(entries: &[(&str, &[u32])]) -> BTreeMap<String, Vec<u32>> {
        entries
            .iter()
            .map(|(id, pids)| (id.to_string(), pids.to_vec()))
            .collect()
    }

    #[test]
    fn exec_collector_emits_one_record_per_attributed_window_stamped_exec() {
        let mut tree = tree(&[(1, "/build.scope"), (2, "/build.scope/child")]);
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 1, "rustc".into(), Some(9));
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 2, "cargo".into(), Some(9));

        let uses = collect_exec_capability_uses(&tree, &attributed(&[("compiler", &[1, 2])]), 9);
        assert_eq!(uses.len(), 2);
        assert!(uses
            .iter()
            .all(|u| u.capsule_id == "compiler" && u.capability == CapsuleCapability::Exec));
        let details: Vec<&str> = uses.iter().map(|u| u.detail.as_str()).collect();
        assert!(details.contains(&"exec'd rustc"));
        assert!(details.contains(&"exec'd cargo"));
    }

    #[test]
    fn exec_collector_skips_other_windows_and_unattributed_pids() {
        let mut tree = tree(&[
            (1, "/build.scope"),
            (2, "/build.scope"),
            (3, "/other.scope"),
        ]);
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 1, "rustc".into(), Some(9));
        // Window 10: must not leak into a window-9 collection.
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 2, "cc".into(), Some(10));
        // Attributed to no capsule: must produce no record.
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 3, "bash".into(), Some(9));

        let uses = collect_exec_capability_uses(&tree, &attributed(&[("compiler", &[1])]), 9);
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].detail, "exec'd rustc");
    }

    #[test]
    fn exec_collector_skips_unstamped_signals() {
        let mut tree = tree(&[(1, "/build.scope")]);
        crate::proc_tree::attribute_exec_event(&mut tree, 1, "rustc".into());
        let uses = collect_exec_capability_uses(&tree, &attributed(&[("compiler", &[1])]), 9);
        assert!(uses.is_empty());
    }

    #[test]
    fn exec_collector_skips_pids_claimed_by_multiple_capsules() {
        // Overlapping cgroup prefixes: both capsules claim pid 1. Attributing the exec to
        // either one could fabricate a mismatch against the wrong declared set — the
        // collector must skip it entirely.
        let mut tree = tree(&[(1, "/a/b")]);
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 1, "rustc".into(), Some(9));

        let uses = collect_exec_capability_uses(
            &tree,
            &attributed(&[("broad", &[1]), ("narrow", &[1])]),
            9,
        );
        assert!(
            uses.is_empty(),
            "ambiguous pid must not be attributed: {uses:?}"
        );
    }

    #[test]
    fn exec_collector_tolerates_missing_comm() {
        let mut tree = tree(&[(1, "/build.scope")]);
        tree.ebpf_signals.insert(
            1,
            crate::proc_tree::EbpfSignal {
                exec_count: 1,
                observation_id: Some(9),
                last_comm: None,
                proc_invisible: false,
            },
        );
        let uses = collect_exec_capability_uses(&tree, &attributed(&[("compiler", &[1])]), 9);
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].detail, "exec'd (comm unavailable)");
    }

    fn socket(
        protocol: SocketProtocol,
        state: SocketState,
        local: &str,
        remote: &str,
        inode: u64,
        owner_pid: Option<u32>,
    ) -> SocketRecord {
        SocketRecord {
            protocol,
            local: local.parse::<SocketAddr>().unwrap(),
            remote: remote.parse::<SocketAddr>().unwrap(),
            state,
            inode,
            owner_pid,
        }
    }

    #[test]
    fn network_collector_emits_one_record_per_attributed_socket() {
        let sockets = vec![
            socket(
                SocketProtocol::Tcp,
                SocketState::Established,
                "10.0.0.5:443",
                "93.184.216.34:80",
                5000,
                Some(1),
            ),
            socket(
                SocketProtocol::Udp,
                SocketState::Other,
                "0.0.0.0:5353",
                "0.0.0.0:0",
                5001,
                Some(2),
            ),
        ];
        let uses = collect_network_capability_uses(&sockets, &attributed(&[("browser", &[1, 2])]));
        assert_eq!(uses.len(), 2);
        assert!(uses
            .iter()
            .all(|u| u.capsule_id == "browser" && u.capability == CapsuleCapability::Network));
        assert_eq!(uses[0].detail, "TCP connection to 93.184.216.34:80");
        assert_eq!(uses[1].detail, "UDP socket 0.0.0.0:5353->0.0.0.0:0");
    }

    #[test]
    fn network_collector_skips_unattributed_and_ambiguous_owners() {
        let sockets = vec![
            // No owner (unattributable, or the OBS fork-ambiguity case).
            socket(
                SocketProtocol::Tcp,
                SocketState::Established,
                "1.1.1.1:1",
                "2.2.2.2:2",
                1,
                None,
            ),
            // Owner PID belongs to no capsule.
            socket(
                SocketProtocol::Tcp,
                SocketState::Established,
                "1.1.1.1:3",
                "2.2.2.2:4",
                2,
                Some(999),
            ),
            // Owner PID claimed by two capsules (overlapping cgroup prefixes): ambiguous.
            socket(
                SocketProtocol::Tcp,
                SocketState::Established,
                "1.1.1.1:5",
                "2.2.2.2:6",
                3,
                Some(7),
            ),
        ];
        let uses = collect_network_capability_uses(
            &sockets,
            &attributed(&[("broad", &[7]), ("narrow", &[7])]),
        );
        assert!(
            uses.is_empty(),
            "unattributed/ambiguous owners must produce no records: {uses:?}"
        );
    }

    #[test]
    fn network_collector_detail_reflects_socket_state() {
        let sockets = vec![
            socket(
                SocketProtocol::Tcp,
                SocketState::Established,
                "10.0.0.5:443",
                "93.184.216.34:80",
                1,
                Some(1),
            ),
            socket(
                SocketProtocol::Tcp6,
                SocketState::Listening,
                "[::1]:8080",
                "[::]:0",
                2,
                Some(1),
            ),
            socket(
                SocketProtocol::Udp,
                SocketState::Other,
                "0.0.0.0:5353",
                "0.0.0.0:0",
                3,
                Some(1),
            ),
        ];
        let uses = collect_network_capability_uses(&sockets, &attributed(&[("browser", &[1])]));
        let details: Vec<&str> = uses.iter().map(|u| u.detail.as_str()).collect();
        assert_eq!(
            details,
            vec![
                "TCP connection to 93.184.216.34:80",
                "TCP6 listening on [::1]:8080",
                "UDP socket 0.0.0.0:5353->0.0.0.0:0",
            ]
        );
    }

    #[test]
    fn pid_to_capsule_map_excludes_ambiguous_pids() {
        let attributed = attributed(&[("broad", &[1, 2]), ("narrow", &[2])]);
        let map = pid_to_capsule_map(&attributed);
        assert_eq!(map.get(&1), Some(&"broad"));
        assert_eq!(map.get(&2), None, "pid 2 is claimed by both capsules");
        assert_eq!(map.len(), 1);
    }
}
