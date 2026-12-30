//! eBPF-powered, ownership-aware system observability — platform-agnostic on any vanilla Linux, also usable from capsule/host runtimes — core crate

pub mod activity;
pub mod capsule;
pub mod graph;
pub mod health;
pub mod proc_tree;
pub mod socket;
pub mod timeline;
pub mod verify;


pub use activity::{
    group_activities, rank_activities, semantic_activity_label, Activity, ActivityRanking,
    SemanticActivityLabel,
};
pub use capsule::{
    attribute_processes, collect_exec_capability_uses, collect_network_capability_uses,
    CapsuleCapability, CapsuleInfo, CapsuleSource, FsCapsuleSource, ObservedCapabilityUse,
};
pub use graph::{
    EntityId, EntityKind, GraphDropCounts, GraphEdge, GraphEdgeKind, GraphEntity, GraphLimits,
    GraphProjection, GraphProvenance, GraphSnapshot,
};
pub use health::{
    HealthEngine, HealthReport, Status, Subsystem, SubsystemHealth, Thresholds, CPU_THRESHOLDS,
    DISK_THRESHOLDS, GPU_THRESHOLDS, MEMORY_THRESHOLDS, NETWORK_ERR_CRITICAL_AT,
    NETWORK_ERR_WARN_AT, TEMP_THRESHOLDS,
};
pub use proc_tree::{
    activity_cpu_pct, attribute_exec_event, attribute_exec_event_in_window, build_tree,
    build_tree_with_stats, clk_tck, compute_rollup, display_comm, online_cpus, parse_process_maps,
    parse_uptime_secs, resolve_owners, rollup_memory_maps, rollup_owners, runtime_secs,
    safety_score, AgentSource, CgroupRollup, CpuSampler, DisplayComm, EbpfSignal, FsProcSource,
    IdentityComparison, IdentityField, IdentityFieldKind, MemoryMap, MemoryMapRollup, Owner,
    OwnerResolution, OwnerRollup, OwnerRollups, PaneMap, PaneRecord, ProcRate, ProcSource,
    ProcTree, ProcessIdentity, ProcessIdentityKey, ProcessInfo, ProcessIo, RateSnapshot,
    SafetyLevel, SafetyReason, SafetyScore, SessionRecord, SessionRegistry, SessionSource,
    TreeStats, UNKNOWN_CGROUP, UNOWNED,
};
pub use socket::{
    correlate_inodes, inode_to_pid, project_connections, socket_source_state, ActivityConnections,
    AsyncHostResolver, ConnectionRow, ConnectionsProjection, FixtureHostResolver, FsSocketSource,
    HostResolver, NullHostResolver, SocketProtocol, SocketRecord, SocketSource, SocketState,
    SystemHostResolver,
};
pub use timeline::{
    diff_snapshots, Timeline, TimelineEvent, TimelineEventKind, TimelineSnapshot, TimelineSource,
    TimelineSubject,
};
pub use verify::{
    capsule_source_state, compare_process_identity, verify, verify_capsule_capabilities,
    verify_with_context, DeduplicatedFinding, EbpfProbeStatus, EvidenceRef, EvidenceSource,
    Finding, FindingConfidence, FindingDeduplicator, FindingKey, FindingKind, FindingSeverity,
    FindingSubject, ObservationContext, ObservationId, ObservationWindow, SourceState,
    SourceStates,
};
