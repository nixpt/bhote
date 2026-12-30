//! M3 verification: cross-check procfs/cgroup observations with eBPF exec evidence.
//!
//! OBS provides the predicates; OBS gives those predicates a stable observation contract.
//! Findings are evidence of an observation-window mismatch, not proof of compromise. Callers
//! provide lifecycle state and monotonic observation times; this module performs no I/O and adds
//! no serialization dependency.

use crate::capsule::{CapsuleCapability, CapsuleInfo, ObservedCapabilityUse};
use crate::proc_tree::{
    EbpfSignal, IdentityComparison, IdentityFieldKind, ProcTree, ProcessIdentityKey, UNKNOWN_CGROUP,
};
use std::collections::BTreeMap;
use std::io;

/// A caller-assigned identity for one coherent observation window.
pub type ObservationId = u64;

/// The time range covered by one procfs/eBPF observation.
///
/// Times are caller-provided monotonic milliseconds. The core crate deliberately does not read a
/// clock, so fixture tests and consumers can choose a clock appropriate to their process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservationWindow {
    pub id: ObservationId,
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
}

impl ObservationWindow {
    pub const fn new(id: ObservationId, started_at_ms: u64, ended_at_ms: u64) -> Self {
        Self {
            id,
            started_at_ms,
            ended_at_ms,
        }
    }

    pub const fn timestamp_ms(self) -> u64 {
        self.ended_at_ms
    }
}

/// Lifecycle/availability state for a source used by verification.
///
/// `Active` means the source was attached and live for this observation. In particular, an
/// empty eBPF event set while the source is `Starting`, `Unavailable`, or `Failed` is not a
/// contradiction and cannot produce an invisible-process finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceState {
    /// The source is not available on this build or host.
    Unavailable { reason: &'static str },
    /// Startup/attach has not completed; absence of events is expected.
    Starting,
    /// The source was live for the observation window.
    Active,
    /// Startup or collection failed; absence of events is expected.
    Failed { reason: &'static str },
}

impl SourceState {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Availability of the sources that contributed to a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceStates {
    pub procfs: SourceState,
    pub cgroup: SourceState,
    pub ebpf: SourceState,
    /// OBS: declared capsule metadata source, when present. Absence is `Unavailable`
    /// (or `Starting`/`Failed`) and never a contradiction.
    pub capsule: SourceState,
    /// OBS: per-process socket observation source (netlink `inet_diag` or a fixture),
    /// when attached. Absence is `Unavailable` and never a contradiction — the Network
    /// capability cross-check only runs when this is `Active`.
    pub socket: SourceState,
}

impl SourceStates {
    pub const fn procfs_and_cgroup_active(ebpf: SourceState) -> Self {
        Self {
            procfs: SourceState::Active,
            cgroup: SourceState::Active,
            ebpf,
            capsule: SourceState::Unavailable {
                reason: "capsule metadata source not provided",
            },
            socket: SourceState::Unavailable {
                reason: "per-process socket observation source not provided",
            },
        }
    }

    /// Override the capsule metadata source state (OBS callers set this explicitly).
    pub const fn with_capsule(mut self, capsule: SourceState) -> Self {
        self.capsule = capsule;
        self
    }

    /// Override the per-process socket observation source state (OBS callers set this
    /// explicitly when they attach a socket source).
    pub const fn with_socket(mut self, socket: SourceState) -> Self {
        self.socket = socket;
        self
    }
}

/// The caller-supplied provenance for one verification pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservationContext {
    pub window: ObservationWindow,
    pub sources: SourceStates,
}

impl ObservationContext {
    pub const fn new(window: ObservationWindow, ebpf: SourceState) -> Self {
        Self {
            window,
            sources: SourceStates::procfs_and_cgroup_active(ebpf),
        }
    }

    pub const fn with_sources(window: ObservationWindow, sources: SourceStates) -> Self {
        Self { window, sources }
    }

    fn legacy(ebpf: EbpfProbeStatus) -> Self {
        Self::new(
            ObservationWindow::new(0, 0, 0),
            match ebpf {
                EbpfProbeStatus::Inactive => SourceState::Unavailable {
                    reason: "eBPF exec probe inactive (feature off, stub, or attach failed)",
                },
                EbpfProbeStatus::Active => SourceState::Active,
            },
        )
    }
}

/// A source contributing one bounded, human-readable evidence reference.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EvidenceRef {
    pub source: EvidenceSource,
    pub observation_id: ObservationId,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceSource {
    Procfs,
    Cgroup,
    Ebpf,
    /// OBS: declared capsule metadata or observed capsule capability use.
    Capsule,
}

/// Stable subject identity for a finding. PID is intentionally the only identity available before
/// OBS adds start-time/executable provenance; consumers must not treat it as globally unique.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingSubject {
    Process {
        pid: u32,
        identity: ProcessIdentityKey,
    },
    /// OBS: an capsule runtime capsule, identified by its declared id.
    Capsule {
        id: String,
    },
    System,
}

/// Whether eBPF exec observation was actually live for this snapshot.
///
/// This compatibility enum remains for OBS callers. New callers should use
/// [`ObservationContext`] and [`SourceState`] so startup and failure are distinguishable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfProbeStatus {
    /// Drain not running — skip eBPF findings; emit one skipped note.
    Inactive,
    /// Drain was (or is being) used; `ProcTree::ebpf_signals` is authoritative for MVP checks.
    Active,
}

/// How serious a finding is for consumers (CLI/TUI later).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingSeverity {
    /// Informational (e.g. eBPF checks skipped).
    Info,
    /// Worth a look (unknown cgroup, comm drift).
    Warning,
    /// Cross-source mismatch that is itself the interesting signal.
    Suspicious,
}

/// Confidence in the evidence represented by a finding, not confidence that a compromise exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingConfidence {
    Low,
    Medium,
    High,
}

/// Typed mismatch / suspicion kinds — not a free-form log dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingKind {
    /// Process attributed to [`UNKNOWN_CGROUP`] — own cgroup unreadable and PPID chain failed.
    UnknownCgroup { pid: u32, comm: String },
    /// eBPF saw `sched_process_exec` for a PID absent from the current `/proc` walk.
    EbpfSeenProcMissing {
        pid: u32,
        last_comm: Option<String>,
        exec_count: u64,
    },
    /// Same PID in both sources, but procfs `comm` ≠ latest eBPF exec `comm`.
    CommMismatch {
        pid: u32,
        proc_comm: String,
        ebpf_comm: String,
    },
    /// eBPF-dependent checks were not run because the source was not active.
    EbpfChecksSkipped { state: SourceState },
    /// A PID persisted across snapshots but its available identity fields changed.
    IdentityChanged {
        pid: u32,
        identity: ProcessIdentityKey,
        changed_fields: Vec<IdentityFieldKind>,
    },
    /// OBS: a capsule was observed using a capability it did not declare. Evidence of a
    /// behavioral difference worth investigating — never proof of malice.
    CapsuleCapabilityMismatch {
        capsule_id: String,
        capability: CapsuleCapability,
        detail: String,
    },
}

/// Stable key used to coalesce repeated observations of the same predicate and subject.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingKey {
    UnknownCgroup {
        pid: u32,
        identity: ProcessIdentityKey,
        observation_id: Option<ObservationId>,
    },
    EbpfSeenProcMissing {
        pid: u32,
        identity: ProcessIdentityKey,
        observation_id: Option<ObservationId>,
    },
    CommMismatch {
        pid: u32,
        identity: ProcessIdentityKey,
        observation_id: Option<ObservationId>,
    },
    EbpfChecksSkipped,
    IdentityChanged {
        pid: u32,
        identity: ProcessIdentityKey,
    },
    /// OBS: capsule id is a stable identity, so repeated undeclared uses coalesce across
    /// windows without an observation-scoped key.
    CapsuleCapabilityMismatch {
        capsule_id: String,
        capability: CapsuleCapability,
    },
}

impl FindingKind {
    pub fn key(&self) -> FindingKey {
        match self {
            Self::UnknownCgroup { pid, .. } => FindingKey::UnknownCgroup {
                pid: *pid,
                identity: ProcessIdentityKey::Unknown,
                observation_id: None,
            },
            Self::EbpfSeenProcMissing { pid, .. } => FindingKey::EbpfSeenProcMissing {
                pid: *pid,
                identity: ProcessIdentityKey::Unknown,
                observation_id: None,
            },
            Self::CommMismatch { pid, .. } => FindingKey::CommMismatch {
                pid: *pid,
                identity: ProcessIdentityKey::Unknown,
                observation_id: None,
            },
            Self::EbpfChecksSkipped { .. } => FindingKey::EbpfChecksSkipped,
            Self::IdentityChanged { pid, identity, .. } => FindingKey::IdentityChanged {
                pid: *pid,
                identity: *identity,
            },
            Self::CapsuleCapabilityMismatch {
                capsule_id,
                capability,
                ..
            } => FindingKey::CapsuleCapabilityMismatch {
                capsule_id: capsule_id.clone(),
                capability: *capability,
            },
        }
    }
}

/// One structured finding with stable evidence and observation provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    pub subject: FindingSubject,
    pub evidence: Vec<EvidenceRef>,
    pub sources: SourceStates,
    pub observation: ObservationWindow,
    pub severity: FindingSeverity,
    pub confidence: FindingConfidence,
    pub reason: String,
}

impl Finding {
    fn new(
        kind: FindingKind,
        subject: FindingSubject,
        evidence: Vec<EvidenceRef>,
        context: &ObservationContext,
        severity: FindingSeverity,
        confidence: FindingConfidence,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            subject,
            evidence,
            sources: context.sources,
            observation: context.window,
            severity,
            confidence,
            reason: reason.into(),
        }
    }

    pub fn key(&self) -> FindingKey {
        let identity = match &self.subject {
            FindingSubject::Process { identity, .. } => *identity,
            FindingSubject::Capsule { .. } | FindingSubject::System => ProcessIdentityKey::Unknown,
        };
        match &self.kind {
            FindingKind::UnknownCgroup { pid, .. } => FindingKey::UnknownCgroup {
                pid: *pid,
                identity,
                observation_id: if identity == ProcessIdentityKey::Unknown {
                    Some(self.observation.id)
                } else {
                    None
                },
            },
            FindingKind::EbpfSeenProcMissing { pid, .. } => FindingKey::EbpfSeenProcMissing {
                pid: *pid,
                identity,
                observation_id: if identity == ProcessIdentityKey::Unknown {
                    Some(self.observation.id)
                } else {
                    None
                },
            },
            FindingKind::CommMismatch { pid, .. } => FindingKey::CommMismatch {
                pid: *pid,
                identity,
                observation_id: if identity == ProcessIdentityKey::Unknown {
                    Some(self.observation.id)
                } else {
                    None
                },
            },
            FindingKind::EbpfChecksSkipped { .. } => FindingKey::EbpfChecksSkipped,
            FindingKind::IdentityChanged { pid, identity, .. } => FindingKey::IdentityChanged {
                pid: *pid,
                identity: *identity,
            },
            FindingKind::CapsuleCapabilityMismatch {
                capsule_id,
                capability,
                ..
            } => FindingKey::CapsuleCapabilityMismatch {
                capsule_id: capsule_id.clone(),
                capability: *capability,
            },
        }
    }
}

/// A retained finding plus lifecycle metadata accumulated by [`FindingDeduplicator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeduplicatedFinding {
    pub finding: Finding,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub occurrence_count: u64,
    pub duplicate: bool,
}

/// Deterministic, bounded finding retention.
///
/// A matching key observed within `dedup_window_ms` updates the retained finding with the latest
/// evidence and observation while preserving `first_seen_ms`. When the window expires, the next
/// observation starts a new lifecycle. If capacity is exceeded, the least-recently-seen key is
/// evicted; ties are resolved by [`FindingKey`] ordering. No wall clock or unbounded history is
/// retained.
#[derive(Debug, Clone)]
pub struct FindingDeduplicator {
    dedup_window_ms: u64,
    max_findings: usize,
    retained: BTreeMap<FindingKey, DeduplicatedFinding>,
}

impl FindingDeduplicator {
    pub const fn with_limits(dedup_window_ms: u64, max_findings: usize) -> Self {
        Self {
            dedup_window_ms,
            max_findings,
            retained: BTreeMap::new(),
        }
    }

    pub const fn dedup_window_ms(&self) -> u64 {
        self.dedup_window_ms
    }

    pub const fn max_findings(&self) -> usize {
        self.max_findings
    }

    pub fn observe(&mut self, mut finding: Finding) -> DeduplicatedFinding {
        // Evidence is deliberately bounded at the retention boundary. This also protects the
        // library when a consumer constructs a public Finding with an unusually large Vec.
        finding.evidence.truncate(8);
        let key = finding.key();
        let timestamp = finding.observation.timestamp_ms();

        let mut duplicate = false;
        let retained = if let Some(previous) = self.retained.get_mut(&key) {
            let within_window = timestamp >= previous.last_seen_ms
                && timestamp - previous.last_seen_ms <= self.dedup_window_ms;
            if within_window {
                duplicate = true;
                previous.finding = finding.clone();
                previous.last_seen_ms = timestamp;
                previous.occurrence_count = previous.occurrence_count.saturating_add(1);
                previous.clone()
            } else if timestamp < previous.last_seen_ms {
                // Out-of-order observations cannot rewrite the latest evidence or move the
                // lifecycle clock backward. Return the stale observation as unretained.
                DeduplicatedFinding {
                    finding,
                    first_seen_ms: timestamp,
                    last_seen_ms: timestamp,
                    occurrence_count: 1,
                    duplicate: false,
                }
            } else {
                let replacement = DeduplicatedFinding {
                    finding: finding.clone(),
                    first_seen_ms: timestamp,
                    last_seen_ms: timestamp,
                    occurrence_count: 1,
                    duplicate: false,
                };
                *previous = replacement.clone();
                replacement
            }
        } else {
            let replacement = DeduplicatedFinding {
                finding: finding.clone(),
                first_seen_ms: timestamp,
                last_seen_ms: timestamp,
                occurrence_count: 1,
                duplicate: false,
            };
            if self.max_findings > 0 {
                self.retained.insert(key.clone(), replacement.clone());
                self.evict_if_over_capacity();
            }
            replacement
        };

        DeduplicatedFinding {
            duplicate,
            ..retained
        }
    }

    pub fn retained(&self) -> Vec<DeduplicatedFinding> {
        self.retained.values().cloned().collect()
    }

    fn evict_if_over_capacity(&mut self) {
        while self.retained.len() > self.max_findings {
            let victim = self
                .retained
                .iter()
                .min_by_key(|(key, record)| (record.last_seen_ms, (*key).clone()))
                .map(|(key, _)| key.clone());
            if let Some(key) = victim {
                self.retained.remove(&key);
            } else {
                break;
            }
        }
    }
}

/// Run the OBS predicates using the legacy two-state eBPF API.
pub fn verify(tree: &ProcTree, ebpf: EbpfProbeStatus) -> Vec<Finding> {
    let context = ObservationContext::legacy(ebpf);
    verify_with_context(tree, &context)
}

/// Compare two process-tree snapshots for evidence-backed PID identity changes.
///
/// A PID/name change alone is not sufficient. A finding is emitted only when at least one
/// identity field was available in both snapshots and changed; unavailable fields remain
/// explicitly inconclusive. Identity changes are evidence, not proof of PID reuse or compromise.
pub fn compare_process_identity(
    previous: &ProcTree,
    current: &ProcTree,
    context: &ObservationContext,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (pid, current_info) in &current.processes {
        let Some(previous_info) = previous.processes.get(pid) else {
            continue;
        };
        let IdentityComparison::Changed { changed_fields } =
            previous_info.identity.compare(&current_info.identity)
        else {
            continue;
        };
        let changed_names = changed_fields
            .iter()
            .map(|field| format!("{field:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let identity = current_info.identity.key();
        findings.push(Finding::new(
            FindingKind::IdentityChanged {
                pid: *pid,
                identity,
                changed_fields,
            },
            FindingSubject::Process {
                pid: *pid,
                identity,
            },
            vec![
                EvidenceRef {
                    source: EvidenceSource::Procfs,
                    observation_id: context.window.id,
                    detail: format!("old identity: {:?}", previous_info.identity),
                },
                EvidenceRef {
                    source: EvidenceSource::Procfs,
                    observation_id: context.window.id,
                    detail: format!(
                        "new identity: {:?}; changed fields: {changed_names}",
                        current_info.identity
                    ),
                },
            ],
            context,
            FindingSeverity::Warning,
            FindingConfidence::Medium,
            format!("pid {pid} identity changed between procfs snapshots ({changed_names})"),
        ));
    }
    findings.sort_by_key(|finding| finding_pid(&finding.kind));
    findings
}

/// Run verification with explicit source lifecycle and observation-window provenance.
pub fn verify_with_context(tree: &ProcTree, context: &ObservationContext) -> Vec<Finding> {
    let mut findings = Vec::new();

    for info in tree.processes.values() {
        if info.cgroup == UNKNOWN_CGROUP {
            findings.push(Finding::new(
                FindingKind::UnknownCgroup {
                    pid: info.pid,
                    comm: info.comm.clone(),
                },
                FindingSubject::Process {
                    pid: info.pid,
                    identity: info.identity.key(),
                },
                vec![
                    EvidenceRef {
                        source: EvidenceSource::Procfs,
                        observation_id: context.window.id,
                        detail: format!("pid {} present in procfs snapshot", info.pid),
                    },
                    EvidenceRef {
                        source: EvidenceSource::Cgroup,
                        observation_id: context.window.id,
                        detail: "cgroup attribution unreadable after PPID fallback".into(),
                    },
                ],
                context,
                FindingSeverity::Warning,
                FindingConfidence::Medium,
                format!(
                    "pid {} ({}) has no readable cgroup (own file and PPID chain exhausted)",
                    info.pid, info.comm
                ),
            ));
        }
    }

    if !context.sources.ebpf.is_active() {
        findings.push(Finding::new(
            FindingKind::EbpfChecksSkipped {
                state: context.sources.ebpf,
            },
            FindingSubject::System,
            vec![EvidenceRef {
                source: EvidenceSource::Ebpf,
                observation_id: context.window.id,
                detail: "no active eBPF observation available for this window".into(),
            }],
            context,
            FindingSeverity::Info,
            FindingConfidence::High,
            format!(
                "eBPF exec checks skipped — source state {:?}; procfs/cgroup checks still ran",
                context.sources.ebpf
            ),
        ));
    } else {
        let skipped_provenance = tree
            .ebpf_signals
            .values()
            .any(|signal| signal.observation_id != Some(context.window.id));
        for (pid, signal) in &tree.ebpf_signals {
            if signal.observation_id != Some(context.window.id) {
                continue;
            }
            findings.extend(check_ebpf_signal(tree, *pid, signal, context));
        }
        if skipped_provenance {
            findings.push(Finding::new(
                FindingKind::EbpfChecksSkipped {
                    state: SourceState::Active,
                },
                FindingSubject::System,
                vec![EvidenceRef {
                    source: EvidenceSource::Ebpf,
                    observation_id: context.window.id,
                    detail: "one or more eBPF signals lacked matching observation provenance".into(),
                }],
                context,
                FindingSeverity::Info,
                FindingConfidence::Low,
                "eBPF checks partially skipped — signal provenance was missing or belonged to another observation window",
            ));
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| finding_pid(&a.kind).cmp(&finding_pid(&b.kind)))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    findings
}

/// Map a `CapsuleSource` read result to the verification [`SourceState`], so callers can
/// represent capsule metadata absence honestly: `NotFound` → `Unavailable`, unreadable or
/// malformed metadata → `Failed`, success → `Active`. The predicate consumes this state and
/// never fabricates a mismatch when the source is not active.
pub fn capsule_source_state(result: &io::Result<Vec<CapsuleInfo>>) -> SourceState {
    match result {
        Ok(_) => SourceState::Active,
        Err(err) if err.kind() == io::ErrorKind::NotFound => SourceState::Unavailable {
            reason: "no capsule metadata source present",
        },
        Err(_) => SourceState::Failed {
            reason: "capsule metadata read failed",
        },
    }
}

/// OBS: cross-check observed capsule capability use against declared capabilities.
///
/// For each observed use, if the capsule is declared but the observed capability is not in its
/// declared set, a [`FindingKind::CapsuleCapabilityMismatch`] is emitted with evidence sourced
/// from the capsule metadata seam. Uses for undeclared/unknown capsule ids are skipped — without
/// a declaration there is nothing to contradict (a future collector ticket may surface them).
/// When the capsule source is not active, this returns no mismatch findings (the caller decides
/// whether to emit a skipped note), so an absent source is never a contradiction.
pub fn verify_capsule_capabilities(
    capsules: &[CapsuleInfo],
    observed: &[ObservedCapabilityUse],
    context: &ObservationContext,
) -> Vec<Finding> {
    if !context.sources.capsule.is_active() {
        return Vec::new();
    }
    let declared = capsules
        .iter()
        .map(|capsule| (capsule.id.as_str(), capsule))
        .collect::<BTreeMap<_, _>>();

    let mut findings = Vec::new();
    for use_record in observed {
        let Some(capsule) = declared.get(use_record.capsule_id.as_str()) else {
            continue;
        };
        if capsule
            .declared_capabilities
            .contains(&use_record.capability)
        {
            continue;
        }
        findings.push(Finding::new(
            FindingKind::CapsuleCapabilityMismatch {
                capsule_id: capsule.id.clone(),
                capability: use_record.capability,
                detail: use_record.detail.clone(),
            },
            FindingSubject::Capsule {
                id: capsule.id.clone(),
            },
            vec![EvidenceRef {
                source: EvidenceSource::Capsule,
                observation_id: context.window.id,
                detail: format!(
                    "capsule {} observed using {} ({})",
                    capsule.id,
                    use_record.capability.as_str(),
                    use_record.detail
                ),
            }],
            context,
            FindingSeverity::Suspicious,
            FindingConfidence::High,
            format!(
                "capsule {} used undeclared capability {} ({})",
                capsule.id,
                use_record.capability.as_str(),
                use_record.detail
            ),
        ));
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.reason.cmp(&b.reason))
    });
    findings
}

fn finding_pid(kind: &FindingKind) -> u32 {
    match kind {
        FindingKind::UnknownCgroup { pid, .. }
        | FindingKind::EbpfSeenProcMissing { pid, .. }
        | FindingKind::CommMismatch { pid, .. } => *pid,
        FindingKind::EbpfChecksSkipped { .. } => 0,
        FindingKind::IdentityChanged { pid, .. } => *pid,
        FindingKind::CapsuleCapabilityMismatch { .. } => 0,
    }
}

fn check_ebpf_signal(
    tree: &ProcTree,
    pid: u32,
    signal: &EbpfSignal,
    context: &ObservationContext,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let evidence = || {
        vec![
            EvidenceRef {
                source: EvidenceSource::Ebpf,
                observation_id: context.window.id,
                detail: format!(
                    "exec_count={} last_comm={:?}",
                    signal.exec_count, signal.last_comm
                ),
            },
            EvidenceRef {
                source: EvidenceSource::Procfs,
                observation_id: context.window.id,
                detail: format!("pid {} absent from procfs snapshot", pid),
            },
        ]
    };

    if signal.proc_invisible || !tree.processes.contains_key(&pid) {
        out.push(Finding::new(
            FindingKind::EbpfSeenProcMissing {
                pid,
                last_comm: signal.last_comm.clone(),
                exec_count: signal.exec_count,
            },
            FindingSubject::Process {
                pid,
                identity: tree
                    .processes
                    .get(&pid)
                    .map(|process| process.identity.key())
                    .unwrap_or(ProcessIdentityKey::Unknown),
            },
            evidence(),
            context,
            FindingSeverity::Suspicious,
            FindingConfidence::Medium,
            format!(
                "pid {} seen in eBPF exec (count {}, last_comm {:?}) but absent from /proc walk",
                pid, signal.exec_count, signal.last_comm
            ),
        ));
        return out;
    }

    if let (Some(ebpf_comm), Some(proc)) = (&signal.last_comm, tree.processes.get(&pid))
        && ebpf_comm != &proc.comm {
            out.push(Finding::new(
                FindingKind::CommMismatch {
                    pid,
                    proc_comm: proc.comm.clone(),
                    ebpf_comm: ebpf_comm.clone(),
                },
                FindingSubject::Process {
                    pid,
                    identity: proc.identity.key(),
                },
                vec![
                    EvidenceRef {
                        source: EvidenceSource::Ebpf,
                        observation_id: context.window.id,
                        detail: format!("latest exec comm={ebpf_comm:?}"),
                    },
                    EvidenceRef {
                        source: EvidenceSource::Procfs,
                        observation_id: context.window.id,
                        detail: format!("current procfs comm={:?}", proc.comm),
                    },
                ],
                context,
                FindingSeverity::Warning,
                FindingConfidence::Medium,
                format!(
                    "pid {}: procfs comm {:?} ≠ eBPF last_comm {:?}",
                    pid, proc.comm, ebpf_comm
                ),
            ));
        }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_tree::{attribute_exec_event, ProcessInfo};
    use std::collections::BTreeMap;

    fn proc(pid: u32, ppid: u32, comm: &str, cgroup: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            comm: comm.into(),
            rss_kb: 0,
            utime: 0,
            stime: 0,
            cgroup: cgroup.into(),
            identity: crate::proc_tree::ProcessIdentity {
                start_time_ticks: crate::proc_tree::IdentityField::unavailable("test"),
                executable: crate::proc_tree::IdentityField::unavailable("test"),
                uid: crate::proc_tree::IdentityField::unavailable("test"),
            },
            process_io: None,
        }
    }

    fn tree_with(procs: Vec<ProcessInfo>) -> ProcTree {
        let mut processes = BTreeMap::new();
        for p in procs {
            processes.insert(p.pid, p);
        }
        ProcTree {
            processes,
            children: BTreeMap::new(),
            roots: vec![],
            ebpf_signals: BTreeMap::new(),
        }
    }

    fn active_context(id: u64, at: u64) -> ObservationContext {
        ObservationContext::new(
            ObservationWindow::new(id, at.saturating_sub(10), at),
            SourceState::Active,
        )
    }

    #[test]
    fn unknown_cgroup_carries_typed_evidence_and_window() {
        let tree = tree_with(vec![proc(5, 0, "orphan", UNKNOWN_CGROUP)]);
        let context = active_context(7, 100);
        let findings = verify_with_context(&tree, &context);
        let finding = findings
            .iter()
            .find(|f| matches!(f.kind, FindingKind::UnknownCgroup { pid: 5, .. }))
            .unwrap();
        assert_eq!(
            finding.subject,
            FindingSubject::Process {
                pid: 5,
                identity: ProcessIdentityKey::Unknown,
            }
        );
        assert_eq!(finding.observation.id, 7);
        assert_eq!(finding.evidence.len(), 2);
        assert_eq!(finding.sources.ebpf, SourceState::Active);
    }

    #[test]
    fn inactive_ebpf_does_not_fabricate_invisible_findings() {
        let tree = tree_with(vec![proc(1, 0, "init", "/")]);
        for state in [
            SourceState::Unavailable {
                reason: "no feature",
            },
            SourceState::Starting,
            SourceState::Failed {
                reason: "attach denied",
            },
        ] {
            let context = ObservationContext::new(ObservationWindow::new(1, 0, 1), state);
            let findings = verify_with_context(&tree, &context);
            assert!(findings
                .iter()
                .all(|f| !matches!(f.kind, FindingKind::EbpfSeenProcMissing { .. })));
            assert!(findings
                .iter()
                .any(|f| matches!(f.kind, FindingKind::EbpfChecksSkipped { .. })));
        }
    }

    #[test]
    fn active_ebpf_flags_proc_invisible_exec_with_matching_window() {
        let mut tree = tree_with(vec![proc(1, 0, "init", "/")]);
        crate::proc_tree::attribute_exec_event_in_window(
            &mut tree,
            4242,
            "short-lived".into(),
            Some(9),
        );
        let context = active_context(9, 200);
        let findings = verify_with_context(&tree, &context);
        let finding = findings
            .iter()
            .find(|f| matches!(f.kind, FindingKind::EbpfSeenProcMissing { pid: 4242, .. }))
            .unwrap();
        assert_eq!(finding.observation.id, 9);
        assert_eq!(finding.evidence[0].source, EvidenceSource::Ebpf);
    }

    #[test]
    fn active_ebpf_flags_comm_mismatch() {
        let mut tree = tree_with(vec![proc(7, 1, "bash", "/user.slice")]);
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 7, "zsh".into(), Some(1));
        let findings = verify_with_context(&tree, &active_context(1, 1));
        assert!(findings.iter().any(|f| matches!(
            &f.kind,
            FindingKind::CommMismatch {
                pid: 7,
                proc_comm,
                ebpf_comm,
            } if proc_comm == "bash" && ebpf_comm == "zsh"
        )));
    }

    #[test]
    fn matching_comm_produces_no_mismatch() {
        let mut tree = tree_with(vec![proc(7, 1, "bash", "/user.slice")]);
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 7, "bash".into(), Some(1));
        let findings = verify_with_context(&tree, &active_context(1, 1));
        assert!(findings
            .iter()
            .all(|f| !matches!(f.kind, FindingKind::CommMismatch { .. })));
        assert!(findings
            .iter()
            .all(|f| !matches!(f.kind, FindingKind::EbpfSeenProcMissing { .. })));
    }

    fn finding_at(pid: u32, at: u64, comm: &str) -> Finding {
        let context = active_context(at, at);
        Finding::new(
            FindingKind::CommMismatch {
                pid,
                proc_comm: comm.into(),
                ebpf_comm: "other".into(),
            },
            FindingSubject::Process {
                pid,
                identity: ProcessIdentityKey::StartTime(pid as u64),
            },
            vec![EvidenceRef {
                source: EvidenceSource::Ebpf,
                observation_id: at,
                detail: comm.into(),
            }],
            &context,
            FindingSeverity::Warning,
            FindingConfidence::Medium,
            "mismatch",
        )
    }

    #[test]
    fn dedup_preserves_first_seen_and_latest_evidence_within_window() {
        let mut dedup = FindingDeduplicator::with_limits(50, 4);
        let first = dedup.observe(finding_at(7, 100, "old"));
        let second = dedup.observe(finding_at(7, 140, "new"));
        assert!(!first.duplicate);
        assert!(second.duplicate);
        assert_eq!(second.first_seen_ms, 100);
        assert_eq!(second.last_seen_ms, 140);
        assert_eq!(second.occurrence_count, 2);
        assert_eq!(second.finding.observation.timestamp_ms(), 140);
        assert_eq!(second.finding.evidence[0].detail, "new");
        assert_eq!(dedup.retained().len(), 1);
    }

    #[test]
    fn dedup_starts_new_lifecycle_after_window() {
        let mut dedup = FindingDeduplicator::with_limits(50, 4);
        dedup.observe(finding_at(7, 100, "old"));
        let next = dedup.observe(finding_at(7, 151, "new"));
        assert!(!next.duplicate);
        assert_eq!(next.first_seen_ms, 151);
        assert_eq!(next.occurrence_count, 1);
    }

    #[test]
    fn dedup_ignores_out_of_order_observation_for_retained_latest_state() {
        let mut dedup = FindingDeduplicator::with_limits(50, 4);
        dedup.observe(finding_at(7, 100, "latest"));
        let stale = dedup.observe(finding_at(7, 90, "stale"));
        assert!(!stale.duplicate);
        let retained = dedup.retained();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].last_seen_ms, 100);
        assert_eq!(retained[0].finding.evidence[0].detail, "latest");
        assert_eq!(retained[0].occurrence_count, 1);
    }

    #[test]
    fn stamped_signal_starts_a_fresh_window_lifecycle() {
        let mut tree = tree_with(vec![proc(7, 1, "bash", "/user.slice")]);
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 7, "old".into(), Some(1));
        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 7, "new".into(), Some(2));
        let signal = &tree.ebpf_signals[&7];
        assert_eq!(signal.observation_id, Some(2));
        assert_eq!(signal.exec_count, 1);
        assert_eq!(signal.last_comm.as_deref(), Some("new"));
    }

    #[test]
    fn mismatched_or_unstamped_ebpf_signal_is_skipped_explicitly() {
        let mut tree = tree_with(vec![proc(7, 1, "bash", "/user.slice")]);
        attribute_exec_event(&mut tree, 7, "zsh".into());
        let findings = verify_with_context(&tree, &active_context(1, 1));
        assert!(findings
            .iter()
            .all(|finding| !matches!(finding.kind, FindingKind::CommMismatch { .. })));
        assert!(findings.iter().any(|finding| matches!(
            finding.kind,
            FindingKind::EbpfChecksSkipped {
                state: SourceState::Active
            }
        )));

        crate::proc_tree::attribute_exec_event_in_window(&mut tree, 7, "zsh".into(), Some(2));
        let findings = verify_with_context(&tree, &active_context(1, 1));
        assert!(findings
            .iter()
            .all(|finding| !matches!(finding.kind, FindingKind::CommMismatch { .. })));
        assert!(findings.iter().any(|finding| matches!(
            finding.kind,
            FindingKind::EbpfChecksSkipped {
                state: SourceState::Active
            }
        )));
    }

    #[test]
    fn dedup_eviction_is_bounded_and_deterministic() {
        let mut dedup = FindingDeduplicator::with_limits(50, 2);
        dedup.observe(finding_at(2, 10, "two"));
        dedup.observe(finding_at(1, 10, "one"));
        dedup.observe(finding_at(3, 20, "three"));
        let retained = dedup.retained();
        assert_eq!(retained.len(), 2);
        assert!(retained
            .iter()
            .any(|r| matches!(r.finding.kind, FindingKind::CommMismatch { pid: 2, .. })));
        assert!(retained
            .iter()
            .any(|r| matches!(r.finding.kind, FindingKind::CommMismatch { pid: 3, .. })));
        assert!(!retained
            .iter()
            .any(|r| matches!(r.finding.kind, FindingKind::CommMismatch { pid: 1, .. })));
    }

    fn capsule_fixture(id: &str, caps: &[CapsuleCapability]) -> CapsuleInfo {
        CapsuleInfo {
            id: id.into(),
            declared_capabilities: caps.iter().copied().collect(),
            cgroup: None,
        }
    }

    fn observed(
        capsule_id: &str,
        capability: CapsuleCapability,
        detail: &str,
    ) -> ObservedCapabilityUse {
        ObservedCapabilityUse {
            capsule_id: capsule_id.into(),
            capability,
            detail: detail.into(),
        }
    }

    fn capsule_context(id: u64, at: u64) -> ObservationContext {
        ObservationContext::with_sources(
            ObservationWindow::new(id, at.saturating_sub(10), at),
            SourceStates::procfs_and_cgroup_active(SourceState::Active)
                .with_capsule(SourceState::Active),
        )
    }

    #[test]
    fn source_states_carry_socket_state_and_default_to_unavailable() {
        let defaults = SourceStates::procfs_and_cgroup_active(SourceState::Active);
        assert_eq!(
            defaults.socket,
            SourceState::Unavailable {
                reason: "per-process socket observation source not provided"
            }
        );
        let with_socket = defaults.with_socket(SourceState::Active);
        assert_eq!(with_socket.socket, SourceState::Active);
        // The builder leaves unrelated states untouched.
        assert_eq!(with_socket.capsule, defaults.capsule);
        assert_eq!(with_socket.ebpf, SourceState::Active);
    }

    #[test]
    fn capsule_source_state_maps_read_results_honestly() {
        assert_eq!(
            capsule_source_state(&Ok(vec![capsule_fixture("a", &[])])),
            SourceState::Active
        );
        assert_eq!(
            capsule_source_state(&Err(io::Error::from(io::ErrorKind::NotFound))),
            SourceState::Unavailable {
                reason: "no capsule metadata source present"
            }
        );
        assert_eq!(
            capsule_source_state(&Err(io::Error::from(io::ErrorKind::PermissionDenied))),
            SourceState::Failed {
                reason: "capsule metadata read failed"
            }
        );
    }

    #[test]
    fn capsule_mismatch_emits_finding_only_for_undeclared_capability() {
        let capsules = vec![capsule_fixture(
            "compiler",
            &[CapsuleCapability::Exec, CapsuleCapability::Filesystem],
        )];
        let context = capsule_context(1, 100);

        let matching = verify_capsule_capabilities(
            &capsules,
            &[observed("compiler", CapsuleCapability::Exec, "ran cc")],
            &context,
        );
        assert!(matching.is_empty());

        let mismatching = verify_capsule_capabilities(
            &capsules,
            &[observed(
                "compiler",
                CapsuleCapability::Network,
                "dialed out",
            )],
            &context,
        );
        assert_eq!(mismatching.len(), 1);
        assert_eq!(
            mismatching[0].subject,
            FindingSubject::Capsule {
                id: "compiler".into()
            }
        );
        assert!(matches!(
            &mismatching[0].kind,
            FindingKind::CapsuleCapabilityMismatch {
                capsule_id,
                capability: CapsuleCapability::Network,
                detail,
            } if capsule_id == "compiler" && detail == "dialed out"
        ));
        assert_eq!(mismatching[0].evidence[0].source, EvidenceSource::Capsule);
        assert_eq!(mismatching[0].observation, context.window);
    }

    #[test]
    fn capsule_predicate_respects_source_state_and_unknown_ids() {
        let capsules = vec![capsule_fixture("compiler", &[CapsuleCapability::Exec])];
        let uses = [observed("compiler", CapsuleCapability::Network, "x")];

        // Inactive capsule source: never fabricate a mismatch.
        let inactive = ObservationContext::with_sources(
            ObservationWindow::new(2, 0, 1),
            SourceStates::procfs_and_cgroup_active(SourceState::Active).with_capsule(
                SourceState::Unavailable {
                    reason: "no capsule metadata source present",
                },
            ),
        );
        assert!(verify_capsule_capabilities(&capsules, &uses, &inactive).is_empty());

        // Unknown capsule id: nothing declared, nothing to contradict.
        let active = capsule_context(2, 1);
        assert!(verify_capsule_capabilities(
            &capsules,
            &[observed("ghost", CapsuleCapability::Network, "x")],
            &active
        )
        .is_empty());
    }

    #[test]
    fn capsule_finding_key_coalesces_without_observation_scope() {
        let finding = |at: u64| {
            let context = capsule_context(at, at);
            verify_capsule_capabilities(
                &[capsule_fixture("compiler", &[CapsuleCapability::Exec])],
                &[observed("compiler", CapsuleCapability::Network, "dialed")],
                &context,
            )
            .pop()
            .unwrap()
        };
        let mut dedup = FindingDeduplicator::with_limits(50, 4);
        let first = dedup.observe(finding(100));
        let repeated = dedup.observe(finding(140));
        assert!(!first.duplicate);
        assert!(repeated.duplicate);
        assert_eq!(dedup.retained().len(), 1);
    }
}
