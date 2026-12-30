//! OBS: per-process "impact of stopping" classification — safety scoring.
//!
//! `safety_score(&ProcessInfo)` answers monitor.md's "Can I safely kill this?" from
//! **observed placement only** (comm, cgroup path, ppid) — no new observation seams. It is an
//! *impact-of-stopping* label, never a crash-safety guarantee and never a malware/risk score
//! (that is the verification lens's job, `crate::verify`).

use super::types::ProcessInfo;

/// How disruptive stopping this process would likely be, classified from observed placement.
///
/// The classification is honest by construction: a process whose placement cannot be
/// classified yields [`SafetyLevel::Unknown`] — never an invented "safe".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SafetyLevel {
    /// Stopping this likely destabilizes the system: kernel threads, init, system services.
    Critical,
    /// Stopping this affects a managed unit that a supervisor can restart. Reserved
    /// vocabulary for the future managed-service refinement (e.g. splitting `system.slice`
    /// by restart policy); the current placement-only classifier does not yet produce it.
    Restartable,
    /// Stopping this only affects the process and its user session (user apps).
    Safe,
    /// Placement could not be classified — rendered `impact —`, never "safe".
    Unknown,
}

impl std::fmt::Display for SafetyLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SafetyLevel::Critical => write!(f, "critical"),
            SafetyLevel::Restartable => write!(f, "restartable"),
            SafetyLevel::Safe => write!(f, "safe"),
            // The house `—` convention (cf. `io —`): missing evidence is explicit, never an
            // invented claim — an unclassified process is not "safe".
            SafetyLevel::Unknown => write!(f, "impact —"),
        }
    }
}

/// The observed fact that decided a [`SafetyLevel`] — the honest "why" behind the tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SafetyReason {
    /// `comm` is bracketed (e.g. `[kworker/3]`) or the process sits in the init/kthreadd
    /// tree (`ppid` 0 or 2) — a kernel-side process.
    KernelThread,
    /// Cgroup is `/init.scope` — the init tree.
    InitScope,
    /// Cgroup is under `system.slice/` — a system service.
    SystemService,
    /// Cgroup is a `user.slice/.../session-*.scope` — a user-session process.
    UserSession,
    /// Cgroup is unreadable/unknown ([`UNKNOWN_CGROUP`]) or matches no known placement.
    UnknownCgroup,
}

/// The impact-of-stopping classification for one process: a level plus the observed fact
/// that decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyScore {
    pub level: SafetyLevel,
    pub reason: SafetyReason,
}

/// Classify the impact of stopping `process` from **observed placement only**.
///
/// Check-ordered: kernel thread (bracketed comm) → init/kthreadd tree (`ppid` 0/2) →
/// `/init.scope` → `system.slice/...` → user session scope → honest `Unknown`. A process
/// whose placement cannot be classified is **never** `Safe`.
pub fn safety_score(process: &ProcessInfo) -> SafetyScore {
    if is_kernel_thread(process) {
        return SafetyScore {
            level: SafetyLevel::Critical,
            reason: SafetyReason::KernelThread,
        };
    }
    // The kthreadd tree: pid 1 (init) and pid 2 (kthreadd) have ppid 0; kernel threads are
    // children of pid 2. Only 0/2 — a process adopted by init (ppid 1) is a daemon, not a
    // kernel thread, and is classified by its cgroup below.
    if process.ppid == 0 || process.ppid == 2 {
        return SafetyScore {
            level: SafetyLevel::Critical,
            reason: SafetyReason::KernelThread,
        };
    }
    let cgroup = process.cgroup.trim_end_matches('/');
    if cgroup == "/init.scope" || cgroup == "init.scope" {
        return SafetyScore {
            level: SafetyLevel::Critical,
            reason: SafetyReason::InitScope,
        };
    }
    if cgroup.starts_with("/system.slice") || cgroup.starts_with("system.slice") {
        return SafetyScore {
            level: SafetyLevel::Critical,
            reason: SafetyReason::SystemService,
        };
    }
    let user_slice = cgroup.starts_with("/user.slice") || cgroup.starts_with("user.slice");
    // Only a *session scope* is a restartable user app. `user@1000.service` (the user's
    // systemd manager) and `user.slice/.../app.slice/...` are not — they stay Unknown
    // rather than claiming "safe to stop".
    if user_slice && cgroup.contains("/session-") {
        return SafetyScore {
            level: SafetyLevel::Safe,
            reason: SafetyReason::UserSession,
        };
    }
    SafetyScore {
        level: SafetyLevel::Unknown,
        reason: SafetyReason::UnknownCgroup,
    }
}

/// Kernel threads bracket their `comm` (`[kworker/3]`, `[kthreadd]`) — the classic marker.
fn is_kernel_thread(process: &ProcessInfo) -> bool {
    process.comm.starts_with('[') && process.comm.ends_with(']')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_tree::{IdentityField, ProcessIdentity, UNKNOWN_CGROUP};

    fn process(pid: u32, ppid: u32, comm: &str, cgroup: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            comm: comm.into(),
            rss_kb: 0,
            utime: 0,
            stime: 0,
            cgroup: cgroup.into(),
            identity: ProcessIdentity {
                start_time_ticks: IdentityField::unavailable("test"),
                executable: IdentityField::unavailable("test"),
                uid: IdentityField::unavailable("test"),
            },
            process_io: None,
        }
    }

    fn score(pid: u32, ppid: u32, comm: &str, cgroup: &str) -> SafetyScore {
        safety_score(&process(pid, ppid, comm, cgroup))
    }

    #[test]
    fn kernel_thread_bracketed_comm_is_critical() {
        let s = score(45, 2, "[kworker/3]", "/");
        assert_eq!(s.level, SafetyLevel::Critical);
        assert_eq!(s.reason, SafetyReason::KernelThread);
    }

    #[test]
    fn init_and_kthreadd_tree_is_critical() {
        // pid 1 (systemd, unbracketed comm) has ppid 0; a kernel-thread child has ppid 2.
        assert_eq!(
            score(1, 0, "systemd", "/init.scope").level,
            SafetyLevel::Critical
        );
        assert_eq!(score(8, 2, "ksoftirqd", "/").level, SafetyLevel::Critical);
    }

    #[test]
    fn init_scope_cgroup_is_critical() {
        // A daemon adopted by init (ppid 1) is still critical when it lives in /init.scope.
        let s = score(120, 1, "some-daemon", "/init.scope");
        assert_eq!(s.level, SafetyLevel::Critical);
        assert_eq!(s.reason, SafetyReason::InitScope);
    }

    #[test]
    fn system_slice_service_is_critical() {
        let s = score(200, 1, "sshd", "/system.slice/sshd.service");
        assert_eq!(s.level, SafetyLevel::Critical);
        assert_eq!(s.reason, SafetyReason::SystemService);
    }

    #[test]
    fn user_session_scope_is_safe() {
        let s = score(
            100,
            1,
            "firefox",
            "/user.slice/user-1000.slice/session-1.scope",
        );
        assert_eq!(s.level, SafetyLevel::Safe);
        assert_eq!(s.reason, SafetyReason::UserSession);
    }

    #[test]
    fn unknown_cgroup_is_unknown_never_safe() {
        for cgroup in [
            UNKNOWN_CGROUP,
            "/docker/abc123",
            "/user.slice/user@1000.service",
        ] {
            let s = score(42, 1, "helper", cgroup);
            assert_eq!(s.level, SafetyLevel::Unknown, "cgroup {cgroup:?}");
            assert_eq!(s.reason, SafetyReason::UnknownCgroup, "cgroup {cgroup:?}");
            assert_ne!(
                s.level,
                SafetyLevel::Safe,
                "an unclassified cgroup must never be Safe: {cgroup:?}"
            );
        }
    }

    #[test]
    fn user_slice_without_session_scope_is_not_safe() {
        // The user's systemd manager is not a restartable session app.
        assert_ne!(
            score(1, 1, "systemd", "/user.slice/user-1000.service").level,
            SafetyLevel::Safe
        );
    }

    #[test]
    fn display_renders_the_four_tags() {
        assert_eq!(SafetyLevel::Critical.to_string(), "critical");
        assert_eq!(SafetyLevel::Restartable.to_string(), "restartable");
        assert_eq!(SafetyLevel::Safe.to_string(), "safe");
        assert_eq!(
            SafetyLevel::Unknown.to_string(),
            "impact —",
            "Unknown renders the dash, never 'safe'"
        );
    }
}
