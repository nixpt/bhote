//! Best-effort process identity/provenance snapshots.
//!
//! Identity fields are intentionally optional: `/proc` processes can exit between reads and
//! `/proc/[pid]/exe` can be unreadable at a permission boundary. A missing field is inconclusive,
//! never evidence that a PID was reused.

/// An optional identity value with an explicit unavailable state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityField<T> {
    Available(T),
    Unavailable { reason: &'static str },
}

impl<T> IdentityField<T> {
    pub fn available(value: T) -> Self {
        Self::Available(value)
    }

    pub const fn unavailable(reason: &'static str) -> Self {
        Self::Unavailable { reason }
    }

    pub const fn as_ref(&self) -> Option<&T> {
        match self {
            Self::Available(value) => Some(value),
            Self::Unavailable { .. } => None,
        }
    }
}

/// Stable key available for attaching identity to a finding subject. An unknown key is explicit
/// and must not be treated as equal to a known process start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProcessIdentityKey {
    StartTime(u64),
    Unknown,
}

/// Immutable identity observed for one PID at one process-tree snapshot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessIdentity {
    /// Kernel start time from `/proc/[pid]/stat` field 22, in clock ticks since boot.
    pub start_time_ticks: IdentityField<u64>,
    /// Target of `/proc/[pid]/exe`, when readable.
    pub executable: IdentityField<String>,
    /// Real UID from `/proc/[pid]/status`'s `Uid:` line.
    pub uid: IdentityField<u32>,
}

impl ProcessIdentity {
    pub fn key(&self) -> ProcessIdentityKey {
        match self.start_time_ticks {
            IdentityField::Available(value) => ProcessIdentityKey::StartTime(value),
            IdentityField::Unavailable { .. } => ProcessIdentityKey::Unknown,
        }
    }

    /// Compare identity fields conservatively. A mismatch is conclusive only when both sides
    /// provide the same field; unavailable fields produce an inconclusive result.
    pub fn compare(&self, newer: &Self) -> IdentityComparison {
        let mut changed_fields = Vec::new();
        let mut comparable_fields = 0;

        if let (IdentityField::Available(old), IdentityField::Available(new)) =
            (&self.start_time_ticks, &newer.start_time_ticks)
        {
            comparable_fields += 1;
            if old != new {
                changed_fields.push(IdentityFieldKind::StartTime);
            }
        }
        if let (IdentityField::Available(old), IdentityField::Available(new)) =
            (&self.executable, &newer.executable)
        {
            comparable_fields += 1;
            if old != new {
                changed_fields.push(IdentityFieldKind::Executable);
            }
        }
        if let (IdentityField::Available(old), IdentityField::Available(new)) =
            (&self.uid, &newer.uid)
        {
            comparable_fields += 1;
            if old != new {
                changed_fields.push(IdentityFieldKind::Uid);
            }
        }

        match (comparable_fields, changed_fields.is_empty()) {
            (0, _) => IdentityComparison::Inconclusive {
                reason: "no identity fields were available in both snapshots",
            },
            (_, true) => IdentityComparison::Same,
            (_, false) => IdentityComparison::Changed { changed_fields },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityFieldKind {
    StartTime,
    Executable,
    Uid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityComparison {
    Same,
    Changed {
        changed_fields: Vec<IdentityFieldKind>,
    },
    Inconclusive {
        reason: &'static str,
    },
}

impl IdentityComparison {
    pub const fn is_changed(&self) -> bool {
        matches!(self, Self::Changed { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(start: u64, exe: &str, uid: u32) -> ProcessIdentity {
        ProcessIdentity {
            start_time_ticks: IdentityField::available(start),
            executable: IdentityField::available(exe.into()),
            uid: IdentityField::available(uid),
        }
    }

    #[test]
    fn complete_matching_identity_is_same() {
        assert_eq!(
            identity(10, "/bin/bash", 1000).compare(&identity(10, "/bin/bash", 1000)),
            IdentityComparison::Same
        );
        assert_eq!(
            identity(10, "/bin/bash", 1000).key(),
            ProcessIdentityKey::StartTime(10)
        );
    }

    #[test]
    fn changed_start_time_is_identity_change() {
        assert_eq!(
            identity(10, "/bin/bash", 1000).compare(&identity(11, "/bin/bash", 1000)),
            IdentityComparison::Changed {
                changed_fields: vec![IdentityFieldKind::StartTime]
            }
        );
    }

    #[test]
    fn multiple_changed_fields_are_retained() {
        assert_eq!(
            identity(10, "/bin/bash", 1000).compare(&identity(11, "/bin/zsh", 1001)),
            IdentityComparison::Changed {
                changed_fields: vec![
                    IdentityFieldKind::StartTime,
                    IdentityFieldKind::Executable,
                    IdentityFieldKind::Uid,
                ]
            }
        );
    }

    #[test]
    fn unavailable_fields_are_inconclusive_when_no_pair_is_available() {
        let unavailable = ProcessIdentity {
            start_time_ticks: IdentityField::unavailable("race"),
            executable: IdentityField::unavailable("permission"),
            uid: IdentityField::unavailable("missing status"),
        };
        assert_eq!(
            unavailable.compare(&unavailable),
            IdentityComparison::Inconclusive {
                reason: "no identity fields were available in both snapshots"
            }
        );
        assert_eq!(unavailable.key(), ProcessIdentityKey::Unknown);
    }

    #[test]
    fn partial_identity_uses_only_fields_available_in_both_snapshots() {
        let old = ProcessIdentity {
            start_time_ticks: IdentityField::available(10),
            executable: IdentityField::unavailable("race"),
            uid: IdentityField::unavailable("permission"),
        };
        let new = ProcessIdentity {
            start_time_ticks: IdentityField::available(10),
            executable: IdentityField::available("/bin/bash".into()),
            uid: IdentityField::unavailable("permission"),
        };
        assert_eq!(old.compare(&new), IdentityComparison::Same);
    }
}
