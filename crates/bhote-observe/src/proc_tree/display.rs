//! OBS: display names for processes whose kernel `comm` is misleading.
//!
//! A Claude Code session execs `~/.local/share/claude/versions/<version>`, so its kernel
//! `comm` is the version string (`2.1.3`), which says nothing about what is running. When the
//! executable lives under `…/claude/versions/`, show `claude` and keep the version as detail.

/// A process name as it should be shown, plus an optional detail (e.g. a version).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayComm {
    pub name: String,
    pub detail: Option<String>,
}

impl DisplayComm {
    /// `name` or `name detail`, for single-column rendering.
    pub fn joined(&self) -> String {
        match &self.detail {
            Some(detail) => format!("{} {}", self.name, detail),
            None => self.name.clone(),
        }
    }
}

/// Resolve the display name from the kernel `comm` and, when known, the `/proc/[pid]/exe`
/// target. Anything that is not a Claude versions binary is returned unchanged.
pub fn display_comm(comm: &str, executable: Option<&str>) -> DisplayComm {
    if let Some(exe) = executable
        && let Some(rest) = exe.split("/claude/versions/").nth(1) {
            let version = rest.split('/').next().unwrap_or("");
            // Tolerate the kernel's " (deleted)" suffix on a replaced binary.
            let version = version.trim_end_matches(" (deleted)");
            return DisplayComm {
                name: "claude".to_string(),
                detail: (!version.is_empty()).then(|| version.to_string()),
            };
        }
    DisplayComm {
        name: comm.to_string(),
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_versions_binary_shows_claude_with_version_detail() {
        let d = display_comm("2.1.3", Some("/home/u/.local/share/claude/versions/2.1.3"));
        assert_eq!(d.name, "claude");
        assert_eq!(d.detail.as_deref(), Some("2.1.3"));
        assert_eq!(d.joined(), "claude 2.1.3");
    }

    #[test]
    fn other_processes_keep_their_comm() {
        let d = display_comm("bash", Some("/usr/bin/bash"));
        assert_eq!(d.name, "bash");
        assert_eq!(d.detail, None);
        assert_eq!(display_comm("bash", None).name, "bash");
    }

    #[test]
    fn deleted_suffix_is_not_part_of_the_version() {
        let d = display_comm("2.1.3", Some("/x/claude/versions/2.1.3 (deleted)"));
        assert_eq!(d.detail.as_deref(), Some("2.1.3"));
    }
}
