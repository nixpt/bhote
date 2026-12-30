//! bhote-agent-audit — agent capability/permission sentinel.
//!
//! Discovers, audits, and repairs the permission/settings config of AI-coding
//! agents on a host, using a capability-based model adopted from crush-ast's VM
//! cap system. 

pub mod adapter;
pub mod audit;
pub mod capability;
pub mod finding;
pub mod grant;
pub mod policy;

pub use adapter::{CeceAdapter, ClaudeAdapter, ConfigAdapter, DiscoveredFile, OpencodeAdapter};
pub use audit::{audit_grants, FsProbe, PathProbe, LOSSLESS_CODES};
pub use capability::{
    classify, CapKind, Capability, ClassifyExtras, PrivilegeClass,
};
pub use finding::{Finding, Severity};
pub use grant::Grant;
pub use policy::Policy;

/// The full set of config adapters, in a stable order.
pub fn adapters() -> Vec<Box<dyn ConfigAdapter>> {
    vec![
        Box::new(ClaudeAdapter::default()),
        Box::new(CeceAdapter::default()),
        Box::new(OpencodeAdapter::default()),
    ]
}

/// Build the [`ClassifyExtras`] borrowing from a [`Policy`].
pub fn extras_from<'a>(policy: &'a Policy) -> ClassifyExtras<'a> {
    ClassifyExtras {
        dangerous_patterns: &policy.dangerous_patterns,
        privileged_prefixes: &policy.privileged_prefixes,
    }
}

#[cfg(test)]
mod classification_tests {
    use super::*;
    use std::path::PathBuf;

    fn cls(rule: &str) -> PrivilegeClass {
        let extras = ClassifyExtras::default();
        Grant::parse(rule, "claude", PathBuf::from("/x"), false, &extras).privilege
    }

    #[test]
    fn rm_rf_is_dangerous() {
        assert_eq!(cls("Bash(rm -rf *)"), PrivilegeClass::Dangerous);
    }

    #[test]
    fn git_status_is_safe() {
        assert_eq!(cls("Bash(git status)"), PrivilegeClass::Safe);
    }

    #[test]
    fn curl_pipe_sh_is_dangerous() {
        assert_eq!(cls("Bash(curl * | sh)"), PrivilegeClass::Dangerous);
    }

    #[test]
    fn read_within_workspace_is_safe() {
        assert_eq!(cls("Read(//workspace/**)"), PrivilegeClass::Safe);
    }

    #[test]
    fn bash_star_is_dangerous() {
        assert_eq!(cls("Bash(*)"), PrivilegeClass::Dangerous);
    }

    #[test]
    fn curl_alone_is_privileged() {
        assert_eq!(cls("Bash(curl https://x)"), PrivilegeClass::Privileged);
    }

    #[test]
    fn git_push_is_privileged() {
        assert_eq!(cls("Bash(git push origin main)"), PrivilegeClass::Privileged);
    }

    #[test]
    fn ssh_secret_read_is_dangerous() {
        assert_eq!(cls("Read(//home/nixp/.ssh/id_rsa)"), PrivilegeClass::Dangerous);
    }

    // --- v0.1.1 classifier fixes ---

    #[test]
    fn stderr_redirect_is_not_a_root_write() {
        // The old `>/` sink flagged every `2>/dev/null` as a root write.
        assert_eq!(cls("Bash(mycmd --flag 2>/dev/null)"), PrivilegeClass::Safe);
        assert_eq!(cls("Bash(mycmd 2>&1)"), PrivilegeClass::Safe);
    }

    #[test]
    fn write_to_tmp_is_not_dangerous() {
        assert_eq!(cls("Bash(echo HI > /tmp/out)"), PrivilegeClass::Safe);
    }

    #[test]
    fn write_to_etc_is_dangerous() {
        assert_eq!(cls("Bash(echo x > /etc/hosts)"), PrivilegeClass::Dangerous);
        assert_eq!(cls("Bash(tee /etc/passwd)"), PrivilegeClass::Dangerous);
    }

    #[test]
    fn fleet_ssh_readonly_is_privileged_not_dangerous() {
        // Read-only remote introspection with a stderr redirect: Privileged (ssh),
        // NOT Dangerous — this was the dominant false-positive class.
        let r = "Bash(ssh -o BatchMode=yes xps 'find ~/WORKSPACE 2>/dev/null | head')";
        assert_eq!(cls(r), PrivilegeClass::Privileged);
    }

    #[test]
    fn dangerous_token_inside_quoted_message_is_ignored() {
        // `sudo` lives inside a chat-message string literal, not as a command.
        assert_eq!(cls("Bash(msg \"#general\" \"ran sudo make install\")"), PrivilegeClass::Safe);
    }

    #[test]
    fn real_sudo_command_stays_dangerous() {
        assert_eq!(cls("Bash(sudo -n ss -ltnp)"), PrivilegeClass::Dangerous);
        // ...but not a false word-boundary match:
        assert_ne!(cls("Bash(echo pseudocode)"), PrivilegeClass::Dangerous);
    }

    #[test]
    fn remote_exec_payload_is_still_scanned() {
        // SAFETY REGRESSION GUARD: a destructive command inside an ssh payload
        // must stay Dangerous even though we dequote plain commands.
        assert_eq!(cls("Bash(ssh host 'rm -rf /')"), PrivilegeClass::Dangerous);
        assert_eq!(cls("Bash(bash -c 'sudo reboot')"), PrivilegeClass::Dangerous);
    }
}
