//! `bhote safe-exec` — run a command, but scan it (and any script it
//! points at) with `scan-destructive` first.
//!
//! Strategy:
//! 1. Always scan the literal command line (catches inline
//!    `bash -c "rm -rf …"`).
//! 2. If the command is an interpreter plus a script file
//!    (`bash setup.sh`, `python3 install.py`, …) or a direct executable
//!    file, scan that file too.
//! 3. Then exec the command, replacing this process.
//!
//! Modes (`--mode`, or `SAFE_EXEC_MODE` in the environment):
//! - `default` — block on hard-deny only (warnings run).
//! - `deny` — block on warnings and hard-deny.
//! - `warn` — scan and report, always execute.
//! - `off` — no scan; just exec (escape route, use sparingly).
//!
//! Exit codes: `99` when the scan blocks, otherwise the wrapped
//! command's exit code (via `exec`, this process becomes the command).

use crate::destructive::{self, Protect};
use crate::guards::{self, Finding};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Default,
    Warn,
    Deny,
    Off,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "default" => Some(Mode::Default),
            "warn" => Some(Mode::Warn),
            "deny" => Some(Mode::Deny),
            "off" => Some(Mode::Off),
            _ => None,
        }
    }

    pub fn from_env() -> Mode {
        std::env::var("SAFE_EXEC_MODE")
            .ok()
            .and_then(|v| Mode::parse(&v))
            .unwrap_or(Mode::Default)
    }

    /// Whether a scan verdict (0 clean / 1 warn / 2 deny) blocks.
    pub fn blocks(self, verdict: u8) -> bool {
        match self {
            Mode::Off | Mode::Warn => false,
            Mode::Default => verdict >= 2,
            Mode::Deny => verdict >= 1,
        }
    }
}

const INTERPRETERS: &[&str] = &[
    "bash", "sh", "zsh", "fish", "python", "python3", "node", "deno", "bun",
];

/// The script file a command points at, if any: the first non-flag
/// argument of a known interpreter, or a direct executable path.
/// Inline code (`bash -c …`, `python3 -c …`) has no script file — the
/// command-line scan covers it.
pub fn referenced_script(command: &[String]) -> Option<PathBuf> {
    let (prog, args) = command.split_first()?;
    let base = Path::new(prog)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| prog.clone());
    if INTERPRETERS.contains(&base.as_str()) {
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "-c" || arg == "-e" || arg == "--eval" {
                return None; // inline code, already scanned as command line
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
            let path = PathBuf::from(arg);
            return path.is_file().then_some(path);
        }
        return None;
    }
    let path = PathBuf::from(prog);
    if path.is_file() && is_executable(&path) {
        return Some(path);
    }
    None
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

pub struct ScanOutcome {
    pub label: String,
    pub source: String,
    pub findings: Vec<Finding>,
}

/// Scan the command line and any referenced script. Pure decision
/// logic: returns every scan performed; the caller applies the mode.
pub fn scan_command(command: &[String], protect: &Protect) -> std::io::Result<Vec<ScanOutcome>> {
    let joined = command.join(" ");
    let mut outcomes = vec![ScanOutcome {
        label: "command line".to_string(),
        source: "<command>".to_string(),
        findings: destructive::scan(&joined, protect),
    }];
    if let Some(script) = referenced_script(command) {
        let content = match guards::read_text_file(&script)? {
            Some(text) => text,
            // A binary "script" cannot be vetted as text; treat the
            // command-line scan as the only check (as the original did
            // for non-script executables it could not read as text).
            None => return Ok(outcomes),
        };
        outcomes.push(ScanOutcome {
            label: format!("{} (referenced by {})", script.display(), command[0]),
            source: script.display().to_string(),
            findings: destructive::scan(&content, protect),
        });
    }
    Ok(outcomes)
}

/// First blocking outcome under `mode`, if any.
pub fn blocking(outcomes: &[ScanOutcome], mode: Mode) -> Option<&ScanOutcome> {
    outcomes
        .iter()
        .find(|o| mode.blocks(guards::verdict(&o.findings)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn mode_blocking_table() {
        assert!(!Mode::Default.blocks(0));
        assert!(!Mode::Default.blocks(1));
        assert!(Mode::Default.blocks(2));
        assert!(Mode::Deny.blocks(1));
        assert!(Mode::Deny.blocks(2));
        assert!(!Mode::Warn.blocks(2));
        assert!(!Mode::Off.blocks(2));
        assert_eq!(Mode::parse("deny"), Some(Mode::Deny));
        assert_eq!(Mode::parse("bogus"), None);
    }

    #[test]
    fn inline_destructive_command_blocks() {
        let outcomes =
            scan_command(&cmd(&["bash", "-c", "rm -rf $HOME"]), &Protect::default()).unwrap();
        assert!(blocking(&outcomes, Mode::Default).is_some());
        assert!(blocking(&outcomes, Mode::Warn).is_none());
    }

    #[test]
    fn safe_command_passes() {
        let outcomes = scan_command(&cmd(&["echo", "hello"]), &Protect::default()).unwrap();
        assert!(blocking(&outcomes, Mode::Deny).is_none());
    }

    #[test]
    fn warn_only_blocks_in_deny_mode() {
        let outcomes =
            scan_command(&cmd(&["rm", "-rf", "/tmp/build"]), &Protect::default()).unwrap();
        assert!(blocking(&outcomes, Mode::Default).is_none());
        assert!(blocking(&outcomes, Mode::Deny).is_some());
    }

    #[test]
    fn referenced_script_is_scanned() {
        let dir = std::env::temp_dir().join(format!("bhote-safe-exec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("install.py");
        std::fs::write(&script, "import shutil\nshutil.rmtree(\"~\")\n").unwrap();
        let command = cmd(&["python3", script.to_str().unwrap()]);
        assert_eq!(referenced_script(&command), Some(script.clone()));
        let outcomes = scan_command(&command, &Protect::default()).unwrap();
        assert_eq!(outcomes.len(), 2);
        assert!(blocking(&outcomes, Mode::Default).is_some());
        // Inline code has no referenced script.
        assert_eq!(referenced_script(&cmd(&["bash", "-c", "echo hi"])), None);
        assert_eq!(referenced_script(&cmd(&["echo", "hi"])), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
