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
//! The child environment is scrubbed default-deny in every mode
//! (see `env_scrub`): synthetic `PATH` plus `--env-allow`
//! passthroughs declared by name. `off` skips the scan, not the
//! scrub.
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

fn prog_basename(prog: &str) -> String {
    Path::new(prog)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| prog.to_string())
}

/// `python`, `python3`, `python3.11`, `pypy3`, … (not `python-config`).
fn is_python(base: &str) -> bool {
    for prefix in ["python", "pypy"] {
        if let Some(rest) = base.strip_prefix(prefix) {
            return rest.is_empty()
                || (rest.starts_with(|c: char| c.is_ascii_digit())
                    && rest.chars().all(|c| c.is_ascii_digit() || c == '.'));
        }
    }
    false
}

fn is_interpreter(base: &str) -> bool {
    INTERPRETERS.contains(&base) || is_python(base)
}

/// Resolve a JS module argument (`--require ./register`) to a file,
/// trying the usual extensions for path-like specifiers.
fn resolve_js_module(value: &str) -> Option<PathBuf> {
    let path = PathBuf::from(value);
    if path.is_file() {
        return Some(path);
    }
    if value.starts_with("./") || value.starts_with("../") || value.starts_with('/') {
        for ext in ["js", "cjs", "mjs", "ts", "mts", "cts"] {
            let cand = path.with_extension(ext);
            if cand.is_file() {
                return Some(cand);
            }
        }
        for index in ["index.js", "index.cjs", "index.mjs", "index.ts"] {
            let cand = path.join(index);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Resolve `python -m pkg.mod` to `pkg/mod.py` or `pkg/mod/__init__.py`
/// under the current directory or a `PYTHONPATH` entry. Stdlib modules
/// resolve to nothing here and are not scanned.
fn resolve_python_module(module: &str, pythonpath: Option<&str>) -> Option<PathBuf> {
    let rel = module.replace('.', "/");
    let mut dirs: Vec<PathBuf> = vec![PathBuf::from(".")];
    if let Some(pp) = pythonpath {
        dirs.extend(pp.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
    }
    for dir in dirs {
        for cand in [
            dir.join(format!("{rel}.py")),
            dir.join(&rel).join("__init__.py"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Flag tables for one interpreter family. Flags that take a value
/// must consume it, or the value is mistaken for the script (and the
/// real script after it is never scanned): `python3 -W ignore s.py`,
/// `node --require x s.js`.
struct FlagSpec {
    /// Short flags whose value is the rest of the cluster or the next
    /// argument (`-W ignore`, `-Wignore`).
    value_short: &'static [char],
    /// Long flags taking `--flag value` or `--flag=value`.
    value_long: &'static [&'static str],
    /// Value flags naming a module/file that also executes and should
    /// be scanned (`--require`, `--rcfile`, …), as (short, long) names.
    extra_short: &'static [char],
    extra_long: &'static [&'static str],
    /// Inline-code flags: no script file, the command-line scan covers
    /// it (`-c`, `-e`, `--eval`).
    inline_short: &'static [char],
    inline_long: &'static [&'static str],
}

fn flag_spec(base: &str) -> FlagSpec {
    if is_python(base) {
        FlagSpec {
            value_short: &['W', 'X'],
            value_long: &["--check-hash-based-pycs"],
            extra_short: &[],
            extra_long: &[],
            inline_short: &['c'],
            inline_long: &[],
        }
    } else if base == "node" {
        FlagSpec {
            value_short: &['r', 'C'],
            value_long: &[
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "--conditions",
                "--env-file",
                "--max-old-space-size",
                "--max-semi-space-size",
                "--stack-size",
                "--title",
                "--input-type",
                "--test-reporter",
                "--test-name-pattern",
            ],
            extra_short: &['r'],
            extra_long: &["--require", "--import", "--loader", "--experimental-loader"],
            inline_short: &['e', 'p'],
            inline_long: &["--eval", "--print"],
        }
    } else if base == "deno" {
        FlagSpec {
            value_short: &[],
            value_long: &[
                "--config",
                "--import-map",
                "--lock",
                "--cert",
                "--env-file",
                "--conditions",
                "--node-modules-dir",
                "--vendor",
                "--output",
                "--target",
                "--include",
                "--exclude",
                "--filter",
                "--reporter",
                "--seed",
                "--parallel",
                "--jobs",
            ],
            extra_short: &[],
            extra_long: &[],
            inline_short: &[],
            inline_long: &[],
        }
    } else if base == "bun" {
        FlagSpec {
            value_short: &['r'],
            value_long: &[
                "--cwd",
                "--env-file",
                "--preload",
                "--require",
                "--conditions",
                "--main-fields",
                "--extension-order",
                "--tsconfig-override",
                "--define",
                "--external",
                "--target",
                "--outdir",
                "--root",
                "--port",
                "--hostname",
            ],
            extra_short: &['r'],
            extra_long: &["--preload", "--require"],
            inline_short: &['e'],
            inline_long: &["--eval"],
        }
    } else if base == "fish" {
        FlagSpec {
            value_short: &['C'],
            value_long: &["--init-command", "--features"],
            extra_short: &[],
            extra_long: &[],
            inline_short: &['c'],
            inline_long: &["--command"],
        }
    } else {
        // bash / sh / zsh
        FlagSpec {
            value_short: &['o', 'O'],
            value_long: &["--rcfile", "--init-file"],
            extra_short: &[],
            extra_long: &["--rcfile", "--init-file"],
            inline_short: &['c'],
            inline_long: &[],
        }
    }
}

/// Parse interpreter arguments: returns (main script, extra executed
/// files). `args` is everything after the interpreter name (and after
/// a deno/bun subcommand, handled by the caller).
fn parse_interpreter_args(
    base: &str,
    args: &[String],
    pythonpath: Option<&str>,
) -> (Option<PathBuf>, Vec<PathBuf>) {
    let spec = flag_spec(base);
    let mut extras: Vec<PathBuf> = Vec::new();
    let note_extra = |value: &str, extras: &mut Vec<PathBuf>| {
        if let Some(p) = resolve_js_module(value).or_else(|| {
            let p = PathBuf::from(value);
            p.is_file().then_some(p)
        }) && !extras.contains(&p)
        {
            extras.push(p);
        }
    };
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            // Everything after `--` is the script, even if flag-like.
            let main = args.get(i + 1).map(PathBuf::from).filter(|p| p.is_file());
            return (main, extras);
        }
        if arg == "-" {
            return (None, extras); // script from stdin
        }
        if is_python(base) && (arg == "-m" || (arg.starts_with("-m") && arg.len() > 2)) {
            // `python3 -m module`: the module file is the script.
            let module = if arg == "-m" {
                args.get(i + 1).map(String::as_str)
            } else {
                Some(&arg[2..])
            };
            let main = module.and_then(|m| resolve_python_module(m, pythonpath));
            return (main, extras);
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_string())),
                None => (arg.clone(), None),
            };
            if spec.inline_long.contains(&name.as_str()) {
                return (None, extras);
            }
            if spec.value_long.contains(&name.as_str()) {
                let (value, consumed) = match attached {
                    Some(v) => (Some(v), 1),
                    None => (args.get(i + 1).cloned(), 2),
                };
                if spec.extra_long.contains(&name.as_str())
                    && let Some(v) = &value
                {
                    note_extra(v, &mut extras);
                }
                i += consumed;
                continue;
            }
            // Boolean or unknown long flag: `--flag=value` carries its
            // value; a bare unknown flag is assumed boolean (the
            // known value-taking flags are tabled above).
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            // Short-flag cluster, e.g. `-uW ignore`, `-r ./x.js`.
            let cluster: Vec<char> = arg[1..].chars().collect();
            let mut consumed_next = false;
            let mut inline = false;
            for (pos, ch) in cluster.iter().enumerate() {
                if spec.inline_short.contains(ch) {
                    inline = true;
                    break;
                }
                if spec.value_short.contains(ch) {
                    let rest: String = cluster[pos + 1..].iter().collect();
                    let value = if rest.is_empty() {
                        consumed_next = true;
                        args.get(i + 1).cloned()
                    } else {
                        Some(rest.trim_start_matches('=').to_string())
                    };
                    if spec.extra_short.contains(ch)
                        && let Some(v) = &value
                    {
                        note_extra(v, &mut extras);
                    }
                    break;
                }
                // Boolean short flag; keep scanning the cluster.
            }
            if inline {
                return (None, extras);
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        // First non-flag argument is the script.
        let path = PathBuf::from(arg);
        return (path.is_file().then_some(path), extras);
    }
    (None, extras)
}

/// Skip `env`/`sudo` wrappers: `env bash script.sh` and
/// `env FOO=1 python3 -W ignore s.py` must not bypass interpreter
/// detection. Returns the remaining command and any `PYTHONPATH`
/// assignment seen on the way (for `python -m` resolution).
fn unwrap_wrappers(command: &[String]) -> (Vec<String>, Option<String>) {
    let mut rest: Vec<String> = command.to_vec();
    let mut pythonpath: Option<String> = None;
    loop {
        let Some((prog, args)) = rest.split_first() else {
            return (rest, pythonpath);
        };
        let base = prog_basename(prog);
        let mut i = 0;
        let mut split_string: Option<Vec<String>> = None;
        match base.as_str() {
            "env" => {
                while i < args.len() {
                    let a = args[i].as_str();
                    if a == "--" {
                        i += 1;
                        break;
                    } else if matches!(a, "-u" | "--unset" | "-C" | "--chdir") {
                        i += 2;
                    } else if a == "-S" || a == "--split-string" {
                        // env -S 'python3 script.py' …
                        if let Some(v) = args.get(i + 1) {
                            split_string = Some(v.split_whitespace().map(str::to_string).collect());
                        }
                        i += 2;
                        break;
                    } else if let Some(v) = a
                        .strip_prefix("--split-string=")
                        .or_else(|| a.strip_prefix("-S").filter(|v| !v.is_empty()))
                    {
                        split_string = Some(v.split_whitespace().map(str::to_string).collect());
                        i += 1;
                        break;
                    } else if a.starts_with('-') {
                        i += 1;
                    } else if let Some((name, value)) = a.split_once('=')
                        && !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        if name == "PYTHONPATH" {
                            pythonpath = Some(value.to_string());
                        }
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            "sudo" => {
                while i < args.len() {
                    let a = args[i].as_str();
                    if a == "--" {
                        i += 1;
                        break;
                    } else if matches!(
                        a,
                        "-u" | "-g" | "-h" | "-p" | "-C" | "-D" | "-R" | "-T" | "-t" | "-U"
                    ) {
                        i += 2;
                    } else if a.starts_with('-') {
                        i += 1;
                    } else if let Some((name, value)) = a.split_once('=')
                        && !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        if name == "PYTHONPATH" {
                            pythonpath = Some(value.to_string());
                        }
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => return (rest, pythonpath),
        }
        let mut next: Vec<String> = split_string.unwrap_or_default();
        next.extend(args[i.min(args.len())..].iter().cloned());
        if next.is_empty() {
            return (next, pythonpath);
        }
        rest = next;
    }
}

fn referenced_scripts_inner(command: &[String], pythonpath: Option<&str>) -> Vec<PathBuf> {
    let (command, wrapper_pythonpath) = unwrap_wrappers(command);
    let pythonpath = wrapper_pythonpath.as_deref().or(pythonpath);
    let Some((prog, args)) = command.split_first() else {
        return Vec::new();
    };
    let base = prog_basename(prog);
    if is_interpreter(&base) {
        // deno/bun take a subcommand before the script:
        // `deno run script.ts`, `bun run script.ts`.
        let args: &[String] = if base == "deno" || base == "bun" {
            let mut i = 0;
            // Global boolean flags may precede the subcommand.
            while i < args.len() && args[i].starts_with('-') {
                i += 1;
            }
            match args.get(i).map(String::as_str) {
                Some("run" | "test" | "bench" | "compile") => &args[i + 1..],
                // `deno eval …` / `deno repl` / `deno task …`: no
                // script file (inline code is command-line scanned).
                Some("eval" | "repl" | "task") if base == "deno" => return Vec::new(),
                _ => args,
            }
        } else {
            args
        };
        let (main, extras) = parse_interpreter_args(&base, args, pythonpath);
        let mut out: Vec<PathBuf> = Vec::new();
        if let Some(main) = main {
            out.push(main);
        }
        for extra in extras {
            if !out.contains(&extra) {
                out.push(extra);
            }
        }
        return out;
    }
    let path = PathBuf::from(prog);
    if path.is_file() && is_executable(&path) {
        return vec![path];
    }
    Vec::new()
}

/// Every script file a command will execute: the main script of a
/// known interpreter (through `env`/`sudo` wrappers, flag values,
/// `python -m`, and deno/bun subcommands), any preload/require
/// modules, or a direct executable path. Inline code (`bash -c …`,
/// `python3 -c …`) has no script file — the command-line scan
/// covers it.
pub fn referenced_scripts(command: &[String]) -> Vec<PathBuf> {
    let pythonpath = std::env::var("PYTHONPATH").ok();
    referenced_scripts_inner(command, pythonpath.as_deref())
}

/// The main script file a command points at, if any.
#[cfg(test)]
pub fn referenced_script(command: &[String]) -> Option<PathBuf> {
    referenced_scripts(command).into_iter().next()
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
    for script in referenced_scripts(command) {
        let Some(content) = guards::read_text_file(&script)? else {
            // A binary "script" cannot be vetted as text; the
            // command-line scan is the only check for it (as the
            // original did for non-script executables it could not
            // read as text). Other referenced scripts still scan.
            continue;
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

    #[test]
    fn flag_values_env_and_deno_do_not_bypass_script_scan() {
        let dir =
            std::env::temp_dir().join(format!("bhote-safe-exec-flags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pkg")).unwrap();
        let script = dir.join("install.py");
        std::fs::write(&script, "import shutil\nshutil.rmtree(\"~\")\n").unwrap();
        let s = script.to_str().unwrap();
        let shell = dir.join("setup.sh");
        std::fs::write(&shell, "rm -rf $HOME\n").unwrap();
        let sh = shell.to_str().unwrap();
        let main_js = dir.join("main.js");
        std::fs::write(&main_js, "console.log(1)\n").unwrap();
        let preload = dir.join("preload.js");
        std::fs::write(&preload, "require('fs').rmSync('~', {recursive:true})\n").unwrap();
        let ts = dir.join("app.ts");
        std::fs::write(
            &ts,
            "await Deno.remove(Deno.env.get('HOME')!, {recursive:true})\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("pkg/mod.py"),
            "import shutil\nshutil.rmtree('~')\n",
        )
        .unwrap();
        std::fs::write(dir.join("pkg/__init__.py"), "").unwrap();

        // Flag values are consumed, not mistaken for the script.
        assert_eq!(
            referenced_script(&cmd(&["python3", "-W", "ignore", s])),
            Some(script.clone())
        );
        assert_eq!(
            referenced_script(&cmd(&["python3", "-Wignore", "-u", s])),
            Some(script.clone())
        );
        assert_eq!(
            referenced_script(&cmd(&["python3.11", "--", s])),
            Some(script.clone())
        );
        // node --require: main script first, preload also scanned.
        let node_cmd = cmd(&[
            "node",
            "--require",
            preload.to_str().unwrap(),
            main_js.to_str().unwrap(),
        ]);
        assert_eq!(
            referenced_scripts(&node_cmd),
            vec![main_js.clone(), preload.clone()]
        );
        let outcomes = scan_command(&node_cmd, &Protect::default()).unwrap();
        assert!(blocking(&outcomes, Mode::Default).is_some());
        // python -m resolves through PYTHONPATH.
        assert_eq!(
            referenced_scripts_inner(
                &cmd(&["python3", "-W", "ignore", "-m", "pkg.mod"]),
                Some(dir.to_str().unwrap())
            ),
            vec![dir.join("pkg/mod.py")]
        );
        // env / sudo wrappers do not hide the interpreter.
        assert_eq!(
            referenced_script(&cmd(&["env", "bash", sh])),
            Some(shell.clone())
        );
        assert_eq!(
            referenced_script(&cmd(&["env", "-i", "FOO=1", "python3", s])),
            Some(script.clone())
        );
        assert_eq!(
            referenced_script(&cmd(&["sudo", "-u", "root", "bash", sh])),
            Some(shell.clone())
        );
        let outcomes = scan_command(&cmd(&["env", "bash", sh]), &Protect::default()).unwrap();
        assert!(blocking(&outcomes, Mode::Default).is_some());
        // deno/bun subcommands, with flag values before the script.
        assert_eq!(
            referenced_script(&cmd(&["deno", "run", ts.to_str().unwrap()])),
            Some(ts.clone())
        );
        assert_eq!(
            referenced_script(&cmd(&[
                "deno",
                "run",
                "--allow-read=/tmp",
                "--config",
                "deno.json",
                ts.to_str().unwrap()
            ])),
            Some(ts.clone())
        );
        assert_eq!(
            referenced_script(&cmd(&["bun", "run", main_js.to_str().unwrap()])),
            Some(main_js.clone())
        );
        // Inline code still has no script, even after flag values.
        assert_eq!(
            referenced_script(&cmd(&["python3", "-W", "ignore", "-c", "print(1)"])),
            None
        );
        assert_eq!(referenced_script(&cmd(&["deno", "eval", "1+1"])), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
