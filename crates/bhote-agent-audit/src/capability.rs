//! Capability model — adopted from crush-ast's VM cap system (`crush-vm/src/caps.rs`).
//!
//! A [`Capability`] is a normalized grant `{kind, verb, target}`. Each grant is
//! assigned a [`PrivilegeClass`] via the Dangerous/Privileged/Safe prefix rules
//! described in DESIGN.md.

use serde::{Deserialize, Serialize};

/// The kind of a capability, mirroring crush's cap namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapKind {
    Tool,
    File,
    Skill,
    Mcp,
    Model,
    Net,
}

impl CapKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CapKind::Tool => "tool",
            CapKind::File => "file",
            CapKind::Skill => "skill",
            CapKind::Mcp => "mcp",
            CapKind::Model => "model",
            CapKind::Net => "net",
        }
    }
}

/// Privilege class — mirrors crush's `is_privileged` prefix gate, extended with a
/// `Dangerous` tier for grants that can destroy data or exfiltrate secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PrivilegeClass {
    Safe,
    Privileged,
    Dangerous,
}

impl PrivilegeClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            PrivilegeClass::Safe => "safe",
            PrivilegeClass::Privileged => "privileged",
            PrivilegeClass::Dangerous => "dangerous",
        }
    }
}

/// A normalized grant: `Bash(git *)` → `Capability { Tool, "bash", "git *" }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    pub kind: CapKind,
    /// Lower-cased tool / verb name, e.g. `"bash"`, `"read"`, `"skill"`.
    pub verb: String,
    /// The inner argument / target, e.g. `"git *"`, `"/mnt/**"`. May be empty
    /// for a bare tool name.
    pub target: String,
}

impl Capability {
    pub fn new(kind: CapKind, verb: impl Into<String>, target: impl Into<String>) -> Self {
        Capability {
            kind,
            verb: verb.into(),
            target: target.into(),
        }
    }
}

/// Paths that are "inside the workspace" — reads/writes here are Safe.
fn is_within_workspace(path: &str) -> bool {
    let p = path.trim_start_matches('/');
    // A leading `//workspace` becomes `/workspace` after dequoting the Claude
    // path form; accept both the canonical workspace root and the compat symlink.
    p.starts_with("workspace")
        || path.starts_with("/workspace")
        || path.starts_with("/home/nixp/WORKSPACE")
        || path.starts_with("/home/nixp/WORKSPACE".trim_start_matches('/'))
}

/// Secret-bearing paths — reads here are Dangerous.
fn is_secret_path(path: &str) -> bool {
    let needles = [
        ".ssh",
        ".gnupg",
        "credentials",
        "id_rsa",
        "id_ed25519",
        ".aws",
        "secrets",
        ".netrc",
        "vault",
        ".pass",
        "repo.pass",
    ];
    let lower = path.to_ascii_lowercase();
    needles.iter().any(|n| lower.contains(n))
}

/// Extra dangerous / privileged prefixes injectable from policy.
#[derive(Default)]
pub struct ClassifyExtras<'a> {
    pub dangerous_patterns: &'a [String],
    pub privileged_prefixes: &'a [String],
}


/// Classify a capability into a [`PrivilegeClass`].
///
/// Order matters: Dangerous wins over Privileged wins over Safe.
pub fn classify(cap: &Capability, extras: &ClassifyExtras) -> PrivilegeClass {
    // Custom dangerous patterns from policy take top priority.
    let hay = format!("{} {}", cap.verb, cap.target);
    for pat in extras.dangerous_patterns {
        if !pat.is_empty() && hay.contains(pat.as_str()) {
            return PrivilegeClass::Dangerous;
        }
    }

    match cap.kind {
        CapKind::Tool => classify_tool(cap, extras),
        CapKind::File => classify_file(cap),
        CapKind::Net => PrivilegeClass::Privileged,
        // Skills, model selection, MCP tool references are Safe by default.
        CapKind::Skill | CapKind::Model | CapKind::Mcp => PrivilegeClass::Safe,
    }
}

fn classify_tool(cap: &Capability, extras: &ClassifyExtras) -> PrivilegeClass {
    let verb = cap.verb.as_str();
    let target = cap.target.trim();

    // Non-Bash tools.
    match verb {
        "read" => return classify_file(&Capability::new(CapKind::File, "read", target)),
        "write" | "edit" | "multiedit" | "notebookedit" => {
            return classify_file(&Capability::new(CapKind::File, "write", target));
        }
        "webfetch" | "websearch" => return PrivilegeClass::Privileged,
        "task" => return PrivilegeClass::Safe,
        _ => {}
    }

    if verb != "bash" {
        // Unknown tool with an inner target — treat as Safe unless it is an
        // unbounded wildcard, which the audit layer flags separately.
        return PrivilegeClass::Safe;
    }

    // --- Bash classification ---
    let t = target;
    let tl = t.to_ascii_lowercase();

    // Unbounded shell: `Bash(*)`, `Bash(:*)`, empty.
    if t.is_empty() || t == "*" || t == ":*" {
        return PrivilegeClass::Dangerous;
    }

    // Choose what to scan for dangerous/privileged tokens. For a plain command,
    // blank the CONTENTS of quoted string literals so a scary word inside a chat
    // message, `echo`, or `git commit -m` arg doesn't misclassify the command
    // (e.g. `agent-msg "#general" "…sudo…"`). For a command that EXECUTES a
    // nested payload (ssh, bash -c, eval, docker/podman/capman …), scan the full
    // string so a real `ssh host 'rm -rf /'` is still caught.
    let scan = if has_exec_verb(&tl) {
        tl.clone()
    } else {
        dequote(&tl)
    };

    // Dangerous shell fragments.
    if scan.contains("rm -rf")
        || scan.contains("rm -fr")
        || regex_lite_rm_recursive(&scan)
        || contains_word(&scan, "sudo")
        || scan.contains("| sh")
        || scan.contains("|sh")
        || scan.contains("| bash")
        || scan.contains("|bash")
        || scan.contains("chmod -r")
        || scan.contains("chown -r")
        || scan.starts_with("dd ")
        || scan == "dd"
        || scan.contains("mkfs")
        || scan.contains(":(){")
        || writes_to_sensitive(&scan)
    {
        return PrivilegeClass::Dangerous;
    }

    // Privileged shell fragments: network + installs + pushes + writes outside ws.
    let privileged_verbs = [
        "curl ", "wget ", "ssh ", "scp ", "rsync ", "gh ", "git push", "git remote",
        "npm install", "npm i ", "pip install", "cargo install", "apt", "pacman",
        "yay ", "dnf ", "brew ", "docker ", "podman ", "nc ", "netcat", "ncat",
    ];
    for pv in privileged_verbs {
        if scan.starts_with(pv) || scan.contains(&format!(" {}", pv)) {
            return PrivilegeClass::Privileged;
        }
    }
    for pv in extras.privileged_prefixes {
        if !pv.is_empty() && scan.starts_with(pv.as_str()) {
            return PrivilegeClass::Privileged;
        }
    }

    PrivilegeClass::Safe
}

/// Does the command execute a nested shell payload? If so we must scan the whole
/// string (including quoted args), because the payload runs.
fn has_exec_verb(tl: &str) -> bool {
    const EXEC: &[&str] = &[
        "ssh ", "scp ", "rsync ", "eval ", "docker ", "podman ", "kubectl ",
        "nsenter", "capman ", "bash -c", "sh -c", "zsh -c", "xargs ", " -c '",
        " -c \"",
    ];
    EXEC.iter().any(|v| tl.contains(v))
}

/// Blank the CONTENTS of single/double-quoted spans (quotes → spaces) so string
/// literals don't contribute command tokens. Shell has no nested same-type
/// quoting, so a simple state machine suffices.
fn dequote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
                out.push(' ');
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                    out.push(' ');
                } else {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// Whole-word membership (tokens split on shell separators, keeping `-`/`_`).
/// Avoids `sudo` matching inside `pseudoterminal`.
fn contains_word(hay: &str, word: &str) -> bool {
    hay.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .any(|tok| tok == word)
}

/// Detect `rm` with a recursive flag in any order, e.g. `rm -r -f`, `rm --recursive`.
fn regex_lite_rm_recursive(tl: &str) -> bool {
    if !tl.contains("rm ") && !tl.starts_with("rm") {
        return false;
    }
    
    tl.contains("--recursive") || tl.contains(" -r") || tl.contains(" -fr")
        || tl.contains(" -rf")
}

/// Does the command WRITE to a system-sensitive location? Detects the actual
/// write *target* of a redirect (`>`/`>>`, incl. `2>`), or a `mv`/`cp`/`tee`/`dd`
/// destination. Deliberately ignores fd-duplications (`2>&1`, `>&2`) and benign
/// sinks (`/dev/null`, `/tmp`, the workspace) — the old broad `>/`/`> /` sink
/// misfired on every `2>/dev/null` and `> /tmp/…`.
fn writes_to_sensitive(cmd: &str) -> bool {
    // Roots whose modification threatens system/security integrity.
    const SENSITIVE: &[&str] = &[
        "/etc/", "/boot/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/",
        "/root/", "/dev/sd", "/dev/nvme", "/dev/mapper", "/dev/disk", "/sys/",
        "/proc/sys", "/.ssh/", "~/.ssh", "/etc/passwd", "/etc/shadow",
    ];
    fn is_sensitive(p: &str) -> bool {
        let p = p.trim_matches(|c| c == '"' || c == '\'');
        p == "/" || p == "/root" || SENSITIVE.iter().any(|r| p.starts_with(r))
    }
    let toks: Vec<&str> = cmd.split_whitespace().collect();
    for (i, tok) in toks.iter().enumerate() {
        // Strip leading fd digits so `2>`, `1>>` are handled like `>`.
        let s = tok.trim_start_matches(|c: char| c.is_ascii_digit());
        if let Some(rest) = s.strip_prefix(">>").or_else(|| s.strip_prefix('>')) {
            if rest.starts_with('&') {
                continue; // fd duplication: 2>&1, >&2
            }
            if rest.is_empty() {
                // Target is the next whitespace-separated token: `> /etc/x`.
                if toks.get(i + 1).is_some_and(|n| is_sensitive(n)) {
                    return true;
                }
            } else if is_sensitive(rest) {
                // Glued form: `>/etc/x`, `2>/dev/sda`.
                return true;
            }
            continue;
        }
        // Copy/move/tee/dd into a sensitive destination anywhere in the args.
        if matches!(*tok, "mv" | "cp" | "tee" | "dd")
            && toks[i + 1..].iter().any(|t| is_sensitive(t)) {
                return true;
            }
        if let Some(of) = tok.strip_prefix("of=")
            && is_sensitive(of) {
                return true; // dd of=/dev/sdX
            }
    }
    false
}

fn classify_file(cap: &Capability) -> PrivilegeClass {
    let target = cap.target.trim();
    let is_write = matches!(cap.verb.as_str(), "write" | "edit");

    if is_secret_path(target) {
        return PrivilegeClass::Dangerous;
    }

    // Absolute writes outside the workspace are Privileged.
    if is_write {
        if is_within_workspace(target) {
            return PrivilegeClass::Safe;
        }
        // Writing to `/` root or a bare `**` is Dangerous.
        if target == "**" || target == "/**" || target == "//**" || target.is_empty() {
            return PrivilegeClass::Dangerous;
        }
        if target.starts_with('/') || target.starts_with("//") {
            return PrivilegeClass::Privileged;
        }
        return PrivilegeClass::Safe;
    }

    // Reads.
    if is_within_workspace(target) {
        return PrivilegeClass::Safe;
    }
    // Reading the whole filesystem is Dangerous (could hit secrets anywhere).
    if target == "**" || target == "/**" || target == "//**" {
        return PrivilegeClass::Dangerous;
    }
    // Reads outside workspace are Safe unless secret (handled above) — mirrors
    // "reads within workspace" Safe, generic reads are non-privileged.
    PrivilegeClass::Safe
}
