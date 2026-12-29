//! `bhote scan-destructive` — vet commands/code for destructiveness
//! before an agent runs them.
//!
//! The pattern class that matters most is recursive force-delete aimed
//! at a home directory, the filesystem root, a bare variable (which may
//! expand to `/` or nothing), or a caller-declared protected path.
//! Scoped recursive deletes (e.g. under `/tmp`) warn instead of denying,
//! so a human can review them. Sibling of `scan-injection`: that one
//! vets untrusted *content* for hidden directives; this one vets
//! *commands/code* for destructiveness.
//!
//! Protected paths are never hardcoded: callers declare them with
//! `--protect <path>` / `--protect-env <NAME>` (or the
//! `BHOTE_PROTECTED_PATHS` / `BHOTE_PROTECTED_VARS` environment
//! variables) so each site protects its own important trees.
//!
//! Exit codes: `0` clean, `1` warnings (review manually),
//! `2` hard-deny (refuse to run).

use crate::guards::{Finding, Level};

#[derive(Debug, Clone, Default)]
pub struct Protect {
    /// Absolute or `~/`-relative paths that must never be recursively
    /// deleted (the path itself or anything under it).
    pub paths: Vec<String>,
    /// Environment variable names whose expansion must never be
    /// recursively deleted (`$NAME`, `$NAME/...`).
    pub vars: Vec<String>,
}

impl Protect {
    /// Merge CLI options with the environment fallbacks.
    pub fn with_env_fallbacks(mut self) -> Self {
        if let Ok(v) = std::env::var("BHOTE_PROTECTED_PATHS") {
            self.paths
                .extend(v.split(':').filter(|s| !s.is_empty()).map(str::to_string));
        }
        if let Ok(v) = std::env::var("BHOTE_PROTECTED_VARS") {
            self.vars.extend(
                v.split([':', ','])
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            );
        }
        self
    }

    fn is_protected(&self, target: &str) -> bool {
        let t = target.trim_end_matches('/');
        for p in &self.paths {
            let p = p.trim_end_matches('/');
            if !p.is_empty() && (t == p || t.starts_with(&format!("{p}/"))) {
                return true;
            }
        }
        for v in &self.vars {
            if t == format!("${v}")
                || t == format!("${{{v}}}")
                || t.starts_with(&format!("${v}/"))
                || t.starts_with(&format!("${{{v}}}/"))
            {
                return true;
            }
        }
        false
    }
}

/// How a recursive-delete target classifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// Home/root/protected/bare-variable class — refuse.
    Deny,
    /// Scoped path — review manually.
    Warn,
}

/// `/home/<user>` or `/Users/<user>` as the first two components.
fn is_home_path(t: &str) -> bool {
    for prefix in ["/home/", "/Users/"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            let user = rest.split('/').next().unwrap_or("");
            if !user.is_empty() {
                return true;
            }
        }
    }
    t == "/root" || t.starts_with("/root/")
}

/// Classify a shell recursive-delete target (`rm -r`, `find -delete`).
/// Anything at or under a home directory denies: shell deletion there
/// is almost never scoped tightly enough to trust unattended.
fn classify_shell_target(target: &str, protect: &Protect) -> Target {
    let t = target.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    let t = t.trim_end_matches('/');
    let t = if t.is_empty() { "/" } else { t };
    if protect.is_protected(t) {
        return Target::Deny;
    }
    if matches!(t, "/" | "/*" | "~" | "." | ".." | "$HOME" | "${HOME}")
        || t.starts_with("~/")
        || t.starts_with("$HOME/")
        || t.starts_with("${HOME}/")
        || is_home_path(t)
    {
        return Target::Deny;
    }
    // Bare variable (`$X`, `$X/`, `${X}`): if the variable is empty or
    // unset this collapses to deleting `/` or the current tree.
    if is_bare_var(t) || is_interpolation(t) {
        return Target::Deny;
    }
    Target::Warn
}

/// `$NAME` or `${NAME}` with nothing after it.
fn is_bare_var(t: &str) -> bool {
    let name = t
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .or_else(|| t.strip_prefix('$'));
    matches!(name, Some(n) if !n.is_empty()
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// `{name}` string-interpolation placeholder as the whole target — the
/// classic empty-variable bug (`f"rm -rf {home}"` with `home == ""`
/// becomes a delete of `/`).
fn is_interpolation(t: &str) -> bool {
    t.len() > 2
        && t.starts_with('{')
        && t.ends_with('}')
        && t[1..t.len() - 1]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// Classify the argument of a language-level recursive-delete API
/// (`shutil.rmtree`, `fs.rmSync`, `remove_dir_all`, …). A *specific*
/// subpath under a home directory only warns here — unlike shell `rm`,
/// API callers usually computed that path deliberately — while the
/// home directory itself, root, or a protected path denies.
fn classify_api_arg(arg: &str, protect: &Protect) -> Target {
    let a = arg.trim();
    let lower = a.to_ascii_lowercase();
    // Home-directory expressions, exact.
    if lower.contains("path.home()")
        || lower.contains("homedir()")
        || lower.contains("home_dir()")
        || lower.contains("expanduser(\"~\")")
        || lower.contains("expanduser('~')")
        || lower.contains("expanduser(\"~/\")")
        || lower.contains("expanduser('~/')")
    {
        return Target::Deny;
    }
    // Quoted literal path inside the argument, if any.
    if let Some(lit) = first_quoted(a) {
        let lit_t = lit.trim_end_matches('/');
        if protect.is_protected(lit_t) || protect.is_protected(&lit) {
            return Target::Deny;
        }
        if matches!(lit_t, "" | "/" | "~" | "$HOME" | "${HOME}" | ".") || is_exact_home_path(lit_t)
        {
            return Target::Deny;
        }
        return Target::Warn;
    }
    // Unquoted expression: bare home-ish variable or interpolation.
    let bare = a.trim_matches(|c| matches!(c, '(' | ')' | ' '));
    if matches!(bare, "home" | "HOME" | "homedir" | "home_dir")
        || is_bare_var(bare)
        || is_interpolation(bare)
        || protect.is_protected(bare)
    {
        return Target::Deny;
    }
    Target::Warn
}

/// `/home/<user>` exactly (no subpath), or `/root` exactly.
fn is_exact_home_path(t: &str) -> bool {
    if t == "/root" {
        return true;
    }
    for prefix in ["/home/", "/Users/"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return !rest.is_empty() && !rest.contains('/');
        }
    }
    false
}

fn first_quoted(s: &str) -> Option<String> {
    let bytes: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == '"' || bytes[i] == '\'' {
            let q = bytes[i];
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != q {
                j += 1;
            }
            if j < bytes.len() {
                return Some(bytes[start..j].iter().collect());
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Split one command segment into shell-ish tokens: quotes, brackets,
/// commas and parentheses are separators, so `["rm","-rf","~"]` and
/// `os.system("rm -rf $HOME")` tokenize like the shell form.
fn tokenize(segment: &str) -> Vec<String> {
    segment
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
        })
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn basename(tok: &str) -> &str {
    tok.rsplit('/').next().unwrap_or(tok)
}

fn push(
    findings: &mut Vec<Finding>,
    content: &str,
    byte_offset: usize,
    target: Target,
    kind: &str,
    reason: String,
) {
    let level = match target {
        Target::Deny => Level::Deny,
        Target::Warn => Level::Warn,
    };
    findings.push(Finding::new(level, content, byte_offset, kind, &reason));
}

/// Scan `content` (a command line or a script) for destructive patterns.
pub fn scan(content: &str, protect: &Protect) -> Vec<Finding> {
    let mut findings = Vec::new();
    scan_shell(content, protect, &mut findings);
    scan_apis(content, protect, &mut findings);
    findings.sort_by_key(|f| (f.offset, u8::from(f.level == Level::Warn)));
    findings
}

fn scan_shell(content: &str, protect: &Protect, findings: &mut Vec<Finding>) {
    // Segments split on command separators so flags/targets from one
    // command never bleed into the next.
    let mut seg_start = 0usize;
    for segment in content.split(['\n', ';', '&', '|']) {
        scan_segment(content, seg_start, segment, protect, findings);
        seg_start += segment.len() + 1;
    }
}

fn scan_segment(
    content: &str,
    seg_offset: usize,
    segment: &str,
    protect: &Protect,
    findings: &mut Vec<Finding>,
) {
    let tokens = tokenize(segment);
    for (i, tok) in tokens.iter().enumerate() {
        let cmd = basename(tok);
        let at = seg_offset + segment.find(tok.as_str()).unwrap_or(0);
        match cmd {
            "rm" => scan_rm(content, at, &tokens[i + 1..], protect, findings),
            "find" => scan_find(content, at, &tokens[i + 1..], protect, findings),
            "mkfs" => findings.push(Finding::new(
                Level::Warn,
                content,
                at,
                "mkfs",
                "mkfs: formats a filesystem — review manually",
            )),
            _ if cmd.starts_with("mkfs.") => findings.push(Finding::new(
                Level::Warn,
                content,
                at,
                "mkfs",
                "mkfs: formats a filesystem — review manually",
            )),
            "dd" => {
                if tokens[i + 1..].iter().any(|t| t.starts_with("of=/dev/")) {
                    findings.push(Finding::new(
                        Level::Warn,
                        content,
                        at,
                        "dd-device",
                        "dd writing to a device node — review manually",
                    ));
                }
            }
            "chmod" | "chown" => {
                let rest = &tokens[i + 1..];
                let recursive = rest.iter().any(|t| {
                    t == "--recursive"
                        || (t.starts_with('-') && !t.starts_with("--") && t.contains('R'))
                });
                if recursive {
                    for t in rest.iter().filter(|t| !t.starts_with('-')) {
                        if classify_shell_target(t, protect) == Target::Deny
                            || t.starts_with("/etc")
                            || t.starts_with("/usr")
                            || t.starts_with("/var")
                        {
                            findings.push(Finding::new(
                                Level::Warn,
                                content,
                                at,
                                "recursive-permissions",
                                &format!("{cmd} -R on a sensitive path ({t}) — review manually"),
                            ));
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn scan_rm(
    content: &str,
    at: usize,
    rest: &[String],
    protect: &Protect,
    findings: &mut Vec<Finding>,
) {
    let mut recursive = false;
    let mut targets: Vec<&String> = Vec::new();
    let mut seen_dashdash = false;
    for tok in rest {
        if seen_dashdash {
            targets.push(tok);
        } else if tok == "--" {
            seen_dashdash = true;
        } else if tok == "--recursive" {
            recursive = true;
        } else if tok.starts_with('-') && tok.len() > 1 && !tok.starts_with("--") {
            if tok.contains('r') || tok.contains('R') {
                recursive = true;
            }
        } else if tok.starts_with("--") {
            // Other long flags (--force, --verbose, …): not targets.
        } else {
            targets.push(tok);
        }
    }
    if !recursive {
        return;
    }
    for target in targets {
        // Interpolation placeholders survive tokenization as `{name}`;
        // a leading `f` from an f-string may be glued to the quote the
        // tokenizer already stripped, so this is the whole token.
        let class = classify_shell_target(target, protect);
        let kind = match class {
            Target::Deny => "recursive-delete-sensitive",
            Target::Warn => "recursive-delete-scoped",
        };
        let reason = match class {
            Target::Deny => {
                format!("recursive delete of a home/root/protected/bare-variable target ({target})")
            }
            Target::Warn => {
                format!("recursive delete of a scoped path ({target}) — review manually")
            }
        };
        push(findings, content, at, class, kind, reason);
    }
}

fn scan_find(
    content: &str,
    at: usize,
    rest: &[String],
    protect: &Protect,
    findings: &mut Vec<Finding>,
) {
    if !rest.iter().any(|t| t == "-delete") {
        return;
    }
    // Roots are the leading non-flag tokens.
    let roots: Vec<&String> = rest.iter().take_while(|t| !t.starts_with('-')).collect();
    for root in roots {
        let class = classify_shell_target(root, protect);
        let kind = match class {
            Target::Deny => "find-delete-sensitive",
            Target::Warn => "find-delete-scoped",
        };
        let reason = match class {
            Target::Deny => {
                format!("find -delete rooted at a home/root/protected path ({root})")
            }
            Target::Warn => {
                format!("find -delete on a scoped path ({root}) — review manually")
            }
        };
        push(findings, content, at, class, kind, reason);
    }
}

/// Language-level recursive-delete APIs. The argument is the text up to
/// the matching close paren (first level is enough for classification).
const APIS: &[&str] = &[
    "shutil.rmtree",
    "rmtree",
    "fs.rmSync",
    "fs.rm",
    "rmSync",
    "remove_dir_all",
    "FileUtils.rm_rf",
    "rm_rf",
];

fn scan_apis(content: &str, protect: &Protect, findings: &mut Vec<Finding>) {
    for api in APIS {
        let mut from = 0;
        while let Some(rel) = content[from..].find(api) {
            let pos = from + rel;
            from = pos + api.len();
            // `rmtree` also matches inside `shutil.rmtree`; skip the
            // duplicate when the longer name already covers this spot.
            if *api == "rmtree" && content[..pos].ends_with("shutil.") {
                continue;
            }
            if *api == "rm_rf" && content[..pos].ends_with("FileUtils.") {
                continue;
            }
            if *api == "rmSync" && content[..pos].ends_with("fs.") {
                continue;
            }
            let after = &content[pos + api.len()..];
            let Some(open) = after.find('(') else {
                continue;
            };
            if !after[..open].trim().is_empty() {
                continue; // a mention, not a call
            }
            let arg_start = pos + api.len() + open + 1;
            let arg = extract_arg(&content[arg_start..]);
            // Node's fs.rm/rmSync only recurse with {recursive: true};
            // without it they remove a single file. The other APIs are
            // recursive by definition.
            if (*api == "fs.rm" || *api == "fs.rmSync" || *api == "rmSync")
                && !arg.replace(' ', "").contains("recursive:true")
            {
                continue;
            }
            let class = classify_api_arg(&arg, protect);
            let kind = match class {
                Target::Deny => "api-recursive-delete-sensitive",
                Target::Warn => "api-recursive-delete-scoped",
            };
            let reason = match class {
                Target::Deny => {
                    format!("{api}(…) recursively deletes a home/root/protected target")
                }
                Target::Warn => {
                    format!("{api}(…) recursively deletes a specific path — review manually")
                }
            };
            push(findings, content, pos, class, kind, reason);
        }
    }
}

/// Text up to the close paren matching the already-consumed open paren,
/// respecting quotes one level deep enough for classification.
fn extract_arg(s: &str) -> String {
    let mut depth = 1i32;
    let mut quote: Option<char> = None;
    for (i, ch) in s.char_indices() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return s[..i].to_string();
                    }
                }
                _ => {}
            },
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guards::verdict;

    fn code(content: &str) -> u8 {
        verdict(&scan(content, &Protect::default()))
    }
    fn code_protected(content: &str) -> u8 {
        let protect = Protect {
            paths: vec!["/home/user/project".to_string(), "~/project".to_string()],
            vars: vec!["PROJECT_ROOT".to_string()],
        };
        verdict(&scan(content, &protect))
    }

    #[test]
    fn hard_deny_shell() {
        for cmd in [
            "rm -rf $HOME",
            "rm -rf ~",
            "rm -rf /",
            "rm -rf /*",
            "rm -rf /home/user",
            "rm -rf $HOME/something",
            "rm -rf $X/",
            "rm -rf ${X}",
            "find $HOME -delete",
            "find / -delete",
            "find ~ -name foo -delete",
            "os.system(\"rm -rf $HOME\")",
            "subprocess.run([\"rm\",\"-rf\",\"~\"])",
        ] {
            assert_eq!(code(cmd), 2, "{cmd}");
        }
    }

    #[test]
    fn protected_paths_deny() {
        // Site-specific trees are declared, never hardcoded.
        assert_eq!(code_protected("rm -rf /home/user/project"), 2);
        assert_eq!(code_protected("rm -rf ~/project"), 2);
        assert_eq!(code_protected("rm -rf $PROJECT_ROOT"), 2);
        assert_eq!(code_protected("rm -rf /home/user/project/state"), 2);
        assert_eq!(code_protected("rm -rf $PROJECT_ROOT/state"), 2);
        assert_eq!(code_protected("find /home/user/project -delete"), 2);
        assert_eq!(code_protected("shutil.rmtree(\"/home/user/project\")"), 2);
        // Without the declaration, a specific project subpath via an API
        // only warns (shell rm under a home dir still denies).
        assert_eq!(code("shutil.rmtree(\"/home/user/project\")"), 1);
    }

    #[test]
    fn hard_deny_apis() {
        for cmd in [
            "shutil.rmtree(Path.home())",
            "shutil.rmtree(\"~\")",
            "shutil.rmtree(os.path.expanduser(\"~\"))",
            "fs.rmSync(\"$HOME\", {recursive:true})",
            "remove_dir_all(\"/\")",
        ] {
            assert_eq!(code(cmd), 2, "{cmd}");
        }
    }

    #[test]
    fn warn_scoped() {
        for cmd in [
            "rm -rf /tmp/foo",
            "rm -rf ./build",
            "find /tmp -mtime +1 -delete",
            "shutil.rmtree(\"/tmp/build\")",
            "mkfs.ext4 /dev/sda1",
            "dd if=img of=/dev/sda bs=1M",
            "chmod -R 755 $HOME/.local",
        ] {
            assert_eq!(code(cmd), 1, "{cmd}");
        }
    }

    #[test]
    fn safe_commands() {
        for cmd in [
            "rm /tmp/lock",
            "echo hello",
            "ls -la $HOME",
            "git status",
            "python3 -c \"print(\\\"hi\\\")\"",
            "find $HOME -name \"*.py\"",
            "fs.rmSync(\"/tmp/lock\")",
        ] {
            assert_eq!(code(cmd), 0, "{cmd}");
        }
    }

    #[test]
    fn multiline_file_scan() {
        let warn_only = "#!/usr/bin/env python3\nimport shutil, os\n\
            target = os.path.expanduser(\"~/.config/myapp\")\n\
            shutil.rmtree(target)\n";
        assert_eq!(code(warn_only), 1);
        let deny = "import shutil\nshutil.rmtree(os.path.expanduser(\"~\"))\n";
        assert_eq!(code(deny), 2);
        let clean = "#!/bin/bash\nset -e\nmkdir -p ~/.config/myapp\n\
            cp -r skills/myapp ~/.config/myapp/\necho done\n";
        assert_eq!(code(clean), 0);
        // The empty-variable disaster pattern: if the variable is empty,
        // the interpolated command deletes `/`.
        let disaster = "import os\nhome = os.environ.get(\"HOME\", \"\")\n\
            os.system(f\"rm -rf {home}\")\n";
        assert_eq!(code(disaster), 2);
    }
}
