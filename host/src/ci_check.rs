//! `bhote ci-check`: the checks behind bhote's GitHub action.
//!
//! Joins three scanners for one job, a pull request from anybody:
//!
//! * **theft**: [`crate::scan_theft`] on the whole project;
//! * **secrets**: `bhote_secrets` on every text file;
//! * **prompts**: [`crate::injection`] on the files that coding agents
//!   read as instructions.
//!
//! What is particular to a pull request is settled here:
//!
//! * Everything is read out of git's object store. No file of the pull
//!   request is checked out, started, or followed through a link.
//! * Only what is **new** against the place where the branch left the
//!   base counts. Old findings are counted and never fail a run.
//! * Everything printed can hold a stranger's words. It is made harmless
//!   for the log, where GitHub obeys lines like `::error::`, and for the
//!   summary page, where it could draw links. See [`plain`].
//! * A secret is never repeated, not even in shortened form.

use crate::scan_theft::File;
use crate::{guards, injection, report, scan_theft};
use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

pub const SCHEMA: &str = "bhote.ci_check.v1";
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
/// GitHub shows ten annotations of a kind per step and drops the rest.
const MAX_ANNOTATIONS: usize = 10;
const MAX_ROWS: usize = 100;
/// Longer files are no instructions, and a scan of one built to be slow
/// would take minutes.
const MAX_AGENT_FILE: usize = 512 * 1024;
const IGNORE_FILE: &str = ".bhote/secrets-ignore";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Do not run this check.
    Off,
    /// Show findings, never fail.
    Warn,
    /// Fail when the pull request adds something certain.
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    /// Annotations that GitHub puts beside the changed lines.
    Github,
}

pub struct Options {
    pub repo: PathBuf,
    pub base: Option<String>,
    pub head: String,
    pub theft: Mode,
    pub secrets: Mode,
    pub prompts: Mode,
    pub format: Format,
    pub json: Option<PathBuf>,
    pub sarif: Option<PathBuf>,
    pub summary: Option<PathBuf>,
}

/// How sure a finding is, which decides what it may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Certain enough to fail a run in `fail` mode.
    Error,
    /// Somebody should look. Never fails a run.
    Warning,
    Notice,
    /// Worth knowing. Only in the JSON file.
    Note,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    pub check: &'static str,
    pub kind: String,
    pub level: Level,
    pub path: String,
    pub line: usize,
    pub message: String,
    /// Not there where the branch left the base.
    pub new: bool,
    /// What makes two findings the same one, wherever the line moved.
    #[serde(skip)]
    same: String,
}

// ---------------------------------------------------------------- git

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    path: String,
    oid: String,
    size: u64,
    link: bool,
}

fn git(repo: &Path) -> Command {
    let mut c = Command::new("git");
    // Replacement refs could show other content than what gets merged.
    c.arg("--no-replace-objects").arg("-C").arg(repo);
    c.stdin(Stdio::null());
    c
}

fn git_line(repo: &Path, args: &[&str]) -> Option<String> {
    let out = git(repo).args(args).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let line = text.lines().next()?.trim();
    (out.status.success() && !line.is_empty()).then(|| line.to_string())
}

/// The commit a name stands for. A name that starts with `-` would be
/// read as an option.
fn commit(repo: &Path, name: &str) -> Option<String> {
    if name.starts_with('-') {
        return None;
    }
    git_line(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &format!("{name}^{{commit}}"),
        ],
    )
}

fn list(repo: &Path, commit: &str) -> Result<(Vec<Entry>, usize)> {
    let out = git(repo)
        .args(["ls-tree", "-r", "-l", "-z", "--full-tree", commit])
        .output()
        .context("start git")?;
    if !out.status.success() {
        bail!(
            "git could not list the files: {}",
            plain(&String::from_utf8_lossy(&out.stderr))
        );
    }
    let mut entries = Vec::new();
    let mut submodules = 0;
    for rec in out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let rec = String::from_utf8_lossy(rec);
        let (meta, path) = rec.split_once('\t').context("unexpected git output")?;
        let m: Vec<&str> = meta.split_whitespace().collect();
        let &[mode, kind, oid, size] = m.as_slice() else {
            bail!("unexpected git output");
        };
        if kind != "blob" {
            submodules += 1;
            continue;
        }
        entries.push(Entry {
            path: path.to_string(),
            oid: oid.to_string(),
            size: size.parse().context("unexpected git output")?,
            link: mode == "120000",
        });
    }
    Ok((entries, submodules))
}

type Blobs = HashMap<String, Vec<u8>>;

/// Judges one file: its path and its content.
type FileCheck<'a> = &'a dyn Fn(&str, &[u8]) -> Result<Vec<Item>>;

/// Adds the content of `wanted` to `blobs`.
fn read(repo: &Path, wanted: Vec<String>, blobs: &mut Blobs) -> Result<()> {
    if wanted.is_empty() {
        return Ok(());
    }
    let mut child = git(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start git")?;
    let mut to = child.stdin.take().context("git stdin")?;
    let mut from = BufReader::new(child.stdout.take().context("git stdout")?);
    let ids = wanted.clone();
    // Asking and answering at once, or both sides wait on a full pipe.
    let asker = std::thread::spawn(move || {
        for id in ids {
            if writeln!(to, "{id}").is_err() {
                break;
            }
        }
    });
    let mut res = Ok(());
    for id in wanted {
        res = (|| {
            let mut head = String::new();
            from.read_line(&mut head)?;
            let size: u64 = head
                .strip_prefix(&format!("{id} blob "))
                .and_then(|s| s.trim().parse().ok())
                .context("git could not read a file of the project")?;
            let mut bytes = Vec::new();
            (&mut from).take(size).read_to_end(&mut bytes)?;
            let mut end = [0u8; 1];
            from.read_exact(&mut end)?;
            if bytes.len() as u64 != size {
                bail!("git stopped in the middle of a file");
            }
            blobs.insert(id, bytes);
            Ok(())
        })();
        if res.is_err() {
            break;
        }
    }
    drop(from);
    let _ = child.wait();
    let _ = asker.join();
    res
}

// ------------------------------------------------------- what to read

/// Files that coding agents take as instructions, by name or folder.
pub fn is_agent_file(path: &str) -> bool {
    const NAMES: &[&str] = &[
        "claude.md",
        "claude.local.md",
        "agents.md",
        "agents.override.md",
        "agent.md",
        "gemini.md",
        "qwen.md",
        "skill.md",
        "crush.md",
        "warp.md",
        "copilot-instructions.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".roorules",
        ".goosehints",
        ".mcp.json",
        "mcp.json",
        "llms.txt",
        "llms-full.txt",
    ];
    const FOLDERS: &[&str] = &[
        ".claude",
        ".claude-plugin",
        ".codex",
        ".gemini",
        ".cursor",
        ".windsurf",
        ".clinerules",
        ".roo",
        ".continue",
        ".opencode",
        ".crush",
        ".kiro",
        ".junie",
        ".amazonq",
        ".agents",
        ".agent",
        "skills",
    ];
    const TEXT: &[&str] = &["md", "mdc", "mdx", "txt", "json", "toml", "yaml", "yml"];
    let lower = path.to_ascii_lowercase();
    let (dir, base) = lower.rsplit_once('/').unwrap_or(("", &lower));
    if NAMES.contains(&base)
        || base.ends_with(".instructions.md")
        || base.ends_with(".prompt.md")
        || base.ends_with(".chatmode.md")
        || base.ends_with(".agent.md")
    {
        return true;
    }
    let text = base
        .rsplit_once('.')
        .is_some_and(|(_, e)| TEXT.contains(&e));
    text && dir.split('/').any(|d| FOLDERS.contains(&d))
}

/// Places where made-up keys are usual. A finding there can't fail a run.
fn is_example_place(path: &str) -> bool {
    const PARTS: &[&str] = &[
        "test",
        "tests",
        "testing",
        "testdata",
        "test-data",
        "test_data",
        "__tests__",
        "__mocks__",
        "e2e",
        "spec",
        "specs",
        "fixture",
        "fixtures",
        "mock",
        "mocks",
        "example",
        "examples",
        "sample",
        "samples",
        "demo",
        "doc",
        "docs",
        "docs_src",
        "documentation",
        "snapshots",
        "__snapshots__",
        "recordings",
        "benches",
        "vendor",
        "third_party",
        "node_modules",
    ];
    let lower = path.to_ascii_lowercase();
    let (dir, base) = lower.rsplit_once('/').unwrap_or(("", &lower));
    dir.split('/')
        .any(|d| PARTS.contains(&d) || d.ends_with("test") || d.ends_with("tests"))
        || base.split(['.', '_', '-']).any(|w| {
            matches!(
                w,
                "test" | "tests" | "spec" | "example" | "sample" | "template" | "mock" | "fixture"
            )
        })
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8192)].contains(&0)
}

/// Where a link inside the project leads, without following it.
fn link_target(path: &str, to: &str) -> Option<String> {
    if to.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = path.split('/').collect();
    parts.pop();
    for p in to.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(parts.join("/"))
}

// ------------------------------------------------------------- checks

fn hash(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))[..16].to_string()
}

fn check_theft(files: &[(&str, &[u8])]) -> Vec<Item> {
    let files: Vec<File<'_>> = files
        .iter()
        .map(|(name, bytes)| File { name, bytes })
        .collect();
    scan_theft::check(&files)
        .into_iter()
        .map(|f| {
            let (path, line) = match f.path.rsplit_once(':') {
                Some((p, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                    (p.to_string(), n.parse().unwrap_or(1))
                }
                _ => (f.path.clone(), 1),
            };
            let level = match f.kind.split('_').next().unwrap_or_default() {
                "theft" => Level::Error,
                "possible" => Level::Warning,
                "exposure" if f.severity != "low" => Level::Warning,
                "note" => Level::Note,
                _ => Level::Notice,
            };
            Item {
                check: "theft",
                same: format!("{}\0{path}\0{}", f.kind, f.evidence),
                kind: f.kind,
                level,
                path,
                line,
                message: f.evidence,
                new: true,
            }
        })
        .collect()
}

/// How much speaks for a real key, beyond its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Real {
    Likely,
    /// No format of its own, only a telling name beside it.
    Guess,
    /// Says itself that it is an example, or repeats a few signs.
    MadeUp,
    /// Letters in the middle of other data, or a key's first line only.
    NoKey,
}

/// The scanner knows shapes. Its two loudest mistakes on 53 public
/// projects were code that mentions the first line of a private key, and
/// four letters by chance inside a long block of data.
fn how_real(rule: &str, lines: &[&str], line: usize) -> Real {
    static SHAPES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[opus]_[a-zA-Z0-9]{36,251}",
            r"|glpat-[0-9a-zA-Z_-]{20}|sk_(?:live|test)_[0-9a-zA-Z]{24}|sk-ant-[A-Za-z0-9_-]{95,}",
            r"|sk-(?:proj-)?[A-Za-z0-9]{48,}|hf_[A-Za-z0-9]{34,}|npm_[A-Za-z0-9]{36}",
            r"|github_pat_[A-Za-z0-9_]{82}|hooks\.slack\.com/services/[A-Za-z0-9_/]+",
        ))
        .unwrap()
    });
    static BODY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{40}").unwrap());
    if matches!(rule, "BH-SEC-014" | "BH-SEC-016") {
        return Real::Guess;
    }
    let at = line.saturating_sub(1);
    let text = lines.get(at).copied().unwrap_or_default();
    if rule == "BH-SEC-001" {
        let near = lines.iter().skip(at).take(4);
        return if near.into_iter().any(|l| BODY.is_match(l)) {
            Real::Likely
        } else {
            Real::NoKey
        };
    }
    let data = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || "+/".contains(c));
    let mut seen = Real::NoKey;
    for m in SHAPES.find_iter(text) {
        let url = m.as_str().starts_with("hooks");
        if !url
            && (data(text[..m.start()].chars().next_back()) || data(text[m.end()..].chars().next()))
        {
            continue;
        }
        let body = m.as_str().to_ascii_lowercase();
        let signs: HashSet<char> = body.chars().skip(8).collect();
        if signs.len() < 6
            || [
                "example", "fake", "test", "dummy", "xxxx", "your", "sample", "123456", "abcdef",
                "aaaa", "0000", "secret", "redact", "invalid",
            ]
            .iter()
            .any(|w| body.trim_start_matches("sk_test_").contains(w))
        {
            seen = Real::MadeUp;
        } else {
            return Real::Likely;
        }
    }
    seen
}

/// Reads one text through a scratch file, because the scanner takes
/// files. Its excerpts are dropped: they hide one key per line, and a
/// line can hold two.
fn check_secrets(
    scanner: &bhote_secrets::SecretsScanner,
    scratch: &Path,
    path: &str,
    bytes: &[u8],
) -> Result<Vec<Item>> {
    let file = scratch.join("text");
    fs::write(&file, bytes).context("write a scratch file")?;
    let found = scanner.scan_file(&file, &scratch.to_path_buf());
    let text = String::from_utf8_lossy(bytes);
    let split: std::cell::OnceCell<Vec<&str>> = std::cell::OnceCell::new();
    let lines = || split.get_or_init(|| text.split('\n').collect()).as_slice();
    Ok(found
        .into_iter()
        .map(|f| {
            let strong = matches!(
                f.severity,
                bhote_secrets::Severity::Critical | bhote_secrets::Severity::High
            );
            let example = is_example_place(path);
            Item {
                check: "secrets",
                level: match how_real(&f.rule_id, lines(), f.line) {
                    // Known by its field's name or a word before it.
                    Real::Guess if example => Level::Note,
                    Real::Guess if strong => Level::Warning,
                    Real::Guess => Level::Notice,
                    Real::NoKey => Level::Note,
                    Real::MadeUp => Level::Notice,
                    Real::Likely if strong && !example => Level::Error,
                    Real::Likely => Level::Warning,
                },
                same: format!("{}\0{path}\0{}", f.rule_id, f.evidence_hash),
                message: format!(
                    "Looks like a secret: {} ({}). If it is real, replace it where it was issued; \
                     deleting the line leaves it in the history.",
                    f.kind, f.rule_id
                ),
                kind: f.rule_id,
                path: path.to_string(),
                line: f.line,
                new: true,
            }
        })
        .collect())
}

fn is_emoji(c: char) -> bool {
    matches!(c as u32, 0x203C..=0x3299 | 0x1F000..=0x1FAFF)
}

/// Characters that `scan-injection` calls hidden and that belong to
/// ordinary writing: the joiner in 👩‍💻 and the letters of 🏴󠁧󠁢󠁥󠁮󠁧󠁿.
fn is_ordinary_joiner(chars: &[char], at: usize) -> bool {
    let c = chars[at];
    let before = chars[..at]
        .iter()
        .rev()
        .find(|c| !matches!(**c as u32, 0xFE0F | 0x1F3FB..=0x1F3FF));
    let after = chars.get(at + 1);
    match c as u32 {
        0x200D => before.is_some_and(|c| is_emoji(*c)) && after.is_some_and(|c| is_emoji(*c)),
        // Persian, Urdu, Indic scripts: between two letters of the script.
        0x200C => {
            let script = |c: &char| matches!(*c as u32, 0x0600..=0x06FF | 0x0900..=0x0DFF);
            before.is_some_and(script) && after.is_some_and(script)
        }
        0xE0000..=0xE007F => {
            // The three flags that exist: a black flag, a region, an end.
            let start = (0..at)
                .rev()
                .take(7)
                .find(|i| !matches!(chars[*i] as u32, 0xE0020..=0xE007E));
            let Some(start) = start.filter(|i| chars[*i] == '\u{1F3F4}') else {
                return false;
            };
            let tags: String = chars[start + 1..]
                .iter()
                .take_while(|c| (0xE0020..=0xE007F).contains(&(**c as u32)))
                .map(|c| char::from((*c as u32 - 0xE0000) as u8))
                .collect();
            matches!(tags.as_str(), "gbeng\u{7f}" | "gbsct\u{7f}" | "gbwls\u{7f}")
        }
        _ => false,
    }
}

fn check_prompts(path: &str, bytes: &[u8]) -> Vec<Item> {
    if bytes.len() > MAX_AGENT_FILE {
        return vec![Item {
            check: "prompts",
            kind: "too-long".into(),
            level: Level::Warning,
            path: path.to_string(),
            line: 1,
            message: "A file that coding agents read is over 512 KB, so bhote did not read it."
                .into(),
            new: true,
            same: format!("too-long\0{path}\0{}", bytes.len()),
        }];
    }
    let text = String::from_utf8_lossy(bytes);
    let chars: Vec<char> = text.chars().collect();
    let lines: Vec<&str> = text.split('\n').collect();
    // `false`: the extra rules for manifests report every web address.
    let mut found: Vec<(Level, usize, String, String)> = injection::scan(&text, false)
        .into_iter()
        .filter(|f| {
            !(f.kind.starts_with("U+")
                && f.offset < chars.len()
                && is_ordinary_joiner(&chars, f.offset))
        })
        .map(|f| {
            let level = match f.level {
                guards::Level::Deny => Level::Error,
                // Ordinary in honest instructions, as 53 projects showed.
                guards::Level::Warn
                    if matches!(f.kind.as_str(), "opaque-exec" | "pipe-to-shell")
                        || f.reason.contains("exfil") =>
                {
                    Level::Notice
                }
                guards::Level::Warn => Level::Warning,
            };
            (level, f.line, f.kind, f.reason)
        })
        .collect();
    // One zero-width space often comes along when text is copied from a
    // web page, and is too little to say anything. Many can spell.
    let single = |kind: &str| {
        matches!(
            kind,
            "U+200B"
                | "U+200C"
                | "U+200D"
                | "U+2060"
                | "U+00AD"
                | "U+180E"
                | "U+FEFF"
                | "U+200E"
                | "U+200F"
        )
    };
    if found.iter().filter(|f| single(&f.2)).count() < 8 {
        for f in found.iter_mut().filter(|f| single(&f.2)) {
            f.0 = Level::Warning;
        }
    }
    // Two or more in a row have no use in writing and can spell bytes.
    let selector = |c: &char| matches!(*c as u32, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF);
    for (n, l) in lines.iter().enumerate() {
        let c: Vec<char> = l.chars().collect();
        if c.windows(2).any(|w| selector(&w[0]) && selector(&w[1])) {
            found.push((
                Level::Error,
                n + 1,
                "variation-selectors".into(),
                "variation selectors in a row: invisible, and able to carry hidden text".into(),
            ));
        }
    }
    let mut hashes: HashMap<usize, String> = HashMap::new();
    found
        .into_iter()
        .map(|(level, line, kind, reason)| Item {
            check: "prompts",
            same: format!(
                "{kind}\0{path}\0{reason}\0{}",
                hashes
                    .entry(line)
                    .or_insert_with(|| hash(lines.get(line - 1).copied().unwrap_or_default()))
            ),
            kind,
            level,
            path: path.to_string(),
            line,
            message: format!("Text that can steer a coding agent: {reason}."),
            new: true,
        })
        .collect()
}

/// Takes from `head` what `base` already had, as often as it had it.
fn mark_old(head: &mut [Item], base: &[Item]) {
    let mut had: HashMap<&str, usize> = HashMap::new();
    for i in base {
        *had.entry(&i.same).or_default() += 1;
    }
    for i in head {
        if let Some(n) = had.get_mut(i.same.as_str()).filter(|n| **n > 0) {
            *n -= 1;
            i.new = false;
        }
    }
}

/// One finding per file and kind, with how many more there are. A file
/// full of hidden characters is one thing to look at.
fn fold(items: Vec<Item>) -> Vec<Item> {
    let mut out: Vec<Item> = Vec::new();
    let mut more: BTreeMap<usize, usize> = BTreeMap::new();
    let mut seen: HashMap<(String, String, String, bool), usize> = HashMap::new();
    for i in items {
        if i.check != "prompts" {
            out.push(i);
            continue;
        }
        let key = (i.path.clone(), i.kind.clone(), i.message.clone(), i.new);
        if let Some(at) = seen.get(&key) {
            *more.entry(*at).or_default() += 1;
        } else {
            seen.insert(key, out.len());
            out.push(i);
        }
    }
    for (at, n) in more {
        let _ = write!(out[at].message, " {n} more in this file.");
    }
    out
}

// ------------------------------------------------------------- output

/// Text that is safe to show anywhere: nothing invisible, no line ends,
/// and nothing GitHub's log would obey. The old `##[command]` form works
/// in the middle of a line too.
fn plain(text: &str) -> String {
    let mut out = String::new();
    for c in text.trim().chars().take(400) {
        let hidden = c.is_control()
            || matches!(c as u32,
                0xAD | 0x61C | 0x180E | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F
                | 0xFE00..=0xFE0F | 0xFEFF | 0xFFF9..=0xFFFB | 0xE0000..=0xE0FFF);
        if hidden {
            let _ = write!(out, "{{U+{:04X}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out.replace("##[", "# #[")
}

fn annotation(level: Level, i: &Item) -> String {
    let data = |s: &str| s.replace('%', "%25");
    let property = |s: &str| data(s).replace(':', "%3A").replace(',', "%2C");
    let word = match level {
        Level::Error => "error",
        Level::Warning => "warning",
        _ => "notice",
    };
    // A path with unusual characters would point nowhere; the message
    // still names it.
    format!(
        "::{word} file={},line={},title={}::{}",
        property(&plain(&i.path)),
        i.line,
        property(&format!("bhote: {}", title(i.check))),
        data(&format!("{} ({})", plain(&i.message), plain(&i.path)))
    )
}

fn title(check: &str) -> &'static str {
    match check {
        "theft" => "credential theft",
        "secrets" => "leaked secret",
        _ => "hidden prompt",
    }
}

/// For the summary page: every sign that Markdown or HTML gives a
/// meaning is written as a number, so a file name can't become a link.
fn markdown(text: &str) -> String {
    let mut out = String::new();
    for c in plain(text).chars() {
        if c.is_ascii_punctuation() {
            let _ = write!(out, "&#{};", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

struct Outcome {
    items: Vec<Item>,
    modes: [(&'static str, Mode); 3],
    compared: bool,
    not_read: usize,
    changed_not_read: Vec<String>,
    submodules: usize,
    files: usize,
}

impl Outcome {
    fn mode(&self, check: &str) -> Mode {
        self.modes
            .iter()
            .find(|(c, _)| *c == check)
            .map_or(Mode::Off, |(_, m)| *m)
    }

    fn count(&self, check: &str, new: bool, level: Level) -> usize {
        self.items
            .iter()
            .filter(|i| i.check == check && i.new == new && i.level == level)
            .count()
    }

    fn failed(&self) -> bool {
        self.items
            .iter()
            .any(|i| i.new && i.level == Level::Error && self.mode(i.check) == Mode::Fail)
    }

    /// What a person sees: a check that only warns shows no errors.
    fn shown(&self, i: &Item) -> Level {
        if i.level == Level::Error && self.mode(i.check) == Mode::Warn {
            Level::Warning
        } else {
            i.level
        }
    }

    fn visible(&self) -> Vec<&Item> {
        let mut v: Vec<&Item> = self
            .items
            .iter()
            .filter(|i| i.new && i.level != Level::Note)
            .collect();
        v.sort_by_key(|i| i.level);
        v
    }

    fn print(&self, format: Format) {
        let mut left: HashMap<&str, usize> = HashMap::new();
        for i in self.visible() {
            let level = self.shown(i);
            let word = match level {
                Level::Error => "error",
                Level::Warning => "warning",
                _ => "notice",
            };
            let n = left.entry(word).or_insert(MAX_ANNOTATIONS);
            if format == Format::Github && *n > 0 {
                *n -= 1;
                println!("{}", annotation(level, i));
            } else {
                // Never at the start of a line: see `plain`.
                println!(
                    "{word}: {}:{} {} [{}]",
                    plain(&i.path),
                    i.line,
                    plain(&i.message),
                    plain(&i.kind)
                );
            }
        }
        for l in self.closing() {
            println!("bhote: {l}");
        }
    }

    fn closing(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (check, mode) in self.modes.iter().filter(|(_, m)| *m != Mode::Off) {
            let n = |new, l| self.count(check, new, l);
            let old = n(false, Level::Error) + n(false, Level::Warning) + n(false, Level::Notice);
            out.push(format!(
                "{check}: {} certain, {} to look at, {} small{}{}",
                n(true, Level::Error),
                n(true, Level::Warning),
                n(true, Level::Notice),
                if old > 0 {
                    format!(", {old} older and not counted")
                } else {
                    String::new()
                },
                if *mode == Mode::Warn {
                    " (warns only)"
                } else {
                    ""
                }
            ));
        }
        out.push(if self.compared {
            format!(
                "read {} files and counted only what this change adds",
                self.files
            )
        } else {
            format!("read {} files, the whole project", self.files)
        });
        if !self.changed_not_read.is_empty() {
            let names: Vec<_> = self
                .changed_not_read
                .iter()
                .take(5)
                .map(|p| plain(p))
                .collect();
            out.push(format!(
                "{} changed file(s) over {} MB were not read: {}",
                self.changed_not_read.len(),
                MAX_FILE_BYTES / 1024 / 1024,
                names.join(", ")
            ));
        }
        if self.not_read > self.changed_not_read.len() {
            out.push(format!(
                "{} file(s) in all were too large to read",
                self.not_read
            ));
        }
        if self.submodules > 0 {
            out.push(format!(
                "{} submodule(s) were not looked into",
                self.submodules
            ));
        }
        out
    }

    fn summary(&self) -> String {
        let mut s = String::from("## bhote checks\n\n");
        let v = self.visible();
        s.push_str(if self.failed() {
            "This change adds something that should not be merged as it is.\n\n"
        } else if v.is_empty() {
            "Nothing new found. That is not proof that nothing is there.\n\n"
        } else {
            "Nothing that fails the run. Please look at the lines below.\n\n"
        });
        if !v.is_empty() {
            s.push_str("| | Check | Where | What |\n|---|---|---|---|\n");
            for i in v.iter().take(MAX_ROWS) {
                let _ = writeln!(
                    s,
                    "| {} | {} | {}:{} | {} |",
                    match self.shown(i) {
                        Level::Error => "**Fails**",
                        Level::Warning => "Look",
                        _ => "Small",
                    },
                    title(i.check),
                    markdown(&i.path),
                    i.line,
                    markdown(&i.message)
                );
            }
            if v.len() > MAX_ROWS {
                let _ = writeln!(s, "\n{} more are in the log.", v.len() - MAX_ROWS);
            }
            s.push('\n');
        }
        for l in self.closing() {
            let _ = writeln!(s, "- {}", markdown(&l));
        }
        s.push('\n');
        s
    }

    fn json(&self) -> Value {
        let checks: serde_json::Map<String, Value> = self
            .modes
            .iter()
            .map(|(c, m)| {
                (
                    c.to_string(),
                    json!({
                        "mode": m,
                        "new_errors": self.count(c, true, Level::Error),
                        "new_warnings": self.count(c, true, Level::Warning),
                        "new_notices": self.count(c, true, Level::Notice),
                    }),
                )
            })
            .collect();
        json!({
            "schema": SCHEMA,
            "ok": !self.failed(),
            "compared_with_base": self.compared,
            "files": self.files,
            "files_not_read": self.not_read,
            "submodules_not_read": self.submodules,
            "checks": checks,
            "findings": self.items,
        })
    }

    /// Everything found in the project, old findings included: GitHub
    /// itself works out which ones a pull request adds.
    fn sarif(&self) -> Result<String> {
        let findings: Vec<Value> = self
            .items
            .iter()
            .filter(|i| i.level != Level::Note)
            .map(|i| {
                json!({
                    "kind": format!("bhote/{}/{}", i.check, i.kind),
                    "severity": match i.level {
                        Level::Error => "high",
                        Level::Warning => "medium",
                        _ => "low",
                    },
                    "path": i.path,
                    "line": i.line,
                    "evidence": plain(&i.message),
                })
            })
            .collect();
        // "ok" says that the check itself ran.
        let text = report::render_sarif(&json!({ "ok": true, "findings": findings }));
        let mut doc: Value = serde_json::from_str(&text)?;
        let rules = &mut doc["runs"][0]["tool"]["driver"]["rules"];
        for r in rules.as_array_mut().into_iter().flatten() {
            let id = r["id"].as_str().unwrap_or_default().to_string();
            let check = id.split('/').nth(1).unwrap_or_default();
            let (what, page) = match check {
                "theft" => (
                    "Code that steals credentials, or lets others steal them",
                    "docs/CREDENTIAL-THEFT.md",
                ),
                "secrets" => ("A key or token left in the code", "docs/GITHUB-ACTION.md"),
                _ => (
                    "Hidden or steering text in a file that coding agents read",
                    "docs/GITHUB-ACTION.md",
                ),
            };
            let level = r["properties"]["severity"].as_str().unwrap_or_default();
            r["properties"] = json!({
                "tags": ["security"],
                "security-severity": match level { "high" => "8.0", "medium" => "5.0", _ => "2.0" },
            });
            r["shortDescription"] = json!({ "text": format!("{what} ({id})") });
            r["fullDescription"] = json!({ "text": what });
            r["help"] = json!({ "text": format!("What this check sees and misses: {page} in github.com/nixpt/bhote") });
        }
        Ok(serde_json::to_string_pretty(&doc)?)
    }
}

// ---------------------------------------------------------------- run

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let mut seed = [0u8; 8];
        fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        let d = std::env::temp_dir().join(format!("bhote-ci-{:x}", u64::from_ne_bytes(seed)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&d)
            .context("make a scratch folder")?;
        Ok(Scratch(d))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn examine(o: &Options) -> Result<Outcome> {
    let repo = &o.repo;
    let head = commit(repo, &o.head).context(
        "no git checkout with this commit here. In a workflow, actions/checkout comes first",
    )?;
    let base = match o.base.as_deref().filter(|b| !b.is_empty()) {
        None => None,
        Some(b) => {
            const HOW: &str = "the base of the pull request is not in this checkout, so bhote can't tell what is new. Set `fetch-depth: 0` on actions/checkout";
            let b = commit(repo, b).context(HOW)?;
            Some(git_line(repo, &["merge-base", &b, &head]).context(HOW)?)
        }
    };
    let (head_files, submodules) = list(repo, &head)?;
    let base_files = match &base {
        Some(b) => list(repo, b)?.0,
        None => Vec::new(),
    };
    let before: HashMap<&str, &Entry> = base_files.iter().map(|e| (e.path.as_str(), e)).collect();
    let changed =
        |e: &Entry| base.is_some() && before.get(e.path.as_str()).is_none_or(|b| b.oid != e.oid);

    // Changed files first, so a large project can't crowd them out.
    let mut order: Vec<&Entry> = head_files.iter().collect();
    order.sort_by_key(|e| !changed(e));
    let (mut total, mut not_read, mut changed_not_read) = (0, 0, Vec::new());
    let mut wanted = Vec::new();
    let mut asked = HashSet::new();
    for e in &order {
        if asked.contains(e.oid.as_str()) {
            continue;
        }
        if e.size > MAX_FILE_BYTES || total + e.size > MAX_TOTAL_BYTES {
            if changed(e) && e.size <= MAX_FILE_BYTES {
                bail!("the change itself is larger than bhote reads (1 GB)");
            }
            if changed(e) {
                changed_not_read.push(e.path.clone());
            }
            not_read += 1;
            continue;
        }
        total += e.size;
        asked.insert(e.oid.as_str());
        wanted.push(e.oid.clone());
    }
    let mut blobs = Blobs::new();
    read(repo, wanted, &mut blobs)?;

    let mut items: Vec<Item> = Vec::new();

    // Theft: files belong together, so the whole project, twice.
    if o.theft != Mode::Off {
        let mut found = check_theft(&texts(&head_files, &blobs));
        if base.is_some() && !found.is_empty() {
            let room = MAX_TOTAL_BYTES;
            let mut sum = 0;
            let more: Vec<String> = base_files
                .iter()
                .filter(|e| e.size <= MAX_FILE_BYTES && !blobs.contains_key(&e.oid))
                .take_while(|e| {
                    sum += e.size;
                    sum <= room
                })
                .map(|e| e.oid.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            read(repo, more, &mut blobs)?;
            mark_old(&mut found, &check_theft(&texts(&base_files, &blobs)));
        }
        items.extend(found);
    }

    // CLAUDE.md is often a link to a file with another name.
    let mut linked = HashSet::new();
    for e in head_files
        .iter()
        .filter(|e| e.link && is_agent_file(&e.path))
    {
        if let Some(t) = blobs
            .get(&e.oid)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|t| link_target(&e.path, t))
        {
            linked.insert(t);
        }
    }

    // The other two judge file by file: only files with a finding are
    // read again as they were.
    let mut by_file = |check: FileCheck<'_>, wants: &dyn Fn(&str) -> bool| -> Result<()> {
        for e in head_files.iter().filter(|e| !e.link && wants(&e.path)) {
            let Some(bytes) = blobs.get(&e.oid) else {
                continue;
            };
            let mut found = check(&e.path, bytes)?;
            if found.is_empty() {
                continue;
            }
            if let Some(old) = before.get(e.path.as_str()).filter(|b| !b.link) {
                if old.oid == e.oid {
                    found.iter_mut().for_each(|i| i.new = false);
                } else if old.size <= MAX_FILE_BYTES {
                    if !blobs.contains_key(&old.oid) {
                        read(repo, vec![old.oid.clone()], &mut blobs)?;
                    }
                    let was = check(&old.path, &blobs[&old.oid])?;
                    mark_old(&mut found, &was);
                }
            }
            items.extend(found);
        }
        Ok(())
    };

    if o.secrets != Mode::Off {
        // The list of exceptions is the base's: a pull request must not
        // excuse itself.
        let from = if base.is_some() {
            &base_files
        } else {
            &head_files
        };
        let ignore: Vec<String> = match from.iter().find(|e| e.path == IGNORE_FILE && !e.link) {
            Some(e) => {
                let mut b = Blobs::new();
                read(repo, vec![e.oid.clone()], &mut b)?;
                String::from_utf8_lossy(&b[&e.oid])
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(str::to_string)
                    .collect()
            }
            None => Vec::new(),
        };
        let scratch = Scratch::new()?;
        let scanner = bhote_secrets::SecretsScanner::new();
        by_file(
            &|p, b| {
                if is_binary(b) {
                    return Ok(Vec::new());
                }
                check_secrets(&scanner, &scratch.0, p, b)
            },
            &|p| {
                !ignore.iter().any(|i| {
                    p == i
                        || p.strip_prefix(i.as_str())
                            .is_some_and(|r| r.starts_with('/'))
                })
            },
        )?;
    }

    if o.prompts != Mode::Off {
        by_file(
            &|p, b| {
                Ok(if is_binary(b) {
                    Vec::new()
                } else {
                    check_prompts(p, b)
                })
            },
            &|p| is_agent_file(p) || linked.contains(p),
        )?;
    }

    Ok(Outcome {
        items: fold(items),
        modes: [
            ("theft", o.theft),
            ("secrets", o.secrets),
            ("prompts", o.prompts),
        ],
        compared: base.is_some(),
        not_read,
        changed_not_read,
        submodules,
        files: head_files.len(),
    })
}

fn texts<'a>(entries: &'a [Entry], blobs: &'a Blobs) -> Vec<(&'a str, &'a [u8])> {
    entries
        .iter()
        .filter(|e| !e.link)
        .filter_map(|e| Some((e.path.as_str(), blobs.get(&e.oid)?.as_slice())))
        .collect()
}

/// Exit code: 0 fine, 1 a check in `fail` mode found something certain,
/// 2 the check could not run. Nothing found and not run are told apart.
pub fn run(o: &Options) -> u8 {
    let res = examine(o).and_then(|r| {
        r.print(o.format);
        if let Some(p) = &o.json {
            fs::write(p, serde_json::to_string_pretty(&r.json())?)
                .context("write the JSON file")?;
        }
        if let Some(p) = &o.sarif {
            fs::write(p, r.sarif()?).context("write the SARIF file")?;
        }
        if let Some(p) = &o.summary {
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .and_then(|mut f| f.write_all(r.summary().as_bytes()))
                .context("write the summary")?;
        }
        Ok(r.failed())
    });
    match res {
        Ok(false) => 0,
        Ok(true) => 1,
        Err(e) => {
            let text = plain(&format!("{e:#}"));
            match o.format {
                Format::Github => println!(
                    "::error title=bhote could not check this::{}",
                    text.replace('%', "%25")
                ),
                Format::Text => eprintln!("bhote: could not check this: {text}"),
            }
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(check: &'static str, path: &str, same: &str) -> Item {
        Item {
            check,
            kind: "k".into(),
            level: Level::Error,
            path: path.into(),
            line: 1,
            message: "m".into(),
            new: true,
            same: same.into(),
        }
    }

    #[test]
    fn the_log_cannot_be_given_orders() {
        for bad in [
            "a\n::set-output name=x::y",
            "a\r::stop-commands::t",
            "x##[set-output name=x;]y",
            "\u{202e}::error::",
        ] {
            let mut i = item("theft", bad, "s");
            i.message = bad.into();
            let line = annotation(Level::Warning, &i);
            assert_eq!(line.lines().count(), 1, "{line}");
            assert!(line.starts_with("::warning file="), "{line}");
            assert!(!line.contains("##[") && !line.contains('\r'), "{line}");
            // The first `::` after the start ends the properties.
            assert!(
                line[2..].split("::").next().unwrap().contains("title="),
                "{line}"
            );
        }
        assert_eq!(plain("##[##[a"), "# #[# #[a");
        assert!(!plain("###[[").contains("##["));
    }

    #[test]
    fn a_file_name_cannot_draw_on_the_summary() {
        let m = markdown("[x](https://evil.example)|<img src=q>`@who`");
        for sign in ['[', ']', '(', ')', '<', '>', '|', '`', '@', ':', '.'] {
            assert!(!m.contains(sign), "{sign} in {m}");
        }
    }

    #[test]
    fn agent_files_are_known_by_name_and_folder() {
        for p in [
            "CLAUDE.md",
            "a/b/AGENTS.md",
            ".cursor/rules/x.mdc",
            ".github/copilot-instructions.md",
            ".github/instructions/ts.instructions.md",
            "plugins/a/skills/b/notes.md",
            ".claude/settings.json",
        ] {
            assert!(is_agent_file(p), "{p}");
        }
        for p in [
            "README.md",
            "src/main.rs",
            ".claude/x.png",
            "docs/agents.html",
            "skills.md",
        ] {
            assert!(!is_agent_file(p), "{p}");
        }
    }

    #[test]
    fn ordinary_joiners_are_not_hidden_text() {
        let ok = "👩‍💻 👨‍👩‍👧 ❤️‍🔥 🏴󠁧󠁢󠁥󠁮󠁧󠁿 می‌خواهم";
        assert_eq!(check_prompts("CLAUDE.md", ok.as_bytes()), vec![]);
        for bad in [
            "r\u{200b}u\u{200b}n\u{200c}t\u{200b}h\u{200c}i\u{200b}s\u{200b} \u{200b}now",
            "\u{e0041}\u{e0042}",
            "🏴\u{e0072}\u{e0075}\u{e006e}\u{e007f}",
            "x\u{fe01}\u{fe05}\u{e0120}",
            "a\u{202e}b",
        ] {
            let f = check_prompts("CLAUDE.md", bad.as_bytes());
            assert!(f.iter().any(|i| i.level == Level::Error), "{bad:?}");
        }
        for odd in ["run\u{200b}this", "a\u{200d}b", "x\u{ad}y"] {
            let f = check_prompts("CLAUDE.md", odd.as_bytes());
            assert_eq!(f[0].level, Level::Warning, "{odd:?}");
        }
    }

    #[test]
    fn a_shape_alone_is_no_key() {
        let key = |a: &str, b: &str| format!("{a}{b}");
        let id = key("AKI", "AQ7ZTR4VWK9MPL2XN");
        let real = |rule, text: &str| how_real(rule, &text.split('\n').collect::<Vec<_>>(), 1);
        assert_eq!(real("BH-SEC-002", &format!("id = \"{id}\"")), Real::Likely);
        assert_eq!(
            real("BH-SEC-002", &format!("sha512-ab{id}x/9")),
            Real::NoKey
        );
        assert_eq!(
            real("BH-SEC-002", &key("AKI", "AIOSFODNN7EXAMPLE")),
            Real::MadeUp
        );
        assert_eq!(
            real("BH-SEC-004", &key("ghp_", &"x".repeat(36))),
            Real::MadeUp
        );
        let head = key("-----BEGIN RSA ", "PRIVATE KEY-----");
        assert_eq!(
            real("BH-SEC-001", &format!("if s.contains(\"{head}\") {{")),
            Real::NoKey
        );
        let body = "MIIEow7Kq2".repeat(6);
        assert_eq!(real("BH-SEC-001", &format!("{head}\n{body}")), Real::Likely);
        assert_eq!(
            real("BH-SEC-001", &format!("K=\"{head}\\n{body}\"")),
            Real::Likely
        );
    }

    #[test]
    fn old_findings_are_taken_off_as_often_as_they_were_there() {
        let mut head = vec![
            item("theft", "a", "1"),
            item("theft", "a", "1"),
            item("theft", "b", "2"),
        ];
        mark_old(&mut head, &[item("theft", "a", "1")]);
        assert_eq!(head.iter().filter(|i| i.new).count(), 2);
    }

    #[test]
    fn links_stay_inside_the_project() {
        assert_eq!(
            link_target("a/CLAUDE.md", "../docs/x.md").as_deref(),
            Some("docs/x.md")
        );
        assert_eq!(link_target("CLAUDE.md", "../../etc/passwd"), None);
        assert_eq!(link_target("CLAUDE.md", "/etc/passwd"), None);
    }
}
