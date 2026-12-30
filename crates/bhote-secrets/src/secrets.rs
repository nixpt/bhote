//! # Secrets Scanner
//!
//! Semantic scanner for hardcoded secrets, API keys, and credentials
//! using regex-based pattern matching.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use crate::Severity;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub id: String,            // §7 — sha256(rule_id:relative_path:line)[0..12]
    pub file: String,          // relative path from scan root
    pub line: usize,
    pub kind: String,
    pub rule_id: String,       // BH-SEC-NNN
    pub severity: Severity,
    pub evidence: String,      // redacted context — matched token replaced with [REDACTED:BH-SEC-NNN]
    pub evidence_hash: String, // sha256(matched_token)[0..12], hex
    pub description: String,
}

/// Where a line came from, for the finding built from it.
#[derive(Clone, Copy)]
struct LineAt<'a> {
    line_no: usize,
    relative_path: &'a str,
    /// The match lies beyond the first window of a very long line: its evidence is a
    /// fixed form with no line text (the line head could hold another key).
    deep: bool,
}

pub struct SecretsScanner {
    rules: Vec<SecretRule>,
}

struct SecretRule {
    id: &'static str,
    name: String,
    pattern: Regex,
    severity: Severity,
    description: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

impl SecretsScanner {
    #[allow(clippy::vec_init_then_push)]
    pub fn new() -> Self {
        let mut rules: Vec<SecretRule> = Vec::new();

        // ── BH-SEC-001..007 (original rules) ──────────────────────────────────

        rules.push(SecretRule {
            id: "BH-SEC-001",
            name: "Generic Private Key".to_string(),
            pattern: Regex::new(r"(?i)-----BEGIN [A-Z ]+ PRIVATE KEY-----").expect("BH-SEC-001"),
            severity: Severity::Critical,
            description: "Potential private key file detected in source code.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-002",
            name: "AWS Access Key".to_string(),
            pattern: Regex::new(r"AKIA[0-9A-Z]{16}").expect("BH-SEC-002"),
            severity: Severity::High,
            description: "AWS Access Key ID found. This can lead to unauthorized cloud access.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-003",
            name: "Google Cloud API Key".to_string(),
            pattern: Regex::new(r"AIza[0-9A-Za-z\-_]{35}").expect("BH-SEC-003"),
            severity: Severity::High,
            description: "GCP API key detected.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-004",
            name: "GitHub Token".to_string(),
            pattern: Regex::new(r"gh[opus]_[a-zA-Z0-9]{36,251}").expect("BH-SEC-004"),
            severity: Severity::High,
            description: "GitHub Access Token (Personal, OAuth, or App) detected.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-005",
            name: "GitLab Token".to_string(),
            pattern: Regex::new(r"glpat-[0-9a-zA-Z\-_]{20}").expect("BH-SEC-005"),
            severity: Severity::High,
            description: "GitLab Private Access Token detected.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-006",
            name: "Stripe Secret Key".to_string(),
            pattern: Regex::new(r"sk_live_[0-9a-zA-Z]{24}").expect("BH-SEC-006"),
            severity: Severity::Critical,
            description: "Live Stripe Secret Key detected. This allows full financial control.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-007",
            name: "Slack Webhook".to_string(),
            pattern: Regex::new(r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+").expect("BH-SEC-007"),
            severity: Severity::Medium,
            description: "Slack Incoming Webhook URL detected.".to_string(),
        });

        // ── BH-SEC-008..015 (§6 additions) ────────────────────────────────────

        rules.push(SecretRule {
            id: "BH-SEC-008",
            name: "OpenAI API Key".to_string(),
            pattern: Regex::new(r"sk-(proj-)?[A-Za-z0-9]{48,}").expect("BH-SEC-008"),
            severity: Severity::Critical,
            description: "OpenAI API Key detected. Grants programmatic access to billable LLM APIs.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-009",
            name: "Anthropic API Key".to_string(),
            pattern: Regex::new(r"sk-ant-[A-Za-z0-9\-_]{95,}").expect("BH-SEC-009"),
            severity: Severity::Critical,
            description: "Anthropic API Key detected. Grants programmatic access to billable LLM APIs.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-010",
            name: "HuggingFace Token".to_string(),
            pattern: Regex::new(r"hf_[A-Za-z0-9]{34,}").expect("BH-SEC-010"),
            severity: Severity::High,
            description: "HuggingFace Token detected.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-011",
            name: "npm Token".to_string(),
            pattern: Regex::new(r"npm_[A-Za-z0-9]{36}").expect("BH-SEC-011"),
            severity: Severity::High,
            description: "npm Token detected. May allow package publish access.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-012",
            name: "GitHub Fine-grained PAT".to_string(),
            pattern: Regex::new(r"github_pat_[A-Za-z0-9_]{82}").expect("BH-SEC-012"),
            severity: Severity::High,
            description: "GitHub Fine-grained Personal Access Token detected.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-013",
            name: "AWS STS Temporary Cred".to_string(),
            pattern: Regex::new(r"ASIA[0-9A-Z]{16}").expect("BH-SEC-013"),
            severity: Severity::High,
            description: "AWS STS Temporary Credential detected.".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-014",
            name: "Bearer Token (HTTP header)".to_string(),
            pattern: Regex::new(r"(?i)bearer\s+[A-Za-z0-9\-_\.=]{20,}").expect("BH-SEC-014"),
            severity: Severity::Low,
            description: "Bearer Token in HTTP header context detected (high false-positive rate; review before acting).".to_string(),
        });

        rules.push(SecretRule {
            id: "BH-SEC-015",
            name: "Stripe Test Key".to_string(),
            pattern: Regex::new(r"sk_test_[0-9a-zA-Z]{24}").expect("BH-SEC-015"),
            severity: Severity::Medium,
            description: "Stripe Test Key detected. Does not grant prod access but signals real Stripe-account structure.".to_string(),
        });

        // ── BH-SEC-016 (generic, no vendor prefix) ────────────────────────────
        //
        // Every rule above keys off a VENDOR PREFIX (`ghp_`, `sk-ant-`, `AKIA`, …).
        // That is precise, and it is also why this scanner missed a real leak: a
        // MCP server `JWT_SECRET` — 64 hex chars, no prefix — rode a gitignored
        // a local config file into a repo's main branch and none of
        // BH-SEC-001..015 could see it. Self-issued credentials (JWT signing keys,
        // session secrets, webhook signing secrets, DB passwords) have no vendor
        // prefix by construction, so prefix rules can never cover them.
        //
        // This rule keys off the FIELD NAME instead, and handles the three shapes
        // config actually ships in: JSON `"JWT_SECRET": "…"`, TOML/INI
        // `jwt_secret = "…"`, and env `JWT_SECRET=…`. The value is captured as
        // `secret` so redaction keeps the key name, and every hit is additionally
        // filtered by `is_credible_secret` to drop placeholders.
        rules.push(SecretRule {
            id: "BH-SEC-016",
            name: "Generic Credential Assignment".to_string(),
            pattern: Regex::new(
                r#"(?i)[A-Z0-9_.-]*(?:SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN)[A-Z0-9_.-]*"?\s*[:=]\s*"?(?P<secret>[A-Za-z0-9+/=_\-.]{20,})"?"#,
            )
            .expect("BH-SEC-016"),
            severity: Severity::High,
            description:
                "A field whose name denotes a credential is assigned a long literal value. \
                 Unlike the vendor-prefix rules this catches self-issued secrets (JWT signing \
                 keys, session/webhook secrets, DB passwords), which have no prefix to match on."
                    .to_string(),
        });

        Self { rules }
    }

    /// Scan a single file for secret patterns.
    ///
    /// `root` is the scan root used to produce a relative `file` path in each finding.
    ///
    /// A file of at most [`MAX_SCAN_BYTES`] is read whole, exactly as before (a file
    /// that is not valid UTF-8 yields no findings). A larger file is streamed in
    /// bounded memory (KH-116), see [`SecretsScanner::scan_stream`].
    pub fn scan_file(&self, path: &PathBuf, root: &PathBuf) -> Vec<SecretFinding> {
        self.scan_file_to_ceiling(path, root, MAX_STREAM_BYTES).0
    }

    /// [`SecretsScanner::scan_file`] reading at most `ceiling` bytes of a big file.
    /// The flag is true when the file is longer than the ceiling (checked again after
    /// the read, so a file that grew is caught) AND the part read was text: part of it
    /// was not scanned. A file that turns out to be binary (invalid UTF-8, or a NUL byte
    /// in the part read) is silent, as binaries always were; the invalid-UTF-8 case
    /// scans what precedes the first invalid line or window.
    fn scan_file_to_ceiling(&self, path: &PathBuf, root: &PathBuf, ceiling: u64) -> (Vec<SecretFinding>, bool) {
        let relative_path = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        let f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(_) => return (Vec::new(), false),
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let size_after = || f.metadata().map(|m| m.len()).unwrap_or(0);
        self.scan_reader(&f, len, &relative_path, ceiling, &size_after)
    }

    /// The body of [`SecretsScanner::scan_file_to_ceiling`] on any reader: `len` is
    /// the size seen before reading, `size_after` the size seen after reading.
    ///
    /// The flag is true when part of the file was not read although it is text: the
    /// file is still longer than the ceiling after the read (it was big, or it grew
    /// while being read) and the part that was read ended as valid UTF-8 without a
    /// NUL byte. A file that was binary (invalid UTF-8, or a NUL in the part read) is
    /// silent, as binaries are; one that shrank to the ceiling or below is complete.
    fn scan_reader<R: std::io::Read>(
        &self,
        mut r: R,
        len: u64,
        relative_path: &str,
        ceiling: u64,
        size_after: &dyn Fn() -> u64,
    ) -> (Vec<SecretFinding>, bool) {
        use std::io::Read;
        if len > MAX_SCAN_BYTES {
            let (found, end, nul) = self.scan_stream(r.take(ceiling), relative_path, STREAM_LIMITS);
            return (found, end == StreamEnd::Eof && !nul && size_after() > ceiling);
        }
        // Statted small: read whole, as before KH-116. If more than MAX_SCAN_BYTES
        // comes out (the file grew), carry on as a stream so memory stays bounded.
        let mut bytes = Vec::new();
        if (&mut r).take(MAX_SCAN_BYTES + 1).read_to_end(&mut bytes).is_err() {
            return (Vec::new(), false);
        }
        if bytes.len() as u64 > MAX_SCAN_BYTES {
            let (found, end, nul) =
                self.scan_stream(std::io::Cursor::new(bytes).chain(r).take(ceiling), relative_path, STREAM_LIMITS);
            return (found, end == StreamEnd::Eof && !nul && size_after() > ceiling);
        }
        let mut findings = Vec::new();
        let content = match String::from_utf8(bytes) {
            Ok(c) => c,
            Err(_) => return (findings, false),
        };
        for (idx, line) in content.lines().enumerate() {
            self.scan_line_into(line, idx + 1, relative_path, false, &mut findings);
        }
        (findings, false)
    }

    /// Run every rule over one line and push the findings (`line` is the whole line:
    /// the result is exactly what the pre-KH-116 scanner produced).
    fn scan_line_into(
        &self,
        line: &str,
        line_no: usize,
        relative_path: &str,
        deep: bool,
        findings: &mut Vec<SecretFinding>,
    ) {
        for rule in &self.rules {
            if let Some(caps) = rule.pattern.captures(line) {
                let _ = self.push_finding(rule, &caps, line, LineAt { line_no, relative_path, deep }, findings);
            }
        }
    }

    fn push_finding(
        &self,
        rule: &SecretRule,
        caps: &regex::Captures<'_>,
        line: &str,
        at: LineAt<'_>,
        findings: &mut Vec<SecretFinding>,
    ) -> bool {
        let LineAt { line_no, relative_path, deep } = at;
        // A rule may narrow redaction to a named `secret` group. Rules matching
        // a self-contained token (BH-SEC-001..015) have no such group and redact
        // their whole match, exactly as before. Rules that must match surrounding
        // context to be precise — BH-SEC-016 matches the KEY NAME as well as the
        // value — use the group so the key name survives into the evidence.
        // Redacting the key too would hand a triager `[REDACTED]` with no way to
        // tell WHICH credential leaked.
        let m = match caps.name("secret") {
            Some(g) => g,
            None => caps.get(0).expect("group 0 always exists"),
        };

        // BH-SEC-016 is the only rule keyed off a field NAME rather than a vendor
        // prefix, so it is the only one at real risk of firing on a placeholder
        // (`"JWT_SECRET": "changeme"`). Reject those here rather than trying to
        // encode every exclusion in the regex.
        if rule.id == "BH-SEC-016" && !is_credible_secret(&line[m.start()..m.end()]) {
            return false;
        }

        // §2: compute evidence_hash before dropping matched bytes
        let matched_token = &line[m.start()..m.end()];
        let evidence_hash = sha256_hex(matched_token.as_bytes())[..12].to_string();

        // §2: build redacted evidence — matched token replaced, then trimmed/truncated
        let evidence: String = match deep {
            false => {
                let redacted_line = format!(
                    "{}[REDACTED:{}]{}",
                    &line[..m.start()],
                    rule.id,
                    &line[m.end()..]
                );
                redacted_line.trim().chars().take(80).collect()
            }
            // Match beyond the first window of a very long line: no line text at all.
            // (The old whole-line evidence was the line's first 80 chars, which can
            // hold another rule's key unredacted.)
            true => format!("[REDACTED:{}] (long line)", rule.id),
        };

        // §7: stable finding ID = sha256(rule_id:relative_path:line)[0..12]
        let id_input = format!("{}:{}:{}", rule.id, relative_path, line_no);
        let id = sha256_hex(id_input.as_bytes())[..12].to_string();

        findings.push(SecretFinding {
            id,
            file: relative_path.to_string(),
            line: line_no,
            kind: rule.name.clone(),
            rule_id: rule.id.to_string(),
            severity: rule.severity,
            evidence,
            evidence_hash,
            description: rule.description.clone(),
        });
        true
    }

    /// Stream a large text file in bounded memory (KH-116).
    ///
    /// Reads at most `line_whole_max` + 1 bytes per line. A line that fits is
    /// scanned whole, exactly like the in-memory path, so line numbers and findings
    /// do not depend on the file size. A longer line is scanned in overlapping
    /// windows (`window` with `overlap` overlap): a match is accepted
    /// from the window in which it starts before the overlap zone, so a key across a
    /// window boundary is found once, with the same "first match per rule per line"
    /// result as scanning the line whole, as long as a match is shorter than the
    /// overlap. Evidence for a match beyond the first window is a fixed form with no
    /// line text.
    ///
    /// A file that is not valid UTF-8 is "binary": streaming stops at the first invalid
    /// line or window and keeps what was found before it (a file under
    /// [`MAX_SCAN_BYTES`] yields nothing when invalid; here earlier findings are real
    /// text-line matches and are not thrown away). A NUL byte does NOT stop the scan
    /// (the pre-KH-106 scanner read past it, and so does the whole-file path); the
    /// result says whether one was seen, which the caller uses only to tell a binary
    /// from a text file when the ceiling cuts the read.
    /// The reader is the file capped at the ceiling; the caller compares sizes.
    fn scan_stream<R: std::io::Read>(
        &self,
        reader: R,
        relative_path: &str,
        lim: StreamLimits,
    ) -> (Vec<SecretFinding>, StreamEnd, bool) {
        use std::io::{BufRead, BufReader, Read};
        let mut findings = Vec::new();
        let mut rd = BufReader::with_capacity(256 * 1024, reader);
        let mut buf: Vec<u8> = Vec::new();
        let mut line_no = 0usize;
        let mut saw_nul = false;

        loop {
            buf.clear();
            let n = match rd.by_ref().take(lim.line_whole_max as u64 + 1).read_until(b'\n', &mut buf) {
                Ok(n) => n,
                Err(_) => return (findings, StreamEnd::Stopped, saw_nul),
            };
            if n == 0 {
                return (findings, StreamEnd::Eof, saw_nul);
            }
            line_no += 1;
            let has_nl = buf.last() == Some(&b'\n');
            if has_nl || buf.len() <= lim.line_whole_max {
                // whole line (ended by newline or EOF within the limit)
                if has_nl {
                    buf.pop();
                }
                saw_nul |= buf.contains(&0);
                // a line cut by the end of the stream may end inside a character
                let text = match decode(&buf, !has_nl) {
                    Some(t) => t,
                    None => return (findings, StreamEnd::Stopped, saw_nul),
                };
                let text = text.strip_suffix('\r').unwrap_or(text);
                self.scan_line_into(text, line_no, relative_path, false, &mut findings);
                if !has_nl {
                    return (findings, StreamEnd::Eof, saw_nul);
                }
                continue;
            }
            // a line longer than LINE_WHOLE_MAX: windows
            if let Some(end) =
                self.scan_long_line(&mut rd, &mut buf, line_no, relative_path, lim, &mut findings, &mut saw_nul)
            {
                return (findings, end, saw_nul);
            }
        }
    }

    /// Scan one over-long line in windows. `buf` holds the bytes read so far for the
    /// line (no newline yet). Returns `None` to go on with the next line, or why the
    /// file stops.
    #[allow(clippy::too_many_arguments)] // one cursor over a line: the state is not worth a struct
    fn scan_long_line<R: std::io::BufRead>(
        &self,
        rd: &mut R,
        buf: &mut Vec<u8>,
        line_no: usize,
        relative_path: &str,
        lim: StreamLimits,
        findings: &mut Vec<SecretFinding>,
        saw_nul: &mut bool,
    ) -> Option<StreamEnd> {
        use std::io::{BufRead, Read};
        let mut done = vec![false; self.rules.len()];
        let mut eol = false; // the newline (or EOF) of this line has been read
        let mut at_eof = false;
        let mut first = true;
        loop {
            while buf.len() < lim.window + lim.overlap && !eol {
                let want = (lim.window + lim.overlap - buf.len()) as u64;
                let before = buf.len();
                match rd.by_ref().take(want).read_until(b'\n', buf) {
                    Ok(0) => {
                        eol = true;
                        at_eof = true;
                    }
                    Ok(_) => {
                        if buf.last() == Some(&b'\n') {
                            buf.pop();
                            eol = true;
                        }
                    }
                    Err(_) => return Some(StreamEnd::Stopped),
                }
                if buf.len() == before && !eol {
                    return Some(StreamEnd::Stopped);
                }
            }
            let last = eol && buf.len() <= lim.window + lim.overlap;
            let wlen = if last { buf.len() } else { lim.window };
            // Cut at a char boundary: back off over the continuation bytes of ONE
            // character (at most 3). A longer run is not text; the window then fails
            // to decode below and the file stops as binary.
            let mut cut = wlen;
            if !last {
                while cut > wlen.saturating_sub(3) && (buf[cut] & 0xC0) == 0x80 {
                    cut -= 1;
                }
            }
            *saw_nul |= buf[..cut].contains(&0);
            let text = match decode(&buf[..cut], last && at_eof) {
                Some(t) => t,
                None => return Some(StreamEnd::Stopped),
            };
            let text = if last { text.strip_suffix('\r').unwrap_or(text) } else { text };
            let accept_before = if last { text.len() } else { text.len().saturating_sub(lim.overlap) };
            for (i, rule) in self.rules.iter().enumerate() {
                if done[i] {
                    continue;
                }
                if let Some(caps) = rule.pattern.captures(text) {
                    let m = caps.name("secret").or_else(|| caps.get(0)).expect("group 0");
                    let start = caps.get(0).expect("group 0").start().min(m.start());
                    if start >= accept_before {
                        continue; // starts in the overlap zone: the next window sees it whole
                    }
                    let pushed =
                        self.push_finding(rule, &caps, text, LineAt { line_no, relative_path, deep: !first }, findings);
                    // A match rejected as not credible that ends exactly at the window end may
                    // have been cut short (a value that is only letters up to the cut): the
                    // next window sees it whole, so the rule stays open.
                    let cut_short = !pushed && !last && caps.get(0).expect("group 0").end() == text.len();
                    if !cut_short {
                        done[i] = true;
                    }
                }
            }
            first = false;
            if last {
                return if at_eof { Some(StreamEnd::Eof) } else { None };
            }
            // Advance, keeping lim.overlap bytes of the window; always by at least one
            // byte, and to a character boundary within one character.
            let mut adv = cut.saturating_sub(lim.overlap).max(1);
            for _ in 0..3 {
                if adv < buf.len() && (buf[adv] & 0xC0) == 0x80 {
                    adv += 1;
                } else {
                    break;
                }
            }
            buf.drain(..adv);
        }
    }

    /// Scan a directory tree for secrets.
    ///
    /// Same as [`SecretsScanner::scan_directory_report`] but returns only the findings.
    /// Callers that must say whether the scan was complete (the `audit` command)
    /// use the report form.
    pub fn scan_directory(&self, root: &PathBuf) -> Vec<SecretFinding> {
        self.scan_directory_report(root).findings
    }

    /// Scan a directory tree for secrets and say what was not scanned.
    ///
    /// Scans every file that is not a known binary type. Files over [`MAX_SCAN_BYTES`]
    /// are streamed, up to [`MAX_STREAM_BYTES`] (KH-116). The
    /// previous extension allowlist is gone: an allowlist cannot anticipate the next
    /// format that carries credentials (KH-106: `.jsonl` agent transcripts were
    /// invisible because the extension was missing from a hardcoded array).
    ///
    /// Deliberately not scanned:
    ///   - files whose extension is in [`SKIP_BINARY_EXTENSIONS`], except `.env` and
    ///     `.env.*` names, which are always scanned (KH-116)
    ///   - what lies beyond [`MAX_STREAM_BYTES`] of a file that is still text there:
    ///     listed in [`SecretsScan::too_large`], never silent. A big file that is binary
    ///     (invalid UTF-8, or a NUL in the part read) is silent, as binaries are
    ///   - directories in the `skip_dirs` list (target, node_modules, .git, …)
    ///   - files matching `.bhote/secrets-ignore` patterns
    ///   - conventional test filenames (see [`is_test_filename`])
    pub fn scan_directory_report(&self, root: &PathBuf) -> SecretsScan {
        self.scan_directory_report_with_ceiling(root, effective_ceiling())
    }

    /// [`SecretsScanner::scan_directory_report`] with an explicit streaming ceiling
    /// (clamped to `MAX_SCAN_BYTES..=MAX_STREAM_BYTES`); lets tests use small files.
    pub fn scan_directory_report_with_ceiling(&self, root: &PathBuf, ceiling: u64) -> SecretsScan {
        let ceiling = clamp_ceiling(ceiling);
        let mut all_findings = Vec::new();
        let mut too_large: Vec<(String, u64)> = Vec::new();
        let mut stack = vec![root.clone()];

        let skip_dirs = ["target", "node_modules", ".git", "__pycache__", ".venv", "venv"];
        let ignore = load_ignore_patterns(root);

        while let Some(dir) = stack.pop() {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();

                    if super::is_real_dir(&entry) {
                        if !super::is_skipped_dir(&path, root, &skip_dirs) {
                            stack.push(path);
                        }
                    } else if path.is_file() {
                        if !should_scan_file(&path) {
                            continue;
                        }
                        if is_test_filename(&name) {
                            continue;
                        }
                        let rel = path.strip_prefix(root).unwrap_or(&path)
                            .to_string_lossy().to_string();
                        if is_ignored(&rel, &ignore) {
                            continue;
                        }
                        let (found, truncated) = self.scan_file_to_ceiling(&path, root, ceiling);
                        all_findings.extend(found);
                        if truncated {
                            let len = path.metadata().map(|m| m.len()).unwrap_or(0);
                            too_large.push((rel, len));
                        }
                    }
                }
            }
        }

        too_large.sort();
        SecretsScan { findings: all_findings, too_large, ceiling }
    }
}

impl Default for SecretsScanner {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of a directory walk: findings plus the files that were NOT scanned
/// because they exceed [`MAX_STREAM_BYTES`] (KH-116).
#[derive(Debug, Clone, Default)]
pub struct SecretsScan {
    pub findings: Vec<SecretFinding>,
    /// (relative path, size in bytes), sorted by path.
    pub too_large: Vec<(String, u64)>,
    /// The ceiling the walk used (0 = the default, [`MAX_STREAM_BYTES`]).
    pub ceiling: u64,
}

impl SecretsScan {
    /// `Some(reason)` when the walk skipped files for size: a count and the first
    /// paths, bounded in length (the reason lands in the audit report and on stderr).
    pub fn incomplete_reason(&self) -> Option<String> {
        if self.too_large.is_empty() {
            return None;
        }
        let n = self.too_large.len();
        let mut shown = Vec::new();
        for (p, _) in self.too_large.iter().take(3) {
            let clean: String = p.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
            let clipped: String = clean.chars().take(80).collect();
            shown.push(if clean.chars().count() > 80 { format!("{clipped}...") } else { clipped });
        }
        let more = if n > 3 { format!(" and {} more", n - 3) } else { String::new() };
        let ceiling = if self.ceiling == 0 { MAX_STREAM_BYTES } else { self.ceiling };
        Some(format!(
            "secrets scan read only the first {} MiB of {} file(s): {}{}",
            ceiling / (1024 * 1024),
            n,
            shown.join(", "),
            more
        ))
    }
}

/// Placeholder / low-entropy filter for BH-SEC-016.
///
/// The vendor-prefix rules get their precision free: `AKIA…` is never a placeholder.
/// A field-name rule has no such luck — `"password": "changeme"` and
/// `"API_KEY": "your-key-here"` are extremely common in examples, docs and templates,
/// and a scanner that cries wolf on those gets muted, which is how real findings get
/// missed. Two cheap gates kill nearly all of it:
///
///   1. an explicit placeholder vocabulary + template syntax (`${VAR}`, `<VAL>`, `{{v}}`)
///   2. a mixed-alphabet requirement — a real generated credential is not all-letters
///      (`supersecretpassword`) and not all-digits (a port, a timestamp, an ID).
///
/// Deliberately NOT a Shannon-entropy threshold: entropy needs tuning per corpus and
/// silently drops short-but-real secrets. These two gates are explainable in a review,
/// which matters more here than squeezing out the last few percent.
fn is_credible_secret(value: &str) -> bool {
    let v = value.trim().trim_matches('"');

    if v.len() < 20 {
        return false;
    }

    // Template/interpolation syntax — a reference to a secret, not a secret.
    if v.contains("${") || v.contains("{{") || v.starts_with('<') || v.starts_with('$') {
        return false;
    }

    let lower = v.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "changeme", "change_me", "your", "yours", "example", "sample", "placeholder",
        "dummy", "redacted", "xxxxx", "aaaaa", "insert", "replace", "todo", "fixme",
        "notreal", "fake", "test-", "testing", "secret-here", "key-here", "password123",
    ];
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return false;
    }

    // A generated credential mixes alphabets. All-letters reads as a word/phrase;
    // all-digits reads as a port, id, or timestamp. Both are near-always false hits.
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    let has_alpha = v.chars().any(|c| c.is_ascii_alphabetic());
    has_digit && has_alpha
}

/// Maximum file size to scan, in bytes. Files larger than this are almost
/// certainly generated artifacts (minified JS, compiled maps, logs) rather
/// than hand-written config that could plausibly hold a credential.
/// 10 MiB — large enough for a real log with an embedded credential, small
/// enough that scanning a whole repo stays fast.
const MAX_SCAN_BYTES: u64 = 10 * 1024 * 1024;

/// Ceiling of the streaming scan (KH-116): at most this many bytes of a file are read.
/// A file longer than this that is still valid text at the ceiling makes the audit
/// incomplete (exit 3 without findings); one that is binary before it does not.
const MAX_STREAM_BYTES: u64 = 1024 * 1024 * 1024;

/// Streaming limits (KH-116), for a file over [`MAX_SCAN_BYTES`].
#[derive(Clone, Copy)]
struct StreamLimits {
    /// A line up to this many bytes is read and scanned whole: the old scanner did
    /// the same for any line of a file up to [`MAX_SCAN_BYTES`], so no line it
    /// scanned is scanned differently now.
    line_whole_max: usize,
    /// A longer line is scanned in windows of this size ...
    window: usize,
    /// ... that overlap by this much; a match longer than this is seen truncated
    /// (found, but its evidence hash covers only the part inside one window).
    /// Rule matches are tokens and `key = value` pairs of a few hundred bytes at most.
    overlap: usize,
}

/// Why [`SecretsScanner::scan_stream`] stopped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StreamEnd {
    /// End of the stream: the whole (possibly capped) stream was valid text.
    Eof,
    /// Invalid UTF-8 or a read error: the rest is not text.
    Stopped,
}

/// UTF-8 text of `bytes`. When `at_end` (the bytes end where the stream ends) a
/// character cut by the end is dropped instead of failing, so a stream capped at the
/// ceiling inside a multibyte character is still text.
fn decode(bytes: &[u8], at_end: bool) -> Option<&str> {
    match std::str::from_utf8(bytes) {
        Ok(t) => Some(t),
        Err(e) if at_end && e.error_len().is_none() => std::str::from_utf8(&bytes[..e.valid_up_to()]).ok(),
        Err(_) => None,
    }
}

const STREAM_LIMITS: StreamLimits = StreamLimits {
    line_whole_max: MAX_SCAN_BYTES as usize,
    window: 4 * 1024 * 1024,
    overlap: 64 * 1024,
};

/// Extensions that mark a file as binary or generated output — never scanned.
/// This is a denylist, not an allowlist: anything not listed here is scanned
/// (if it's valid UTF-8 and at most [`MAX_STREAM_BYTES`]). The old extension
/// allowlist silently skipped `.jsonl`, `.log`, `.md`, `.txt`, and every
/// extensionless filename (KH-106); a denylist makes the *deliberate* skips
/// visible in this one place instead of hiding them in an allowlist omission.
const SKIP_BINARY_EXTENSIONS: &[&str] = &[
    "exe", "dll", "so", "dylib", "o", "a", "lib",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "svg",
    "pdf", "zip", "tar", "gz", "tgz", "bz2", "xz", "7z",
    "mp3", "mp4", "wav", "ogg", "avi", "mov", "mkv",
    "woff", "woff2", "ttf", "otf", "eot",
    "wasm", "class", "pyc", "pyo",
    "db", "sqlite", "sqlite3", "mdb",
    "lock",  // Cargo.lock, package-lock.json — generated, no hand-written secrets
];

/// Name of the test hook that lowers the ceiling (never raises it above
/// [`MAX_STREAM_BYTES`]). Honoured in debug builds only. A lowered ceiling can hide a
/// key that lies beyond it, which the report then shows as incomplete, never as clean.
const CEILING_ENV: &str = "BHOTE_SECRETS_CEILING_BYTES";

fn effective_ceiling() -> u64 {
    ceiling_from_env(std::env::var(CEILING_ENV).ok().as_deref(), cfg!(debug_assertions))
}

/// The ceiling for a hook value. `hook` says whether the hook is honoured at all.
fn ceiling_from_env(v: Option<&str>, hook: bool) -> u64 {
    if !hook {
        return MAX_STREAM_BYTES;
    }
    match v.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(v) => clamp_ceiling(v),
        None => MAX_STREAM_BYTES,
    }
}

/// A ceiling is never below the whole-file limit (that path has no ceiling) and never
/// above [`MAX_STREAM_BYTES`].
fn clamp_ceiling(v: u64) -> u64 {
    v.clamp(MAX_SCAN_BYTES, MAX_STREAM_BYTES)
}

/// Decide whether a single file should be scanned for secrets.
///
/// Returns `true` (scan) when:
///   - the file's name starts with `.env` (see [`is_env_file_name`]), or
///   - the file's extension is NOT in [`SKIP_BINARY_EXTENSIONS`] (or it has no extension)
///
/// Size is not decided here: a file over [`MAX_SCAN_BYTES`] is streamed and one
/// over [`MAX_STREAM_BYTES`] is reported by the walk. Returns `false` (skip) otherwise. `scan_file` itself does a `read_to_string`
/// that silently returns no findings on non-UTF-8 content, so a file that
/// passes this check but contains binary bytes will produce zero findings
/// rather than an error.
fn should_scan_file(path: &std::path::Path) -> bool {
    if is_env_file_name(path) {
        return true;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && SKIP_BINARY_EXTENSIONS.contains(&ext) {
            return false;
        }
    true
}

/// Any name starting with `.env` (`.env`, `.env.local`, `.env.production`,
/// `.env.lock`, `.env.db`, `.env.zip`, `.envrc`, `.envrc.bak`) holds credentials by
/// convention whatever the last extension says, so it bypasses
/// [`SKIP_BINARY_EXTENSIONS`] (KH-116). This is the rule the scanner had before
/// KH-106 replaced its allowlist (`name.starts_with(".env")`); KH-106 dropped it and
/// let the denylist hide `.env.lock`, `.env.db`, `.env.zip`. The match is ASCII
/// case-insensitive: it can only add files to the scan, and a mis-cased `.ENV` is
/// still loaded on a case-insensitive file system. A name that merely contains
/// `env` (`env.lock`, `a.env.zip`, `prod.env`) is not covered: `prod.env` has the
/// non-skipped extension `env` already, the others are ordinary binary/lock names.
fn is_env_file_name(path: &std::path::Path) -> bool {
    // lossy: a byte that is not UTF-8 later in the name must not hide the `.env` prefix
    match path.file_name() {
        Some(n) => n.to_string_lossy().to_ascii_lowercase().starts_with(".env"),
        None => false,
    }
}

/// Returns true for conventional test-module filenames.
/// Files named `tests.rs`, `test_*.rs`, `*_test.rs` almost always contain
/// fixture keys (e.g. `-----BEGIN RSA PRIVATE KEY-----\ntest\n...`) rather
/// than real secrets. Skipping them avoids the most common false-positive category.
fn is_test_filename(name: &str) -> bool {
    name == "tests.rs"
        || (name.starts_with("test_") && name.ends_with(".rs"))
        || (name.ends_with("_test.rs") && name.len() > 8)
}

/// Load `.bhote/secrets-ignore` from the scan root.
/// One relative-path pattern per line; `#` comments and blank lines skipped.
/// Patterns match if the file's relative path equals the pattern or starts with `<pattern>/`.
fn load_ignore_patterns(root: &std::path::Path) -> Vec<String> {
    let p = root.join(".bhote").join("secrets-ignore");
    match std::fs::read_to_string(&p) {
        Ok(s) => s.lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn is_ignored(relative_path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        relative_path == p.as_str()
            || relative_path.starts_with(&format!("{}/", p))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scan_line(rule_id: &str, content: &str) -> Vec<SecretFinding> {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("test_file.txt");
        std::fs::write(&file_path, content).unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let findings = scanner.scan_file(&file_path, &root);
        findings.into_iter().filter(|f| f.rule_id == rule_id).collect()
    }

    fn assert_finding_invariants(f: &SecretFinding, rule_id: &str, raw_token: &str) {
        assert_eq!(f.rule_id, rule_id, "rule_id mismatch");
        assert!(
            f.evidence.contains(&format!("[REDACTED:{}]", rule_id)),
            "evidence must contain redaction marker: {}",
            f.evidence
        );
        assert!(
            !f.evidence.contains(raw_token),
            "raw token must not appear in evidence: {}",
            f.evidence
        );
        assert_eq!(f.evidence_hash.len(), 12, "evidence_hash must be 12 hex chars");
        assert!(
            f.evidence_hash.chars().all(|c| c.is_ascii_hexdigit()),
            "evidence_hash must be hex: {}",
            f.evidence_hash
        );
        assert_eq!(f.id.len(), 12, "id must be 12 hex chars");
        assert!(
            f.id.chars().all(|c| c.is_ascii_hexdigit()),
            "id must be hex: {}",
            f.id
        );
        assert!(
            !f.file.starts_with('/'),
            "file must be relative path: {}",
            f.file
        );
    }

    #[test]
    fn test_kh_sec_001_private_key_redacted() {
        let raw = "-----BEGIN RSA PRIVATE KEY-----";
        let findings = scan_line("BH-SEC-001", &format!("let key = \"{raw}\";\n"));
        assert!(!findings.is_empty(), "BH-SEC-001 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-001", raw);
    }

    #[test]
    fn test_kh_sec_002_aws_access_key_redacted() {
        let raw = "AKIAIOSFODNN7EXAMPLE";
        let findings = scan_line("BH-SEC-002", &format!("key = \"{raw}\"\n"));
        assert!(!findings.is_empty(), "BH-SEC-002 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-002", raw);
    }

    #[test]
    fn test_kh_sec_003_gcp_api_key_redacted() {
        let raw = "AIzaSyD-9tSrke72I6e7776kEq7FXMVXXXXXXXXXXX";
        let findings = scan_line("BH-SEC-003", &format!("api_key = \"{raw}\"\n"));
        assert!(!findings.is_empty(), "BH-SEC-003 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-003", raw);
    }

    #[test]
    fn test_kh_sec_004_github_token_redacted() {
        // BH-SEC-004 regex requires ≥36 alphanumeric chars after the `ghp_` prefix.
        let raw = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123";
        let findings = scan_line("BH-SEC-004", &format!("token = \"{raw}\"\n"));
        assert!(!findings.is_empty(), "BH-SEC-004 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-004", raw);
    }

    #[test]
    fn test_kh_sec_005_gitlab_token_redacted() {
        let raw = "glpat-xxxxxxxxxxxxxxxxxxxx";
        let findings = scan_line("BH-SEC-005", &format!("token = \"{raw}\"\n"));
        assert!(!findings.is_empty(), "BH-SEC-005 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-005", raw);
    }

    #[test]
    fn test_kh_sec_006_stripe_live_key_redacted() {
        let raw = concat!("sk_live_", "XXXXXXXXXXXXXXXXXXXXXXXX");
        let findings = scan_line("BH-SEC-006", &format!("key = \"{raw}\"\n"));
        assert!(!findings.is_empty(), "BH-SEC-006 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-006", raw);
    }

    #[test]
    fn test_kh_sec_007_slack_webhook_redacted() {
        let raw = concat!(
            "https://hooks.slack.com/",
            "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
        );
        let findings = scan_line("BH-SEC-007", &format!("url = \"{raw}\"\n"));
        assert!(!findings.is_empty(), "BH-SEC-007 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-007", raw);
    }

    #[test]
    fn test_kh_sec_008_openai_key_redacted() {
        // New pattern from §6
        let raw = "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwx";
        let findings = scan_line("BH-SEC-008", &format!("api_key = \"{raw}\"\n"));
        assert!(!findings.is_empty(), "BH-SEC-008 should fire");
        assert_finding_invariants(&findings[0], "BH-SEC-008", raw);
    }

    #[test]
    fn test_id_stability_same_input_same_id() {
        // Same file + rule + line must produce same id across calls
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("stable.txt");
        let raw = "AKIAIOSFODNN7EXAMPLE";
        std::fs::write(&file_path, format!("key = \"{raw}\"\n")).unwrap();
        let root: PathBuf = dir.path().to_path_buf();

        let f1 = scanner.scan_file(&file_path, &root);
        let f2 = scanner.scan_file(&file_path, &root);
        assert!(!f1.is_empty());
        assert_eq!(f1[0].id, f2[0].id, "finding ID must be stable across runs");
        assert_eq!(f1[0].evidence_hash, f2[0].evidence_hash, "evidence_hash must be stable");
    }

    #[test]
    fn test_file_is_relative_path() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("subdir");
        std::fs::create_dir_all(&sub).unwrap();
        let file_path = sub.join("secrets.txt");
        std::fs::write(&file_path, "AKIAIOSFODNN7EXAMPLE\n").unwrap();
        let root: PathBuf = dir.path().to_path_buf();

        let findings = scanner.scan_file(&file_path, &root);
        assert!(!findings.is_empty());
        assert_eq!(findings[0].file, "subdir/secrets.txt");
    }

    #[test]
    fn test_scan_directory_skips_test_files() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let raw = "AKIAIOSFODNN7EXAMPLE";

        // Secret in a real source file — must fire
        std::fs::write(root.join("lib.rs"), format!("let k = \"{raw}\";\n")).unwrap();
        // Same secret in test files — must NOT fire
        for name in &["tests.rs", "test_helper.rs", "auth_test.rs"] {
            std::fs::write(root.join(name), format!("let k = \"{raw}\";\n")).unwrap();
        }

        let findings = scanner.scan_directory(&root);
        assert_eq!(findings.len(), 1, "should only find the non-test file");
        assert_eq!(findings[0].file, "lib.rs");
    }

    // ── BH-SEC-016: generic credential assignment ─────────────────────────────

    /// The regression test for the leak that motivated this rule: a 64-hex
    /// `JWT_SECRET` in a JSON config. No vendor prefix, so BH-SEC-001..015 are all
    /// blind to it.
    #[test]
    fn test_kh_sec_016_catches_prefixless_jwt_secret() {
        let raw = "a3f5c9d1e7b40286af19dc5b3e6708d4c2915ba7e0d83f461c7a29b5de40173f";
        let findings = scan_line("BH-SEC-016", &format!("  \"JWT_SECRET\": \"{raw}\"\n"));
        assert_eq!(findings.len(), 1, "prefix-less JWT_SECRET must be caught");
        assert_finding_invariants(&findings[0], "BH-SEC-016", raw);
    }

    /// Proof the gap was real: the same line must be invisible to every OTHER rule.
    /// If this ever fails, BH-SEC-016 has become redundant and the comment
    /// explaining why it exists is wrong.
    #[test]
    fn test_prefixless_secret_is_invisible_to_vendor_rules() {
        let raw = "a3f5c9d1e7b40286af19dc5b3e6708d4c2915ba7e0d83f461c7a29b5de40173f";
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("conf.json");
        std::fs::write(&file_path, format!("  \"JWT_SECRET\": \"{raw}\"\n")).unwrap();
        let all = scanner.scan_file(&file_path, &dir.path().to_path_buf());
        let non_generic: Vec<_> = all.iter().filter(|f| f.rule_id != "BH-SEC-016").collect();
        assert!(
            non_generic.is_empty(),
            "only BH-SEC-016 should match; got {non_generic:?}"
        );
    }

    /// Redaction must keep the KEY name. A finding that says `[REDACTED]` without
    /// naming the field is nearly useless to whoever has to rotate it.
    #[test]
    fn test_kh_sec_016_redaction_preserves_key_name() {
        let raw = "a3f5c9d1e7b40286af19dc5b3e6708d4c2915ba7e0d83f461c7a29b5de40173f";
        let findings = scan_line("BH-SEC-016", &format!("  \"JWT_SECRET\": \"{raw}\"\n"));
        assert!(
            findings[0].evidence.contains("JWT_SECRET"),
            "key name must survive redaction: {}",
            findings[0].evidence
        );
        assert!(
            !findings[0].evidence.contains(raw),
            "the value itself must NOT survive"
        );
    }

    #[test]
    fn test_kh_sec_016_matches_env_and_toml_shapes() {
        let raw = "s3cr3tvalue0000111122223333abcd";
        for line in [
            format!("JWT_SECRET={raw}\n"),
            format!("api_key = \"{raw}\"\n"),
            format!("DB_PASSWORD: \"{raw}\"\n"),
        ] {
            assert_eq!(
                scan_line("BH-SEC-016", &line).len(),
                1,
                "should match shape: {line}"
            );
        }
    }

    /// Placeholders are the dominant false-positive class for a name-keyed rule.
    /// Every one of these appears verbatim in real templates and docs.
    #[test]
    fn test_kh_sec_016_rejects_placeholders() {
        for line in [
            "\"password\": \"changeme\"",
            "\"API_KEY\": \"your-api-key-here\"",
            "\"secret\": \"${JWT_SECRET_FROM_VAULT}\"",
            "\"token\": \"<INSERT_TOKEN_HERE>\"",
            "\"password\": \"supersecretpassword\"",   // all-letters → a phrase
            "\"SECRET_PORT\": \"80800000000000000000\"", // all-digits → not a credential
            "\"api_key\": \"short\"",                   // below the length floor
        ] {
            assert!(
                scan_line("BH-SEC-016", &format!("{line}\n")).is_empty(),
                "must not fire on placeholder: {line}"
            );
        }
    }

    #[test]
    fn test_scan_directory_respects_secrets_ignore() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let raw = "AKIAIOSFODNN7EXAMPLE";

        // Two files with the same secret
        std::fs::write(root.join("real.rs"), format!("let k = \"{raw}\";\n")).unwrap();
        std::fs::write(root.join("corpus.rs"), format!("let k = \"{raw}\";\n")).unwrap();

        // Ignore corpus.rs via .bhote/secrets-ignore
        std::fs::create_dir_all(root.join(".bhote")).unwrap();
        std::fs::write(root.join(".bhote/secrets-ignore"), "corpus.rs\n").unwrap();

        let findings = scanner.scan_directory(&root);
        assert_eq!(findings.len(), 1, "corpus.rs must be ignored");
        assert_eq!(findings[0].file, "real.rs");
    }

    // ── KH-106: the extension filter must not gate secret scanning ────────────

    /// The regression test for KH-106: identical content in `x.json` and
    /// `x.jsonl` must produce the same findings. Before this fix, `.jsonl` was
    /// missing from a hardcoded extension allowlist, so a credential in an agent
    /// transcript (the workspace's standard `.jsonl` format) was invisible.
    #[test]
    fn test_kh_106_jsonl_matches_json() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let content = "{\"role\":\"assistant\",\"content\":\"exporting GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123 now\"}\n";

        std::fs::write(root.join("transcript.json"), content).unwrap();
        std::fs::write(root.join("transcript.jsonl"), content).unwrap();

        let findings = scanner.scan_directory(&root);
        let by_file: std::collections::HashMap<String, Vec<SecretFinding>> = findings
            .into_iter()
            .fold(std::collections::HashMap::new(), |mut acc, f| {
                acc.entry(f.file.clone()).or_insert_with(Vec::new).push(f);
                acc
            });

        let json = by_file.get("transcript.json").cloned().unwrap_or_default();
        let jsonl = by_file.get("transcript.jsonl").cloned().unwrap_or_default();

        assert_eq!(
            json.len(),
            jsonl.len(),
            ".jsonl must produce the same number of findings as .json — got {} vs {}",
            jsonl.len(),
            json.len()
        );
        assert!(
            !jsonl.is_empty(),
            ".jsonl transcript containing a GitHub token produced ZERO findings"
        );
        for (j, l) in json.iter().zip(jsonl.iter()) {
            assert_eq!(j.rule_id, l.rule_id);
            assert_eq!(j.line, l.line);
            assert_eq!(j.severity, l.severity);
            assert_eq!(j.evidence_hash, l.evidence_hash);
        }
    }

    /// `.ndjson` is the same class of gap — a line-delimited JSON extension that
    /// an allowlist will forget. Must scan by default.
    #[test]
    fn test_kh_106_ndjson_is_scanned() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let raw = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123";
        std::fs::write(root.join("log.ndjson"), format!("{{\"token\":\"{raw}\"}}\n")).unwrap();

        let findings = scanner.scan_directory(&root);
        assert!(
            !findings.is_empty(),
            ".ndjson file containing a token produced no findings"
        );
    }

    /// Extensionless credential filenames (Dockerfile, .netrc, credentials,
    /// authorized_keys) were also invisible under the old extension allowlist.
    #[test]
    fn test_kh_106_extensionless_files_are_scanned() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let raw = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123";

        for name in ["Dockerfile", ".netrc", "credentials", "authorized_keys"] {
            std::fs::write(root.join(name), format!("token={raw}\n")).unwrap();
        }

        let findings = scanner.scan_directory(&root);
        let scanned: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();
        for name in ["Dockerfile", ".netrc", "credentials", "authorized_keys"] {
            assert!(
                scanned.contains(&name),
                "extensionless file {name} was not scanned (findings: {scanned:?})"
            );
        }
    }

    /// Files with known-binary extensions are deliberately skipped — this is the
    /// documented denylist, not an accident.
    #[test]
    fn test_kh_106_binary_extensions_are_skipped() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let raw = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123";

        for name in ["blob.png", "archive.zip", "module.wasm", "Cargo.lock"] {
            std::fs::write(root.join(name), format!("token={raw}\n")).unwrap();
        }

        let findings = scanner.scan_directory(&root);
        assert!(
            findings.is_empty(),
            "binary-extension files must not be scanned: {findings:?}"
        );
    }

    /// Plain-text files (`.log`, `.md`, `.txt`) that an extension allowlist
    /// silently drops — a pasted credential in a markdown doc must be caught.
    #[test]
    fn test_kh_106_text_extensions_are_scanned() {
        let scanner = SecretsScanner::new();
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().to_path_buf();
        let raw = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123";

        for name in ["README.md", "server.log", "notes.txt"] {
            std::fs::write(root.join(name), format!("token={raw}\n")).unwrap();
        }

        let findings = scanner.scan_directory(&root);
        let scanned: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();
        for name in ["README.md", "server.log", "notes.txt"] {
            assert!(
                scanned.contains(&name),
                "text file {name} was not scanned (findings: {scanned:?})"
            );
        }
    }

    // ── KH-116: streaming ────────────────────────────────────────────────────────
    //
    // The AWS documentation example key, assembled so no key literal sits here.
    fn aws_key() -> String {
        format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE")
    }

    /// What the pre-KH-116 scanner produced for `text`: every line, whole.
    fn whole(text: &str) -> Vec<SecretFinding> {
        let sc = SecretsScanner::new();
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            sc.scan_line_into(line, i + 1, "f.txt", false, &mut out);
        }
        out
    }

    fn streamed(bytes: &[u8], lim: StreamLimits) -> Vec<SecretFinding> {
        streamed_end(bytes, lim).0
    }

    fn streamed_end(bytes: &[u8], lim: StreamLimits) -> (Vec<SecretFinding>, StreamEnd) {
        let (found, end, _) = SecretsScanner::new().scan_stream(std::io::Cursor::new(bytes.to_vec()), "f.txt", lim);
        (found, end)
    }

    const TINY: StreamLimits = StreamLimits { line_whole_max: 300, window: 200, overlap: 64 };

    /// Everything but the evidence text (which differs by design beyond the first window).
    fn sig(v: &[SecretFinding]) -> Vec<(String, usize, String, String, String)> {
        v.iter()
            .map(|f| (f.file.clone(), f.line, f.rule_id.clone(), f.id.clone(), f.evidence_hash.clone()))
            .collect()
    }

    fn ev(v: &[SecretFinding]) -> Vec<String> {
        v.iter().map(|f| f.evidence.clone()).collect()
    }

    #[test]
    fn kh_116_stream_equals_whole_for_ordinary_lines() {
        let key = aws_key();
        let text = format!(
            "plain\r\naws_key = {key}\r\n\n  indented {{\"JWT_SECRET\": \"aB3dE5gH7jK9mN1pQ3sT5vX7zA\"}}\nlast = {key}"
        );
        let want = whole(&text);
        assert!(want.len() >= 2, "fixture must produce findings");
        assert_eq!(sig(&streamed(text.as_bytes(), TINY)), sig(&want));
        // trailing newline and no trailing newline agree
        let nl = format!("{text}\n");
        assert_eq!(sig(&streamed(nl.as_bytes(), TINY)), sig(&want));
    }

    #[test]
    fn kh_116_long_line_windows_equal_whole_line_everywhere() {
        let key = aws_key();
        let item = format!("aws_key = {key}");
        // every start offset around both window boundaries (200, then 200-64+200=336)
        for off in (0..700).step_by(1) {
            let mut line = "x".repeat(off);
            line.push_str(&item);
            line.push_str(&"y".repeat(900usize.saturating_sub(off)));
            let text = format!("first\n{line}\ntail\n");
            let want = whole(&text);
            let got = streamed(text.as_bytes(), TINY);
            assert_eq!(sig(&got), sig(&want), "key at offset {off}");
        }
    }

    #[test]
    fn kh_116_deep_match_evidence_has_no_line_text() {
        let key = aws_key();
        let item = format!("aws_key = {key}");
        for off in (0..700).step_by(7) {
            let line = format!("{}{item}{}", "x".repeat(off), "y".repeat(900));
            let want = whole(&line);
            let got = streamed(line.as_bytes(), TINY);
            if off + item.len() <= TINY.window - TINY.overlap {
                // inside the first window: the whole-line evidence, unchanged
                assert_eq!(ev(&got), ev(&want), "offset {off}");
            } else if off >= TINY.window {
                assert_eq!(ev(&got), ["[REDACTED:BH-SEC-002] (long line)"], "offset {off}");
            }
            for e in ev(&got) {
                assert!(!e.contains(&key), "offset {off}: {e}");
            }
        }
        // another key in the head of the line is never printed as the evidence of a deep one
        let other = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let line = format!("t = {other} {}{item}", "z".repeat(900));
        let got = streamed(line.as_bytes(), TINY);
        assert_eq!(got.len(), 2);
        for f in got {
            assert!(!f.evidence.contains(&other) && !f.evidence.contains(&key), "{}", f.evidence);
        }
    }

    #[test]
    fn kh_116_window_starts_do_not_create_matches() {
        // A window starts mid-line, so `^`, `$`, `\b` or look-around in a rule would
        // see an artificial boundary and could add a finding the whole line lacks or
        // hash a truncated token. No rule uses one (checked here). Otherwise a match
        // that began in an earlier window was accepted there and `done[]` holds its
        // rule; a match that began in the overlap zone is deferred, and the next
        // window starts at or before it, so it is seen whole.
        for rule in &SecretsScanner::new().rules {
            let src = rule.pattern.as_str();
            for bad in ["^", "$", "\\b", "\\B", "\\A", "\\z", "(?m", "(?<", "(?="] {
                assert!(!src.contains(bad), "{} uses {bad}", rule.id);
            }
        }
    }

    #[test]
    fn kh_116_nul_does_not_stop_a_stream() {
        let key = aws_key();
        // keys before and after a NUL line, on the same line as a NUL, and in a long line past a NUL
        let mut b = format!("aws_key = {key}\nhdr\0\0\0\n").into_bytes();
        b.extend(format!("aws_key = {key}\n").as_bytes());
        let (got, end) = streamed_end(&b, TINY);
        assert_eq!((got.len(), end), (2, StreamEnd::Eof));
        let c = format!("\0 aws_key = {key}\0rest").into_bytes();
        assert_eq!(streamed(&c, TINY).len(), 1);
        let mut d = format!("\0aws_key = {key}{}", "q".repeat(500)).into_bytes();
        d.push(0);
        d.extend(format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8").as_bytes());
        let (got, end) = streamed_end(&d, TINY);
        assert_eq!((got.len(), end), (2, StreamEnd::Eof));
        // a NUL-filled stream is read to the end: text, no finding
        let (got, end) = streamed_end(&vec![0u8; 5000], TINY);
        assert_eq!((got.len(), end), (0, StreamEnd::Eof));
        // the flag says a NUL was seen
        let (_, _, nul) = SecretsScanner::new().scan_stream(std::io::Cursor::new(vec![b'a', 0, b'b']), "f", TINY);
        assert!(nul);
        let (_, _, nul) = SecretsScanner::new().scan_stream(std::io::Cursor::new(vec![b'a'; 900]), "f", TINY);
        assert!(!nul);
        let mut late = vec![b'a'; 900];
        late.push(0);
        let (_, _, nul) = SecretsScanner::new().scan_stream(std::io::Cursor::new(late), "f", TINY);
        assert!(nul, "a NUL deep in a long line is seen too");
    }

    #[test]
    fn kh_116_stream_end_reports_eof_for_clean_text_and_cut_characters() {
        let key = aws_key();
        let t = format!("aws_key = {key}\nmore\n");
        assert_eq!(streamed_end(t.as_bytes(), TINY).1, StreamEnd::Eof);
        // the stream ends inside a 2-byte character (a ceiling cut): still text
        let mut c = t.clone().into_bytes();
        c.extend_from_slice("ab\u{e9}".as_bytes());
        c.pop();
        let (got, end) = streamed_end(&c, TINY);
        assert_eq!((got.len(), end), (1, StreamEnd::Eof));
        // same cut at the end of an over-long line
        let mut l = vec![b'x'; 700];
        l.extend_from_slice("\u{e9}".as_bytes());
        l.pop();
        assert_eq!(streamed_end(&l, TINY).1, StreamEnd::Eof);
        // an invalid byte followed by more text is not a cut
        let mut b = t.into_bytes();
        b.extend_from_slice(&[0xff, b'a', b'\n']);
        assert_eq!(streamed_end(&b, TINY).1, StreamEnd::Stopped);
        // an incomplete character followed by a newline is invalid, not a cut
        let mut n = b"ok\n".to_vec();
        n.extend_from_slice(&[b'a', 0xc3, b'\n']);
        assert_eq!(streamed_end(&n, TINY).1, StreamEnd::Stopped);
    }

    #[test]
    fn kh_116_long_line_unbounded_token_straddling_a_window_end() {
        // `hf_<alnum>{34,}` has no upper bound: a window that ends inside the token
        // would match the truncated token and hash it differently. The overlap
        // deferral makes the next window see it whole.
        let token = format!("tok = hf_{}", "aB3dE5gH7j".repeat(4));
        for off in 100..300usize {
            let line = format!("{}{token} {}", "x".repeat(off), "y".repeat(800));
            let want = whole(&line);
            assert_eq!(want.len(), 1);
            assert_eq!(sig(&streamed(line.as_bytes(), TINY)), sig(&want), "token at offset {off}");
        }
    }

    #[test]
    fn kh_116_long_line_two_keys_still_one_finding_per_rule() {
        let key = aws_key();
        let line = format!("{k}{}{k}", "z".repeat(1000), k = format!("aws_key = {key}"));
        let want = whole(&line);
        assert_eq!(want.len(), 1);
        assert_eq!(sig(&streamed(line.as_bytes(), TINY)), sig(&want));
    }

    #[test]
    fn kh_116_multibyte_text_at_a_window_boundary() {
        let key = aws_key();
        for pad in 190..215usize {
            let line = format!("a{}aws_key = {key}{}", "\u{e9}".repeat(pad), "\u{e9}".repeat(300));
            let want = whole(&line);
            assert_eq!(sig(&streamed(line.as_bytes(), TINY)), sig(&want), "pad {pad}");
        }
    }

    #[test]
    fn kh_116_non_utf8_late_stops_and_keeps_earlier_findings() {
        let key = aws_key();
        let mut b = format!("aws_key = {key}\nfine\n").into_bytes();
        b.extend_from_slice(&[0xff, 0xfe, b'\n']);
        b.extend_from_slice(format!("aws_key = {key}\n").as_bytes());
        let got = streamed(&b, TINY);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].line, 1);
        // inside a long line too
        let mut c = format!("aws_key = {key}").into_bytes();
        c.extend(std::iter::repeat_n(b'q', 1000));
        c.push(0xff);
        c.extend(std::iter::repeat_n(b'q', 10));
        let got = streamed(&c, TINY);
        assert_eq!(got.len(), 1, "the key before the bad byte is found, the rest is dropped");
    }

    #[test]
    fn kh_116_env_file_names() {
        for n in [".env", ".env.lock", ".env.db", ".env.zip", ".env.local", ".ENV.lock", ".env.x.lock", ".envrc.lock"] {
            assert!(should_scan_file(std::path::Path::new(n)), "{n}");
        }
        for n in ["x.lock", "x.db", "Cargo.lock", "env.lock", "a.env.zip", "x.zip", "e.env.lock"] {
            assert!(!should_scan_file(std::path::Path::new(n)), "{n}");
        }
        // ".envrc" has no extension and was always scanned; `.envrc.lock` follows the prefix rule
        assert!(should_scan_file(std::path::Path::new(".envrc")));
    }

    #[test]
    fn kh_116_ceiling_boundary() {
        assert_eq!(clamp_ceiling(0), MAX_SCAN_BYTES);
        assert_eq!(clamp_ceiling(12 << 20), 12 << 20);
        assert_eq!(clamp_ceiling(u64::MAX), MAX_STREAM_BYTES);
        assert_eq!(MAX_STREAM_BYTES, 1 << 30);
    }

    #[test]
    fn kh_116_incomplete_reason_is_bounded() {
        let mut scan = SecretsScan::default();
        assert!(scan.incomplete_reason().is_none());
        for i in 0..50 {
            scan.too_large.push((format!("{}{i}\nline", "d/".repeat(200)), 1 << 31));
        }
        let r = scan.incomplete_reason().unwrap();
        assert!(r.contains("50 file(s)"), "{r}");
        assert!(r.contains("and 47 more"), "{r}");
        assert!(r.len() < 400, "{}", r.len());
        assert!(!r.contains('\n'));
    }

    // ---- KH-116 review round (gorkhali, 208a579) ----

    /// Run `f` on a thread; a panic or a hang fails the test instead of wedging it.
    fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(30)).expect("panicked or did not finish")
    }

    #[test]
    fn kh_116_f1_undecodable_long_lines_stop_without_panic_or_hang() {
        for fill in [0x80u8, 0xAA, 0xBF] {
            for head in (0..=300usize).chain([500, 700, 1000]) {
                let mut line = vec![b'a'; head];
                line.resize(head + 1500, fill);
                let (found, end) = bounded(move || streamed_end(&line, TINY));
                assert!(found.is_empty(), "fill {fill:#x} head {head}");
                assert_eq!(end, StreamEnd::Stopped, "fill {fill:#x} head {head}");
            }
        }
        // a lone 3-byte-bounded cut is still fine: a continuation run of at most 3 at the cut
        let key = aws_key();
        let line = format!("aws_key = {key}{}", "\u{20ac}".repeat(400));
        assert_eq!(streamed(line.as_bytes(), TINY).len(), 1);
    }

    #[test]
    fn kh_116_g_lines_after_a_long_line_are_scanned_with_the_right_numbers() {
        let key = aws_key();
        let long = "q".repeat(700);
        let text = format!("first\n{long}\nfine\naws_key = {key}\nlast\n");
        let got = streamed(text.as_bytes(), TINY);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].line, 4);
        // two long lines in a row, key after both
        let text = format!("{long}\n{long}\naws_key = {key}\n");
        let got = streamed(text.as_bytes(), TINY);
        assert_eq!((got.len(), got[0].line), (1, 3));
    }

    #[test]
    fn kh_116_e_windows_start_on_a_character_boundary_far_into_the_line() {
        let key = aws_key();
        for ch in ["\u{e9}", "\u{20ac}", "\u{1F600}"] {
            for pad in 0..10usize {
                for n in [300usize, 400, 500] {
                    let line = format!("{}{}aws_key = {key}", "a".repeat(pad), ch.repeat(n));
                    let want = whole(&line);
                    let got = streamed(line.as_bytes(), TINY);
                    assert_eq!(sig(&got), sig(&want), "char {ch} pad {pad} n {n}");
                }
            }
        }
    }

    #[test]
    fn kh_116_q_reason_replaces_control_characters_in_paths() {
        let mut scan = SecretsScan::default();
        scan.too_large.push(("a\nb\u{1b}[31mc\td".to_string(), 1 << 31));
        let r = scan.incomplete_reason().unwrap();
        assert!(!r.chars().any(|c| c.is_control()), "{r:?}");
        assert!(r.contains("a?b?[31mc?d"), "{r}");
    }

    /// A reader that fails after `ok` bytes.
    struct FailAfter {
        data: Vec<u8>,
        pos: usize,
        ok: usize,
    }

    impl std::io::Read for FailAfter {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.ok {
                return Err(std::io::Error::other("boom"));
            }
            let n = out.len().min(self.ok - self.pos).min(self.data.len() - self.pos);
            out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn kh_116_t_a_read_error_is_not_the_end_of_the_file() {
        let key = aws_key();
        let data = format!("aws_key = {key}\nmore text\nmore text\n").into_bytes();
        let r = FailAfter { data: data.clone(), pos: 0, ok: 40 };
        let (found, end, _) = SecretsScanner::new().scan_stream(r, "f.txt", TINY);
        assert_eq!(found.len(), 1);
        assert_eq!(end, StreamEnd::Stopped);
        // through the file path: not reported as "read only the first N MiB"
        let r = FailAfter { data, pos: 0, ok: 40 };
        let (found, truncated) =
            SecretsScanner::new().scan_reader(r, MAX_SCAN_BYTES + 1, "f.txt", 1000, &|| 1 << 40);
        assert_eq!((found.len(), truncated), (1, false));
    }

    #[test]
    fn kh_116_u_production_limits_are_pinned() {
        assert_eq!(MAX_SCAN_BYTES, 10 * 1024 * 1024);
        assert_eq!(MAX_STREAM_BYTES, 1024 * 1024 * 1024);
        assert_eq!(STREAM_LIMITS.line_whole_max, 10 * 1024 * 1024);
        assert_eq!(STREAM_LIMITS.window, 4 * 1024 * 1024);
        assert_eq!(STREAM_LIMITS.overlap, 64 * 1024);
    }

    #[test]
    fn kh_116_f4_the_env_hook_is_only_honoured_when_enabled() {
        assert_eq!(ceiling_from_env(Some("12582912"), true), 12 << 20);
        assert_eq!(ceiling_from_env(Some("12582912"), false), MAX_STREAM_BYTES);
        assert_eq!(ceiling_from_env(None, true), MAX_STREAM_BYTES);
        assert_eq!(ceiling_from_env(Some("junk"), true), MAX_STREAM_BYTES);
        assert_eq!(ceiling_from_env(Some("1"), true), MAX_SCAN_BYTES);
    }

    #[test]
    fn kh_116_f4_reason_wording_uses_the_walk_ceiling() {
        let mut scan = SecretsScan { ceiling: 12 << 20, ..Default::default() };
        scan.too_large.push(("big.log".into(), 14 << 20));
        assert_eq!(
            scan.incomplete_reason().unwrap(),
            "secrets scan read only the first 12 MiB of 1 file(s): big.log"
        );
        let mut d = SecretsScan::default();
        d.too_large.push(("big.log".into(), 2 << 30));
        assert!(d.incomplete_reason().unwrap().contains("the first 1024 MiB of 1 file(s)"));
    }

    #[test]
    fn kh_116_f7_a_rejected_match_cut_at_a_window_end_is_not_final() {
        // BH-SEC-016 value cut at the window end can look like letters only (not credible);
        // the whole value has digits. The rule must stay open for the next window.
        let value = format!("{}{}", "abcdefghijklmnopqrstuvwxyzabcd", "1234567890");
        for off in 120..230usize {
            let line = format!("{}password = {value} {}", "x".repeat(off), "z".repeat(700));
            let want = whole(&line);
            assert_eq!(want.len(), 1, "fixture offset {off}");
            let got = streamed(line.as_bytes(), TINY);
            assert_eq!(got.len(), 1, "finding lost at offset {off}");
            assert_eq!((got[0].line, &got[0].rule_id, &got[0].id), (want[0].line, &want[0].rule_id, &want[0].id));
            // The value starts at off + 11. When the window end (200) falls 20..29 letters into it,
            // the cut value is letters only, rejected; the next window must see it whole.
            if (160..=169).contains(&off) {
                assert_eq!(sig(&got), sig(&want), "offset {off}");
            }
        }
    }

    #[test]
    fn kh_116_f8_a_file_that_grew_past_the_ceiling_is_reported() {
        let key = aws_key();
        let sc = SecretsScanner::new();
        // statted small (under 10 MiB) but 13 MiB comes out of the reader, ceiling 12 MiB
        let mut data = format!("aws_key = {key}\n").into_bytes();
        data.extend(std::iter::repeat_n(b"padding padding padding padding\n", 13 * 1024 * 1024 / 32).flatten());
        let (found, truncated) = sc.scan_reader(std::io::Cursor::new(data), 100, "g.log", 12 << 20, &|| 13 << 20);
        assert_eq!((found.len(), truncated), (1, true), "grown while read");
        // statted big and still big after the read: reported (as before)
        let data = format!("aws_key = {key}\nplain\nplain\n").into_bytes();
        let (found, truncated) =
            sc.scan_reader(std::io::Cursor::new(data.clone()), MAX_SCAN_BYTES + 1, "g.log", 30, &|| 100);
        assert_eq!((found.len(), truncated), (1, true));
        // a file that shrank to the ceiling or below is not reported
        let (_, truncated) =
            sc.scan_reader(std::io::Cursor::new(data.clone()), MAX_SCAN_BYTES + 1, "g.log", 30, &|| 30);
        assert!(!truncated, "shrunk");
        // grown during the read but still within the ceiling: scanned to the end, complete
        let (found, truncated) = sc.scan_reader(std::io::Cursor::new(data), 100, "g.log", 12 << 20, &|| 200);
        assert_eq!((found.len(), truncated), (1, false));
    }

    #[test]
    fn kh_116_f2_nul_only_classifies_a_file_past_the_ceiling() {
        let key = aws_key();
        let sc = SecretsScanner::new();
        let with_nul = format!("aws_key = {key}\nhdr\0\nplain\nplain\n").into_bytes();
        let (found, truncated) =
            sc.scan_reader(std::io::Cursor::new(with_nul), MAX_SCAN_BYTES + 1, "d.dat", 40, &|| 100);
        assert_eq!((found.len(), truncated), (1, false), "NUL seen, past the ceiling: binary, silent");
        let plain = format!("aws_key = {key}\nplain\nplain\n").into_bytes();
        let (_, truncated) = sc.scan_reader(std::io::Cursor::new(plain), MAX_SCAN_BYTES + 1, "d.dat", 40, &|| 100);
        assert!(truncated, "no NUL: still text at the ceiling");
        // the scan goes on past a NUL (key after it is found)
        let after = format!("hdr\0\naws_key = {key}\n").into_bytes();
        let (found, _) = streamed_end(&after, TINY);
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn kh_116_f7_a_rejected_match_inside_the_window_stays_final() {
        // whole line: the first BH-SEC-016 match is a placeholder (letters only) and the rule
        // reports nothing for the line, even though a credible one follows. The windows must
        // agree (a match rejected away from the window end is final).
        let rejected = "password = abcdefghijklmnopqrstuvwxyz";
        let credible = "password = abcdefghijklmnopqrstuvwxyz0123456789";
        let line = format!("{rejected} {} {credible} {}", "z".repeat(150), "z".repeat(300));
        assert!(whole(&line).is_empty());
        assert!(streamed(line.as_bytes(), TINY).is_empty());
    }

    #[test]
    fn kh_116_t2_a_read_error_inside_a_long_line_stops() {
        let key = aws_key();
        let mut data = format!("aws_key = {key}").into_bytes();
        data.extend(std::iter::repeat_n(b'q', 700));
        let r = FailAfter { data, pos: 0, ok: 450 };
        let (found, end, _) = SecretsScanner::new().scan_stream(r, "f.txt", TINY);
        assert_eq!(end, StreamEnd::Stopped);
        assert!(found.len() <= 1);
    }

    #[test]
    fn kh_116_f1_degenerate_limits_still_make_progress() {
        // a window barely larger than the overlap: the advance must be at least one byte
        let lim = StreamLimits { line_whole_max: 20, window: 4, overlap: 4 };
        let key = aws_key();
        let line = format!("{}{}", "a".repeat(60), key);
        let (found, end) = bounded(move || streamed_end(line.as_bytes(), lim));
        assert_eq!(end, StreamEnd::Eof);
        let _ = found;
        let lim = StreamLimits { line_whole_max: 20, window: 8, overlap: 6 };
        let mut junk = vec![b'a'; 30];
        junk.resize(300, 0x80);
        let (found, end) = bounded(move || streamed_end(&junk, lim));
        assert_eq!((found.len(), end), (0, StreamEnd::Stopped));
    }

    #[test]
    fn kh_116_f1d_a_deferred_match_survives_a_window_cut_inside_a_character() {
        // The window end (200) falls inside a 2-byte character, so the cut moves back one
        // byte. A match starting in the overlap zone is deferred; the next window must start
        // at the overlap of the CUT, or it loses the first byte(s) of that match.
        let key = aws_key();
        for start in 128..142usize {
            let mut line = "a".repeat(start);
            line.push_str(&key);
            while line.len() < 199 {
                line.push('b');
            }
            line.push_str(&"\u{e9}".repeat(300));
            assert!(line.is_char_boundary(199));
            let want = whole(&line);
            assert_eq!(want.len(), 1);
            assert_eq!(sig(&streamed(line.as_bytes(), TINY)), sig(&want), "key at {start}");
        }
    }

    #[test]
    fn kh_116_i_a_window_ending_in_an_incomplete_sequence_is_binary() {
        // bytes 198..200 are E2 82 (an incomplete 3-byte character) followed by ASCII: not text.
        // The window that holds them is rejected whole and the file stops (as the whole-file path
        // would reject the file); it is not "a window cut inside a character".
        let key = aws_key();
        let mut b = format!("aws_key = {key}").into_bytes();
        b.resize(198, b'a');
        b.extend_from_slice(&[0xE2, 0x82]);
        b.extend(std::iter::repeat_n(b'c', 300));
        let (found, end) = streamed_end(&b, TINY);
        assert_eq!((found.len(), end), (0, StreamEnd::Stopped));
    }
}
