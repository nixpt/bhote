# Agent Audit, Secrets Scanning & Host Posture

`bhote` ships three zero-network workspace crates under `crates/` wired directly into the `bhote` host CLI:

- `bhote-agent-audit` -> `bhote agent-audit`
- `bhote-secrets` -> `bhote scan-secrets`
- `bhote-posture` -> `bhote posture`
- `bhote-observe` -> `bhote observe`

All three crates are standalone Rust libraries (MIT OR Apache-2.0) with no outbound network calls and no private dependencies.

---

## 1. AI-Agent Config Audit & Repair (`bhote agent-audit`)

Discovers and audits AI-coding agent settings files (`~/.claude/settings*.json`, project `.claude/settings*.json`, `~/.cece`, `~/.config/opencode`) against a capability policy (`Safe`, `Privileged`, `Dangerous`).

### Policy Discovery Order

1. `--policy <path>`
2. `$BHOTE_AGENT_POLICY`
3. `./.bhote/agent-policy.toml`
4. `~/.config/bhote/agent-policy.toml`
5. Built-in default policy

### Usage

```bash
# Audit agent configs under $HOME (or a specific --home)
bhote agent-audit --json

# Losslessly repair active findings in-place (preserving non-permission keys & deny rules)
bhote agent-audit --fix
```

### Finding Codes (`BH-AGT-*`)

- `BH-AGT-001`..`BH-AGT-008`: cover `Dangerous` tool grants (e.g. `Bash(*)`, `Bash(rm -rf *)`, `Bash(curl * | sh)`, sensitive secret reads), unbounded wildcards, duplicate/subsumed rules, dead managed paths, and `/tmp` scratch grants.

---

## 2. Secrets & VCS Hygiene Scanner (`bhote scan-secrets`)

Zero-network regex scanner (`BH-SEC-*`) with streaming bounded-memory line windows, symlink-safe directory traversal, redacted evidence (`[REDACTED:BH-SEC-NNN]`), and SHA-256 `evidence_hash` digests.

### Ignore & Ceiling Controls

- **`.bhote/secrets-ignore`**: place one relative path or directory prefix per line (`#` comments supported) at the scan root to suppress known fixtures.
- **`BHOTE_SECRETS_CEILING_BYTES`**: optional byte ceiling override for large files.
- **VCS hygiene (`--vcs`)**: runs `git ls-files -i -c --exclude-standard` (`BH-VCS-001`) to flag files covered by `.gitignore` that are still tracked in git, elevating severity to `Critical` when a tracked ignored file also triggers a secret rule.

### Usage

```bash
# Scan a directory for hardcoded secrets + gitignore-tracked leaks
bhote scan-secrets --vcs --json .

# Fail CI (exit 1) if any secret or VCS hygiene finding is detected
bhote scan-secrets --vcs --strict .
```

---

## 3. Declarative Host Posture (`bhote posture`)

Evaluates `*.toml` and `*.json` posture policy files against a live Linux snapshot captured from `/proc/<pid>/stat` and `/proc/net/tcp{,6}` (no `sysinfo` or external binaries required).

### Supported Rule Kinds

- `process_allowlist`: only listed process names may run.
- `process_denylist`: listed process names must not be running.
- `child_guard`: forbid a `parent` process from spawning any listed `forbid_children` (e.g. `nginx` spawning `bash` or `sh`).
- `network_guard`: forbid (`deny = true`) or require (`deny = false`) a TCP listening port.

### Example Policy (`policies/posture.toml`)

```toml
id = "host-posture-default"
name = "Host Posture"
enabled = true

[[rules]]
kind = "process_denylist"
processes = ["nc", "ncat"]
action = "kill"

[[rules]]
kind = "child_guard"
parent = "nginx"
forbid_children = ["bash", "sh", "dash"]
action = "kill"

[[rules]]
kind = "network_guard"
port = 9999
deny = true
action = "drop"
```

### Usage

```bash
bhote posture --policy-dir policies --json
bhote posture --policy-dir policies --strict
```
