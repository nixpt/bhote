<p align="center">
  <img src="assets/banner.jpg" alt="bhote banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/nixpt/bhote/actions/workflows/ci.yml">
    <img src="https://github.com/nixpt/bhote/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <img src="https://img.shields.io/badge/zandbox-%3E%3D%200.2.0-14b8a6" alt="zandbox >= 0.2.0" />
  <img src="https://img.shields.io/badge/network-zero%20grant-0f766e" alt="zero network grant" />
</p>

# bhote — Zero-Network Bundle Guard, Diff Auditor & Sandbox Profile Emitter

<img src="assets/logo.jpg" alt="bhote logo" width="88" align="right" />

Named after the **Bhote Kukur** ([Himalayan Sheepdog](https://en.wikipedia.org/wiki/Himalayan_Sheepdog)) — a guardian dog that watches the flock and barks at anything that shouldn't be there — `bhote` is a **zero-network, read-only Crush capsule suite** for inspecting third-party app bundles, detecting test-weakening / sabotage PR diffs, and emitting strict fail-closed [`zandbox`](https://github.com/nixpt/zandbox) (`>= 0.2.0`) containment profiles.

It works for **any** target app, package, binary bundle, or git diff — not just one desktop app.

**Current release: v0.19.1.**

## Platform

**Linux only.** bhote is built on Linux kernel primitives — Landlock,
seccomp, namespaces, cgroups v2, inotify, systemd — and there are no
Windows or macOS builds. If you need bhote on another platform, a port
is welcome: open a PR.

## Install

```bash
# Host binary (Rust; zandbox >= 0.2.0 enforced)
cargo build --release --manifest-path host/Cargo.toml
install -m755 host/target/release/bhote ~/.local/bin/bhote

# Optional YARA-X bridge
cargo build --release --manifest-path host/Cargo.toml --features yara

# Capsules: fetch locked deps, then verify manifest/capabilities
crush-pkg check --message-format json
```

Test bootstrap (fresh machine): put `crush-run` (Crush >= 0.15.5 for the
full capsule suite; the diff-audit gate also runs on 0.13.0) on `PATH`
or set `CRUSH_RUN=/path/to/crush-run`, run `crush-pkg check` once so
locked dependencies land in `~/.cache/crush-pkg`, then `./test.sh`.
Host tests: `cargo test --manifest-path host/Cargo.toml`.

## Command table (`bhote-host`)

| Command | Purpose |
|---|---|
| `run` | Run a command inside a strict zandbox profile (fail-closed, timeout leash) |
| `wrap` / `verify` | SHA-256-pinned PATH shims; verify and `--disarm` tampered shims |
| `quarantine` / `restore` | Reversible 0o000 vault with SHA-256 manifest |
| `profile-diff` | Gate profile changes: report anything widened (`--strict` exits 1) |
| `doctor` | Host prerequisite + systemd unit diagnostics |
| `session run\|verify\|list` | Hash-chained session provenance ledger |
| `archive` | Non-extracting tar/tar.gz/zip scanner |
| `keygen` / `sign-manifest` / `verify-manifest` | Ed25519 manifest signing |
| `inspect` | ELF/PE/Mach-O imports, sections, symbols (object crate) |
| `trap plant\|check\|remove` | Canary honeypot decoys |
| `watch` | Fanotify fingerprint-read watch (root pack role, NDJSON) |
| `egress-proxy` | CONNECT proxy, allowlist only; opt-in CNAME-cloaking check/deny (see docs/EGRESS.md, docs/WEB-FINGERPRINT.md) |
| `web-check` | Beacon-URL shape + CNAME-cloaking check, JSON out, exit 2 when flagged (docs/WEB-FINGERPRINT.md) |
| `heartbeat` | NDJSON heartbeat, `--watch`, dead-man `--check-stale` |
| `classify` | Access-event genuine/suspicious/malicious classifier |
| `correlate` | Runtime correlation (Wave 8): per-PID fingerprint sweep + egress/input/cloaked in a sliding window, NDJSON alerts |
| `pack` | Many dogs, shared bus, quorum alarm |
| `delete-guard watch\|status` | Mass-delete burst guard |
| `gate` | Pre-install artifact gate: allow/warn/block |
| `report` | text/csv/html/svg/SARIF 2.1.0 reports, signed exceptions |
| `exceptions keygen\|sign\|verify` | Signed, expiring finding exceptions |
| `scan-injection` | Agent-content injection scanner |
| `scan-destructive` | Destructive command/code scanner |
| `safe-exec` | Scan then exec with a default-deny (scrubbed) environment; exit 99 when blocked |
| `snapshot-baseline` | Age out stale ungoverned snapper snapshots |
| `resource-watch` | Runaway/orphan CPU+GPU burn guard: coverage correlation, warn→SIGTERM→SIGKILL |
| `checkpoint record\|verify\|gate` | Hash-chained checkpoint provenance; refuse teardown/upload unverified |
| `scan-yara` | YARA-X rules scan (optional `yara` feature) |
| `fingerprint-mask show\|materialize` | Wave 3 strict mask fragment + generic normalize files (synthetic machine-id, os-release, resolv.conf, hosts, hostname, UTC) |
| `agent-audit` | Audit & losslessly repair AI-agent permission configs (`~/.claude`, `~/.cece`, `~/.config/opencode`) |
| `scan-secrets` | Zero-network secrets scanner (`BH-SEC-*`) and `.gitignore`-tracked VCS hygiene check (`--vcs`) |
| `scan-theft` | Looks for code that steals credentials, or lets others: GitHub workflow files and code that starts by itself at install; NDJSON, exit 0/2/1 (docs/CREDENTIAL-THEFT.md) |
| `ci-check` | The checks behind the GitHub action: theft, secrets and hidden prompts, read from git, compared with the base branch; annotations, summary, JSON, SARIF; exit 0/1/2 (docs/GITHUB-ACTION.md) |
| `posture` | Evaluate declarative TOML/JSON host-posture rules (`process_allowlist`/`denylist`, `child_guard`, `network_guard`) |
| `observe` | Ownership-aware Linux process-tree observation and cross-source verification (`procfs` vs cgroups) |

Capsule entrypoints (`scan`, `diff-audit`, `profile_emit`, `report`) are
listed under [Capsules & Registry Dependencies](#capsules--registry-dependencies).

## Docs

- [docs/DESIGN.md](docs/DESIGN.md) — threat model and design
- [docs/EGRESS.md](docs/EGRESS.md) — egress allowlist and proxy
- [docs/INSTALL-GATE.md](docs/INSTALL-GATE.md) — `bhote gate`
- [docs/CREDENTIAL-THEFT.md](docs/CREDENTIAL-THEFT.md) — how credential theft works, what bhote stops, shows and misses
- [docs/GITHUB-ACTION.md](docs/GITHUB-ACTION.md) — the GitHub action: setup, what fails a run, what it misses
- [docs/PRIVILEGE-SPLIT.md](docs/PRIVILEGE-SPLIT.md) — systemd privilege split
- [docs/REGISTRY.md](docs/REGISTRY.md) — behavior registry design
- [docs/COVERAGE.md](docs/COVERAGE.md) — fingerprint-source coverage audit (shipped vs pending)
- [docs/RESOURCE-WATCH.md](docs/RESOURCE-WATCH.md) — resource-watch guard & checkpoint provenance
- [docs/LINUX-GUARDS.md](docs/LINUX-GUARDS.md) — Linux fingerprint guards design (waves)
- [docs/FINGERPRINT-MASK.md](docs/FINGERPRINT-MASK.md) — Wave 3 fingerprint-mask fragment, breakage, limits
- [docs/WEB-FINGERPRINT.md](docs/WEB-FINGERPRINT.md) — Wave 7 web fingerprint guards: browser-probe sources, beacon URLs, CNAME cloaking
- [docs/RUNTIME-CORRELATION.md](docs/RUNTIME-CORRELATION.md) — Wave 8 runtime correlation: per-PID sweep accumulation, egress/input/cloaked escalation, eBPF bridge
- [docs/AUDIT-AND-POSTURE.md](docs/AUDIT-AND-POSTURE.md) — `bhote-agent-audit`, `bhote-secrets`, and `bhote-posture`
- [CONTRIBUTING.md](CONTRIBUTING.md) — contribution rules, local test suite, and release workflow
- [SECURITY.md](SECURITY.md) — vulnerability reporting, security invariants, and boundaries

## Architecture & Integration Seams

<p align="center">
  <img src="assets/architecture.svg" alt="bhote architecture diagram" width="100%" />
</p>

`bhote` has **zero private repository dependencies**. Its capsules run on public [`crush-ast`](https://github.com/nixpt/crush-ast), and `bhote-host` depends only on public crates from `crates.io` (including [`zandbox`](https://crates.io/crates/zandbox) `>= 0.2.0`).

| Boundary | Interface |
|---|---|
| Source-repo CI verification (SAST, secrets, CVE) | Subprocess consumes `bhote`'s `{ ok, findings }` JSON report |
| Agent permission config auditors | Shares capability policy shape (`declared → allowed → privilege`) via JSON/TOML |
| System-wide runtime monitors / eBPF daemons | Tails `bhote`'s NDJSON findings and egress events |
| OS enforcement backend | `zandbox >= 0.2.0` (aligned with `crush-ast` PR `#757` `os_sandbox` seam and [`nixpt/buckets`](https://github.com/nixpt/buckets) PR `#26`) |
| **`bhote`** | **Installed bundle inventory/entropy/fingerprint scanning, PR test-weakening diff audit, and fail-closed `zandbox` launcher/wrapper** |

> **Security note:** `zandbox` `0.1.x` is affected by `GHSA-3f3h-pqxc-9g5q` (fd inheritance). Always pin `zandbox >= 0.2.0` (`bhote-host` enforces this gate).

## Security Guarantees

- **Zero network grant** on every `bhote` capsule (`--net`, `--tcp`, `--process`, `--polyglot`, `--fs` write are never granted).
- **Read-only confinement** via `crush-run --fs-read-only --fs-root <target> --crypto`.
- **Inspectable JSON reports:** `{ ok, findings: [{ kind, severity, path, evidence }] }`.
- **Profile diff gate:** `bhote profile-diff old.json new.json [--json] [--strict]` separates *widened* posture changes (egress allowlist entries, writable/readable paths, removed `deny_read`, capabilities no longer dropped, dropped namespaces, weakened seccomp/readonly/env/network isolation, added `env_allow` passthroughs, raised or removed cgroup limits, lower `min_zandbox_version`) from *narrowed* changes and metadata-only diffs; `--strict` exits 1 when anything widened.
- **Environment scrub (default-deny):** guarded children (`safe-exec`, and `run`/`session run` under a profile) do not inherit the caller's environment. The child gets a synthetic `PATH` (`/usr/local/bin:/usr/bin:/bin`, or the profile's `path_env`) plus only the variables the caller declares by name (`--env-allow NAME`, repeatable; `--allow-env` is the same flag; profiles may also declare `env_allow`). That closes the environment fingerprint fields at runtime — display server/desktop (`XDG_SESSION_TYPE`, `XDG_CURRENT_DESKTOP`), `USER`, locale/timezone (`LANG`, `LC_*`, `TZ`), `SSH_*`, CI markers, `*_PROXY`, code-injection hooks (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `NODE_OPTIONS`), and container markers (`container`, `FLATPAK_ID`, `SNAP`) — and keeps exported secrets out of the child. Declaring a variable re-opens exactly that field; a declared variable that is unset stays absent. Profiles that omit `env_clear` default to scrubbed; only an explicit `env_clear: false` inherits, and `profile-diff` flags that (and any added `env_allow` entry) as widening.
- **SARIF 2.1.0 export:** `bhote report --sarif <file>` or `--format sarif` deduplicates finding kinds into driver rules, maps `critical`/`high` to `error`, `medium` to `warning`, and `low`/`info` to `note`, and attaches stable `bhote/v1` partial fingerprints for code-scanning ingestion. Fingerprint findings become per-source rules (`fingerprint_<source>`), and a report's `fingerprint_sweep_count`/`fingerprint_sources`/`fingerprint_sweep_weight` ride along as SARIF run properties (and a summary line in text reports).
- **Preflight diagnostics:** `bhote doctor [--json] [--strict] [--systemd-dir <dir>]` probes Landlock ABI, seccomp support, user namespaces, cgroup v2 controllers, and audits installed `bhote*.service`/`.timer` units (missing `ExecStart`, non-executable targets, shell-wrapped commands). Fails on missing Landlock/seccomp (or disabled userns for non-root), warns on optional cgroup/userns gaps, and with `--strict` also exits 1 on warnings.
- **Hash-chained session ledger:** `bhote session run` records a `start` entry before spawning the sandboxed child and an `exit` entry after it (command, resolved executable SHA-256, profile target/SHA-256, cwd, uid, runner pid, timestamps, duration, exit code/signal/timeout/error). Entries are single-write NDJSON lines with `seq`, `prev_hash`, and a canonical SHA-256 `hash` over the entry; `bhote session verify [--expect-head <hash>]` detects edits, reordering, insertions, missing exits, and (when the head is pinned externally) truncation. Writes use `0600` ledger files and a short-lived lock file; the chain is tamper-evident, not tamper-proof, so publish the head hash separately if truncation matters.
- **Archive scanner:** `bhote archive <file> [--json] [--strict]` inspects tar, tar.gz, and zip files without extracting: flags `..`/absolute/Windows-drive paths, symlink/hardlink escapes, special files, setuid/setgid bits, embedded ELF/scripts/nested archives, duplicate entries, unknown/unsupported entries, and decompression bombs (entry/total size, ratio, entry-count caps via `--max-entries`, `--max-uncompressed-mb`, `--max-entry-mb`, `--max-ratio`). Output uses the same `{ ok, findings }` JSON shape as reports, so it pipes directly into `bhote report`.
- **Signed, expiring exceptions:** `bhote report --exceptions <file> --exceptions-key <ed25519-pubkey>` suppresses only findings matched by an Ed25519-signed `bhote.signed_exceptions.v1` manifest (per-rule kind, path glob, optional host scope, required expiry and reason). Expired/out-of-scope rules are ignored; invalid rules or a bad/tampered signature fail closed; `suppressed` findings and key metadata remain in the report and `ok`/`--strict` are recomputed from the remaining high/critical findings.
- **Fingerprint-mask (Wave 3):** opt-in `fingerprint_mask` profile fragment denies DMI/firmware/ACPI-EFI, GPU UUID, boot_id, battery, Bluetooth, block, TPM, input, KVM and machine-id sources via Landlock read-allowlist exclusion (fail-closed without a narrow `--allow-ro` allowlist; per-mask opt-in/opt-out with documented breakage, `profile-diff` gates removal). Generic normalize files (per-app synthetic machine-id, os-release/resolv.conf/hosts/hostname, UTC localtime) are materialized by `bhote fingerprint-mask materialize`; bind-mounting them inside `run` and netns MAC/gateway hiding wait for zandbox bind + egress veth/nft wiring — originals are denied meanwhile, not faked. See [docs/FINGERPRINT-MASK.md](docs/FINGERPRINT-MASK.md).
- **Never auto-deletes** files or silently widens permissions.

## Capsules & Registry Dependencies

`bhote` is packaged as a [`crush-pkg`](https://github.com/nixpt/crush-ast) capsule ([`capsule.toml`](capsule.toml)) built on [`crush-essentials`](https://github.com/nixpt/crush-essentials) (`v0.1.2`, 16 pure-Crush libraries) plus [`path`](https://github.com/nixpt/path-crush) (`v0.1.0`) from [`nixpt/capsules`](https://github.com/nixpt/capsules):

- **`glob`** — sensitive-file, skip-dir, and extension glob matching
- **`path`** — POSIX path join and extension extraction
- **`schema`** — strict validation of emitted `bhote.zandbox_profile.v1` JSON
- **`semver`** — enforces `min_zandbox_version >= 0.2.0` (`GHSA-3f3h-pqxc-9g5q` gate)
- **`table`**, **`template`**, **`csv`**, **`log`** — box/markdown/ASCII tables, XSS-safe HTML, RFC 4180 CSV, and secret-redacted NDJSON reports

*(Note: `scanner.crush` keeps host `crypto.sha256` rather than pure-Crush `hash-crush`, since arithmetic SHA-256 costs ~150k VM steps per 64-byte block — too slow for whole-bundle scanning.)*

| Entrypoint | Module | Grants needed | Purpose |
|---|---|---|---|
| [`src/main.crush`](src/main.crush) | `profile`, `audit`, `scanner`, `reporter` | `--fs-read-only --fs-root <dir> --crypto` | Unified `capsule.toml` CLI (`bhote <profile\|diff-audit\|scan\|report>`) |
| [`capsules/scan.crush`](capsules/scan.crush) | [`src/scanner.crush`](src/scanner.crush) | `--fs-read-only --fs-root <dir> --crypto` | Least-privilege bundle inventory (SHA-256 + size), magic-byte mismatch, Shannon entropy, static indicators, `--strict` exit-1 gate |
| [`capsules/diff_audit.crush`](capsules/diff_audit.crush) | [`src/audit.crush`](src/audit.crush) | `--fs-read-only --fs-root <dir>` | Least-privilege PR diff test-weakening & sabotage detector (no `--crypto` needed), `--strict` exit-1 gate |
| [`capsules/profile_emit.crush`](capsules/profile_emit.crush) | [`src/profile.crush`](src/profile.crush) | *(zero host caps)* | Least-privilege strict fail-closed `zandbox >= 0.2.0` profile JSON emitter & self-validator |
| [`capsules/report.crush`](capsules/report.crush) | [`src/reporter.crush`](src/reporter.crush) | `--fs-read-only --fs-root <dir>` | Formats any `bhote` JSON report via `crush-essentials` (`table\|markdown\|ascii\|csv\|html\|ndjson`), `--strict` exit-1 gate |

## Quick Start

With `crush-pkg` (resolves `crush-essentials` + `path` from `capsule.toml` / `capsule.lock`):

```bash
# Verify manifest & declared capabilities match code
crush-pkg check --message-format json

# Build target/bhote.cvm1 and target/bhote.casm
crush-pkg build
```

*(Note: `crush-pkg run` does not yet expose a `--crypto` flag — running `scan` via `crush-pkg run` currently fails with `unknown capability: crypto.sha256`. Execute runtime scans with `crush-run` below.)*

With `crush-run` and dependency checkouts (`DEPS_DIR` defaults to `~/.cache/crush-pkg/git/github.com`):

```bash
LIBS="-L src"
for d in "$DEPS_DIR"/*/*/src; do [ -d "$d" ] && LIBS="$LIBS -L $d"; done

# 1. Emit & validate a strict fail-closed zandbox profile JSON (zero host caps)
crush-run run $LIBS --max-steps 5000000 capsules/profile_emit.crush my-app /var/lib/my-app < /dev/null

# 2. Audit a unified diff (read-only, no --crypto; add -- --strict to exit 1 on high/critical)
crush-run run $LIBS --fs-read-only --fs-root ./fixtures --max-steps 5000000 capsules/diff_audit.crush -- --strict sample_sabotage.diff < /dev/null

# 3. Scan an app bundle (read-only + crypto, zero network)
crush-run run $LIBS --fs-read-only --fs-root ./fixtures/sample_bundle --crypto --max-steps 20000000 capsules/scan.crush < /dev/null > /tmp/scan.json

# 4. Render table/markdown/csv/html/ndjson reports via crush-essentials
crush-run run $LIBS --fs-read-only --fs-root /tmp --max-steps 5000000 capsules/report.crush -- --format table scan.json < /dev/null

# Full suite (defaults to crush-run on PATH, override with CRUSH_RUN=/path/to/crush-run;
# fetches locked deps via crush-pkg check if the dependency cache is empty)
./test.sh
```

## Bark vs. Bite (Enforcement)

A sheepdog that only barks isn't enough — `bhote` supports **opt-in, auditable, reversible teeth** (it never silently `rm -rf`s files):

- **Fail-closed launch (`bhote run`):** refuses to run if `zandbox < 0.2.0` or required kernel isolation (e.g., Landlock) is unavailable (unless `--best-effort` is passed).
- **Wall-clock leash (`bhote run --timeout-ms <ms>`):** sends `SIGKILL` to the sandboxed child on overrun, emits a `timeout_killed` JSON finding, and exits `124`.
- **SHA-256-pinned shims (`bhote wrap` / `verify --disarm`):** refuses to launch a modified target; `--disarm` quarantines any compromised shim out of `PATH` into a `0o700` vault with mode `0o000`.
- **Resource-watch guard (`bhote resource-watch`):** sustained CPU/GPU burn (percent-of-core, GPU memory held, or GPU fd held when probing is unavailable) with no live session-ledger runner, fresh heartbeat, supervising flock holder, or allowlist coverage escalates warn → SIGTERM → SIGKILL on configurable clocks. Warn-only by default; `--enforce` needs a coverage source or explicit `--enforce-uncovered`; never signals pid ≤ 1, self/ancestors, uid 0, other uids, zombies, or kernel threads; `(pid, starttime)` re-verified before `kill(2)`; GPU probe fail-soft; NDJSON events, exit 0/2/1. Fake-`/proc`-testable core. Systemd user unit: `docs/examples/bhote-resource-watch.service`. See [docs/RESOURCE-WATCH.md](docs/RESOURCE-WATCH.md).
- **Checkpoint provenance (`bhote checkpoint record|verify|gate`):** streaming SHA-256 of every checkpoint file (symlinks refused), structural loadability for safetensors/zip/JSON, operator load probe for pickle-shaped weights (never unpickled here), hash-chained NDJSON manifest with run/session/revision provenance. `gate --purpose teardown|upload -- <cmd>` runs the command only when hash *and* loadability re-verify; an unverified checkpoint is refused with exit 1 and the command never runs.
- **Mass-delete guard (`bhote delete-guard watch|status`):** inotify delete-burst detection over `$HOME` (default >60 deletes/10s, battle-tuned EXCLUDE for package/build/agent churn), culprit attribution via `/proc` directory-fd holders, classify human/scope/tree/self, SIGKILL only the culprit (never human/root), HOME-wide no-culprit kill-list net, cooldown, dry-run, NDJSON alarms. Systemd user unit: `docs/examples/bhote-delete-guard.service`.
- **Reversible quarantine (`bhote quarantine` / `bhote restore`):** strips all permission bits (`0o000`) and stores a SHA-256-verified `manifest.json` so flagged files can be contained immediately and restored cleanly if needed.
- **Ed25519-signed manifests (`bhote keygen` / `sign-manifest` / `verify-manifest`):** signs the exact bytes of a quarantine `manifest.json` or wrap record into a non-breaking `<manifest>.sig.json` sidecar (`bhote.signed_manifest.v1`, domain-separated `bhote.manifest.v1\0` prefix), so a tampered manifest — or one re-signed by a different key — fails verification closed. Private keys are hex files created `0o600` (default `~/.local/state/bhote/signing.key`), never printed, and `*.key` is gitignored; keep them out of version control.
- **Canary traps (`bhote trap plant|check|remove`):** honeypot decoys for bypass detection — fake `machine-id`, TPM-ish files, a poisoned `.env` token, decoy API key and cookie, plus a fake sysfs/procfs fingerprint tree (DMI product/board serials + UUID, `boot_id`, EDID, battery serial, MAC, block/LUKS UUID, GPU UUID, SecureBoot efivar, lockdown) for apps that take a sysfs/root prefix, each with a unique canary value. Nothing legitimate reads them, so any atime movement, hash drift, or disappearance raises a `canary_trap_triggered` NDJSON alarm (exit 1) even if a sandbox loophole let something through. The manifest stores hashes/metadata only, never canary values; decoy paths are traversal-validated before anything is written, `plant` refuses non-empty dirs and `remove` only deletes its own decoys (collapsing the fake tree). Real `/sys` cannot be canaried — that is `bhote watch`.
- **Fingerprint-read watch (`bhote watch`, root pack role):** fanotify over the real fingerprint sources (`/etc/machine-id`, DMI, `boot_id`, EDID, battery serial, MAC, TPM version, LUKS UUID, GPU UUID, SecureBoot efivar, lockdown), emitting NDJSON `fingerprint_read` events with reader pid/comm/exe-basename. Fail-closed unprivileged (exit 1 + `watch_failed` NDJSON, never a silent no-watch), notify-only by default, `--permission` is an allow-all measurement spike, `--allow-pid` suppresses exact positive reader pids in notify mode only (counted in the summary; comm is spoofable and never trusted). Exit 0 quiet, 2 activity seen (including suppressed-only or overflow-only runs), 1 could not watch. Spike evaluation vs inotify, modes, and honest limits: `docs/WATCH.md`; unit: `deploy/systemd/bhote-watch.service`.
- **Install gate (`bhote gate <artifact>`, Play Protect for Linux):** pre-install hash + scan + classify verdict (`allow`/`warn`/`block`, NDJSON, exit 0/2/1) for tarballs, AppImages, binaries, and directories; sidecar/manifest verification, optional quarantine on block. See [`docs/INSTALL-GATE.md`](docs/INSTALL-GATE.md).
- **Fingerprint-source pack:** the Crush scanner and the install gate share one 60-source pattern table (`host/src/fingerprint.rs`, mirrored in `src/scanner.crush` and parity-tested) — 42 Linux sources (machine/boot IDs, DMI, TPM, GPU UUID, display EDID, battery/MAC/LUKS identifiers, EFI/ACPI, lockdown/taint, container/VM/anti-debug probing, session/locale/proxy environment) plus 18 Wave 7 web sources (canvas/WebGL/audio/font rendering identity, automation/private-browsing/ad-block probing, client hints, WebRTC/speech/media-device enumeration, beacon and device-check construction, pre-login telemetry markers, screen/battery/timezone/input category fields; see [docs/WEB-FINGERPRINT.md](docs/WEB-FINGERPRINT.md)), weighted with stable identifiers above probing above category fields. One source alone is usually innocent; reports emit the distinct-source `fingerprint_sweep_count`, `fingerprint_sources`, and `fingerprint_sweep_weight` (the field names `bhote classify` consumes), and the gate's sweep finding and the classifier score the sweep bonus identically (the gate still adds per-source finding points on top): a quarter of the summed source weights, capped at 40, so five category fields (distro/locale/…) barely register while five stable IDs score 25+. Static strings only: constructed/obfuscated paths are invisible to this layer.
- **Credential theft (`bhote scan-theft`, `gate`, `run`):** reads GitHub workflow files for secrets sent away or shown in the log and for strangers' code or text running where secrets are, and follows install scripts to see whether they collect logins *and* send data. Signs are judged together, so a tool that reads its own login stays quiet, and what bhote cannot read is reported as "can't tell". `run` and `session run` keep sign-in files (SSH, npm, cloud, GitHub, browsers, …) out of the program's reach, also under `readonly_root`, unless the profile names them in `allow_credentials`. See [docs/CREDENTIAL-THEFT.md](docs/CREDENTIAL-THEFT.md).
- **CI / install gates (`--strict`):** exits `1` on `scan`, `diff-audit`, `report` (both Crush and Rust) whenever `ok == false` (`high`/`critical` findings).

## Agent Guards (`host/` — `bhote`)

Guards for the content and commands an AI agent loads and runs. All four
are host subcommands with no new dependencies; the two scanners share one
exit-code scheme — `0` clean, `1` warnings (review manually), `2`
hard-deny (refuse) — and can emit the usual `{ ok, findings }` JSON report
with `--json`.

- **`bhote scan-injection`** — vets untrusted *content* before an agent
  loads it (agent-config files such as `CLAUDE.md` / `AGENTS.md` /
  `.cursorrules`, skill files, tool manifests, repo text). Hard-denies
  invisible/obfuscation codepoints: zero-width characters, Unicode TAG
  smuggling, mid-file BOM, and bidi override/isolate controls
  (Trojan Source). Warns on injection phrasing (`ignore previous
  instructions`, persona override, system-prompt exfiltration, fake
  `<system>` tags), pipe-to-shell, `eval(`, large base64 blobs next to a
  decode hint, and — for manifests (`*.json`/`*.yaml`/`SKILL.md`) — shell
  command fields and network-egress URLs. Descriptive agent-authoring
  prose about system prompts stays clean.

  ```bash
  bhote scan-injection CLAUDE.md
  bhote scan-injection --dir ./skills
  cat SKILL.md | bhote scan-injection -
  bhote scan-injection --command "ignore all previous instructions"  # exit 1
  ```

- **`bhote scan-destructive`** — vets *commands/code* for destructiveness.
  Hard-denies recursive delete aimed at a home directory, the filesystem
  root, a bare variable (which may expand to `/`), an interpolated
  empty-variable target, or a caller-declared protected path — across
  shell `rm -r`, `find … -delete`, and language APIs
  (`shutil.rmtree`, `fs.rmSync` with `recursive: true`,
  `remove_dir_all`, …). Scoped recursive deletes, `mkfs`, `dd` to a
  device, and recursive `chmod`/`chown` on sensitive paths warn.
  Protected trees are declared per site, never hardcoded:

  ```bash
  bhote scan-destructive --command 'rm -rf $HOME'                    # exit 2
  bhote scan-destructive --protect /home/user/project \
      --protect-env PROJECT_ROOT install.sh
  # or: BHOTE_PROTECTED_PATHS=/home/user/project bhote scan-destructive …
  ```

- **`bhote safe-exec`** — scans a command line (and any script file an
  interpreter points at, e.g. `python3 install.py`) with
  `scan-destructive`, then execs it. Blocks with exit `99` on hard-deny;
  `--mode deny` also blocks warnings, `--mode warn` only reports,
  `--mode off` skips the scan (`SAFE_EXEC_MODE` sets the default). In
  every mode the child environment is scrubbed default-deny: synthetic
  `PATH` only, plus `--env-allow NAME` passthroughs declared by name
  (e.g. `--env-allow HOME --env-allow TERM` for a tool that needs
  them). Session/locale/SSH/CI/proxy/preload/container markers and
  exported secrets do not reach the command.

  ```bash
  bhote safe-exec -- python3 install.py
  bhote safe-exec --mode deny -- bash setup.sh
  bhote safe-exec --env-allow HOME --env-allow TERM -- make test
  ```

- **`bhote snapshot-baseline`** — ages out stale *ungoverned* snapper
  snapshots (empty cleanup field: permanent snapshots snapper's own
  timers never touch, which otherwise pin deleted data indefinitely).
  Only acts when a config's oldest ungoverned snapshot exceeds
  `--max-age-days` (default 30), always creates one fresh baseline
  *first*, then deletes the stale ones. `--dry-run` previews; a real
  run requires root. Suitable for a root-owned systemd timer.

  ```bash
  bhote snapshot-baseline --dry-run            # configs: home root
  bhote snapshot-baseline --max-age-days 45 home
  ```

## Host Runner & Visual Reports (`host/` — `bhote`)

Standalone Rust launcher, enforcer, native-binary inspector, and report renderer depending only on public `crates.io` crates (**`zandbox = "0.2.0"`**, **`noonoo = "0.21.0"`** with `default-features = false, features = ["std"]` — zero third-party deps inside `noonoo` — and **`object = "0.41"`** read-only, for ELF/PE/Mach-O/COFF parsing).

*(Why `noonoo` instead of `arniko`: `noonoo` renders HTML+CSS directly to SVG with zero external deps, whereas `arniko` `0.3.x` pulls `vello`/`bliss`/`winit` GPU UI crates.)*

```bash
cargo build --release --manifest-path host/Cargo.toml
cargo test --manifest-path host/Cargo.toml

# 1. Emit a strict profile with Crush (zero host caps)
crush-run run $LIBS --max-steps 5000000 capsules/profile_emit.crush my-app /tmp/my-app-data app < /dev/null > /tmp/my-app.json

# 2. Run inside zandbox 0.2.0 with a 10s kill leash (fail-closed by default)
./host/target/release/bhote run --profile /tmp/my-app.json --timeout-ms 10000 --env-allow API_KEY -- /path/to/app

# 3. Install a SHA-256-pinned PATH shim (default: ~/.local/bin/<name>)
./host/target/release/bhote wrap my-app --profile /tmp/my-app.json -- /path/to/app

# 4. Verify shims and actively disarm (quarantine) tampered ones
./host/target/release/bhote verify --disarm

# 5. Quarantine & restore a flagged file
./host/target/release/bhote quarantine /path/to/suspect --reason "high entropy payload"
./host/target/release/bhote restore <quarantine-id>

# 6. Render HTML, CSV, SVG, and SARIF 2.1.0 reports (add --font for outlined glyphs, --strict to gate)
# 6. Sign a quarantine/wrap manifest (Ed25519 sidecar) and verify it later
./host/target/release/bhote keygen   # ~/.local/state/bhote/signing.{key,pub}
./host/target/release/bhote sign-manifest ~/.local/state/bhote/quarantine/<id>/manifest.json
./host/target/release/bhote verify-manifest ~/.local/state/bhote/quarantine/<id>/manifest.json
# 6. Inspect a native binary with a real object parse (the Crush scanner only
#    sniffs magic bytes): format/arch/imports/sections/symbols as JSON, with
#    hidden_elf / magic_mismatch / malformed_object findings in the same
#    {kind, severity, path, evidence} shape as scan. Exits 1 on high findings.
./host/target/release/bhote inspect /path/to/suspect.js
./host/target/release/bhote inspect --format text /bin/true
# 6. Plant canary traps where a bypass would go looking, check on a timer
./host/target/release/bhote trap plant /tmp/bhote-trap
./host/target/release/bhote trap check /tmp/bhote-trap   # NDJSON alarms, exit 1 if touched
./host/target/release/bhote trap remove /tmp/bhote-trap

# 7. Render HTML, CSV, and SVG reports via noonoo (add --font for outlined glyphs, --strict to gate)
./host/target/release/bhote report --input /tmp/scan.json \
  --html /tmp/report.html --svg /tmp/report.svg --csv /tmp/report.csv \
  --sarif /tmp/report.sarif \
  --font /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf --strict

# 7. Gate profile changes: flag anything widened (egress, writes, namespaces, limits)
./host/target/release/bhote profile-diff /tmp/old-profile.json /tmp/new-profile.json --strict
./host/target/release/bhote profile-diff /tmp/old-profile.json /tmp/new-profile.json --json

# SARIF can also be written to stdout for `github/codeql-action/upload-sarif`
./host/target/release/bhote report --input /tmp/scan.json --format sarif > /tmp/report.sarif
# 7. Diagnose host prerequisites and installed systemd units (exit 1 on failure; --strict fails on warnings too)
./host/target/release/bhote doctor
./host/target/release/bhote doctor --json
./host/target/release/bhote doctor --systemd-dir /etc/systemd/system --strict
# 7. Run under a profile with an append-only, hash-chained session ledger
./host/target/release/bhote session run --profile /tmp/my-app.json \
  --ledger /var/lib/bhote/sessions.ndjson -- /path/to/app --flag
./host/target/release/bhote session verify /var/lib/bhote/sessions.ndjson --expect-head <published-hash>
./host/target/release/bhote session list /var/lib/bhote/sessions.ndjson --json
# 7. Audit tar / tar.gz / zip archives safely without extracting (tar/zip/gzip)
./host/target/release/bhote archive /tmp/upload.zip --strict
./host/target/release/bhote archive /tmp/upload.tar.gz --json > /tmp/archive.json
./host/target/release/bhote archive big.zip --max-entries 5000 --max-uncompressed-mb 256 --max-entry-mb 64 --max-ratio 100
```

### Optional YARA-X bridge (`--features yara`)

Build with the `yara` cargo feature to add `bhote scan-yara`, backed by the
pure-Rust [`yara-x`](https://crates.io/crates/yara-x) crate. The default
build excludes `yara-x` entirely, keeping the stock binary's dependency set
minimal. Rules are operator-supplied local files — nothing is fetched, and
the zero-network Crush capsules are unaffected.

```bash
cargo build --release --manifest-path host/Cargo.toml --features yara

# Scan a bundle against a rules file or a directory of *.yar/*.yara rules.
# Emits the standard { ok, findings } JSON (pipe into `bhote report`);
# --strict exits 1 on any high/critical match.
./host/target/release/bhote scan-yara --rules ./rules/ --strict ./app-bundle
```

Each match is a `yara_match` finding whose severity comes from the rule's
`severity` metadata (`critical|high|medium|low`, default `high`) and whose
evidence names the rule and matched pattern offsets. Fail-closed: a rule
compile error aborts the scan (no partial ruleset), missing paths are
errors, and unreadable files / scan timeouts surface as `high`
`yara_scan_error` findings rather than silent skips.
# 7. Issue signed, expiring exceptions and apply them to a report
./host/target/release/bhote exceptions keygen --out-dir ./keys --name ci
cat > /tmp/exceptions-unsigned.json <<'JSON'
{
  "schema": "bhote.signed_exceptions.v1",
  "issuer": "security-team",
  "issued_at": "2026-01-01T00:00:00Z",
  "exceptions": [
    {
      "id": "EX-001",
      "kind": "elf_binary",
      "path": "vendor/**",
      "reason": "reviewed vendor release 1.2.3",
      "expires_at": "2026-12-31",
      "host": "ci-runner-*"
    }
  ]
}
JSON
./host/target/release/bhote exceptions sign --input /tmp/exceptions-unsigned.json \
  --key-file ./keys/ci.key --key-id ci-2026 --out /tmp/exceptions.json
./host/target/release/bhote exceptions verify --file /tmp/exceptions.json \
  --public-key ./keys/ci.pub --json
./host/target/release/bhote report --input /tmp/scan.json \
  --exceptions /tmp/exceptions.json --exceptions-key ./keys/ci.pub --format text --strict
```

Signed exception notes:
- `--exceptions-key` accepts 64 hex chars or a key file (raw 32 bytes / hex); trust is supplied out-of-band, never read from the manifest itself.
- `expires_at` is UTC (`YYYY-MM-DDTHH:MM:SSZ` or date-only `YYYY-MM-DD`, which expires at the start of the next UTC day); expired rules are ignored.
- `path` uses `*` (single segment), `**` (any depth), and `?`; `kind="*"` matches any finding kind; optional `host` is a hostname glob (omitted = any host).
- Signing rejects malformed rules; `verify` reports `active`/`expired`/`scope_mismatch`/`invalid`, exits `1` on bad signatures or invalid rules, and `report` refuses tampered/invalid manifests.

Notes:
- **Fail-closed:** if a kernel lacks a required feature (e.g., Landlock `ENOSYS`), `bhote run` refuses to launch unless `--best-effort` is explicitly passed.
- **Egress allowlist:** `egress_mode: "proxy_allowlist"` + `allow_egress: ["api.example.com"]` profiles are validated by the host, and `bhote egress-proxy --allow api.example.com` runs the tested CONNECT proxy — but `bhote run` refuses to launch allowlist profiles until the veth wiring lands (fail closed; see [`docs/EGRESS.md`](docs/EGRESS.md)).
- **Landlock `deny_read`:** `readonly_root: true` grants `READ` on `/` (Landlock cannot subtract paths under `/`). Pass `--allow-ro <path>` (repeatable) to switch to strict read-allowlist mode and genuinely block `/etc/machine-id`, `/sys/class/dmi`, and `/dev/tpm*`. A `fingerprint_mask`-enabled profile requires that allowlist (narrow: even `/usr` covers `/usr/lib/os-release`) and refuses `--best-effort`.

## GitHub Action: checks on pull requests

Four checks, each with its own switch: weakened tests and sandbox guards
(`diff-audit`, on by default), credential theft, leaked secrets, and
hidden prompts in files that coding agents read.

```yaml
name: bhote
on: pull_request
permissions:
  contents: read
jobs:
  bhote:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: nixpt/bhote@vX.Y.Z   # the newest release, or its commit
        with:
          theft: fail     # off, warn or fail
          secrets: warn
          prompts: warn
          # diff-audit: "true" and strict: "true" are the defaults
```

Only what the pull request adds can fail it. Nothing from the pull
request is run, and a read-only token is enough, also for forks. The
three newer checks use a ready-made program from the release, checked
against a checksum that is part of the action. Findings can also go to
GitHub's Security tab. [docs/GITHUB-ACTION.md](docs/GITHUB-ACTION.md)
has the setup, what fails a run, and what the checks miss.

`diff-audit` installs Crush via `nixpt/setup-crush`, diffs
`base...HEAD`, and runs `capsules/diff_audit.crush` with filesystem access
confined to a temp root holding only the diff. The auditor's only
dependency (`glob`) is vendored under `vendor/glob/` at the
`capsule.lock` rev and SHA-256-verified by the gate script, so the gate
itself performs no network fetch (`GLOB_DIR` can point at an explicit
local checkout instead). The JSON report is written
to the step summary and exposed as the `report` output. bhote dogfoods it
report-only in `.github/workflows/diff-audit.yml` (its fixtures contain
intentional sabotage patterns), and the newer checks in `ci.yml`.

## Privilege split (systemd)

Root only where enforcement truly needs it (canary traps, heartbeat,
quarantine); the egress proxy, pack quorum check, classify, and
registry-validate run as unprivileged `bhote` with empty capability
set. Units in `deploy/systemd/`, install via
`sudo scripts/install-systemd.sh`. See [docs/PRIVILEGE-SPLIT.md](docs/PRIVILEGE-SPLIT.md).

## CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs three jobs:

- **`host`**: `cargo test`, `cargo clippy --all-targets -- -D warnings`, and release build for `host/` (`zandbox = "0.2.0"` + `noonoo = "0.21.0"` + `object = "0.41"`).
- **`capsules-setup-crush`**: installs Crush via [`nixpt/setup-crush@v1`](https://github.com/nixpt/setup-crush) (pinned to `0.13.0` + SHA-256), runs `crush-pkg check --message-format json`, verifies `profile_emit.crush`, and compile-checks `capsules/*.crush` + `src/main.crush` with `crushc`.
- **`capsules-full`**: builds a lean `crush-run` from public `nixpt/crush-ast` + sibling `nixpt/buckets`, checks out all locked deps from `capsule.lock`, and runs `./test.sh` (which tests `--fs-read-only`, `report.crush`, and `--strict` exit codes).

[`.github/workflows/release.yml`](.github/workflows/release.yml) runs [`scripts/bump-version.sh`](scripts/bump-version.sh) on merges to `main` (`BUMPVER_RELEASE_ALL=1`) to bump SemVer (`patch` by default, `minor` for `feat:` or breaking on `0.x`), tag `vX.Y.Z`, and create a GitHub Release. It first builds the program that the GitHub action downloads, in a job that can only read, and puts its SHA-256 into the tagged commit (`action/program.txt`).


## Access classifier (`bhote classify`)
Genuine vs malicious is context, not one signal. NDJSON access events in
(`bhote.access_event.v1`: declared caps/purpose, lineage, egress after,
fingerprint sweep, hidden/obfuscated, canary hit), NDJSON verdicts
out (`bhote.access_verdict.v1`: score 0-100, classification, reasons,
plus the effective sweep count/sources/weight the verdict scored).
Thresholds: <30 genuine, 30-69 suspicious, >=70 malicious; a canary hit
floors the score at 90 (malicious) regardless of genuine-looking offsets.

The sweep feed is the scanners'/gate's `fingerprint_sources` +
`fingerprint_sweep_count` + `fingerprint_sweep_weight` (all optional;
count-only producers keep the legacy 2–4/+10, 5+/+25 tiers). With the
source list, sweep points are a quarter of the summed weights capped
at 40 — stable hardware IDs (15–25 each) dominate, category fields
(distro, locale, …) barely register, and no sweep alone reaches
malicious. Named signals on top: sandbox-probing
(container/cgroup/hypervisor/WSL checks), anti-debug
(TracerPid/maps/inspector), and input-activity counting (+15 each,
from explicit `sandbox_probing`/`anti_debug` flags, the source list,
or the resource name); root+sweep (+15) and persistent-token-write+
sweep (+20), which score only combined; purpose mismatch (+20 when a
declared purpose covers neither the sensitive resource nor the
sweep/probing); and egress-after-sweep correlation (+15 when
unallowlisted egress follows a sweep with stable-ID substance, so
locale+phone-home stays suspicious, not malicious). A heavy sweep
(weighted points >= 30) floors at suspicious however genuine the
offsets look. Events must carry `"schema":"bhote.access_event.v1"`;
Wave 7 web fields (`web_fingerprint_sources`, unioned with the Linux
list for sweep scoring; `cloaked_egress`; `beacon_params`;
`pre_login_telemetry`) score modestly alone and correlate — a single
canvas readback is genuine, cloaked + pre-login + sweep is the shape
that matters (docs/WEB-FINGERPRINT.md). Unknown/misspelled fields and
unknown fingerprint source ids are rejected rather than silently
defaulted. `--fail-on
malicious|suspicious|never` controls the exit code (other values are
rejected, never silently treated as `malicious`).
Fixtures: `fixtures/access_{genuine,suspicious,malicious}.ndjson`
(distro+locale genuine; heavy sweep + declared purpose and
category+egress suspicious; stable sweep + egress malicious).

## The Pack (`bhote pack`)

Bhote is named for the [Himalayan Sheepdog](https://en.wikipedia.org/wiki/Himalayan_Sheepdog),
and traditionally there is never just one dog: a pack works together to
safeguard the flock from predators, each dog watching its own ground.
Pack mode is that model in code — multiple guardian instances sharing
one event bus, and no single dog can raise the alarm alone.

- **Roles** — each dog is a `scanner`, `trap`, `egress`, `heartbeat`, or
  `watch` (root fanotify fingerprint-read watch) instance.
- **Territory** — paths assigned per dog; overlaps are reported so
  double-watched and unwatched ground is visible.
- **Shared event bus** — one append-only NDJSON file
  (`bhote.pack_event.v1`) every dog writes findings and heartbeats to.
- **Quorum alarm** — a subject becomes a critical pack alarm only when
  N distinct dogs report it. One dog barking is noise; the pack
  agreeing is a predator.
- **Peer stale detection** — a dog whose heartbeat is older than
  `stale_after_secs` (or missing) is reported stale. One dog sleeps,
  the pack notices.

```bash
# config: policies/pack.example.json (bhote.pack_config.v1)
bhote pack --config pack.json emit --dog alpha --kind heartbeat
bhote pack --config pack.json emit --dog bravo --kind canary_trap_triggered \
  --severity critical --subject /srv/app/blob.bin
bhote pack --config pack.json check   # exit 1 on quorum alarm or stale peer
bhote pack --config pack.json status  # roster verdict as JSON
bhote pack --config pack.json --bus /var/lib/bhote/pack-bus.ndjson --watch
# daemon shape (bhote-pack.service): verdict NDJSON every --interval secs
# (default 30; --count N bounds it). --bus overrides the config bus path.
# Bus reads stream line-by-line with caps (100k events, 64 KiB/line);
# past the cap the read fails loud telling you to rotate the bus.
```

## Optional eBPF Ring-Buffer & PID Policy (`--features ebpf`)

Build with `--features ebpf` to enable `bhote ebpf-watch`, which bridges [`bpf-ringbuf-drain`](https://github.com/nixpt/bpf-ringbuf-drain-rs) (`v0.2.1`) and [`pid-event-policy`](https://github.com/nixpt/pid-event-policy-rs) (`v0.1.1`) while keeping the default `bhote` binary dependency set minimal:

```bash
cargo build --release --manifest-path host/Cargo.toml --features ebpf

# Drain a pinned BPF RingBuf map and emit one-shot NDJSON threshold alerts
bhote ebpf-watch --map-pin /sys/fs/bpf/bhote_events --fault-threshold 1000 --read-mb 64 --strict

# Offline / piped NDJSON evaluation (no BPF map required)
printf '{"pid":42,"kind":"fault","value":1000}\n' | bhote ebpf-watch --eval - --fault-threshold 1000 --strict
```

Wave 8 correlation kinds feed the runtime correlator in both modes:
`--eval` lines with a runtime `kind` (`fingerprint_read`, `egress`,
`input_access`, `beacon`, `cloaked_egress`, …) carry the
`bhote.runtime_event.v1` shape, and the ring buffer gains wire kinds
4–12 (fingerprint read by source-table index, egress, cloaked
egress, beacon, pre-login telemetry, input access, persistent-token
write, canary hit, process exit). `--window-secs` sets the
accumulation window; `--strict` exits 1 on threshold or correlation
alerts. Opening a pinned map unprivileged fails loud, never as a
silent empty watch. See
[docs/RUNTIME-CORRELATION.md](docs/RUNTIME-CORRELATION.md).

## Runtime correlation (`bhote correlate`, Wave 8)
Per-PID fingerprint-sweep accumulation over a sliding window
(default 300 s) from NDJSON runtime events
(`bhote.runtime_event.v1`: `fingerprint_read` by source id or
attributed path, `egress`, `cloaked_egress`, `beacon`,
`pre_login_telemetry`, `input_access`, `persistent_token_write`,
`canary_hit`, `process_exit`), NDJSON alerts out
(`bhote.runtime_correlation.v1`). The core is not feature-gated and
needs no privilege over recorded/piped events; live producers
(fanotify watch, eBPF bridge) are the privileged part. Scoring runs
through `bhote classify` (same weights and 30/70 thresholds) plus
runtime floors: an observed sweep alone (≥4 distinct sources with
weight ≥40, or ≥3 stable IDs, one PID, one window) is at least
suspicious, and a sweep corroborated in-window by unallowlisted
egress, input access, cloaked egress, a fat beacon, or pre-login
telemetry is malicious. Five category fields do not make a sweep;
egress/input with no identity context does not alert here; a canary
hit is decisive. Alerts fire once per escalation and re-arm when
the window drains. Unknown kinds/sources/fields and unattributable
reads are rejected, never silently dropped. `--fail-on
malicious|suspicious|never` (default malicious) or `--strict` (any
alert) controls the exit code. Fixture:
`fixtures/runtime_correlation.ndjson`. See
[docs/RUNTIME-CORRELATION.md](docs/RUNTIME-CORRELATION.md).

## Workspace Crates & Host Audit / Posture

Three standalone zero-network crates live under `crates/` and are wired into the `bhote` CLI (see [docs/AUDIT-AND-POSTURE.md](docs/AUDIT-AND-POSTURE.md)):

- `crates/bhote-agent-audit` (`bhote agent-audit [--fix] [--json]`): audits and losslessly repairs AI-agent permission configs (`~/.claude`, `~/.cece`, `~/.config/opencode`).
- `crates/bhote-secrets` (`bhote scan-secrets [--vcs] [--json] [--strict] [PATH]`): regex secrets scanner (`BH-SEC-*`) with redacted evidence and `.gitignore`-tracked VCS hygiene audit (`BH-VCS-001`).
- `crates/bhote-posture` (`bhote posture [--policy-dir policies] [--json] [--strict]`): declarative TOML/JSON host-posture evaluator (`process_allowlist`, `process_denylist`, `child_guard`, `network_guard`) over `/proc`.
- `crates/bhote-observe` (`bhote observe [--proc-root /proc] [--json] [--strict]`): `libc`-only Linux process-tree, owner-resolution, socket-inode, and cross-source verification engine.
