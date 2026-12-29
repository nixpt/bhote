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

Named after the **Bhote Kukur** (Himalayan Sheepdog), `bhote` is a **zero-network, read-only Crush capsule suite** for inspecting third-party app bundles, detecting test-weakening / sabotage PR diffs, and emitting strict fail-closed [`zandbox`](https://github.com/nixpt/zandbox) (`>= 0.2.0`) containment profiles.

It works for **any** target app, package, binary bundle, or git diff — not just one desktop app.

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

# Full suite
./test.sh
```

## Bark vs. Bite (Enforcement)

A sheepdog that only barks isn't enough — `bhote` supports **opt-in, auditable, reversible teeth** (it never silently `rm -rf`s files):

- **Fail-closed launch (`bhote run`):** refuses to run if `zandbox < 0.2.0` or required kernel isolation (e.g., Landlock) is unavailable (unless `--best-effort` is passed).
- **Wall-clock leash (`bhote run --timeout-ms <ms>`):** sends `SIGKILL` to the sandboxed child on overrun, emits a `timeout_killed` JSON finding, and exits `124`.
- **SHA-256-pinned shims (`bhote wrap` / `verify --disarm`):** refuses to launch a modified target; `--disarm` quarantines any compromised shim out of `PATH` into a `0o700` vault with mode `0o000`.
- **Reversible quarantine (`bhote quarantine` / `bhote restore`):** strips all permission bits (`0o000`) and stores a SHA-256-verified `manifest.json` so flagged files can be contained immediately and restored cleanly if needed.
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
  `--mode off` is the escape route (`SAFE_EXEC_MODE` sets the default).

  ```bash
  bhote safe-exec -- python3 install.py
  bhote safe-exec --mode deny -- bash setup.sh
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

Standalone Rust launcher, enforcer, and report renderer depending only on public `crates.io` crates (**`zandbox = "0.2.0"`** and **`noonoo = "0.21.0"`** with `default-features = false, features = ["std"]` — zero third-party deps inside `noonoo`).

*(Why `noonoo` instead of `arniko`: `noonoo` renders HTML+CSS directly to SVG with zero external deps, whereas `arniko` `0.3.x` pulls `vello`/`bliss`/`winit` GPU UI crates.)*

```bash
cargo build --release --manifest-path host/Cargo.toml
cargo test --manifest-path host/Cargo.toml

# 1. Emit a strict profile with Crush (zero host caps)
crush-run run $LIBS --max-steps 5000000 capsules/profile_emit.crush my-app /tmp/my-app-data app < /dev/null > /tmp/my-app.json

# 2. Run inside zandbox 0.2.0 with a 10s kill leash (fail-closed by default)
./host/target/release/bhote run --profile /tmp/my-app.json --timeout-ms 10000 --allow-env API_KEY -- /path/to/app

# 3. Install a SHA-256-pinned PATH shim (default: ~/.local/bin/<name>)
./host/target/release/bhote wrap my-app --profile /tmp/my-app.json -- /path/to/app

# 4. Verify shims and actively disarm (quarantine) tampered ones
./host/target/release/bhote verify --disarm

# 5. Quarantine & restore a flagged file
./host/target/release/bhote quarantine /path/to/suspect --reason "high entropy payload"
./host/target/release/bhote restore <quarantine-id>

# 6. Render HTML, CSV, and SVG reports via noonoo (add --font for outlined glyphs, --strict to gate)
./host/target/release/bhote report --input /tmp/scan.json \
  --html /tmp/report.html --svg /tmp/report.svg --csv /tmp/report.csv \
  --font /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf --strict
```

Notes:
- **Fail-closed:** if a kernel lacks a required feature (e.g., Landlock `ENOSYS`), `bhote run` refuses to launch unless `--best-effort` is explicitly passed.
- **Landlock `deny_read`:** `readonly_root: true` grants `READ` on `/` (Landlock cannot subtract paths under `/`). Pass `--allow-ro <path>` (repeatable) to switch to strict read-allowlist mode and genuinely block `/etc/machine-id`, `/sys/class/dmi`, and `/dev/tpm*`.

## CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs three jobs:

- **`host`**: `cargo test`, `cargo clippy --all-targets -- -D warnings`, and release build for `host/` (`zandbox = "0.2.0"` + `noonoo = "0.21.0"`).
- **`capsules-setup-crush`**: installs Crush via [`nixpt/setup-crush@v1`](https://github.com/nixpt/setup-crush) (pinned to `0.13.0` + SHA-256), runs `crush-pkg check --message-format json`, verifies `profile_emit.crush`, and compile-checks `capsules/*.crush` + `src/main.crush` with `crushc`.
- **`capsules-full`**: builds a lean `crush-run` from public `nixpt/crush-ast` + sibling `nixpt/buckets`, checks out all locked deps from `capsule.lock`, and runs `./test.sh` (which tests `--fs-read-only`, `report.crush`, and `--strict` exit codes).

