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

`bhote` is packaged as a [`crush-pkg`](https://github.com/nixpt/crush-ast) capsule ([`capsule.toml`](capsule.toml)) reusing four zero-capability capsules from [`nixpt/capsules`](https://github.com/nixpt/capsules) (validated by [`nixpt/capsules-hub`](https://github.com/nixpt/capsules-hub)):

- [`glob`](https://github.com/nixpt/glob-crush) (`v0.1.0`, `[]`) — sensitive-file, skip-dir, and extension glob matching
- [`path`](https://github.com/nixpt/path-crush) (`v0.1.0`, `[]`) — POSIX path join and extension extraction
- [`schema`](https://github.com/nixpt/schema-crush) (`v0.1.0`, `[]`) — strict validation of emitted `bhote.zandbox_profile.v1` JSON
- [`semver`](https://github.com/nixpt/semver-crush) (`v0.1.0`, `[]`) — enforces `min_zandbox_version >= 0.2.0` (`GHSA-3f3h-pqxc-9g5q` gate)

*(Note: `scanner.crush` keeps host `crypto.sha256` rather than pure-Crush `hash-crush`, since arithmetic SHA-256 costs ~150k VM steps per 64-byte block — too slow for whole-bundle scanning.)*

| Entrypoint | Module | Grants needed | Purpose |
|---|---|---|---|
| [`src/main.crush`](src/main.crush) | `profile`, `audit`, `scanner` | `--fs-read-only --fs-root <dir> --crypto` | Unified `capsule.toml` CLI (`bhote <profile\|diff-audit\|scan>`) |
| [`capsules/scan.crush`](capsules/scan.crush) | [`src/scanner.crush`](src/scanner.crush) | `--fs-read-only --fs-root <dir> --crypto` | Least-privilege bundle inventory (SHA-256 + size), magic-byte vs. extension mismatch, Shannon entropy, static fingerprint/remote-enable/obfuscation scan, and native addon detection |
| [`capsules/diff_audit.crush`](capsules/diff_audit.crush) | [`src/audit.crush`](src/audit.crush) | `--fs-read-only --fs-root <dir>` | Least-privilege PR diff test-weakening & sabotage detector (no `--crypto` needed) |
| [`capsules/profile_emit.crush`](capsules/profile_emit.crush) | [`src/profile.crush`](src/profile.crush) | *(zero host caps)* | Least-privilege strict fail-closed `zandbox >= 0.2.0` profile JSON emitter & self-validator |

## Quick Start

With `crush-pkg` (resolves `glob`, `path`, `schema`, `semver` from `capsule.toml` / `capsule.lock`):

```bash
# Verify manifest & declared capabilities match code
crush-pkg check --message-format json

# Build target/bhote.cvm1 and target/bhote.casm
crush-pkg build
```

*(Note: `crush-pkg run` does not yet expose a `--crypto` flag — running `scan` via `crush-pkg run` currently fails with `unknown capability: crypto.sha256`. Execute runtime scans with `crush-run` below.)*

With `crush-run` and dependency checkouts (`DEPS_DIR` holding `glob-crush`, `path-crush`, `schema-crush`, `semver-crush`, or your `~/.cache/crush-pkg/git/...` paths) for least-privilege per-wrapper grants:

```bash
LIBS="-L src -L $DEPS_DIR/glob-crush/src -L $DEPS_DIR/path-crush/src -L $DEPS_DIR/schema-crush/src -L $DEPS_DIR/semver-crush/src"

# 1. Emit & validate a strict fail-closed zandbox profile JSON (zero host caps)
crush-run run $LIBS --max-steps 5000000 capsules/profile_emit.crush my-app /var/lib/my-app < /dev/null

# 2. Audit a unified diff (read-only, no --crypto)
crush-run run $LIBS --fs-read-only --fs-root ./fixtures --max-steps 5000000 capsules/diff_audit.crush sample_sabotage.diff < /dev/null

# 3. Scan an app bundle or directory (read-only + crypto, zero network)
crush-run run $LIBS --fs-read-only --fs-root ./fixtures/sample_bundle --crypto --max-steps 20000000 capsules/scan.crush < /dev/null

# Full suite
DEPS_DIR="$DEPS_DIR" ./test.sh
```

## Host Runner (`host/` — `bhote`)

Standalone Rust launcher/wrapper depending only on public `crates.io` crates (**`zandbox = "0.2.0"`**, no private repo deps).

```bash
cargo build --release --manifest-path host/Cargo.toml
cargo test --manifest-path host/Cargo.toml

# 1. Emit a strict profile with Crush (zero host caps)
crush-run run $LIBS --max-steps 5000000 capsules/profile_emit.crush my-app /tmp/my-app-data app < /dev/null > /tmp/my-app.json

# 2. Run a command inside zandbox 0.2.0 (fail-closed by default)
./host/target/release/bhote run --profile /tmp/my-app.json --allow-env API_KEY -- /path/to/app

# 3. Install a SHA-256-pinned PATH shim (default: ~/.local/bin/<name>)
./host/target/release/bhote wrap my-app --profile /tmp/my-app.json -- /path/to/app

# 4. Verify shim & target binary integrity against recorded baseline
./host/target/release/bhote verify
```

Notes:
- **Fail-closed:** if a kernel lacks a required feature (e.g., Landlock `ENOSYS`), `bhote run` refuses to launch unless `--best-effort` is explicitly passed.
- **Landlock `deny_read`:** `readonly_root: true` grants `READ` on `/` (Landlock cannot subtract paths under `/`). Pass `--allow-ro <path>` (repeatable) to switch to strict read-allowlist mode and genuinely block `/etc/machine-id`, `/sys/class/dmi`, and `/dev/tpm*`.
- **Tamper detection:** `wrap` pins the target executable's SHA-256 inside the shim and records the shim's own hash under `<bin-dir>/.bhote-wrap/<name>.json`.

## CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs three jobs:

- **`host`**: `cargo test`, `cargo clippy --all-targets -- -D warnings`, and release build for `host/` (`zandbox = "0.2.0"`).
- **`capsules-setup-crush`**: installs Crush via [`nixpt/setup-crush@v1`](https://github.com/nixpt/setup-crush) (pinned to `0.13.0` + SHA-256), runs `crush-pkg check --message-format json`, verifies `profile_emit.crush` against pinned `glob`/`path`/`schema`/`semver` checkouts, and compile-checks `capsules/*.crush` + `src/main.crush` with `crushc`.
- **`capsules-full`**: builds a lean `crush-run` from public `nixpt/crush-ast` + sibling `nixpt/buckets`, checks out the four pinned registry capsule deps, and runs `./test.sh` (which requires `--fs-read-only` from `crush-ast` `#652`, not yet in the `v0.13.0` release tarball).

