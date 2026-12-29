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

## Capsules

| Capsule | Grants needed | Purpose |
|---|---|---|
| [`capsules/scan.crush`](capsules/scan.crush) | `--fs-read-only --fs-root <dir> --crypto` | Recursive bundle inventory (SHA-256 + size), magic-byte vs. extension mismatch, Shannon entropy check, static fingerprint/remote-enable/obfuscation scan, and unexpected native addon detection |
| [`capsules/diff_audit.crush`](capsules/diff_audit.crush) | `--fs-read-only --fs-root <dir>` | PR diff test-weakening & sabotage detector (deleted asserts, `#[ignore]`/skip markers, `allow_any_cap` / `max_wall_time_ms` / `--os-sandbox=off`, `.github/workflows/` / `Cargo.toml` / `SECURITY.md` touches) |
| [`capsules/profile_emit.crush`](capsules/profile_emit.crush) | *(zero host caps)* | Emits a strict fail-closed `zandbox >= 0.2.0` profile JSON spec (read-only root, isolated `net_ns`, empty caps, `env_clear`, Landlock allowlist, cgroup limits) |

## Quick Start

```bash
# Inspect declared capabilities without running anything
crush-run caps capsules/scan.crush
crush-run caps capsules/diff_audit.crush
crush-run caps capsules/profile_emit.crush

# 1. Scan an app bundle or directory (read-only, zero network)
crush-run run --fs-read-only --fs-root ./fixtures/sample_bundle --crypto --max-steps 5000000 capsules/scan.crush < /dev/null

# 2. Audit a unified diff for test-weakening or sandbox tampering
crush-run run --fs-read-only --fs-root ./fixtures --max-steps 5000000 capsules/diff_audit.crush sample_sabotage.diff < /dev/null

# 3. Emit a strict fail-closed zandbox profile JSON
crush-run run capsules/profile_emit.crush my-app /var/lib/my-app < /dev/null
```

Run the full verification suite:

```bash
./test.sh
```

## Host Runner (`host/` — `bhote`)

Standalone Rust launcher/wrapper depending only on public `crates.io` crates (**`zandbox = "0.2.0"`**, no private repo deps).

```bash
cargo build --release --manifest-path host/Cargo.toml
cargo test --manifest-path host/Cargo.toml

# 1. Emit a strict profile with Crush (zero host caps)
crush-run run capsules/profile_emit.crush my-app /tmp/my-app-data app < /dev/null > /tmp/my-app.json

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
- **`capsules-setup-crush`**: installs Crush via [`nixpt/setup-crush@v1`](https://github.com/nixpt/setup-crush) (pinned to `0.13.0` + SHA-256), verifies `profile_emit.crush`, and compile-checks all `capsules/*.crush` with `crushc`.
- **`capsules-full`**: builds a lean `crush-run` from public `nixpt/crush-ast` + sibling `nixpt/buckets` and runs `./test.sh` (which requires `--fs-read-only` from `crush-ast` `#652`, not yet in the `v0.13.0` release tarball).

