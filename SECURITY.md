# Security Policy

`bhote` is a zero-network Crush capsule suite and Rust host enforcer designed to bark and bite on unsafe AI-agent tool calls, supply-chain tampering, fingerprint probing, and secret leaks.

## Supported Versions

Only the latest release on `main` receives security updates.

| Version | Supported |
|---|---|
| `main` (latest `v0.x`) | Yes |
| Older `v0.x` tags | No — upgrade to latest |

## Reporting a Vulnerability

**Do not open a public GitHub issue for an unpatched security vulnerability.**

Please report vulnerabilities privately via **GitHub Security Advisories** (`Security` tab -> `Report a vulnerability` on `nixpt/bhote`). Include:

1. Affected component (`host/`, `crates/*`, `src/*.crush`, or `capsules/*.crush`) and commit/tag.
2. Minimal reproduction steps or proof-of-concept input.
3. Expected fail-closed behavior vs. actual behavior and security impact.

We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Invariants

`bhote` enforces the following invariants by design and CI tests:

- **Zero-network by default**: Crush capsules (`capsule.toml`) declare zero network capabilities; host scanners (`bhote-host`, `bhote-agent-audit`, `bhote-secrets`, `bhote-posture`) perform no outbound network requests.
- **Sandbox floor (`zandbox >= 0.2.0`)**: `bhote-host` refuses to launch against `zandbox 0.1.x` (`GHSA-3f3h-pqxc-9g5q` file-descriptor inheritance).
- **Fail-closed defaults**:
  - `safe-exec` scrubs the child environment (`env_scrub`) to a minimal allowlist before executing commands.
  - `watch`, `resource-watch`, and `fingerprint-mask` require explicit opt-in / coverage evidence before destructive enforcement or masking.
  - Symlink loops and symlinked directories are never traversed by file walkers (`bhote-secrets`, `heartbeat`, `trap`, `bhote-agent-audit`).
- **Tamper-evident provenance & signed exceptions**:
  - Session logs and checkpoint manifests are SHA-256 hash-chained.
  - Policy exceptions (`bhote report --exceptions`) require Ed25519 signature verification (`--exceptions-key`).
- **Redacted secret reporting**: `bhote-secrets` redacts matched tokens in findings (`[REDACTED:BH-SEC-NNN]`) and records only a truncated SHA-256 `evidence_hash`.

## Known Boundaries

- Kernel-level enforcement (`watch` fanotify permission mode, `ebpf-watch`) requires Linux privileges (`CAP_SYS_ADMIN` / `CAP_BPF`) as documented in [docs/PRIVILEGE-SPLIT.md](docs/PRIVILEGE-SPLIT.md) and [docs/WATCH.md](docs/WATCH.md).
- Fingerprint masking reduces passive host-fingerprinting surface; kernel/hardware side-channels outside `/proc`/`/sys`/`/etc` are documented in [docs/FINGERPRINT-MASK.md](docs/FINGERPRINT-MASK.md).
