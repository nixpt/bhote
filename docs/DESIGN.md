# bhote — Design

Date: 2026-12-29. Named after the **Bhote Kukur** (Himalayan Sheepdog).

## Threat Model
Any trusted or third-party app, desktop/Electron bundle, browser/editor extension,
CLI package, or AI-agent PR can ship:
- hidden or encrypted payloads activated remotely,
- silent device fingerprinting (TPM, `machine-id`, DMI, serials, keystroke hooks),
- unauthorized outbound exfiltration,
- agent/contributor sabotage (deleted assertions, skip markers, silent fallbacks,
  weakened sandbox/capability flags, CI/manifest edits).

## Core Principle: Crush Decides, Host Enforces
- Scanners run as **zero-network, read-only Crush capsules** (`--fs-read-only --fs-root <target>`).
- Host enforcement (namespaces, Landlock, seccomp, cgroups, kill-without-delete)
  stays on the Rust host side behind explicit declared capabilities, reusing
  `crush-ast` PR `#757`'s `os_sandbox` seam (`zandbox` / `bwrap`) rather than
  duplicating a second sandbox wrapper.
- Every finding uses the inspectable shape:
  `{ "ok": bool, "findings": [{ "kind", "severity", "path", "evidence" }] }`.

## Layers

1. **Inventory & Entropy (`capsules/scan.crush`)**
   - Recursively walks `--fs-root`, hashes files via `crypto.sha256(fs.read_bytes(...))`.
   - Checks magic bytes (ELF, Mach-O, PE, PNG, JPEG, GIF, ZIP, WASM, PDF) vs file extension.
   - Flags **high Shannon entropy inside text-like extensions** (`.js`, `.json`, `.txt`, `.py`, `.rs`, `.crush`, `.toml`, `.sh`) to avoid false positives on PNG/WASM/ZIP assets.
   - Flags native executable/addon files (`.so`, `.node`, `.dll`, `.dylib`, ELF magic).
   - Baseline drift comparison (new/modified/missing files vs. signed manifest).

2. **Static Scan (`capsules/scan.crush`)**
   - Scans text/script/manifest files for:
     - Fingerprint indicators: `/etc/machine-id`, `/var/lib/dbus/machine-id`, `/sys/class/dmi`, `/dev/tpm`, `dmidecode`, `product_uuid`
     - Input/keystroke hooks: `keylogger`, `evdev`, `xinput`, `CGEventTap`, `GetAsyncKeyState`
     - Obfuscation / remote-eval: `eval(`, `new Function(`, `atob(`, `Buffer.from(`, `base64`
     - Outbound / remote-enable indicators: `https://`, `http://`, `wss://`, `ws://`, `fetch(`, `XMLHttpRequest`, `curl `

3. **Egress Guard** ([EGRESS.md](EGRESS.md))
   - Wrap app in `zandbox` `net_ns: true` (no route out; Unix sockets on disk are
     a separate door, closed by seccomp).
   - Allowlist mode: a net namespace whose only exit is a host-side HTTP CONNECT
     proxy that matches names. The listener is made inside the namespace and
     served from outside it, so no root, veth pair or `nftables` is involved.
   - Log every connection with `{ host, port, allowed, bytes_sent, bytes_received }`,
     warn on large uploads, and optionally stop at a total.

4. **Runtime Watch (optional privileged host daemon seam)**
   - Use **Landlock deny-by-default** (`--allow-ro` allowlist mode) for paths apps
     should never read (`/etc/machine-id`, `/sys/class/dmi`, `/dev/tpm*`,
     `~/.ssh`, `~/.aws`).
   - Any privileged host-side eBPF watcher stays outside the zero-cap Crush
     scanner and integrates via NDJSON event/finding streams (e.g., draining BPF
     ring-buffer events into a per-PID one-shot threshold policy for sensitive
     opens, outbound bytes, and exec bursts).

5. **PR Diff Audit (`capsules/diff_audit.crush`)**
   - Zero-network, read-only unified diff scanner complementing source-repo
     SAST/secrets/CVE checks.
   - Flags deleted assertions, added skip/ignore markers, capability/quota/sandbox
     weakenings (`allow_any_cap`, `max_wall_time_ms`, `--os-sandbox=off`, `unsafe`),
     and sensitive file edits (`.github/workflows/`, `Cargo.toml`, `SECURITY.md`).
   - Findings are emitted as **review flags** with line context so legitimate
     test refactors are never blindly blocked.

6. **Quarantine (host-side)**
   - Kill process group + revoke egress + preserve report. Never auto-delete.

7. **YARA-X bridge (optional host feature, `--features yara`)**
   - `bhote scan-yara --rules <file|dir> [--strict] <path...>` compiles
     operator-supplied YARA rules with the pure-Rust `yara-x` crate and
     emits the same `{ ok, findings }` shape as the Crush scanners, so
     community/vendor rulesets compose with `bhote report` and CI gates.
   - Off by default: the stock `bhote-host` build does not link `yara-x`.
     Rules are local files only — no fetching, capsules stay zero-network.
   - Severity from rule `severity` metadata (default `high`); compile
     errors abort the scan, unreadable files/timeouts are `high` findings
     (fail-closed, never silent skips).
7. **Agent Guards (host-side)**
   - `scan-injection` vets untrusted content an agent is about to load
     (agent-config files, skill files, tool manifests) for hidden
     directives: zero-width/TAG/bidi obfuscation hard-denies, injection
     phrasing and pipe-to-shell warn.
   - `scan-destructive` vets commands/code for recursive delete of
     home/root/bare-variable targets; site-specific protected trees are
     declared by the caller (`--protect` / `--protect-env`), never
     hardcoded. `safe-exec` composes it: scan the command line and any
     referenced script, then exec, blocking with exit 99 on hard-deny.
     The exec'd child environment is default-deny (synthetic `PATH`
     plus `--env-allow` passthroughs declared by name), closing the
     environment fingerprint fields — `XDG_SESSION_TYPE`/desktop,
     `USER`, `LANG`/`LC_*`, `TZ`, `SSH_*`, CI markers, `*_PROXY`,
     `LD_PRELOAD`/`LD_LIBRARY_PATH`, `NODE_OPTIONS`, container
     markers — and keeping exported secrets out of the child. The
     same scrub applies to `run`/`session run` profile launches.
   - `snapshot-baseline` ages out ungoverned (empty-cleanup) snapper
     snapshots create-first-then-delete, so a config never loses its
     last anchor snapshot.
   - Shared exit codes: scanners `0` clean / `1` warn / `2` hard-deny,
     `safe-exec` `99` blocked; `--json` emits the standard
     `{ ok, findings }` report shape.

## Enforcement Profile (`zandbox >= 0.2.0`)
Strict fail-closed defaults emitted by `capsules/profile_emit.crush` and enforced
by `host/` (`bhote`):
- `net_ns: true` (no route out; a domain allowlist goes through the host proxy)
- `readonly_root: true`, `allow_write: [app_data_dir]` (or explicit `allow_read`
  allowlist via `--allow-ro` so `deny_read` paths stay strictly blocked under Landlock)
- `deny_read: ["/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi", "/dev/tpm0", "/dev/tpmrm0"]`
- `seccomp: "default"`, `drop_capabilities: []`
- `namespaces: ["pid", "ipc", "uts", "user", "mount", "net"]`
- `env_clear: true`, `env_allow: []`, explicit `PATH` — default-deny
  child environment (synthetic `PATH` plus declared passthroughs
  only); a profile omitting `env_clear` defaults to scrubbed, and
  `profile-diff` flags scrub removal or an added `env_allow` entry
  as widening
- `cgroup`: bounded `pids_max`, `memory_max_mb`, `cpu_quota_pct`

**Warning:** `zandbox` `0.1.x` has `GHSA-3f3h-pqxc-9g5q` (fd inheritance).
Always pin `zandbox >= 0.2.0` (`bhote-host` enforces this gate).

## Heartbeat
`bhote heartbeat` emits one NDJSON `bhote.heartbeat.v1` line (timestamp,
seq, trap status, scan summary, registry stub). `--watch --interval N`
loops; `--out FILE` appends for dead-man checks:
`bhote heartbeat --check-stale FILE --max-age 900` exits 1 if stale.
systemd examples: `docs/examples/bhote-heartbeat.{service,timer}`.
