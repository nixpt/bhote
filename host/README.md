# bhote-host (`bhote`)

Fail-closed `zandbox` (`>= 0.2.0`) launcher, PATH-shim wrapper, and zero-network Linux host guard suite.

Part of [`nixpt/bhote`](https://github.com/nixpt/bhote).

## Capabilities

- **Sandboxed execution & PATH-shim wrapping**: `run`, `wrap`, `verify`, `safe-exec`, `egress-proxy`, `fingerprint-mask`, `profile-diff`, `doctor`.
- **Static & runtime guards**: `scan`, `gate`, `scan-theft`, `classify`, `input-watch`, `resource-watch`, `delete-guard`, `watch` (fanotify), `trap`, `heartbeat`, `checkpoint`, `snapshot-baseline`.
- **Audit & posture**: `agent-audit`, `scan-secrets`, `posture`, `report` (HTML/SVG/CSV/SARIF via `noonoo` with Ed25519-signed exceptions).
- **Optional features**: `--features yara` (`scan-yara` via `yara-x`), `--features ebpf` (`ebpf-watch` via `pid-event-policy` + `bpf-ringbuf-drain`).

See the [main repository](https://github.com/nixpt/bhote) for full documentation, Crush capsules, and systemd units.
