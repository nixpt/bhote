# Privilege split

Root is the biggest target, so only enforcement that truly needs it
runs as root; analysis and the proxy run as the unprivileged `bhote`
user, itself sandboxed, with an empty capability set.

| Unit | User | Why |
|---|---|---|
| bhote-trap-check(.timer) | root, CAP_DAC_OVERRIDE+FOWNER | canary decoys in other users' dirs, atime re-arm |
| bhote-heartbeat(.timer) | root, no caps | reads 0700 root trap dir, appends heartbeat |
| bhote-watch | root, CAP_SYS_ADMIN+DAC_READ_SEARCH+SYS_PTRACE | fanotify read watch; permission/classic mode needs CAP_SYS_ADMIN in the initial user namespace, attribution over other users' reads is root territory, and the kernel names another user's executable only to a holder of SYS_PTRACE (nothing is traced). Home folders are visible read-only. Fail-closed unprivileged |
| quarantine (CLI) | root when invoked | chmod/vault other users' files |
| bhote-egress-proxy | bhote, no caps | CONNECT proxy on an unprivileged port needs no privilege |
| bhote-pack(.timer) | bhote, no caps | periodic `pack check` quorum/stale evaluation, read-only |
| bhote-classify | bhote, no caps | NDJSON verdicts |
| bhote-registry-validate | bhote, no caps, offline | registry bundle validation |
| diff-audit (CI) | CI user | never root |

There is deliberately no `bhote-scan` unit: no `scan` subcommand
exists on main or in any companion PR, so a unit calling it could
never run. Add one when a scan command actually lands.

Hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`,
`LockPersonality`, `RestrictSUIDSGID` everywhere; unprivileged units
add `CapabilityBoundingSet=` (empty), `PrivateDevices`,
`RestrictAddressFamilies=AF_UNIX` (egress proxy also AF_INET/AF_INET6,
it dials out), `UMask=0077`. The egress proxy holds no
`CAP_NET_ADMIN`/`CAP_NET_BIND_SERVICE`: it binds 127.0.0.1:18080 and
connects out, neither of which needs a capability. If veth/nftables
wiring is ever added, it belongs in a separate root unit, not in the
proxy. No unit uses `StateDirectory=`/`LogsDirectory=`: tmpfiles owns
the directory layout below, and per-service directory creation would
chown `/var/lib/bhote` to whichever user ran first and fight it.

State layout (`deploy/tmpfiles.d/bhote.conf`):

- `/var/lib/bhote` 0750 root:bhote — root units write heartbeat/trap
  state; `bhote` can traverse and read, not create files.
- `/var/lib/bhote/out` 0700 bhote:bhote — the one bhote-writable
  corner; classify verdicts land here.
- `/var/lib/bhote/traps` 0700 root:root — canary decoys + manifest.
- `/var/lib/bhote/access-events.ndjson` 0640 root:bhote and
  `/var/lib/bhote/pack-bus.ndjson` 0660 root:bhote — pre-created so
  readers do not fail before the first producer/emitter runs.
- `/etc/bhote`, `/etc/bhote/registry` 0755 root:root; config files
  root-owned 0644 — the unprivileged dogs cannot rewrite their own
  rules. Sign config with `bhote sign-manifest` (ed25519 bridge) and
  verify in install/CI where available.

## Per-unit prerequisites

Units match the companion PR CLIs as written; enable each unit only
once its PR has merged into the installed binary, and after its
config prerequisite is in place:

- **bhote-egress-proxy** (PR #1): `bhote egress-proxy --allow
  <host[:port]>... --listen 127.0.0.1:18080`. The repeatable `--allow`
  list comes from `BHOTE_EGRESS_ALLOW` in `/etc/bhote/egress.env`
  (systemd word-splits it in `ExecStart`); the installer seeds that
  file fail-closed with only `example.invalid:443`. Edit it to the
  real destinations first. There is no `--profile` flag.
- **bhote-trap-check** (PR #6): `bhote trap check /var/lib/bhote/traps`
  (positional dir, no `--dir`). Plant once as root:
  `bhote trap plant /var/lib/bhote/traps`.
- **bhote-pack** (PR #10): there is no pack daemon and no
  `--bus`/`--watch` flags; the CLI is `bhote pack --config <path>
  status|emit|check`, bus path inside the config. The unit is a
  oneshot `check` on a 5-minute timer, exiting 1 on quorum alarm or
  stale peers. Prerequisite: root-owned `/etc/bhote/pack.json` (see
  `policies/pack.example.json` in PR #10) and dogs emitting to its
  bus; the bus must be readable by `bhote` (the tmpfiles default
  `/var/lib/bhote/pack-bus.ndjson` 0660 root:bhote covers the example
  config).
- **bhote-watch** (Wave 5): `bhote watch` (notify-only default;
  `--permission` is an allow-all spike, see `docs/WATCH.md`). Not
  enabled by `--enable`; enable explicitly once the allowlist
  (`--allow-pid`) matches the host's legitimate readers.
- **bhote-heartbeat** (PR #8): `bhote heartbeat --trap-dir
  /var/lib/bhote/traps --out /var/lib/bhote/heartbeat.ndjson`.
- **bhote-classify** (PR #9): `bhote classify --input
  /var/lib/bhote/access-events.ndjson --fail-on malicious`, verdicts
  appended to `/var/lib/bhote/out/verdicts.ndjson`. Prerequisite: a
  root producer appending access events to the input file.
- **bhote-registry-validate** (PR #7): the validator takes JSON
  bundle file paths, not a directory, so the unit expands
  `/etc/bhote/registry/*.json` (failing loudly when no bundle is
  present). The installer installs `scripts/validate-registry.py` to
  `/usr/local/share/bhote/` and installs this unit only when that
  file is present in the checkout; place root-owned bundle JSON in
  `/etc/bhote/registry/`.

Install: `sudo scripts/install-systemd.sh [--enable]`
(sysusers + tmpfiles + units + egress env seed; enabling is opt-in
and covers the egress proxy plus the heartbeat/trap-check/pack
timers).
