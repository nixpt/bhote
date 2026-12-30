# Fingerprint coverage audit (Wave 6)

Audited against shipped code, not the design estimates in
[LINUX-GUARDS.md](LINUX-GUARDS.md). Denominator is the **42 canonical
fingerprint source kinds** now in the registry `fingerprint_api`
`source` enum (`registry/schema.json`, mirrored in
`scripts/validate-registry.py`) — the same ids as the Wave 1 pattern
table. It is not the ~91-field capability-map estimate: several
sources cover multiple fields (DMI, EDID, power_supply, session env),
and fields with no Linux source kind are listed under honest limits
below instead of being silently counted or dropped.

## Status at audit time

- **Shipped:** `main` v0.20.1 (`9d1bcd3`), including LINUX-GUARDS
  design (#24, merged), input-watch (#23, merged), and the behavior
  registry (#7, merged). Only this column is claimed as shipped.
- **Pending:** Wave 1 scanner pattern pack (#25, open) and Wave 2 env
  scrub allowlist (#26, open draft). The pending column is what the
  table becomes *if both merge as-is*; neither is shipped yet.
  Resource-watch (#27, open draft) does not change fingerprint-source
  coverage and is not counted here.
- **Design only:** Waves 3 (strict-profile masks + normalize-binds),
  4 (classify weighting), and 5 (sysfs traps / fanotify) have no PR
  at audit time, so their masks, normalization, and weighting are
  **not** counted in either column.

## Bucket definitions

One primary bucket per source, so each column sums to 42:

- `detected+denied` — static pattern (scanner/gate/input-watch) and a
  runtime denial in some shipped/pending profile shape. Denials are
  conditional and the note says on what: strict `--allow-ro`
  (Landlock cannot subtract under `readonly_root`), `net_ns`,
  `env_clear` profile runs, or the input-watch deny fragment.
- `detected+denied(partial)` / `denied(partial)` — denial of one
  spelling of the source (env marker) while another (file, syscall,
  argv) stays open, with/without static detection.
- `denied` — runtime denial, no static pattern.
- `detected` — static pattern only.
- `normalized` — source replaced with a generic/per-app value.
  **Zero shipped and zero pending**: normalize-binds are Wave 3.
- `classify-only` — no pattern, denial, or normalization; the only
  cover is generic `bhote classify` scoring (sweep count, sensitive
  resource string, egress-after, hidden/obfuscated) *if* an access
  event naming the source is supplied. That is a mechanism, not
  per-source detection, and is labeled as such.

## Counts

```
shipped: detected+denied=4 detected+denied(partial)=0 denied=7 denied(partial)=4 detected=0 normalized=0 classify-only=27 (total 42)
pending-pr25-pr26: detected+denied=11 detected+denied(partial)=4 denied=0 denied(partial)=0 detected=27 normalized=0 classify-only=0 (total 42)
```

In words: shipped `main` detects 4 of 42 sources statically and
runtime-denies 15 of 42 at least partially in the conditional
profile shapes above (4 detected+denied, 7 denied, 4 denied-partial
via `env_clear`), normalizes none, and leaves 27 classify-only.
If #25 and #26 merge as-is, all 42 are detected, 15 are also denied
(4 of those partial), none are normalized, and none remain
classify-only. Runtime denial of the file-backed sources and
all normalization still wait on Wave 3; classify weighting on
Wave 4; real-sysfs read visibility on Wave 5.

## Table

| source | class | shipped (main v0.20.1) | pending (#25+#26) | audit note |
|---|---|---|---|---|
| `machine_id` | stable_id | detected+denied | detected+denied | scanner+gate pattern; profile deny_read (strict --allow-ro only); trap canary |
| `dmi` | stable_id | detected+denied | detected+denied | scanner+gate pattern; profile deny_read /sys/class/dmi (strict only) |
| `tpm` | stable_id | detected+denied | detected+denied | scanner+gate pattern; profile deny_read /dev/tpm0,/dev/tpmrm0 (strict only); trap canary |
| `gpu_uuid` | stable_id | classify-only | detected | no shipped pattern/mask |
| `display_edid` | stable_id | classify-only | detected | serial resource scores sensitive in classify if an event names it |
| `mac_address` | stable_id | denied | detected+denied | net_ns profile hides host interfaces; no static pattern shipped |
| `battery` | stable_id | classify-only | detected | serial resource scores sensitive in classify if named |
| `luks_uuid` | stable_id | classify-only | detected | no shipped pattern/mask |
| `boot_id` | posture_probe | classify-only | detected | no shipped pattern/mask |
| `efivars` | posture_probe | classify-only | detected | no shipped pattern/mask |
| `acpi_tables` | posture_probe | classify-only | detected | no shipped pattern/mask |
| `block_device` | posture_probe | classify-only | detected | serial resource scores sensitive in classify if named |
| `pci_devices` | posture_probe | classify-only | detected | no shipped pattern/mask |
| `bluetooth` | posture_probe | classify-only | detected | no shipped pattern/mask |
| `keyring` | posture_probe | classify-only | detected | trap decoy token/cookie/API-key is adjacent, not a keyring probe guard |
| `anti_debug` | posture_probe | classify-only | detected | no shipped pattern |
| `proc_maps` | posture_probe | classify-only | detected | pid_ns limits other processes; self/maps still readable |
| `input_activity` | posture_probe | detected+denied | detected+denied | input-watch evdev/X11/Wayland scan+holders, scanner input_hook, deny fragment /dev/input+/dev/uinput; in-app Electron counting not shipped (Wave 1) |
| `container_probe` | posture_probe | denied(partial) | detected+denied(partial) | env_clear drops container env marker in profile runs; /.dockerenv etc still readable shipped |
| `cgroup_probe` | posture_probe | classify-only | detected | no shipped pattern/mask |
| `hypervisor_probe` | posture_probe | classify-only | detected | /dev/kvm not masked shipped |
| `net_tcp` | posture_probe | denied | detected+denied | net_ns profile: only own namespace ports visible |
| `net_arp` | posture_probe | denied | detected+denied | net_ns profile: no LAN gateway/ARP view |
| `hosts_file` | posture_probe | classify-only | detected | readable shipped; egress allowlist limits use of it |
| `ssh_env` | posture_probe | denied | detected+denied | env_clear profile runs; safe-exec scrub is Wave 2 |
| `devtools_probe` | posture_probe | denied(partial) | detected+denied(partial) | gate flags LD_PRELOAD as injection (adjacent); NODE_OPTIONS scrub is Wave 2, --inspect argv not denied |
| `kernel_lockdown` | posture_probe | classify-only | detected | doctor reports host posture to operator, does not deny artifact |
| `kernel_taint` | posture_probe | classify-only | detected | same as lockdown |
| `username` | category | denied(partial) | detected+denied(partial) | env_clear drops USER in profile runs; getpwuid still works |
| `os_release` | category | classify-only | detected | normalize-bind is Wave 3 design only |
| `kernel_release` | category | classify-only | detected | doctor reads it for operator; uname is honest-limit |
| `uptime` | category | classify-only | detected | no shipped pattern/mask |
| `cpuinfo` | category | classify-only | detected | CPUID itself is honest-limit |
| `meminfo` | category | classify-only | detected | sysinfo honest-limit adjacent |
| `hostname` | category | classify-only | detected | uts_ns requested in profile but no generic hostname is set shipped, so not normalized |
| `resolv_conf` | category | classify-only | detected | egress proxy resolves allowlisted names; file still readable |
| `localtime` | category | denied(partial) | detected+denied(partial) | TZ env cleared in profile runs; /etc/localtime readable; UTC bind is Wave 3 |
| `session_env` | category | denied | detected+denied | env_clear profile runs; safe-exec scrub is Wave 2 |
| `locale_env` | category | denied | detected+denied | env_clear profile runs (LC_*/LANG); safe-exec scrub is Wave 2 |
| `proxy_env` | category | denied | detected+denied | env_clear profile runs; egress proxy is the sanctioned exit |
| `gpu_driver` | category | classify-only | detected | no shipped pattern/mask |
| `wsl_probe` | category | classify-only | detected | no shipped pattern |

## Honest limits (outside the 42, no wave)

CPUID, `uname`/`sysinfo`/`statfs`/`getuid`/clock reads, home-directory
age, app self-knowledge (own version/build/start time), running-
program labels, parent process/argv, root flag, and remote-desktop
session beyond `SSH_*` env have no source kind above: they are
syscalls, self-knowledge, or process state, not a readable Linux
source a pattern or mask can close. They remain classify-only by
design (sweep + purpose mismatch + egress correlation), per
LINUX-GUARDS.md. Static detection also cannot see constructed or
obfuscated source strings; that limit applies to every `detected`
row.

## Keeping this honest

`scripts/test_validate_registry.py` recomputes both count lines from
the table, checks every registry `source` kind appears exactly once
with its canonical class, and fails if the counts above drift from
the rows. When a wave merges, move its rows from pending to shipped
in the same PR that merges it — do not edit the shipped column for
an open PR.
