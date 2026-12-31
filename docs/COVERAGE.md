# Fingerprint coverage audit (Wave 6)

Audited against shipped code, not the design estimates in
[LINUX-GUARDS.md](LINUX-GUARDS.md). Denominator is the **60 canonical
fingerprint source kinds** now in the registry `fingerprint_api`
`source` enum (`registry/schema.json`, mirrored in
`scripts/validate-registry.py`) — the same ids as the Wave 1 Linux
pattern table plus the Wave 7 web sources
([WEB-FINGERPRINT.md](WEB-FINGERPRINT.md)). It is not the ~91-field capability-map estimate: several
sources cover multiple fields (DMI, EDID, power_supply, session env),
and fields with no Linux source kind are listed under honest limits
below instead of being silently counted or dropped.

## Status at audit time

- **Shipped:** `main` v0.22.0 (`100eb61`), including LINUX-GUARDS
  design (#24, merged), input-watch (#23, merged), the behavior
  registry (#7, merged), the Wave 1 scanner pattern pack (#25,
  merged), and the Wave 2 env scrub allowlist (#26, merged). Only
  this column is claimed as shipped.
- **Open Wave 3–5 PRs, not counted:** strict-profile masks +
  normalize-binds (#30), classify weighting (#29), and sysfs traps /
  fanotify (#31) are draft PRs against an older base, so their masks,
  normalization, weighting, and traps are **not** counted here.
- **Not counted:** resource-watch (#27) does not change
  fingerprint-source coverage.

## Bucket definitions

One primary bucket per source, so each column sums to 60:

- `detected+denied` — static pattern (scanner/gate/input-watch) and a
  runtime denial in some shipped profile shape. Denials are
  conditional and the note says on what: strict `--allow-ro`
  (Landlock cannot subtract under `readonly_root`), `net_ns`,
  `env_clear` profile runs, or the input-watch deny fragment.
- `detected+denied(partial)` / `denied(partial)` — denial of one
  spelling of the source (env marker) while another (file, syscall,
  argv) stays open, with/without static detection.
- `denied` — runtime denial, no static pattern.
- `detected` — static pattern only.
- `normalized` — source replaced with a generic/per-app value.
  **Zero shipped**: normalize-binds are Wave 3.
- `classify-only` — no pattern, denial, or normalization; the only
  cover is generic `bhote classify` scoring (sweep count, sensitive
  resource string, egress-after, hidden/obfuscated) *if* an access
  event naming the source is supplied. That is a mechanism, not
  per-source detection, and is labeled as such.

## Counts

```
shipped: detected+denied=11 detected+denied(partial)=4 denied=0 denied(partial)=0 detected=45 normalized=0 classify-only=0 (total 60)
```

In words: shipped `main` detects all 60 of 60 sources statically and
runtime-denies 15 of 60 at least partially in the conditional
profile shapes above (11 detected+denied, 4 denied-partial via
`env_clear`), normalizes none, and leaves none classify-only. Runtime
denial of the remaining file-backed sources and all normalization
still wait on Wave 3; classify weighting on Wave 4; real-sysfs read
visibility on Wave 5.

## Table

| source | class | shipped (main v0.22.0) | audit note |
|---|---|---|---|
| `machine_id` | stable_id | detected+denied | scanner+gate pattern; profile deny_read (strict --allow-ro only); trap canary |
| `dmi` | stable_id | detected+denied | scanner+gate pattern; profile deny_read /sys/class/dmi (strict only) |
| `tpm` | stable_id | detected+denied | scanner+gate pattern; profile deny_read /dev/tpm0,/dev/tpmrm0 (strict only); trap canary |
| `gpu_uuid` | stable_id | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `display_edid` | stable_id | detected | serial resource scores sensitive in classify if an event names it |
| `mac_address` | stable_id | detected+denied | net_ns profile hides host interfaces; no static pattern shipped |
| `battery` | stable_id | detected | serial resource scores sensitive in classify if named |
| `luks_uuid` | stable_id | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `boot_id` | posture_probe | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `efivars` | posture_probe | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `acpi_tables` | posture_probe | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `block_device` | posture_probe | detected | serial resource scores sensitive in classify if named |
| `pci_devices` | posture_probe | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `bluetooth` | posture_probe | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `keyring` | posture_probe | detected | trap decoy token/cookie/API-key is adjacent, not a keyring probe guard |
| `anti_debug` | posture_probe | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `proc_maps` | posture_probe | detected | pid_ns limits other processes; self/maps still readable |
| `input_activity` | posture_probe | detected+denied | input-watch evdev/X11/Wayland scan+holders, scanner input_hook, deny fragment /dev/input+/dev/uinput; in-app Electron counting not shipped (Wave 1) |
| `container_probe` | posture_probe | detected+denied(partial) | env_clear drops container env marker in profile runs; /.dockerenv etc still readable shipped |
| `cgroup_probe` | posture_probe | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `hypervisor_probe` | posture_probe | detected | /dev/kvm not masked shipped |
| `net_tcp` | posture_probe | detected+denied | net_ns profile: only own namespace ports visible |
| `net_arp` | posture_probe | detected+denied | net_ns profile: no LAN gateway/ARP view |
| `hosts_file` | posture_probe | detected | readable shipped; egress allowlist limits use of it |
| `ssh_env` | posture_probe | detected+denied | env_clear profile runs; safe-exec scrub is Wave 2 |
| `devtools_probe` | posture_probe | detected+denied(partial) | gate flags LD_PRELOAD as injection (adjacent); NODE_OPTIONS scrub is Wave 2, --inspect argv not denied |
| `kernel_lockdown` | posture_probe | detected | doctor reports host posture to operator, does not deny artifact |
| `kernel_taint` | posture_probe | detected | same as lockdown |
| `username` | category | detected+denied(partial) | env_clear drops USER in profile runs; getpwuid still works |
| `os_release` | category | detected | normalize-bind is Wave 3 design only |
| `kernel_release` | category | detected | doctor reads it for operator; uname is honest-limit |
| `uptime` | category | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `cpuinfo` | category | detected | CPUID itself is honest-limit |
| `meminfo` | category | detected | sysinfo honest-limit adjacent |
| `hostname` | category | detected | uts_ns requested in profile but no generic hostname is set shipped, so not normalized |
| `resolv_conf` | category | detected | egress proxy resolves allowlisted names; file still readable |
| `localtime` | category | detected+denied(partial) | TZ env cleared in profile runs; /etc/localtime readable; UTC bind is Wave 3 |
| `session_env` | category | detected+denied | env_clear profile runs; safe-exec scrub is Wave 2 |
| `locale_env` | category | detected+denied | env_clear profile runs (LC_*/LANG); safe-exec scrub is Wave 2 |
| `proxy_env` | category | detected+denied | env_clear profile runs; egress proxy is the sanctioned exit |
| `gpu_driver` | category | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `wsl_probe` | category | detected | scanner+gate pattern shipped (Wave 1); no runtime mask/normalize yet |
| `web_canvas` | stable_id | detected | scanner+gate pattern (Wave 7); no runtime mask — browser-side source |
| `web_webgl` | stable_id | detected | scanner+gate pattern (Wave 7); unmasked-renderer constants |
| `web_audio` | stable_id | detected | scanner+gate pattern (Wave 7); offline-render/analyser shape |
| `web_fonts` | stable_id | detected | scanner+gate pattern (Wave 7); font enumeration APIs |
| `web_automation` | posture_probe | detected | scanner+gate pattern (Wave 7); classify names automation probing |
| `web_private_browsing` | posture_probe | detected | scanner+gate pattern (Wave 7) |
| `web_adblock` | posture_probe | detected | scanner+gate pattern (Wave 7) |
| `web_client_hints` | posture_probe | detected | scanner+gate pattern (Wave 7); high-entropy values request |
| `web_webrtc` | posture_probe | detected | scanner+gate pattern (Wave 7); local-address candidate probe |
| `web_speech_voices` | posture_probe | detected | scanner+gate pattern (Wave 7); voice enumeration |
| `web_media_devices` | posture_probe | detected | scanner+gate pattern (Wave 7); device enumeration |
| `web_beacon` | posture_probe | detected | scanner+gate pattern (Wave 7); beacon URL shape in web-check/classify |
| `web_device_check` | posture_probe | detected | scanner+gate pattern (Wave 7); generic endpoint markers |
| `web_pre_login_telemetry` | posture_probe | detected | scanner+gate pattern (Wave 7); timing itself is a classify field |
| `web_screen` | category | detected | scanner+gate pattern (Wave 7); screen/window metrics |
| `web_battery` | category | detected | scanner+gate pattern (Wave 7); battery status API |
| `web_timezone_language` | category | detected | scanner+gate pattern (Wave 7); Intl timezone rides locale_env |
| `web_input_capability` | category | detected | scanner+gate pattern (Wave 7); touch/pointer capability |

## Honest limits (outside the 60, no wave)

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

## Runtime correlation (Wave 8)

Wave 8 adds no source kinds and changes no bucket above: it is the
runtime consumer of the same 60-source table. `bhote correlate`
accumulates per-PID `fingerprint_read` events (by source id or
path attributed through the shared needle table) in a sliding
window and escalates on in-window egress/input/cloaked/beacon/
pre-login corroboration, scored through `bhote classify`; the
eBPF bridge (`--features ebpf`) feeds it from `--eval` NDJSON and
ring-buffer wire kinds 4–12. Every `detected` row above is
therefore also runtime-correlatable *if a producer emits its
reads* — that conditional is the honest limit: correlation
coverage is producer coverage (fanotify/eBPF visibility,
attributable paths, exit events for PID reuse), not a new
detection claim per source. See
[RUNTIME-CORRELATION.md](RUNTIME-CORRELATION.md).

## Live reads (`bhote watch`)

`bhote watch` sees 30 of the 60 sources as they are read, because
those 30 are files on Linux. Of the rest, 12 are environment
variables, library calls, D-Bus requests or files the kernel makes
anew for every process, and 18 happen inside a web page. The split and
the reason for each are in `host/src/watch_sources.rs`, where a test
requires a decision for every source in the table, and in
[WATCH.md](WATCH.md). It changes no bucket above: seeing a read is not
denying it.

Files that one app keeps and another reads (`other_app_credentials`,
`other_app_settings`, `other_app_conversations`) are `watch` kinds and
not sources in this table. A file name inside a package cannot say
whether the package owns that file, so only a running reader can be
judged.

## Keeping this honest

`scripts/test_validate_registry.py` recomputes the count line from
the table, checks every registry `source` kind appears exactly once
with its canonical class, and fails if the counts above drift from
the rows. When a wave merges, update its rows and the count line in
the same PR that merges it.
