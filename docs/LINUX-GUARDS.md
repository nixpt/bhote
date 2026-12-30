# Linux fingerprint guards — design

Status: design only. No code in this change.
Scope: Linux only. Ports to other systems are welcome via PR, but this
document designs for Linux mechanisms (Landlock, namespaces, `/proc`,
`/sys`, inotify/fanotify, systemd).

## Why

A public capability map of a real-world hidden device-fingerprinting
program (Symbolic Software, "Umber Finch", 2026-12-29) lists 185
fields across Windows/macOS/Linux. About 91 of them touch Linux; 9 are
Linux-only. The specific program does not matter: every field below is
a *general indicator* — a source any program can read, on any machine,
for legitimate or illegitimate reasons. bhote guards the sources and
the behavior pattern (many identity sources read quietly, then egress),
not any company or product. That is the same rule as
[REGISTRY.md](REGISTRY.md): behavior and indicators, reproducible
evidence, no targeting.

Reading one of these sources is usually innocent. A backup tool reads
the machine ID; a game reads the GPU model; a crash reporter reads the
distro. The malicious shape is the *sweep*: dozens of unrelated
identity sources, read by a component whose declared purpose does not
need them, followed by network egress. Guards therefore come in three
layers, and no layer alone is the verdict:

1. **Static** — scanner patterns for the source paths/APIs in an
   artifact (`src/scanner.crush`, `bhote inspect`, YARA rules).
2. **Runtime** — deny or normalize the source inside the sandbox
   (`--allow-ro` Landlock allowlist, bind-mount masks, env scrubbing,
   UTS/net namespaces via zandbox), plus trap canaries that bark when
   touched.
3. **Behavioral** — `bhote classify` scoring: sweep count, declared
   purpose mismatch, egress-after-read, hidden/obfuscated code. The
   classifier already takes `fingerprint_sweep_count`; this design
   feeds it real counts.

Existing cover today: scanner patterns for `/etc/machine-id`,
`/sys/class/dmi`, `/dev/tpm*`, keylogger/evdev/xinput strings,
eval+base64, telemetry URLs; trap canaries for machine-id/TPM/.env/
API-key/cookie decoys; strict `--allow-ro` mode where `deny_read`
paths are truly inaccessible; egress CONNECT allowlist; classify
sweep scoring. Everything marked **new** below is a gap.

## Linux-only fields (9)

| Capability | Linux source | Existing | New guard |
|---|---|---|---|
| NVIDIA GPU UUID | `/proc/driver/nvidia/gpus/*/information` | — | scanner pattern `driver/nvidia`; runtime mask `/proc/driver` in strict profile; classify: stable hardware ID, high weight |
| Display server | `XDG_SESSION_TYPE` env | — | env scrub list (below); scanner pattern |
| Desktop environment | `XDG_CURRENT_DESKTOP` env | — | env scrub list; scanner pattern |
| Kernel lockdown mode | `/sys/kernel/security/lockdown` | — | scanner pattern; mask `/sys/kernel/security` |
| Kernel taint flags | `/proc/sys/kernel/tainted` | — | scanner pattern; note: also a *tamper-evidence* signal for bhote itself |
| Monitor serial number | DRM connector EDID `/sys/class/drm/*/edid` | — | scanner pattern `class/drm` + `edid`; mask EDID in strict profile (breaks display-aware apps — opt-in) |
| Monitor manufacture dates | same EDID | — | same as above |
| Distribution ID/version | `/etc/os-release` | — | scanner pattern; normalize: bind a generic os-release in strict profile instead of denying (many programs legitimately parse it) |
| Containers/sandboxes | `/.dockerenv`, cgroup path, `container=` env, Flatpak/Snap markers, WSL kernel string | doctor checks host prerequisites | scanner patterns; classify: sandbox-escape *probing* (checking "am I contained?") is a purpose-mismatch signal |

## Session & input

| Capability | Linux source | Existing | New guard |
|---|---|---|---|
| Keyboard/mouse activity counts, click counters | Electron `input-event`; natively evdev `/dev/input/*`, X11 XRecord/XInput, Wayland keyboard | scanner keylogger/evdev/xinput strings; input-watch (holders scan, artifact scan, deny profile, traps) proposed in PR #23 | merge input-watch; add Electron `input-event`/`before-input-event` + `powerMonitor` scanner patterns — in-app input counting needs no device access, so static pattern + egress correlation is the only layer |
| Username label | `USER`/`USERNAME` env, getpwuid | — | env scrub; classify low weight alone |
| Administrator (root) flag | getuid | privilege-split units | classify: root + sweep + egress = critical |
| Remote desktop session | systemd session data, `SSH_*` env | — | env scrub `SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY` |
| Locale / country / timezone | `LC_MESSAGES`, `LANG`, `/etc/localtime`, ICU | — | env scrub + normalize bind `/etc/localtime`→UTC in strict profile; scanner patterns low weight |

## Processes & tools

| Capability | Linux source | Existing | New guard |
|---|---|---|---|
| Running programs (tool labels: debuggers, proxies, remote-access, VM hosts…) | `/proc/*/comm`, `cmdline` | delete-guard reads `/proc` fd holders; pack/heartbeat | runtime: `hidepid=2` on `/proc` mount in sandbox (pid namespace already limits view — verify zandbox profile does both); scanner pattern: process enumeration + label table |
| Listening TCP ports | `/proc/net/tcp{,6}` | egress proxy | mask `/proc/net` in strict profile (breaks some net diagnostics — opt-in); scanner pattern `proc/net/tcp` |
| Hosts file entries | `/etc/hosts` | scanner mentions `/etc/hosts` once | trap canary variant: decoy hosts entries for telemetry domains, bark on read is hard (read is silent) — instead classify: hosts-read + sweep; runtime mask with generic hosts bind |
| Debugger attached | `TracerPid` in `/proc/self/status` | — | scanner pattern `TracerPid`; classify: anti-debug check + hidden code raises score |
| Developer tools / inspector | Electron/Node flags, `--inspect` | safe-exec modes | scanner patterns `inspect` port, `NODE_OPTIONS` env scrub |
| Loaded libraries (hooking/instrumentation) | `/proc/self/maps`, `dl_iterate_phdr` | inspect ELF imports | scanner pattern `self/maps`; env scrub `LD_PRELOAD`/`LD_LIBRARY_PATH` in safe-exec (verify — one existing reference) |
| Parent process, launch options | `/proc/$PPID`, argv | session ledger provenance | classify only; low weight |
| Environment variables (SSH/CI/proxy/preload/container…) | environ | — | **env scrub allowlist** in safe-exec/zandbox profile: pass only declared vars. Single highest-leverage runtime guard in this doc — it closes display server, desktop, locale, SSH, CI, proxy, preload, and container fields at once |

## Device & user IDs

| Capability | Linux source | Existing | New guard |
|---|---|---|---|
| Machine ID | `/etc/machine-id`, dbus copy | scanner pattern; trap canary; strict `--allow-ro` blocks it | normalize option: bind a per-app synthetic machine-id (stable for the app, useless across apps) instead of deny — fewer breakages than ENOENT |
| Saved device token + status | app storage (safeStorage/keyring), token file | trap decoy token/cookie/API-key | gate/classify: persistent token written by a component that also sweeps = high weight; session ledger records first-seen |
| Key storage service | keyring backend probe | — | scanner pattern `safeStorage`, `gnome-keyring`, `kwallet` |
| Boot session ID | `/proc/sys/kernel/random/boot_id` | — | scanner pattern `boot_id`; mask in strict profile |
| Battery serial | `/sys/class/power_supply/*/serial_number` | — | scanner pattern `power_supply`; mask serial files |
| Home directory age | stat `$HOME` | — | classify only; cannot deny stat on home without breaking everything |

## Network

| Capability | Linux source | Existing | New guard |
|---|---|---|---|
| Router ID (gateway MAC) | route + ARP tables `/proc/net/arp`, netlink | egress allowlist | net namespace with no route to LAN gateway in strict profile (egress proxy is the only exit — already the design; veth/nft wiring pending); scanner pattern `proc/net/arp` |
| Adapter MACs + prefixes | `getifaddrs`, `/sys/class/net/*/address` | — | netns hides real interfaces; scanner patterns `class/net`, `getifaddrs` |
| DNS resolvers | `/etc/resolv.conf` | egress proxy resolves | normalize bind generic resolv.conf pointing at proxy resolver; scanner pattern |
| Proxy in use | Electron `resolveProxy`, `*_PROXY` env | egress proxy | env scrub proxy vars |
| Hostname category | `gethostname`, `/proc/sys/kernel/hostname` | scanner pattern hostname path | UTS namespace with generic hostname in strict profile |
| Interface types / IP ranges | interface enumeration | netns | same as MACs |

## Security posture

| Capability | Linux source | Existing | New guard |
|---|---|---|---|
| Secure Boot | EFI variable `/sys/firmware/efi/efivars/SecureBoot-*` | — | scanner pattern `efivars`; mask `/sys/firmware/efi` |
| TPM version | `/sys/class/tpm/*/tpm_version_major` | scanner `/dev/tpm*`; trap canary | add sysfs pattern; mask `/sys/class/tpm` |
| Kernel lockdown / taint | see Linux-only | — | as above. Note the symmetry: these tell an attacker how hard the box is; they also tell bhote. `bhote doctor` should report them |

## Drives, displays & power

| Capability | Linux source | Existing | New guard |
|---|---|---|---|
| Disk encryption (LUKS) | device-mapper UUIDs `/sys/class/block/*/dm/uuid` | — | scanner pattern `dm/uuid`, `cryptsetup`; mask |
| Boot drive model / connection | sysfs block device | — | scanner pattern `class/block`; mask model/serial files |
| Home filesystem size | statfs | — | classify only |
| GPUs (PCI IDs), NVIDIA driver version | `/sys/bus/pci/devices`, `/sys/module/nvidia/version` | — | scanner patterns; mask `/sys/module/nvidia`, PCI vendor/device readable is hard to deny selectively — allowlist `/sys` subtrees instead |
| Monitor models, display connections | EDID, DRM connectors | — | as Linux-only EDID row |
| Battery installed/on-battery/cycles/wear | `/sys/class/power_supply/*` | — | scanner pattern (shared with serial row); mask whole subtree in strict profile |

## Hardware & firmware

Mostly DMI sysfs: product name, vendor, board name, BIOS
vendor/version/date, chassis type (`/sys/class/dmi/id/*`), plus ACPI
table signatures (`/sys/firmware/acpi/tables`), UEFI presence
(`/sys/firmware/efi`), Bluetooth (`/sys/class/bluetooth`), microcode
(`/proc/cpuinfo`), RAM (`MemTotal`), CPU model/family/logical count
and hypervisor vendor (CPUID — no file involved).

- Existing: scanner pattern `/sys/class/dmi` (one pattern covers the
  whole DMI family), `dmidecode`, `product_uuid`.
- New: mask `/sys/class/dmi`, `/sys/firmware/{acpi,efi}`,
  `/sys/class/bluetooth` in strict profile; scanner patterns
  `firmware/acpi`, `class/bluetooth`, `cpuinfo`.
- Honest limit: CPUID, `uname`, `sysinfo`, statfs, getuid, and clock
  reads are syscalls/instructions, not files. Landlock cannot deny
  them. Options are seccomp filtering of specific syscalls (uname is
  filterable; CPUID is not, short of emulation), or accept and rely
  on classify + egress layers. CPU model/RAM/uptime are low-entropy
  alone; they matter as sweep members.

## OS & application

Kernel release (`/proc/sys/kernel/osrelease` — scanner pattern
exists), distro (above), uptime (`/proc/uptime`), install age
(machine-id mtime — covered by machine-id guard), app
version/build-age/start-time/launch-flag/custom-data-dir/data-dir-age
(self-knowledge; classify only — an app knowing its own version is
not an indicator; it becomes one combined with sweep + hidden
remote-enable, which scanner telemetry/remote_enable patterns and
classify `hidden` already score).

## Virtual machines

Hypervisor present/vendor (CPUID — limit above), Hyper-V partition
flags, `/dev/kvm` presence, container/sandbox detection (Linux-only
row). New: mask `/dev/kvm` in strict profile (device allowlist
already should); classify sandbox-probing as purpose mismatch.
bhote's own answer to "am I in a VM" detection is not to hide the VM
— it is to make the sweep visible and the egress gated, so detection
buys the program nothing.

## Proposed build order

1. **Scanner pattern pack** (cheap, immediate): add the `new` static
   patterns above to `src/scanner.crush` as one fingerprint-source
   table with per-source weight; emit `fingerprint_sweep_count` and
   the source list in scan reports so classify and SARIF consume it.
   Fixture: a synthetic bundle touching N sources must report N.
2. **Env scrub allowlist** in safe-exec/zandbox profile emission:
   default-deny environment, caller-declared passthrough. Closes ~10
   fields at once.
3. **Strict-profile mask set**: one named profile fragment
   (`fingerprint-mask`) bind-masking or Landlock-excluding
   `/proc/driver`, `/proc/net`, `/sys/class/{dmi,drm,power_supply,
   tpm,bluetooth,block}`, `/sys/firmware`, `/sys/kernel/security`,
   `/dev/kvm`, `/dev/input`, `/dev/uinput`, with normalize-binds for
   machine-id (per-app synthetic), os-release (generic), resolv.conf,
   localtime (UTC), hostname (UTS ns). Each mask documented with its
   breakage risk; opt-in per mask.
4. **Classify wiring**: sweep count from scanner/audit events,
   sandbox-probing and anti-debug as named signals, stable-hardware-ID
   sources (machine-id, GPU UUID, monitor serial, MAC, battery
   serial) weighted above category fields (locale, distro, chassis).
5. **Trap canaries**: extend trap plant with decoy EDID/power_supply/
   DMI-shaped files in a fake sysfs tree for apps that take a sysfs
   root; real `/sys` cannot be canaried (kernel-owned, read-silent),
   so runtime detection there is fanotify on the mask set — evaluate
   fanotify permission events as a `bhote watch` mode, root-only,
   pack role. That is the only layer that sees reads of real sysfs.
6. **Registry indicators**: add `fingerprint_api` kinds for the new
   sources to the behavior registry schema examples — indicators,
   evidence, no company names, per REGISTRY.md.

## Non-goals

- Hiding that a sandbox/VM exists. Containment and visibility, not
  camouflage.
- Blocking category fields (distro, locale, CPU model) outright for
  all programs — normalize or score them; hard-deny breaks legitimate
  software and trains users to disable the guard.
- Other operating systems. Linux mechanisms only; ports welcome.

## Implementation waves

Remaining coverage is split into six waves. Each wave is one draft
PR, independently mergeable, with its own tests; no wave blocks
shipping the previous one. Order is leverage-first: static detection
and env scrubbing close the most fields for the least breakage,
runtime masks come after the signals exist to measure them, and
fanotify (root, kernel-facing) goes last. Coverage counts are
estimates against the ~91 Linux-touching fields; "covered" means
detected or denied/normalized, not necessarily hard-blocked.

### Wave 1 — Scanner pattern pack + sweep count

- Scope: every `new` static pattern in the tables above as one
  fingerprint-source table in `src/scanner.crush` (path/API string,
  category, weight: stable-ID vs category); scan report emits
  `fingerprint_sweep_count` + source list; SARIF rules per category.
  Covers detection for ~35 currently-uncovered fields (GPU UUID,
  EDID, boot_id, battery serial, LUKS/block, efivars, lockdown/
  taint, TracerPid, self/maps, proc/net, Electron input-event,
  safeStorage, container markers…).
- Depends on: nothing. First.
- Tests: synthetic bundle touching N sources reports sweep=N with
  correct weights; clean bundle sweep=0; non-ASCII/binary fixture;
  test.sh green on 0.15.5 (0.13.0 documented gap unchanged).
- PR: `feat(scanner): fingerprint-source pattern pack + sweep count`.

### Wave 2 — Env scrub allowlist

- Scope: safe-exec + zandbox profile emission default-deny
  environment, caller-declared passthrough (`--env-allow`); scrub
  list covers XDG_SESSION_TYPE/DESKTOP, USER, SSH_*, LANG/LC_*,
  *_PROXY, NODE_OPTIONS, LD_PRELOAD/LD_LIBRARY_PATH, container=,
  CI markers. Closes ~10 fields at runtime, no file masks needed.
- Depends on: Wave 1 only for reporting (scrubbed vars named in
  report); can merge in parallel.
- Tests: child env dump shows only allowlisted vars; declared
  passthrough works; safe-exec exit codes unchanged; profile-diff
  flags a scrub-list removal as posture regression.
- PR: `feat(safe-exec): environment scrub allowlist`.

### Wave 3 — Strict-profile fingerprint mask set

Status: implemented as the `fingerprint_mask` profile fragment +
`bhote fingerprint-mask show|materialize` (see
[FINGERPRINT-MASK.md](FINGERPRINT-MASK.md)). Landlock allowlist
exclusion enforces the masks; normalize bind-mounts/UTS hostname
wait for a zandbox bind API and the netns half waits for egress
veth/nft wiring — originals are denied meanwhile, not faked.

- Scope: named `fingerprint-mask` profile fragment: Landlock/
  bind-mask `/proc/driver`, `/proc/net`, `/sys/class/{dmi,drm,
  power_supply,tpm,bluetooth,block}`, `/sys/firmware`,
  `/sys/kernel/security`, `/dev/kvm`, `/dev/input`, `/dev/uinput`;
  normalize-binds: per-app synthetic machine-id, generic
  os-release/resolv.conf/hosts, localtime→UTC, UTS hostname.
  Each mask opt-in with documented breakage. Runtime-denies ~25
  fields Wave 1 only detects.
- Depends on: Wave 1 (measure before/after), egress veth/nft
  wiring for the netns half (LAN gateway/MAC fields stay
  detect-only until then — stated in PR).
- Tests: sandboxed probe binary cannot read masked sources,
  reads normalized values for binds; unmasked profile unchanged;
  doctor reports mask availability; breakage fixtures (display
  app + EDID mask opt-out).
- PR: `feat(profile): fingerprint-mask strict fragment + normalize binds`.

### Wave 4 — Classify wiring

- Scope: consume Wave 1 sweep count + source weights; named
  signals sandbox-probing, anti-debug (TracerPid/self/maps),
  root+sweep, token-write+sweep; stable-ID sources weighted
  above category fields; thresholds unchanged (<30/30–69/≥70).
- Depends on: Wave 1 (sweep feed). Wave 2/3 events optional inputs.
- Tests: fixtures genuine (distro+locale only) <30, sweep+egress
  ≥70, sweep+declared-purpose mid-band; canary floor still 100.
- PR: `feat(classify): fingerprint sweep + probing signals`.

### Wave 5 — Traps + fanotify watch (evaluate, then build)

Status: built as one draft PR (trap sysfs decoys + `bhote watch`
spike). Spike verdict and inotify comparison: `docs/WATCH.md`.
Notify-only is the shippable shape; permission-event deny is
explicitly not built until an allowlist is proven against real
readers.

- Scope: trap plant decoy EDID/power_supply/DMI-shaped fake sysfs
  for sysfs-root-taking apps; spike fanotify permission events
  over the Wave 3 mask set as root pack role `bhote watch`
  (only layer seeing real sysfs reads); build only if spike shows
  acceptable overhead/false-positive rate.
- Depends on: Wave 3 mask set (watch list), pack/privilege-split
  units merged.
- Tests: trap roundtrip/tamper; fanotify fixture read generates
  NDJSON event, allowlisted reader silent; overhead measured.
- PR: `feat(trap): sysfs decoys` and, if spike passes,
  `feat(watch): fanotify fingerprint-read events`.

### Wave 6 — Registry indicators + docs/coverage audit

- Scope: `fingerprint_api` indicator kinds for Wave 1 sources in
  registry schema/examples/validator; re-audit this doc's tables
  against shipped code, publish coverage count (detected / denied
  / normalized / classify-only / honest-limit) replacing estimates.
- Depends on: Waves 1–4 merged (5 optional) for the *end-state*
  counts. The registry kinds and the audit itself do not depend on
  them; [COVERAGE.md](COVERAGE.md) counts `main` v0.22.0 as shipped
  (Waves 1–2 merged) and leaves the open Wave 3–5 draft PRs
  uncounted. Re-audit when they merge.
- Tests: validator accepts new kinds, rejects company/product
  names in examples; example entry from synthetic sweep fixture.
- PR: `feat(registry): fingerprint_api indicator kinds`.

### Honest limits (no wave)

CPUID, uname/sysinfo/statfs/getuid/clock, home-dir age, app
self-knowledge: classify-only forever (seccomp uname filtering
noted as possible Wave 3 stretch, not committed). The original estimated end
state (~80/91 detected, ~50 runtime-denied/normalized) is superseded
as a count by the audited 42-source table in
[COVERAGE.md](COVERAGE.md); it remains only as the design-era
estimate against the ~91-field map, not a shipped claim.
