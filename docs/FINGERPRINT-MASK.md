# Fingerprint-mask strict fragment (Wave 3)

Status: implemented as an opt-in profile fragment. Design context:
[LINUX-GUARDS.md](LINUX-GUARDS.md) Wave 3. Linux only.

A profile opts in with one field; absent or `enabled: false` leaves
the profile exactly as it behaved before:

```json
"fingerprint_mask": { "enabled": true, "opt_out": [], "opt_in": [], "normalize": true }
```

Emit one with the capsule emitter (fourth argument):

```bash
crush-run run -L src ... capsules/profile_emit.crush my-app /var/lib/my-app app fingerprint-mask
```

Inspect the fragment, masks, and breakage notes without a profile:

```bash
bhote fingerprint-mask show [--opt-in drm-edid] [--opt-out power-supply]
bhote fingerprint-mask materialize --app my-app --out ~/.local/state/bhote/my-app/normalize
```

## Enforcement model (what is real today)

Enforcement is **Landlock read-allowlist exclusion**. Landlock
cannot subtract paths under a `readonly_root("/")` grant, so
`bhote run` / `bhote session run` fail closed for a masked profile
unless reads are an explicit allowlist (`--allow-ro`, repeatable,
or profile `allow_read`) and no read/write allow entry covers a
masked path (ancestor, equal, or inside it — component-wise, so
`/sys/class/dmi2` does not cover `/sys/class/dmi`). Allow entries are
absolutized, `..`-normalized, and symlink-resolved before comparison,
and the deny set is alias-checked (canonical targets plus sysfs
class/bus symlink targets), so a symlink or `..` spelling cannot
re-open a masked source. `--best-effort`
with a mask enabled is refused: it could launch without Landlock
and the mask would be unenforced. Unknown mask ids and
opt-in/opt-out conflicts fail at profile load, so a typo cannot
silently unmask a source. The host re-derives the deny set from the
fragment at launch; a hand-edited `deny_read` list cannot weaken it.

The allowlist must be narrow: even `--allow-ro /usr` is rejected
because it covers `/usr/lib/os-release`. A typical launch grants
only what the app executes and links, e.g.
`--allow-ro /usr/bin --allow-ro /usr/lib/x86_64-linux-gnu --allow-ro /usr/lib64`
plus the app's own data/config paths.

`profile-diff` treats disabling the fragment, opting a mask out,
dropping an opt-in, or dropping `normalize` as widening
(`--strict` gates on it). `doctor` reports mask availability.

## Masks

Default-on:

| Mask | Paths | Closes | Breakage |
|---|---|---|---|
| `machine-id` | `/etc/machine-id`, `/var/lib/dbus/machine-id` | stable machine ID, install age | licence/state keyed to host ID does not match (see normalize) |
| `dmi` | `/sys/class/dmi` | product/board/BIOS/chassis identity | hardware inventory / firmware tools cannot identify the model |
| `firmware` | `/sys/firmware` | ACPI signatures, UEFI presence, Secure Boot variable | firmware/boot tooling cannot read EFI/ACPI state |
| `gpu-uuid` | `/proc/driver`, `/sys/module/nvidia` | NVIDIA GPU UUID, driver version | GPU diagnostics reading driver proc files fail (compute uses `/dev`) |
| `boot-id` | `/proc/sys/kernel/random/boot_id` | boot session ID | crash reporters lose the boot correlation key |
| `kernel-security` | `/sys/kernel/security`, `/proc/sys/kernel/tainted` | lockdown mode, taint flags | hardening self-checks cannot read posture |
| `power-supply` | `/sys/class/power_supply` | battery serial/cycles/wear, on-battery | battery widgets see no battery (opt out for those) |
| `tpm` | `/sys/class/tpm`, `/dev/tpm0`, `/dev/tpmrm0` | TPM presence/version | TPM sealing/attestation cannot reach the device |
| `bluetooth` | `/sys/class/bluetooth` | Bluetooth adapter identity | sysfs Bluetooth enumeration fails |
| `block-devices` | `/sys/class/block` | disk model/serial, LUKS mapper UUIDs | disk inventory/installer tools cannot enumerate devices |
| `input-devices` | `/dev/input`, `/dev/uinput` | evdev capture, uinput injection | gamepads/tablets and other evdev peripherals break |
| `kvm` | `/dev/kvm` | hypervisor-presence probe | nested virtualisation cannot open KVM |

Opt-in (`"opt_in": [...]`), off by default because of breakage:

| Mask | Paths | Closes | Breakage |
|---|---|---|---|
| `drm-edid` | `/sys/class/drm` | monitor serial/manufacture dates (EDID) | display-aware apps (colour/HDR/refresh) cannot read EDID |
| `proc-net` | `/proc/net` | listening ports, ARP/gateway MAC, routes | net diagnostics fail; allowing `/proc` re-opens it via `/proc/self/net` and is rejected while on |
| `net-interfaces` | `/sys/class/net` | adapter MACs/interface types (sysfs view) | sysfs interface enumeration fails; netlink still lists interfaces (see limits) |
| `pci-devices` | `/sys/bus/pci` | PCI vendor/device IDs incl. GPU | device enumeration/driver tools cannot walk the bus |

Per-mask opt-out is the breakage escape route, e.g. a battery
widget: `"opt_out": ["power-supply"]`. `profile-diff` surfaces
every opt-out as widening, so the exception stays visible in review.

## Normalize values

Sources programs legitimately parse are normalized rather than
merely denied, so the app sees a generic value instead of an error:

| File | Target | Generic value | Breakage |
|---|---|---|---|
| `machine-id` | `/etc/machine-id` | per-app synthetic ID: random, persisted `0600` in the materialize dir, stable for the app, useless across apps, never derived from the host ID | differs from the host ID other tools report |
| `os-release` | `/etc/os-release` | `NAME="Linux"`, `ID=linux` | distro-specific code paths see generic Linux |
| `resolv.conf` | `/etc/resolv.conf` | `nameserver 127.0.0.1` | LAN/mDNS search domains gone; resolution depends on the generic resolver |
| `hosts` | `/etc/hosts` | localhost only | local name overrides stop resolving |
| `localtime` | `/etc/localtime` | UTC tzfile (copied, not symlinked) | timestamps render in UTC |
| `hostname` | `/etc/hostname` | `bhote` | apps displaying/keying to hostname see the generic name |

`bhote fingerprint-mask materialize --app <name> --out <dir>`
writes these files plus `manifest.json` mapping each source to its
target (the synthetic ID itself is only in the `0600` file, never
in the manifest or logs; it is created atomically at `0600`, an
unreadable or malformed persisted ID fails closed instead of
rotating, and symlinked/non-regular output paths are refused rather
than followed). A bind-capable launcher can mount them
read-only today, e.g. systemd:

```ini
BindReadOnlyPaths=/home/user/.local/state/bhote/my-app/normalize/machine-id:/etc/machine-id
BindReadOnlyPaths=/home/user/.local/state/bhote/my-app/normalize/os-release:/etc/os-release
```

## Honest limits (not faked)

- **Normalize binds inside `bhote run` wait for a zandbox bind
  API.** zandbox 0.2.0 exposes no bind-mount or `sethostname` hook,
  and a `pre_exec` added through its `std_mut` would run *before*
  zandbox unshares the mount/UTS namespaces — mounting there would
  leak into the host namespace, so bhote does not do it. Until
  then, a masked `bhote run` denies the normalize originals
  (`/etc/machine-id`, `/etc/os-release`, `/usr/lib/os-release`,
  `/etc/resolv.conf`, `/etc/hosts`, `/etc/localtime`,
  `/etc/hostname`, `/proc/sys/kernel/hostname`) and prints a note:
  privacy holds, breakage is higher than a bind because the app
  gets a denial instead of the generic value. `gethostname(2)`
  likewise still returns the real hostname (UTS namespace exists,
  nothing renames it yet).
- **The network namespace and the files are two halves.** With
  `net_ns: true` netlink and `/proc/net` show only loopback, in
  `proxy_allowlist` profiles too (see [EGRESS.md](EGRESS.md)).
  `/sys/class/net` still lists the host's adapters and MACs, because
  `/sys` is the host's mount: that view needs the `net-interfaces`
  mask.
- **Syscalls/instructions are not files.** CPUID, `uname`,
  `sysinfo`, `statfs`, `getuid`, clock reads, and home-directory
  age remain classify-only (Wave 4), per the design doc.
- A masked launch is only as narrow as its allowlist: allowing
  `/etc` or `/sys` is rejected for covering masks, but an allowlist
  that grants broad trees for other reasons still exposes whatever
  identity sources live outside the mask set.
