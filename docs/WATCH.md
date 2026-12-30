# bhote watch — fanotify fingerprint-read spike (Wave 5)

Status: spike built, notify-only. This is the evaluation the
LINUX-GUARDS Wave 5 entry asked for: extend the canary traps to the
fingerprint sources, spike fanotify over the real sources as a root
pack role, evaluate against inotify, and only then decide what ships.

## The two halves

**Trap decoys** (`bhote trap plant`, extended): the original
machine-id/TPM/.env/API-key/cookie decoys plus a fake sysfs/procfs
tree shaped like the real fingerprint sources — DMI
product_uuid/product_serial/board_serial/product_name/sys_vendor/
bios_version, dbus machine-id, `boot_id`, hostname, a 128-byte
EDID-shaped decoy (valid header + checksum, canary-derived serial),
battery serial/model, TPM version, MAC address (locally
administered), block serial/model, LUKS UUID, NVIDIA GPU UUID,
SecureBoot efivar, kernel lockdown. 26 decoys total. Decoy paths are
traversal-validated (and checked unique) before anything is written;
the manifest stores hashes/metadata/source-ids only, never canary
values, including for the binary EDID/efivar decoys; `remove`
collapses the fake tree and touches only manifest-named paths.
Pre-Wave-5 manifests (no `source` field) still load.

That covers apps that take a sysfs/root prefix and can be pointed at
the trap tree. It cannot cover real `/sys`: kernel-owned,
read-silent, nothing to plant. Hence the watch.

**Watch** (`bhote watch`): fanotify `FAN_ACCESS|FAN_OPEN` over the
real fingerprint file set (machine-id ×2, boot_id, hostname, DMI ×6,
lockdown, plus whatever EDID/battery-serial/TPM-version/MAC/LUKS-UUID/
GPU-UUID/SecureBoot-efivar devices exist; missing sources are listed
in `watch_started`, not silently dropped). NDJSON
(`bhote.watch.v1`): `watch_started`, `watch_degraded`,
`fingerprint_read` (source, path, mask, reader pid/comm/exe-basename
— never file contents, never a full exe path), `watch_overflow`,
`watch_summary`, `watch_failed`. Exit 0 quiet (no emitted reads, no
suppressions, no overflows), 2 activity seen (any of those),
1 could-not-watch. `--allow-pid` suppresses exact reader pids in
notify mode (positive pids only; pid 0 is an unattributed FID event,
not a reader); suppressed reads are counted in the summary and make
the run non-quiet, so an allowlist cannot quietly swallow the signal.
Comm is reported as evidence but never used for suppression: it is
15 bytes and any process can spoof it with `prctl(PR_SET_NAME)`.
Suppression is disabled in `--permission` mode so the measurement
spike sees every permission round-trip. Source ids are the canonical
ids from `host/src/fingerprint.rs` (`SOURCES`); arbitrary `--path`
files outside the known sources report `unknown`. `--path` overrides the set
(bounded at 128 paths). `--duration-ms`/`--max-events` bound a run
for tests and one-shot gates; unbounded is the systemd shape
(`deploy/systemd/bhote-watch.service`, not enabled by the installer).

## Fail-closed, root pack role

`watch` is a pack role (`scanner|trap|egress|heartbeat|watch`) and
the command refuses to start unprivileged: exit 1 plus a
`watch_failed` NDJSON line. This is a policy choice, not a kernel
requirement — `FAN_REPORT_FID` mode (below) runs unprivileged since
Linux 5.13. It stays root-only because attribution over other users'
reads and any future permission mode are root territory, and a
watcher that quietly sees less than it claims is worse than one that
refuses to start. Same rule inside: if no fingerprint source exists,
or a mark fails, or permission mode cannot get its capability, the
command fails instead of reporting partial coverage as full.

## Kernel modes, as measured on the spike host

Two modes, chosen by what the kernel grants, always announced in
`watch_started.mode`:

- **privileged** — `FAN_CLASS_NOTIF` group, needs `CAP_SYS_ADMIN`
  in the *initial* user namespace. Each event carries an fd; the
  exact path resolves via `/proc/self/fd/N`. One group for all
  paths. This is also the only mode that can do permission events
  (`FAN_CLASS_CONTENT` + `FAN_ACCESS_PERM|FAN_OPEN_PERM`).
- **fid** — fallback when the privileged group is refused with
  EPERM (containers and user namespaces: root there does not hold
  `CAP_SYS_ADMIN` over the initial namespace — the spike host is
  exactly this shape, euid 0 and classic fanotify still EPERM).
  `FAN_REPORT_FID` events carry pid + mask but no fd, and the
  file-handle layout is filesystem-specific: on the spike host
  `name_to_handle_at` is `EOPNOTSUPP` for sysfs and for
  `/etc/machine-id`, so handle-to-path matching is not reliable for
  precisely the files that matter. The spike therefore spends one
  fanotify group per watched path and group identity is the path
  resolution — exact for a ~20-file set, stated plainly as not
  scaling to tree-watching. A `watch_degraded` NDJSON warning marks
  the fallback; it is never silent. Two further measured FID limits:
  root-only files (DMI serials are 0400) cannot be marked from a
  container at all — those default-set paths are reported
  `unwatched` in `watch_started` (an explicitly `--path`-named file
  that cannot be marked is fatal instead) — and events for other
  processes arrive with `pid: 0`, only the watcher's own reads carry
  a pid, so comm/exe attribution works only in privileged mode, and
  exact-pid suppression only matches the watcher's own pid in FID
  mode. FID mode is detection without
  attribution: inotify-shaped, with exact paths.

`--permission` never falls back: no capability, no start. In this
spike it answers `FAN_ALLOW` to every permission event — it exists
to measure the round-trip cost of permission mode, not to deny.
Denying reads of e.g. `/etc/machine-id` system-wide before an
allowlist is proven against real service/desktop readers would
break legitimate software and train operators to disable the guard;
that is the LINUX-GUARDS non-goal, applied to ourselves.

## fanotify vs inotify, evaluated

Measured on the spike host (kernel 7.0, container root):

- inotify `IN_ACCESS|IN_OPEN` watches on `/etc/machine-id`, a sysfs
  DMI file, and `/proc/sys/kernel/random/boot_id` all fired on read.
  (Older kernels were patchier for sysfs/proc; do not assume this
  everywhere.) So for pure "was it read" on a modern kernel, inotify
  works, unprivileged, and the watch descriptor names the path
  exactly — simpler than FID mode.
- inotify never says **who** read it. No pid, no comm, no
  permission mode, no mount/filesystem marks. Attribution is the
  whole point of this layer: "machine-id was read" is noise on a
  desktop; "machine-id + DMI serial + boot_id were read by pid N
  (comm X), which then egressed" is the sweep shape classify scores.
- fanotify gives pid in privileged mode (measured `pid: 0` for
  other processes in unprivileged FID mode — attribution is exactly
  what the capability buys), permission events in privileged mode,
  and queue-overflow as an explicit event (coverage holes are
  reported, `watch_overflow`, not silent).
- Costs: fanotify classic/permission needs real `CAP_SYS_ADMIN`;
  FID mode needs the per-path-group trick for exact paths; both need
  one mark per file (no recursive sysfs watch either way — device
  files appear/disappear with hardware, and the default set is
  resolved at startup, so a battery plugged in later is not watched
  until restart).

Verdict: fanotify is the right mechanism for this layer, inotify
stays where it already is (delete-guard, where the culprit is found
via `/proc` fd holders and pid-in-event is not available anyway).
Ship notify-only; permission-deny only after an allowlist soak.

## Overhead

Spike host, debug build, shared VM, Python reader doing
open+read+close of `/etc/machine-id` 20,000 times: ~137–149 µs/read
unwatched, ~239–245 µs/read with `bhote watch` in FID notify mode
emitting one NDJSON line per event — roughly +95 µs/read, dominated
by per-event NDJSON emission in an unoptimized build. 16,933 events
were emitted for 40,000 reads with no queue overflow reported:
identical mask/pid events coalesce in the kernel queue, so event
count is a floor on read count, never an exact tally. Permission
mode overhead is unmeasured (no `CAP_SYS_ADMIN` on the spike host);
that measurement needs a real root host and is the first thing to
collect there. For fingerprint sources — read rarely by legitimate
software — notify-mode cost is noise; it would not be acceptable on
a hot file, which is why the watched set is small and named.

## Honest limits

- Notify-only sees reads after the fact; it cannot prevent the read
  or the egress that follows. Prevention is the Wave 3 mask set;
  this layer is detection + attribution for classify/pack quorum.
- A reader that already holds the file open, reads via a bind mount
  in another mount namespace, or gets the value from a helper
  (dbus, systemd-hostnamed) may not generate an event naming the
  real consumer. Helper reads are also the main false-positive
  source — hence `--allow-pid` and summary suppression counts.
- comm is 15 bytes and spoofable (`prctl(PR_SET_NAME)`); exe basename
  races with reader exit. Treat identity as evidence, not proof; comm
  is never an allowlist key.
  In FID mode there is no identity at all for other processes
  (`pid: 0`, measured above).
- Events coalesce and the queue can overflow under a read storm;
  overflow is reported but the dropped reads are gone.
- The watched set is resolved at startup (see above); CPUID, uname,
  getuid, statfs and friends are not files and remain classify-only,
  per LINUX-GUARDS.
- FID fallback is exact only because the set is small; `--path`
  with a directory resolves events to the directory in FID mode
  (child name unknown), to the child path in privileged mode.
