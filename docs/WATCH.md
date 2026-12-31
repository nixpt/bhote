# bhote watch — who reads fingerprint sources and other apps' files

Status: notify-only. The first half of this page is what it covers and
how to read its output; the second half, from "The two halves", is the
Wave 5 evaluation that chose fanotify.

## What it covers

Before: 12 of the 60 fingerprint sources by default. Now: 30.

| | Sources | How they are reported |
|---|---|---|
| One read is a warning | `machine_id`, `dmi`, `tpm`, `gpu_uuid`, `display_edid`, `mac_address`, `battery`, `luks_uuid`, `boot_id`, `efivars`, `acpi_tables`, `block_device`, `bluetooth`, `container_probe`, `cgroup_probe`, `hypervisor_probe`, `kernel_lockdown`, `kernel_taint` | `fingerprint_read`, severity `warning` |
| Read all day by ordinary programs | `hosts_file`, `resolv_conf`, `localtime`, `os_release`, `kernel_release`, `uptime`, `cpuinfo`, `meminfo`, `hostname`, `gpu_driver`, `wsl_probe`, `pci_devices` | counted in `watch_summary.routine_reads`; printed as `info` with `--show-routine` |

Only what exists on the machine can be watched. `watch_started` lists
the sources covered (`sources`), those with no file on this machine
(`sources_absent_here`) and those no file watch can see
(`sources_not_visible`, with the reason). The default set stops at
2,048 files. On a machine with more, routine sources are left out
first, every file left out is listed under `unwatched`, and
`watch_degraded` gives their number as `over_limit`.

### What it cannot see, and why

| Source | Why there is nothing to watch |
|---|---|
| `keyring` | A D-Bus request. The key-storage service reads its own file. |
| `anti_debug` | `/proc/self/status` is a separate file for every process, so it cannot be marked ahead of time. |
| `proc_maps` | `/proc/self/maps`, for the same reason. |
| `net_tcp` | `/proc/net` is recreated for each lookup. A mark on it is accepted and never fires (measured on Linux 6.18). |
| `net_arp` | The same. |
| `input_activity` | Counted inside the app. `bhote input-watch` covers the input devices. |
| `username` | A library call. The file behind it, `/etc/passwd`, is opened by nearly every program. |
| `ssh_env` | Environment variables are already in the process's memory. |
| `session_env` | The same. |
| `locale_env` | The same. |
| `proxy_env` | The same. |
| `devtools_probe` | Environment variables and command-line flags. |

The 18 `web_*` sources run inside a page. Sources that are covered
still have blind spots: `cgroup_probe` sees `/proc/1/cgroup` but not a
process reading its own `/proc/self/cgroup`; `container_probe`,
`wsl_probe` and `hypervisor_probe` see the file opened but not a check
for whether it exists; `gethostname`, `uname`, `sysinfo` and netlink
return the same facts as `hostname`, `kernel_release`, `meminfo` and
`mac_address` without opening anything; and a value another program
passes on is seen as that program's read.

## When it warns

A looked-up hostname opens `/etc/hosts`, `/etc/resolv.conf` and
`/etc/localtime`, so a warning for each would bury everything else.
Routine sources are the ones the shared table already calls category
fields (severity `low`), plus the hosts file and PCI enumeration. They
turn into a warning only as part of a sweep: when one process, within
five minutes, reads four or more sources with a combined weight of 40,
or three stable hardware IDs, it gets a `fingerprint_sweep` line that
names every source so far, routine ones included. `bhote correlate`
uses the same rule. A process is a pid plus its start time, so a
reused pid starts clean.

## Other apps' files

`bhote watch` also reports a program that reads files another app
keeps in someone's home folder:

| `source` | What it is | Severity |
|---|---|---|
| `other_app_credentials` | Sign-in tokens and account records. Reading these without asking is never fine. | `warning` |
| `other_app_conversations` | Saved conversations, prompts and pasted files. | `warning` |
| `other_app_settings` | Settings, instructions, skills. Tools often import these on purpose. | `info` |
| `other_app_unlisted` | Something in the app's folder that no rule describes. | `info` |

The first list covers three AI coding tools. Paths come from their
public documentation as of 2026-12-31:

| `app` | Sign-in files | Settings | Conversations |
|---|---|---|---|
| `claude-code` ([files](https://code.claude.com/docs/en/claude-directory), [sign-in](https://code.claude.com/docs/en/authentication)) | `~/.claude/.credentials.json`, `~/.claude.json`, `~/.claude/backups/` | `settings.json`, `CLAUDE.md`, `rules/`, `skills/`, `commands/`, `agents/`, `plugins/` and others | `projects/`, `history.jsonl`, `file-history/`, `paste-cache/` and others |
| `codex` ([files](https://learn.chatgpt.com/docs/config-file/config-advanced)) | `~/.codex/auth.json` | `config.toml`, `hooks.json`, `AGENTS.md`, `skills/` and others | `sessions/`, `archived_sessions/`, `history.jsonl` |
| `opencode` ([sign-in](https://opencode.ai/docs/cli/providers/), [files](https://opencode.ai/en/docs/troubleshooting)) | `~/.local/share/opencode/opencode.db`, `auth.json` | `~/.config/opencode/` | in the same database as the sign-ins |

`~/.claude.json` holds account details and personal server settings
next to plain preferences, so the stricter kind applies. Codex's
`sessions/` folders are not in the page linked above; they come from
third-party descriptions of the tool. An app told to keep its files
elsewhere (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_DATA_HOME`) is not
followed there.

To add an app, add one row to `APPS` in `host/src/app_files.rs`.

**What an event says.** The rule that matched, never the file's own
name, because the names of conversation folders spell out projects:
`~/.claude/projects/*`. There is one line per process and rule, plus a
second one if a file that was only opened is then read. How many
different files were involved is in `watch_summary.other_app_reads`.
Contents are never read.

**Whose home folder.** `watch` runs as root, so it covers the home
folder of every person in `/etc/passwd` (and root's), and events carry
the owner's uid as `home_uid`, not the name. `--home DIR` replaces that
list, for example for accounts from a directory service.

**New files.** The folders are marked, not the files, so a file
created or replaced after the start is covered from its first read. A
new *folder* is picked up within two seconds, and reads inside it
before then are missed. Links are followed only to what belongs to the
same person.

**Who counts as the owner.** The kernel's record of the running
executable (`/proc/<pid>/exe`): its file name, or the install folder
only that app has. For an app that runs under an interpreter, the
script it was started with. The process name is never used, since any
process can rename itself. This is good enough to keep an app's own
reads out of the warnings, and it is not proof:

- A program that installs itself under the owner's name or in the
  owner's folder is taken for the owner. When only root can write that
  file, that takes root; most of these tools install into the home
  folder, where anything running as that person can.
- So recognition is never silent. The first time a process is accepted
  as an owner there is an `owner_recognized` line with the
  executable's basename, `basis` (`executable` or the weaker `script`)
  and `install` (`system`, `user` or `unknown`).
- A program can also ask the real owner to do the reading, or inject
  itself into it. That looks like the owner.
- Programs the owner starts do not inherit its standing, because a
  helper can be someone else's code. `started_by` lists the parents'
  executables so that a `cat` can be traced to what ran it, and
  `started_by_owner` says whether the owner is one of them.
- A command that exits at once is usually gone before it can be named.
  In a test with 40 runs of `cat`, all 40 reads were reported with
  their pid and at most 3 with a name. They carry
  `reader_identified: false` and still count as warnings, the owner's
  own short commands included. Programs that keep running are named.

**What it does not show.** Opening a file and reading it are told
apart (`open`, `access`), but how much was read is not: the first line
of a conversation and all of it look the same. Nor does it say what
happened to the data afterwards. A file read through memory mapping
shows as `open` only.

These kinds are not in the shared source table, and so not in the
scanner, gate scores or registry. A file name inside a package cannot
say whether the package owns the file, and scoring it would flag every
tool's own installer.

They need the privileged mode described below. In the container
fallback readers cannot be named, so an app reading its own files would
look like any other program; `watch_degraded` says they are off.

### Checking one tool

    sudo bhote watch --set other-apps > reads.ndjson

Start the tool in another terminal, use it, then press Ctrl+C in the
first. The last line of `reads.ndjson` is the summary.

## History: the Wave 5 spike

Status at the time: spike built, notify-only. This is the evaluation the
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
real files, as listed above. NDJSON (`bhote.watch.v1`):
`watch_started`, `watch_degraded`, `fingerprint_read` (source, path,
`resolved_path` when the kernel spells it differently, mask, reader
pid/comm/exe-basename/script/parents — never file contents, never a
full exe path), `fingerprint_sweep`, `other_app_read`,
`owner_recognized`, `watch_overflow`, `watch_gap`, `watch_summary`,
`watch_failed`. Exit 0 nothing worth a warning, 2 activity seen
(warnings, suppressions, overflows or gaps), 1 could-not-watch.
Routine reads, settings reads and an app reading its own files are in
the output but do not change the exit code. `--allow-pid` suppresses exact reader pids in
notify mode (positive pids only; pid 0 is an unattributed FID event,
not a reader); suppressed reads are counted in the summary and make
the run non-quiet, so an allowlist cannot quietly swallow the signal.
Comm is reported as evidence but never used for suppression: it is
15 bytes and any process can spoof it with `prctl(PR_SET_NAME)`.
Suppression is disabled in `--permission` mode so the measurement
spike sees every permission round-trip. Source ids are the canonical
ids from `host/src/fingerprint.rs` (`SOURCES`); arbitrary `--path`
files outside the known sources report `unknown`. Events are matched
to sources by inode: the kernel reports `/sys/class/net/eth0/address`
as `/sys/devices/…/net/eth0/address`, and matching on the first
spelling used to label it `unknown`. `--set
all|fingerprint|other-apps` picks what is watched; `--path` replaces
the set (bounded at 128 paths). `--duration-ms`/`--max-events` bound a run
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
refuses to start. Same rule inside: if nothing can be watched, or a
path named with `--path` cannot be marked, or permission mode cannot
get its capability, the command fails. When part of the default set
cannot be marked it is listed as `unwatched` with a `watch_degraded`
warning, so partial coverage is never reported as full.

Identifying another user's process also needs `CAP_SYS_PTRACE`: the
kernel refuses `/proc/<pid>/exe` without it, even to root (measured).
The systemd unit grants it. Nothing is traced.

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
  resolution — exact, and limited to `fs.fanotify.max_user_groups`
  (usually 128) files; stable hardware IDs come first and the rest is
  listed as unwatched. A `watch_degraded` NDJSON warning marks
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
  files appear/disappear with hardware). The set is re-resolved every
  two seconds, so new devices and files that were replaced by saving
  are picked up; a read in between is missed.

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
- CPUID, uname, getuid, statfs and friends are not files and remain
  classify-only, per LINUX-GUARDS.
- Marks on `/proc` files are lost when the kernel drops the file from
  its cache, which it does under memory pressure (measured: `cpuinfo`
  went silent after a cache drop). The watcher holds each file open by
  name only, which keeps the mark alive.
- FID fallback is exact only because the set is small; `--path`
  with a directory resolves events to the directory in FID mode
  (child name unknown), to the child path in privileged mode.
