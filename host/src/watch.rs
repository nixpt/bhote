//! `bhote watch` — fanotify fingerprint-read watch (Wave 5 spike).
//!
//! The trap canaries cover a fake sysfs tree; this covers the real one.
//! fanotify is the only layer that sees reads of real `/sys` + `/proc`
//! fingerprint sources *with the reader's pid* — inotify reports the
//! same opens/accesses on this kernel but never who did them, and it
//! has no permission-event mode at all. Full evaluation, including the
//! inotify comparison and measured overhead, is in `docs/WATCH.md`.
//!
//! Shape of the spike, deliberately conservative:
//!
//! * **Root pack role, fail-closed.** `watch` is a pack role and the
//!   command refuses to start unprivileged (euid != 0): it never
//!   silently degrades to "watching nothing". A watcher that cannot
//!   watch must say so, loudly, in NDJSON, and exit 1.
//! * **Notify-only by default.** Events are `FAN_ACCESS|FAN_OPEN`
//!   notifications; reads are never blocked. `--permission` switches
//!   to permission events but still answers `FAN_ALLOW` to everything
//!   in this spike — it exists to measure the cost of the permission
//!   round-trip, not to deny. Deny needs an allowlist proven against
//!   real desktop/service readers first (see docs/WATCH.md).
//! * **Two kernel modes.** Classic mode (`FAN_CLASS_NOTIF`, or
//!   `FAN_CLASS_CONTENT` for `--permission`) needs `CAP_SYS_ADMIN` in
//!   the initial user namespace and returns an fd per event, from
//!   which the exact path is resolved. Where that capability is
//!   unavailable (containers, user namespaces) the spike falls back
//!   to unprivileged `FAN_REPORT_FID` mode and says so in a
//!   `watch_degraded` NDJSON line: FID events carry no fd and the
//!   file-handle layout is filesystem-specific (name_to_handle_at is
//!   `EOPNOTSUPP` on sysfs and on some `/etc` filesystems), so each
//!   watched path gets its own fanotify group and group identity is
//!   the path resolution. That is exact for the ~20-file fingerprint
//!   set and would not scale to watching a whole tree — stated, not
//!   hidden. `--permission` never falls back: no capability, no start.
//! * **NDJSON only, hashes/names only.** Events name the source, the
//!   reader pid/comm/exe-basename, and the mask. File contents are
//!   never read by the watcher.

use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Linux UAPI fanotify constants and wire structs. Defined locally so the
/// watcher also compiles on Android/Termux toolchains whose libc crate
/// omits the fanotify bindings; values match `linux/fanotify.h`.
mod fan {
    use std::ffi::{c_char, c_int};

    pub const FAN_ACCESS: u64 = 0x0000_0001;
    pub const FAN_OPEN: u64 = 0x0000_0020;
    pub const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
    pub const FAN_OPEN_PERM: u64 = 0x0001_0000;
    pub const FAN_ACCESS_PERM: u64 = 0x0002_0000;
    pub const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
    pub const FAN_ONDIR: u64 = 0x4000_0000;

    pub const FAN_CLOEXEC: u32 = 0x0000_0001;
    pub const FAN_NONBLOCK: u32 = 0x0000_0002;
    pub const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
    pub const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
    pub const FAN_REPORT_FID: u32 = 0x0000_0200;

    pub const FAN_MARK_ADD: u32 = 0x0000_0001;
    pub const FAN_ALLOW: u32 = 0x01;

    #[repr(C)]
    pub struct EventMetadata {
        pub event_len: u32,
        pub vers: u8,
        pub reserved: u8,
        pub metadata_len: u16,
        pub mask: u64,
        pub fd: c_int,
        pub pid: c_int,
    }

    #[repr(C)]
    pub struct Response {
        pub fd: c_int,
        pub response: u32,
    }

    #[cfg(target_os = "linux")]
    pub fn init(flags: u32, event_f_flags: u32) -> c_int {
        unsafe { libc::fanotify_init(flags, event_f_flags) }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn init(flags: u32, event_f_flags: u32) -> c_int {
        unsafe { libc::syscall(libc::SYS_fanotify_init, flags, event_f_flags) as c_int }
    }

    #[cfg(target_os = "linux")]
    pub fn mark(fd: c_int, flags: u32, mask: u64, dirfd: c_int, path: *const c_char) -> c_int {
        unsafe { libc::fanotify_mark(fd, flags, mask, dirfd, path) }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn mark(fd: c_int, flags: u32, mask: u64, dirfd: c_int, path: *const c_char) -> c_int {
        unsafe { libc::syscall(libc::SYS_fanotify_mark, fd, flags, mask, dirfd, path) as c_int }
    }
}

pub const SCHEMA: &str = "bhote.watch.v1";
/// Bound on watched paths: FID mode spends one fanotify group per
/// path, and the fingerprint set is small by design.
pub const MAX_PATHS: usize = 128;

#[derive(Debug, Clone, Default)]
pub struct Opts {
    /// Explicit paths; empty means the default fingerprint set.
    pub paths: Vec<PathBuf>,
    /// Reader pids to suppress in notify mode (counted, not emitted).
    /// Never applied in `--permission` measurement mode; pid 0 means an
    /// unattributed FID event and is not a valid reader pid.
    pub allow_pid: Vec<i32>,
    /// Permission events (allow-all in this spike; needs CAP_SYS_ADMIN).
    pub permission: bool,
    /// Stop after this long (0 = run until killed, the systemd shape).
    pub duration_ms: u64,
    /// Stop after this many emitted events (0 = no limit).
    pub max_events: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// CAP_SYS_ADMIN group, fd per event, exact path from the fd.
    Privileged,
    /// FAN_REPORT_FID, one group per path, no permission events.
    Fid,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Privileged => "privileged",
            Mode::Fid => "fid",
        }
    }
}

/// Default fingerprint sources (docs/LINUX-GUARDS.md Wave 3 mask set,
/// file-shaped subset). Directories are expanded by `default_paths`.
const DEFAULT_FILES: &[&str] = &[
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    "/proc/sys/kernel/random/boot_id",
    "/proc/sys/kernel/hostname",
    "/sys/class/dmi/id/product_uuid",
    "/sys/class/dmi/id/product_serial",
    "/sys/class/dmi/id/board_serial",
    "/sys/class/dmi/id/product_name",
    "/sys/class/dmi/id/sys_vendor",
    "/sys/class/dmi/id/bios_version",
    "/sys/kernel/security/lockdown",
];

/// (parent dir, child name) pairs expanded over whatever devices exist.
const DEFAULT_GLOBS: &[(&str, &str)] = &[
    ("/sys/class/drm", "edid"),
    ("/sys/class/power_supply", "serial_number"),
    ("/sys/class/tpm", "tpm_version_major"),
    ("/sys/class/net", "address"),
    ("/sys/class/block", "dm/uuid"),
];

/// Canonical fingerprint source id for a watched path (the same ids as
/// `fingerprint::SOURCES`); arbitrary `--path` files outside the known
/// sources report `unknown`, never a made-up source.
pub fn source_for(path: &Path) -> &'static str {
    let p = path.to_string_lossy();
    if p.ends_with("/machine-id") {
        "machine_id"
    } else if p.ends_with("random/boot_id") {
        "boot_id"
    } else if p.contains("/class/dmi/id/") {
        "dmi"
    } else if p.contains("/class/drm/") && p.ends_with("/edid") {
        "display_edid"
    } else if p.contains("/class/power_supply/") {
        "battery"
    } else if p.contains("/class/tpm/") {
        "tpm"
    } else if p.contains("/class/net/") && p.ends_with("/address") {
        "mac_address"
    } else if p.ends_with("/dm/uuid") {
        "luks_uuid"
    } else if p.contains("/class/block/") {
        "block_device"
    } else if p.contains("/driver/nvidia/") {
        "gpu_uuid"
    } else if p.contains("/efivars/") || p.contains("/firmware/efi/") {
        "efivars"
    } else if p.ends_with("/security/lockdown") {
        "kernel_lockdown"
    } else if p.ends_with("/kernel/hostname") || p == "/etc/hostname" {
        "hostname"
    } else {
        "unknown"
    }
}

/// Default set split into (existing, missing): missing sources are
/// reported, not silently dropped — a VM without DMI serials is a
/// different posture from a watcher that forgot to look.
pub fn default_paths() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut wanted: Vec<PathBuf> = DEFAULT_FILES.iter().map(PathBuf::from).collect();
    for (parent, child) in DEFAULT_GLOBS {
        if let Ok(entries) = fs::read_dir(parent) {
            let mut found: Vec<PathBuf> = entries
                .flatten()
                // Loopback MAC is a constant, not a fingerprint.
                .filter(|e| !(*parent == "/sys/class/net" && e.file_name() == "lo"))
                .map(|e| e.path().join(child))
                .filter(|p| p.exists())
                .collect();
            found.sort();
            wanted.extend(found);
        }
    }
    // NVIDIA GPU information files and the SecureBoot efivar have
    // variable names; pick them up by directory scan.
    if let Ok(entries) = fs::read_dir("/proc/driver/nvidia/gpus") {
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("information"))
            .filter(|p| p.exists())
            .collect();
        found.sort();
        wanted.extend(found);
    }
    if let Ok(entries) = fs::read_dir("/sys/firmware/efi/efivars") {
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("SecureBoot-"))
            })
            .collect();
        found.sort();
        wanted.extend(found);
    }
    let mut seen = BTreeSet::new();
    wanted.retain(|p| seen.insert(p.clone()));
    wanted.truncate(MAX_PATHS);
    wanted.into_iter().partition(|p| p.exists())
}

/// Fail-closed privilege gate. Pure so it is unit-testable: the watch
/// role is root-only even though FID mode could run unprivileged,
/// because attribution over other users' reads and any future
/// permission mode are root territory, and a half-privileged watcher
/// that quietly sees less is worse than one that refuses to start.
pub fn require_root(euid: u32) -> Result<()> {
    if euid != 0 {
        bail!(
            "bhote watch is a root pack role and refuses to start unprivileged \
             (euid {euid}); run it as root (see deploy/systemd/bhote-watch.service)"
        );
    }
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn emit(value: &serde_json::Value) {
    println!("{value}");
    let _ = std::io::stdout().flush();
}

/// Reader identity from /proc. Comm + exe basename only: a full exe
/// path can carry a username, and the event bus does not need it.
/// Races are expected (reader may exit first) and yield `None`.
fn reader_identity(pid: i32) -> (Option<String>, Option<String>) {
    if pid <= 0 {
        return (None, None);
    }
    let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    (comm, exe)
}

pub fn mask_names(mask: u64) -> Vec<&'static str> {
    let mut names = Vec::new();
    if mask & fan::FAN_ACCESS != 0 {
        names.push("access");
    }
    if mask & fan::FAN_OPEN != 0 {
        names.push("open");
    }
    if mask & fan::FAN_ACCESS_PERM != 0 {
        names.push("access_perm");
    }
    if mask & fan::FAN_OPEN_PERM != 0 {
        names.push("open_perm");
    }
    if mask & fan::FAN_Q_OVERFLOW != 0 {
        names.push("queue_overflow");
    }
    names
}

struct Group {
    fd: i32,
    /// FID mode: the one path this group watches. Privileged: `None`,
    /// the path comes from each event's fd.
    path: Option<PathBuf>,
}

impl Drop for Group {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

fn fanotify_init(flags: u32) -> Result<i32> {
    let fd = fan::init(flags, libc::O_RDONLY as u32);
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("fanotify_init");
    }
    Ok(fd)
}

fn fanotify_mark(fd: i32, mask: u64, path: &Path) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("watch path contains NUL: {}", path.display()))?;
    let rc = fan::mark(fd, fan::FAN_MARK_ADD, mask, libc::AT_FDCWD, c_path.as_ptr());
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fanotify_mark {}", path.display()));
    }
    Ok(())
}

fn event_mask(permission: bool, is_dir: bool) -> u64 {
    let mut mask = if permission {
        fan::FAN_ACCESS_PERM | fan::FAN_OPEN_PERM
    } else {
        fan::FAN_ACCESS | fan::FAN_OPEN
    };
    if is_dir {
        mask |= fan::FAN_ONDIR | fan::FAN_EVENT_ON_CHILD;
    }
    mask
}

/// Open groups for `paths`. Privileged first; FID fallback only when
/// the kernel refuses the privileged group with EPERM and permission
/// events were not requested.
///
/// Partial coverage is never reported as full coverage. In privileged
/// mode any mark failure is fatal. In FID mode a mark can fail with
/// EACCES on root-only files (DMI serials are 0400; container root
/// holds no DAC override over the initial namespace), so default-set
/// paths that cannot be marked come back as `unwatched` and are
/// announced in `watch_started` + `watch_degraded`; a path the
/// operator explicitly named with `--path` failing to mark is fatal.
fn open_groups(
    paths: &[PathBuf],
    permission: bool,
    explicit: bool,
) -> Result<(Mode, Vec<Group>, Vec<PathBuf>)> {
    let class = if permission {
        fan::FAN_CLASS_CONTENT
    } else {
        fan::FAN_CLASS_NOTIF
    };
    match fanotify_init(class | fan::FAN_CLOEXEC | fan::FAN_NONBLOCK) {
        Ok(fd) => {
            let group = Group { fd, path: None };
            for path in paths {
                fanotify_mark(fd, event_mask(permission, path.is_dir()), path)?;
            }
            Ok((Mode::Privileged, vec![group], Vec::new()))
        }
        Err(e) if !permission && is_permission_error(&e) => {
            let mut groups = Vec::new();
            let mut unwatched = Vec::new();
            for path in paths {
                let fd = fanotify_init(
                    fan::FAN_CLASS_NOTIF
                        | fan::FAN_CLOEXEC
                        | fan::FAN_NONBLOCK
                        | fan::FAN_REPORT_FID,
                )
                .context("fanotify_init (FID fallback)")?;
                let group = Group {
                    fd,
                    path: Some(path.clone()),
                };
                match fanotify_mark(fd, event_mask(false, path.is_dir()), path) {
                    Ok(()) => groups.push(group),
                    Err(e) if !explicit && is_permission_error(&e) => {
                        unwatched.push(path.clone());
                    }
                    Err(e) => return Err(e),
                }
            }
            if groups.is_empty() {
                bail!(
                    "fanotify FID fallback could not mark any of {} paths                      ({} unwatched); refusing to report coverage over nothing",
                    paths.len(),
                    unwatched.len()
                );
            }
            Ok((Mode::Fid, groups, unwatched))
        }
        Err(e) => Err(e.context(if permission {
            "fanotify permission mode needs CAP_SYS_ADMIN in the initial \
             user namespace; refusing to fall back to notify-only"
        } else {
            "fanotify unavailable"
        })),
    }
}

fn is_permission_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub events: u64,
    pub suppressed: u64,
    pub overflows: u64,
}

impl Summary {
    /// Anything observed at all: emitted reads, suppressed allowlisted
    /// reads, or queue overflows. A suppressed-only or overflow-only run
    /// is not quiet and must not exit 0.
    pub fn saw_activity(&self) -> bool {
        self.events > 0 || self.suppressed > 0 || self.overflows > 0
    }
}

/// Run the watch. Returns the summary; the caller maps it to an exit
/// code (0 quiet, 2 activity seen, 1 could-not-watch).
pub fn run(opts: &Opts) -> Result<Summary> {
    if opts.allow_pid.iter().any(|pid| *pid <= 0) {
        bail!("--allow-pid must be a positive pid (0 marks unattributed events, not a reader)");
    }
    require_root(unsafe { libc::geteuid() })?;
    let (paths, missing) = if opts.paths.is_empty() {
        default_paths()
    } else {
        let mut seen = BTreeSet::new();
        let wanted: Vec<PathBuf> = opts
            .paths
            .iter()
            .filter(|p| seen.insert((*p).clone()))
            .cloned()
            .collect();
        if wanted.len() > MAX_PATHS {
            bail!(
                "refusing to watch {} paths (max {MAX_PATHS}): the fingerprint set is small by design",
                wanted.len()
            );
        }
        wanted.into_iter().partition(|p| p.exists())
    };
    if paths.is_empty() {
        bail!(
            "no fingerprint sources exist to watch ({} missing); refusing to report coverage over nothing",
            missing.len()
        );
    }
    let explicit = !opts.paths.is_empty();
    let (mode, groups, unwatched) = open_groups(&paths, opts.permission, explicit)?;
    let watched: Vec<&PathBuf> = paths.iter().filter(|p| !unwatched.contains(p)).collect();
    if mode == Mode::Fid {
        emit(&serde_json::json!({
            "schema": SCHEMA,
            "kind": "watch_degraded",
            "severity": "warning",
            "mode": mode.as_str(),
            "evidence": "CAP_SYS_ADMIN group refused (container/user namespace?); \
                         using FAN_REPORT_FID with one group per path. Notify-only: \
                         permission events unavailable in this mode. Paths that \
                         could not be marked are listed as unwatched.",
            "unwatched": unwatched,
            "ts_unix": now_unix(),
        }));
    }
    emit(&serde_json::json!({
        "schema": SCHEMA,
        "kind": "watch_started",
        "mode": mode.as_str(),
        "permission": opts.permission,
        "paths": watched,
        "unwatched": unwatched,
        "missing": missing,
        "pid": std::process::id(),
        "ts_unix": now_unix(),
    }));

    let self_pid = std::process::id() as i32;
    let deadline =
        (opts.duration_ms > 0).then(|| Instant::now() + Duration::from_millis(opts.duration_ms));
    let mut summary = Summary::default();
    let mut buf = vec![0u8; 64 * 1024];

    'outer: loop {
        let timeout_ms = match deadline {
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                left.as_millis().min(250) as i32
            }
            None => 250,
        };
        let mut pollfds: Vec<libc::pollfd> = groups
            .iter()
            .map(|g| libc::pollfd {
                fd: g.fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let rc = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("poll fanotify groups");
        }
        if rc == 0 {
            continue;
        }
        for (group, pollfd) in groups.iter().zip(&pollfds) {
            if pollfd.revents & libc::POLLIN == 0 {
                continue;
            }
            loop {
                let n = unsafe {
                    libc::read(group.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    return Err(err).context("read fanotify events");
                }
                if n == 0 {
                    break;
                }
                let mut offset = 0usize;
                while offset + std::mem::size_of::<fan::EventMetadata>() <= n as usize {
                    // SAFETY: kernel-written metadata, length-checked
                    // against the read size before each step.
                    let meta = unsafe {
                        std::ptr::read_unaligned(buf[offset..].as_ptr() as *const fan::EventMetadata)
                    };
                    let event_len = meta.event_len as usize;
                    if event_len < std::mem::size_of::<fan::EventMetadata>()
                        || offset + event_len > n as usize
                    {
                        bail!("malformed fanotify event (len {event_len})");
                    }
                    handle_event(group, &meta, opts, self_pid, &mut summary)?;
                    offset += event_len;
                    if opts.max_events > 0 && summary.events >= opts.max_events {
                        break 'outer;
                    }
                }
            }
        }
    }

    emit(&serde_json::json!({
        "schema": SCHEMA,
        "kind": "watch_summary",
        "mode": mode.as_str(),
        "events": summary.events,
        "suppressed": summary.suppressed,
        "overflows": summary.overflows,
        "ts_unix": now_unix(),
    }));
    Ok(summary)
}

/// Allowlist suppression is by exact pid only: comm is 15 bytes and any
/// reader can set it with `prctl(PR_SET_NAME)`, so it is evidence, never
/// a trust key. Suppression is disabled in `--permission` mode so the
/// measurement spike sees every permission round-trip.
fn reader_allowlisted(opts: &Opts, self_pid: i32, pid: i32) -> bool {
    if opts.permission {
        return false;
    }
    pid == self_pid || (pid > 0 && opts.allow_pid.contains(&pid))
}

fn handle_event(
    group: &Group,
    meta: &fan::EventMetadata,
    opts: &Opts,
    self_pid: i32,
    summary: &mut Summary,
) -> Result<()> {
    // Permission events must always be answered, even for allowlisted
    // or self reads, or the reader blocks until the group closes.
    // Spike policy: allow everything, measure, deny nothing yet.
    if meta.mask & (fan::FAN_ACCESS_PERM | fan::FAN_OPEN_PERM) != 0 && meta.fd >= 0 {
        let response = fan::Response {
            fd: meta.fd,
            response: fan::FAN_ALLOW,
        };
        let rc = unsafe {
            libc::write(
                group.fd,
                &response as *const _ as *const libc::c_void,
                std::mem::size_of::<fan::Response>(),
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error())
                .context("write fanotify permission response");
        }
    }
    let path = if meta.fd >= 0 {
        let resolved = fs::read_link(format!("/proc/self/fd/{}", meta.fd)).ok();
        unsafe { libc::close(meta.fd) };
        resolved
    } else {
        group.path.clone()
    };
    if meta.mask & fan::FAN_Q_OVERFLOW != 0 {
        summary.overflows += 1;
        emit(&serde_json::json!({
            "schema": SCHEMA,
            "kind": "watch_overflow",
            "severity": "warning",
            "evidence": "fanotify queue overflow: events were dropped; coverage has a hole",
            "ts_unix": now_unix(),
        }));
        return Ok(());
    }
    let (comm, exe) = reader_identity(meta.pid);
    let allowlisted = reader_allowlisted(opts, self_pid, meta.pid);
    if allowlisted {
        summary.suppressed += 1;
        return Ok(());
    }
    summary.events += 1;
    let path = path.unwrap_or_else(|| PathBuf::from("<unresolved>"));
    emit(&serde_json::json!({
        "schema": SCHEMA,
        "kind": "fingerprint_read",
        "severity": "warning",
        "source": source_for(&path),
        "path": path,
        "mask": mask_names(meta.mask),
        "pid": meta.pid,
        "comm": comm,
        "exe": exe,
        "permission": opts.permission,
        "ts_unix": now_unix(),
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unprivileged_refuses_to_start() {
        assert!(require_root(0).is_ok());
        let err = require_root(1000).unwrap_err().to_string();
        assert!(err.contains("root pack role"), "{err}");
        assert!(err.contains("refuses to start unprivileged"), "{err}");
    }

    #[test]
    fn source_ids_match_canonical_fingerprint_table() {
        for (path, expected) in [
            ("/etc/machine-id", "machine_id"),
            ("/proc/sys/kernel/random/boot_id", "boot_id"),
            ("/sys/class/dmi/id/product_uuid", "dmi"),
            ("/sys/class/drm/card0-DP-1/edid", "display_edid"),
            ("/sys/class/power_supply/BAT0/serial_number", "battery"),
            ("/sys/class/tpm/tpm0/tpm_version_major", "tpm"),
            ("/sys/class/net/eth0/address", "mac_address"),
            ("/sys/class/block/dm-0/dm/uuid", "luks_uuid"),
            ("/sys/class/block/sda/device/serial", "block_device"),
            (
                "/proc/driver/nvidia/gpus/0000:01:00.0/information",
                "gpu_uuid",
            ),
            (
                "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                "efivars",
            ),
            ("/sys/kernel/security/lockdown", "kernel_lockdown"),
            ("/proc/sys/kernel/hostname", "hostname"),
        ] {
            assert_eq!(source_for(Path::new(path)), expected, "{path}");
            assert!(
                crate::fingerprint::SOURCES.iter().any(|s| s.id == expected),
                "{expected} is not a canonical fingerprint source id"
            );
        }
        assert_eq!(source_for(Path::new("/etc/passwd")), "unknown");
    }

    #[test]
    fn allowlist_is_pid_only_and_off_in_permission_mode() {
        let notify = Opts {
            allow_pid: vec![42],
            ..Opts::default()
        };
        assert!(reader_allowlisted(&notify, 7, 7));
        assert!(reader_allowlisted(&notify, 7, 42));
        assert!(!reader_allowlisted(&notify, 7, 0));
        assert!(!reader_allowlisted(&notify, 7, 43));
        let permission = Opts {
            allow_pid: vec![42],
            permission: true,
            ..Opts::default()
        };
        assert!(!reader_allowlisted(&permission, 7, 7));
        assert!(!reader_allowlisted(&permission, 7, 42));
        assert!(
            run(&Opts {
                allow_pid: vec![0],
                ..Opts::default()
            })
            .is_err()
        );
    }

    #[test]
    fn suppressed_only_and_overflow_only_are_activity() {
        let suppressed = Summary {
            suppressed: 1,
            ..Summary::default()
        };
        let overflow = Summary {
            overflows: 1,
            ..Summary::default()
        };
        assert!(!Summary::default().saw_activity());
        assert!(suppressed.saw_activity());
        assert!(overflow.saw_activity());
    }

    #[test]
    fn mask_names_cover_notify_and_permission() {
        assert_eq!(
            mask_names(fan::FAN_ACCESS | fan::FAN_OPEN),
            ["access", "open"]
        );
        assert_eq!(mask_names(fan::FAN_ACCESS_PERM), ["access_perm"]);
        assert_eq!(mask_names(fan::FAN_Q_OVERFLOW), ["queue_overflow"]);
        assert!(mask_names(0).is_empty());
    }

    #[test]
    fn default_set_is_bounded_and_partitioned() {
        let (existing, missing) = default_paths();
        assert!(existing.len() + missing.len() <= MAX_PATHS);
        assert!(existing.iter().all(|p| p.exists()));
        assert!(missing.iter().all(|p| !p.exists()));
        let mut all = existing.clone();
        all.extend(missing);
        let unique: BTreeSet<_> = all.iter().collect();
        assert_eq!(unique.len(), all.len(), "default paths must be unique");
    }

    /// Live spike check: a read of a watched file produces an event
    /// with the reader pid. Root-only like the command itself; in
    /// containers the FID fallback is the path under test, on a real
    /// root host the privileged group is. Skips (loudly) where the
    /// kernel refuses fanotify entirely.
    #[test]
    fn live_read_generates_event() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipping live fanotify test: not root");
            return;
        }
        let dir = std::env::temp_dir().join(format!("bhote-watch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("machine-id");
        fs::write(&target, "canary\n").unwrap();
        // Probe first so an environment without fanotify skips instead
        // of failing; the command itself still fails closed there.
        match open_groups(std::slice::from_ref(&target), false, true) {
            Ok((_mode, groups, _unwatched)) => drop(groups),
            Err(e) => {
                eprintln!("skipping live fanotify test: {e:#}");
                let _ = fs::remove_dir_all(&dir);
                return;
            }
        }
        let reader_target = target.clone();
        // External reader: events from our own pid are suppressed by
        // design, and attribution is the point of the spike.
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let _ = std::process::Command::new("cat")
                .arg(&reader_target)
                .output();
        });
        let summary = run(&Opts {
            paths: vec![target],
            duration_ms: 5_000,
            max_events: 1,
            ..Opts::default()
        })
        .unwrap();
        reader.join().unwrap();
        assert_eq!(summary.events, 1, "one fingerprint_read expected");
        let _ = fs::remove_dir_all(&dir);
    }
}
