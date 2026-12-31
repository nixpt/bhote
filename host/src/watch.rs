//! `bhote watch` — fanotify read watch: fingerprint sources (Wave 5)
//! and files that one app keeps and another reads.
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
//!   the path resolution. That is exact for the fingerprint
//!   set and would not scale to watching a whole tree — stated, not
//!   hidden. `--permission` never falls back: no capability, no start.
//! * **NDJSON only, names only.** Events name the source, the reader
//!   pid/comm/exe-basename, and the mask. File contents are never read
//!   by the watcher, and other apps' files are described by the rule
//!   that matched (`~/.claude/projects/*`), never by their own name.
//! * **Matched by inode, not by spelling.** The kernel reports the
//!   resolved path, so `/sys/class/net/eth0/address` comes back as
//!   `/sys/devices/pci…/net/eth0/address`. Each mark remembers which
//!   source it belongs to, and events are looked up by device and
//!   inode number.
//! * **A warning has to mean something.** Sources that ordinary
//!   programs read all day are counted, not printed, and only a process
//!   that sweeps several sources turns them into a warning.
//!
//! Where each source lives is in `watch_sources.rs`; which files
//! belong to which app, and how an owner is recognized, is in
//! `app_files.rs`.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::app_files::{self, Home, Owned};
use crate::fingerprint;
use crate::watch_sources::{self, Target, Via};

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
/// Bound on operator-named paths.
pub const MAX_PATHS: usize = 128;
/// Bound on the default set. FID mode is limited further by the kernel
/// (`fs.fanotify.max_user_groups`, usually 128); what does not fit is
/// listed as unwatched.
const MAX_DEFAULT_TARGETS: usize = 2048;
/// Bound on watched app folders, so one huge or looping tree cannot
/// exhaust kernel marks. Reaching it is reported.
const MAX_APP_DIRS: usize = 8192;
const MAX_APP_DEPTH: usize = 12;
/// How often replaced files, new devices and new folders are picked up.
const REFRESH: Duration = Duration::from_secs(2);
/// Reads further apart than this do not add up to one sweep. Same
/// window as `bhote correlate`.
const SWEEP_WINDOW: Duration = Duration::from_secs(300);
/// Bounds on what is remembered about readers.
const MAX_READERS: usize = 4096;
const MAX_APP_ROWS: usize = 20_000;
const MAX_FILES_PER_ROW: usize = 10_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Set {
    #[default]
    All,
    /// Fingerprint sources only.
    Fingerprint,
    /// Other apps' settings, sign-in files and saved conversations only.
    OtherApps,
}

#[derive(Debug, Clone, Default)]
pub struct Opts {
    /// Explicit paths; empty means the default set.
    pub paths: Vec<PathBuf>,
    pub set: Set,
    /// Home folders for `Set::OtherApps`; empty means every person's.
    pub homes: Vec<PathBuf>,
    /// Print routine sources too instead of only counting them.
    pub show_routine: bool,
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

/// Print one NDJSON line. A closed pipe is ignored so that the summary
/// path still runs when the reader of the output goes away first.
fn emit(value: Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_signal: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// Ctrl+C and `systemctl stop` end the run with a summary.
fn stop_on_signals() {
    let handler = on_stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic.
    unsafe {
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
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

/// (device, inode): what a mark is really attached to.
type Ident = (u64, u64);

fn ident(meta: &fs::Metadata) -> Ident {
    (meta.dev(), meta.ino())
}

/// Who read. Races are expected (a reader may exit first) and leave
/// fields empty. Only basenames are ever printed: a full path can carry
/// a username.
#[derive(Debug, Default)]
struct Reader {
    pid: i32,
    /// Kernel start time, so a reused pid is a different reader.
    start: Option<u64>,
    comm: Option<String>,
    exe: Option<PathBuf>,
    /// For interpreters: the script they were started with.
    script: Option<PathBuf>,
    /// Executables of the processes that started it, nearest first.
    ancestors: Vec<PathBuf>,
}

fn basename(path: &Path) -> Option<String> {
    path.file_name().map(|n| n.to_string_lossy().into_owned())
}

/// Parent pid and start time from `/proc/<pid>/stat`. The name field
/// can contain spaces and parentheses, so parsing starts after the
/// last `)`.
fn parse_stat(stat: &str) -> Option<(i32, u64)> {
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((fields.get(1)?.parse().ok()?, fields.get(19)?.parse().ok()?))
}

fn proc_stat(pid: i32) -> Option<(i32, u64)> {
    parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn proc_exe(pid: i32) -> Option<PathBuf> {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    // An updater may have replaced the running file.
    match exe.to_string_lossy().strip_suffix(" (deleted)") {
        Some(kept) => Some(PathBuf::from(kept)),
        None => Some(exe),
    }
}

/// The script an interpreter runs: its first argument that is not an
/// option, and only if that names a real file, so inline code and
/// secrets passed as arguments are never picked up.
fn proc_script(pid: i32, exe: &Path) -> Option<PathBuf> {
    let name = basename(exe)?;
    let interpreter = [
        "python", "node", "bun", "deno", "ruby", "perl", "bash", "sh", "dash", "zsh",
    ]
    .iter()
    .any(|i| {
        name.strip_prefix(i)
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
    });
    if !interpreter {
        return None;
    }
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let arg = cmdline.split(|b| *b == 0).nth(1)?;
    if arg.is_empty() || arg.starts_with(b"-") {
        return None;
    }
    let cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
    let path = cwd.join(Path::new(std::ffi::OsStr::from_bytes(arg)));
    let path = fs::canonicalize(path).ok()?;
    path.is_file().then_some(path)
}

impl Reader {
    fn of(pid: i32) -> Self {
        let mut reader = Reader {
            pid,
            ..Reader::default()
        };
        if pid <= 0 {
            return reader;
        }
        // Executable first: it is what ownership rests on, and a
        // short-lived reader may be gone a moment later.
        reader.exe = proc_exe(pid);
        reader.comm = fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let stat = proc_stat(pid);
        reader.start = stat.map(|(_, start)| start);
        reader.script = reader.exe.as_deref().and_then(|exe| proc_script(pid, exe));
        let mut parent = stat.map_or(0, |(ppid, _)| ppid);
        while parent > 1 && reader.ancestors.len() < 6 {
            if let Some(exe) = proc_exe(parent) {
                reader.ancestors.push(exe);
            }
            parent = proc_stat(parent).map_or(0, |(ppid, _)| ppid);
        }
        reader
    }

    fn key(&self) -> (i32, u64) {
        (self.pid, self.start.unwrap_or(0))
    }

    fn exe_name(&self) -> Option<String> {
        self.exe.as_deref().and_then(basename)
    }

    /// Identity fields shared by every event.
    fn describe(&self) -> Value {
        json!({
            "pid": self.pid,
            "comm": self.comm,
            "exe": self.exe_name(),
            "script": self.script.as_deref().and_then(basename),
            "started_by": self.ancestors.iter().filter_map(|p| basename(p)).collect::<Vec<_>>(),
        })
    }
}

/// `extra` merged over `base`; both are objects built here.
fn merged(mut base: Value, extra: Value) -> Value {
    if let (Some(base), Value::Object(extra)) = (base.as_object_mut(), extra) {
        base.extend(extra);
    }
    base
}

struct Group {
    fd: OwnedFd,
    /// Groups that report no fd watch one target each, and the group is
    /// how its events are recognized. `None`: identity comes from each
    /// event's fd.
    target: Option<usize>,
}

fn fanotify_init(flags: u32) -> Result<OwnedFd> {
    // O_NONBLOCK so that a named pipe planted in a watched folder
    // cannot hang the watcher while the kernel opens it for us;
    // O_LARGEFILE so that files over 2 GiB do not turn into errors.
    let event_flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_LARGEFILE;
    let fd = fan::init(
        flags | fan::FAN_CLOEXEC | fan::FAN_NONBLOCK,
        event_flags as u32,
    );
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("fanotify_init");
    }
    // SAFETY: a fresh fd that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// An fd that names a file without opening it for reading, so taking it
/// creates no event and has no effect on devices.
fn open_path(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)
}

/// Mark exactly the object behind `at`, not whatever its path names by
/// the time the kernel looks.
fn mark_opened(group: &OwnedFd, mask: u64, at: &fs::File, name: &Path) -> Result<()> {
    let c_path = CString::new(format!("/proc/self/fd/{}", at.as_raw_fd()))
        .expect("no NUL in a formatted fd path");
    let rc = fan::mark(
        group.as_raw_fd(),
        fan::FAN_MARK_ADD,
        mask,
        libc::AT_FDCWD,
        c_path.as_ptr(),
    );
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fanotify_mark {}", name.display()));
    }
    Ok(())
}

fn event_mask(permission: bool, via: Via, is_dir: bool) -> u64 {
    let read = if permission {
        fan::FAN_ACCESS_PERM | fan::FAN_OPEN_PERM
    } else {
        fan::FAN_ACCESS | fan::FAN_OPEN
    };
    match via {
        Via::Device => fan::FAN_OPEN,
        Via::Listing => fan::FAN_OPEN | fan::FAN_ONDIR,
        Via::File if is_dir => read | fan::FAN_ONDIR | fan::FAN_EVENT_ON_CHILD,
        Via::File => read,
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
    /// Reads printed, of any severity.
    pub events: u64,
    /// Printed lines that are warnings.
    pub warnings: u64,
    pub suppressed: u64,
    pub overflows: u64,
    /// Events the kernel could not hand over (their file could not be
    /// opened for us), so nothing more is known about them.
    pub gaps: u64,
    /// Reads of routine sources, counted by source instead of printed.
    pub routine: BTreeMap<&'static str, u64>,
    /// Reads of an app's files by that app itself.
    pub owner_reads: BTreeMap<&'static str, u64>,
}

impl Summary {
    /// Anything worth a second look: a warning, a suppressed
    /// allowlisted read, or a hole in coverage. A suppressed-only or
    /// overflow-only run is not quiet and must not exit 0. Routine
    /// reads, an app reading its own files and settings imports are in
    /// the output but do not count here.
    pub fn saw_activity(&self) -> bool {
        self.warnings > 0 || self.suppressed > 0 || self.overflows > 0 || self.gaps > 0
    }
}

/// A target and what it is attached to right now.
struct Watched {
    target: Target,
    ident: Ident,
    /// Held open so the kernel keeps this exact inode. Without it a
    /// `/proc` file dropped from cache comes back as a new inode with
    /// no mark, and the watch goes silently blind (measured).
    _pin: fs::File,
}

/// A marked folder of some app, keyed by its real path.
struct AppDir {
    home: usize,
    /// Path under home as people know it, even when a folder in
    /// between is a link.
    rel: String,
    changed: (i64, i64),
    depth: usize,
}

#[derive(Default)]
struct AppRow {
    exe: Option<String>,
    script: Option<String>,
    mask: u64,
    files: HashSet<Ident>,
}

type AppRowKey = ((i32, u64), Owned, usize);

#[derive(Default)]
struct ReaderState {
    sources: HashMap<&'static str, Instant>,
    owner_of: BTreeSet<&'static str>,
    routine_shown: BTreeSet<&'static str>,
    last: Option<Instant>,
}

/// What one event turned out to be.
enum Hit {
    Source {
        source: &'static str,
        path: PathBuf,
        /// The kernel's spelling, when it differs.
        resolved: Option<PathBuf>,
    },
    App {
        owned: Owned,
        home: usize,
        file: Ident,
    },
    /// In a watched home folder but no listed app's file.
    Ignored,
}

struct Watcher<'a> {
    opts: &'a Opts,
    mode: Mode,
    groups: Vec<Group>,
    watched: Vec<Watched>,
    by_ident: HashMap<Ident, usize>,
    unwatched: Vec<PathBuf>,
    homes: Vec<Home>,
    app_dirs: HashMap<PathBuf, AppDir>,
    /// Files reached through a link: their folder is not marked, so
    /// they are, one by one.
    app_links: HashMap<Ident, (usize, String)>,
    app_dirs_capped: bool,
    readers: HashMap<(i32, u64), ReaderState>,
    app_rows: HashMap<AppRowKey, AppRow>,
    app_rows_dropped: bool,
    summary: Summary,
    out: &'a mut dyn FnMut(Value),
}

/// What a run should watch, and what it already knows it will not.
#[derive(Debug, Default)]
struct Wanted {
    targets: Vec<Target>,
    /// Exists, but past `MAX_DEFAULT_TARGETS`.
    over_limit: Vec<PathBuf>,
    /// Fixed paths that do not exist here.
    missing: Vec<PathBuf>,
}

/// `root` is `/` except in tests.
fn wanted_targets(opts: &Opts, root: &Path) -> Result<Wanted> {
    if opts.paths.is_empty() {
        if opts.set == Set::OtherApps {
            return Ok(Wanted::default());
        }
        let (mut targets, missing) = watch_sources::default_targets(root);
        if opts.permission {
            // Holding up every program that looks up a timezone would
            // measure the wrong thing, on the whole machine.
            targets.retain(|t| !watch_sources::is_routine(t.source) && t.via == Via::File);
        }
        let over_limit = targets
            .drain(MAX_DEFAULT_TARGETS.min(targets.len())..)
            .map(|t| t.path)
            .collect();
        return Ok(Wanted {
            targets,
            over_limit,
            missing,
        });
    }
    let mut seen = BTreeSet::new();
    let wanted: Vec<&PathBuf> = opts.paths.iter().filter(|p| seen.insert(*p)).collect();
    if wanted.len() > MAX_PATHS {
        bail!(
            "refusing to watch {} paths (max {MAX_PATHS}): name files or folders, not a whole tree",
            wanted.len()
        );
    }
    let (exist, missing): (Vec<_>, Vec<_>) = wanted.into_iter().partition(|p| p.exists());
    let targets = exist
        .into_iter()
        .map(|p| Target {
            source: watch_sources::source_for(p),
            path: p.clone(),
            via: if p.starts_with("/dev") && !p.is_dir() {
                Via::Device
            } else {
                Via::File
            },
        })
        .collect();
    Ok(Wanted {
        targets,
        over_limit: Vec::new(),
        missing: missing.into_iter().cloned().collect(),
    })
}

impl<'a> Watcher<'a> {
    /// Open the kernel side. Privileged first; the FID fallback only
    /// when the kernel refuses the privileged group with EPERM and
    /// permission events were not requested.
    ///
    /// Partial coverage is never reported as full coverage. A path the
    /// operator named that cannot be marked is fatal. One from the
    /// default set is listed as `unwatched` and announced, and so is
    /// everything FID mode cannot do.
    fn open(opts: &'a Opts, targets: Vec<Target>, out: &'a mut dyn FnMut(Value)) -> Result<Self> {
        let class = if opts.permission {
            fan::FAN_CLASS_CONTENT
        } else {
            fan::FAN_CLASS_NOTIF
        };
        let (mode, groups) = match fanotify_init(class) {
            Ok(fd) => (Mode::Privileged, vec![Group { fd, target: None }]),
            Err(e) if !opts.permission && is_permission_error(&e) => (Mode::Fid, Vec::new()),
            Err(e) => {
                return Err(e.context(if opts.permission {
                    "fanotify permission mode needs CAP_SYS_ADMIN in the initial \
                     user namespace; refusing to fall back to notify-only"
                } else {
                    "fanotify unavailable"
                }));
            }
        };
        let mut watcher = Watcher {
            opts,
            mode,
            groups,
            watched: Vec::new(),
            by_ident: HashMap::new(),
            unwatched: Vec::new(),
            homes: Vec::new(),
            app_dirs: HashMap::new(),
            app_links: HashMap::new(),
            app_dirs_capped: false,
            readers: HashMap::new(),
            app_rows: HashMap::new(),
            app_rows_dropped: false,
            summary: Summary::default(),
            out,
        };
        let explicit = !opts.paths.is_empty();
        for target in targets {
            let path = target.path.clone();
            match watcher.watch_target(target) {
                Ok(()) => {}
                Err(e) if explicit => return Err(e),
                Err(_) => watcher.unwatched.push(path),
            }
        }
        Ok(watcher)
    }

    fn watch_target(&mut self, target: Target) -> Result<()> {
        let (pin, id) = Self::pin(&target)?;
        let index = self.watched.len();
        self.attach(index, &target, &pin)?;
        self.by_ident.entry(id).or_insert(index);
        self.watched.push(Watched {
            target,
            ident: id,
            _pin: pin,
        });
        Ok(())
    }

    fn pin(target: &Target) -> Result<(fs::File, Ident)> {
        let pin =
            open_path(&target.path).with_context(|| format!("open {}", target.path.display()))?;
        let id = ident(&pin.metadata()?);
        Ok((pin, id))
    }

    fn attach(&mut self, index: usize, target: &Target, pin: &fs::File) -> Result<()> {
        let is_dir = pin.metadata()?.is_dir();
        let mask = event_mask(self.opts.permission, target.via, is_dir);
        if self.mode == Mode::Privileged && target.via != Via::Device {
            return mark_opened(&self.groups[0].fd, mask, pin, &target.path);
        }
        // One group per target. For devices this is also what keeps the
        // kernel from opening the device to give us an event fd.
        let group = Group {
            fd: fanotify_init(fan::FAN_CLASS_NOTIF | fan::FAN_REPORT_FID)?,
            target: Some(index),
        };
        mark_opened(&group.fd, mask, pin, &target.path)?;
        self.groups.retain(|g| g.target != Some(index));
        self.groups.push(group);
        Ok(())
    }

    /// Start watching apps' files under `homes`.
    fn watch_homes(&mut self, homes: Vec<Home>) {
        self.homes = homes;
        self.refresh_apps();
    }

    /// Mark one folder and everything below it. Marking a folder covers
    /// files that are created or replaced in it later, at once; only a
    /// new folder has to wait for the next refresh.
    fn add_app_dir(&mut self, dir: &Path, home: usize, rel: &str, depth: usize) {
        let mut pending = vec![(dir.to_path_buf(), rel.to_string(), depth)];
        while let Some((dir, rel, depth)) = pending.pop() {
            let uid = self.homes[home].uid;
            // Links are followed, but only to what belongs to the same
            // person: this runs as root, and a link they control must
            // not point the watcher at the rest of the machine.
            let Ok(real) = fs::canonicalize(&dir) else {
                continue;
            };
            let Ok(at) = open_path(&real) else { continue };
            let Ok(meta) = at.metadata() else { continue };
            if !meta.is_dir() || meta.uid() != uid {
                continue;
            }
            let changed = (meta.mtime(), meta.mtime_nsec());
            match self.app_dirs.get_mut(&real) {
                Some(known) if known.changed == changed => continue,
                Some(known) => known.changed = changed,
                None => {
                    if self.app_dirs.len() >= MAX_APP_DIRS || depth > MAX_APP_DEPTH {
                        self.app_dirs_capped = true;
                        continue;
                    }
                    let mask = fan::FAN_OPEN | fan::FAN_ACCESS | fan::FAN_EVENT_ON_CHILD;
                    if mark_opened(&self.groups[0].fd, mask, &at, &real).is_err() {
                        self.unwatched.push(PathBuf::from(format!("~/{rel}")));
                        continue;
                    }
                    self.app_dirs.insert(
                        real.clone(),
                        AppDir {
                            home,
                            rel: rel.clone(),
                            changed,
                            depth,
                        },
                    );
                }
            }
            if rel.is_empty() {
                // The home folder itself: only the files directly in it.
                continue;
            }
            // Listed after marking, so nothing created in between is
            // missed.
            for entry in fs::read_dir(&real).into_iter().flatten().flatten() {
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                let child = format!("{rel}/{}", entry.file_name().to_string_lossy());
                let path = entry.path();
                if kind.is_dir() || (kind.is_symlink() && path.is_dir()) {
                    pending.push((path, child, depth + 1));
                } else if kind.is_symlink() {
                    self.add_app_link(&path, home, child);
                }
            }
        }
    }

    fn add_app_link(&mut self, path: &Path, home: usize, rel: String) {
        let Ok(at) = open_path(path) else { return };
        let Ok(meta) = at.metadata() else { return };
        let id = ident(&meta);
        if !meta.is_file() || meta.uid() != self.homes[home].uid || self.app_links.contains_key(&id)
        {
            return;
        }
        let mask = fan::FAN_OPEN | fan::FAN_ACCESS;
        if self.app_links.len() < MAX_APP_DIRS
            && mark_opened(&self.groups[0].fd, mask, &at, path).is_ok()
        {
            self.app_links.insert(id, (home, rel));
        } else {
            self.app_dirs_capped = true;
        }
    }

    fn refresh_apps(&mut self) {
        for home in 0..self.homes.len() {
            let base = self.homes[home].path.clone();
            if app_files::has_home_level_files() {
                self.add_app_dir(&base, home, "", 0);
            }
            for folder in app_files::APPS.iter().flat_map(|a| a.folders) {
                self.add_app_dir(&base.join(folder), home, folder, 0);
            }
        }
        // An unchanged parent hides a changed child, so every known
        // folder is checked on its own: one stat each, and the rest of
        // the work only where something was added or removed.
        let stale: Vec<(PathBuf, usize, String, usize)> = self
            .app_dirs
            .iter()
            .filter(|(path, dir)| {
                fs::metadata(path).map_or(true, |m| (m.mtime(), m.mtime_nsec()) != dir.changed)
            })
            .map(|(p, d)| (p.clone(), d.home, d.rel.clone(), d.depth))
            .collect();
        for (path, home, rel, depth) in stale {
            if path.is_dir() {
                self.add_app_dir(&path, home, &rel, depth);
            } else {
                self.app_dirs.remove(&path);
            }
        }
    }

    /// Follow files that were replaced (saving usually writes a new
    /// file and renames it over the old one, and the mark stays on the
    /// old one) and devices that appeared since the start.
    fn refresh(&mut self) {
        for index in 0..self.watched.len() {
            let target = self.watched[index].target.clone();
            let now = fs::metadata(&target.path).map(|m| ident(&m));
            if now.is_ok_and(|id| id != self.watched[index].ident)
                && let Ok((pin, id)) = Self::pin(&target)
                && self.attach(index, &target, &pin).is_ok()
            {
                self.by_ident.insert(id, index);
                self.watched[index].ident = id;
                self.watched[index]._pin = pin;
            }
        }
        if self.opts.paths.is_empty()
            && let Ok(Wanted { targets, .. }) = wanted_targets(self.opts, Path::new("/"))
        {
            let known: HashSet<PathBuf> = self
                .watched
                .iter()
                .map(|w| w.target.path.clone())
                .chain(self.unwatched.iter().cloned())
                .collect();
            for target in targets {
                let path = target.path.clone();
                if !known.contains(&path) && self.watch_target(target).is_err() {
                    self.unwatched.push(path);
                }
            }
        }
        if !self.homes.is_empty() {
            self.refresh_apps();
        }
        self.forget_exited_readers();
    }

    fn forget_exited_readers(&mut self) {
        let alive = |key: &(i32, u64)| proc_stat(key.0).is_some_and(|(_, start)| start == key.1);
        if self.readers.len() > MAX_READERS {
            self.readers.retain(|key, state| {
                alive(key)
                    || state
                        .last
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
            });
        }
        if self.app_rows.len() > MAX_APP_ROWS {
            self.app_rows.retain(|(key, _, _), _| alive(key));
            self.app_rows_dropped = true;
        }
    }

    /// Work out what an event is about, from the inode it is on.
    fn identify(&self, group: usize, fd: Option<&fs::File>) -> Option<Hit> {
        let source_hit = |index: usize, resolved: Option<PathBuf>| {
            let target = &self.watched[index].target;
            Hit::Source {
                source: target.source,
                path: target.path.clone(),
                resolved: resolved.filter(|r| *r != target.path),
            }
        };
        let Some(fd) = fd else {
            let index = self.groups.get(group)?.target?;
            return Some(self.as_app_file(source_hit(index, None)));
        };
        let id = ident(&fd.metadata().ok()?);
        let path = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
        if let Some(index) = self.by_ident.get(&id) {
            return Some(self.as_app_file(source_hit(*index, Some(path))));
        }
        if let Some((home, rel)) = self.app_links.get(&id)
            && let Some(owned) = app_files::classify(rel)
        {
            return Some(Hit::App {
                owned,
                home: *home,
                file: id,
            });
        }
        if !self.app_dirs.is_empty() {
            let name = basename(&path)?;
            let in_dir = |dir: &AppDir| {
                let rel = if dir.rel.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", dir.rel)
                };
                match app_files::classify(&rel) {
                    Some(owned) => Hit::App {
                        owned,
                        home: dir.home,
                        file: id,
                    },
                    None => Hit::Ignored,
                }
            };
            if let Some(dir) = path.parent().and_then(|p| self.app_dirs.get(p)) {
                return Some(in_dir(dir));
            }
            // Read through another mount (a container, a sandbox): the
            // path means nothing here, so find the inode by its name.
            if let Some((_, dir)) = self.app_dirs.iter().find(|(dir, _)| {
                fs::symlink_metadata(dir.join(&name)).is_ok_and(|m| ident(&m) == id)
            }) {
                return Some(in_dir(dir));
            }
            // A temporary file in a home folder, already removed.
            if path.to_string_lossy().ends_with(" (deleted)") {
                return Some(Hit::Ignored);
            }
        }
        // A file inside a `--path` folder.
        Some(self.as_app_file(Hit::Source {
            source: watch_sources::source_for(&path),
            path,
            resolved: None,
        }))
    }

    /// A `--path` file with no fingerprint source may still be some
    /// app's own file.
    fn as_app_file(&self, hit: Hit) -> Hit {
        if let Hit::Source {
            source: "unknown",
            path,
            ..
        } = &hit
            && let Some((_, owned)) = app_files::classify_path(path)
        {
            let file = fs::metadata(path).map(|m| ident(&m)).unwrap_or_default();
            return Hit::App {
                owned,
                home: usize::MAX,
                file,
            };
        }
        hit
    }

    fn handle_event(
        &mut self,
        group: usize,
        meta: &fan::EventMetadata,
        self_pid: i32,
    ) -> Result<()> {
        // Permission events must always be answered, even for
        // allowlisted or self reads, or the reader blocks until the
        // group closes. Spike policy: allow everything, measure, deny
        // nothing yet.
        if meta.mask & (fan::FAN_ACCESS_PERM | fan::FAN_OPEN_PERM) != 0 && meta.fd >= 0 {
            let response = fan::Response {
                fd: meta.fd,
                response: fan::FAN_ALLOW,
            };
            let rc = unsafe {
                libc::write(
                    self.groups[group].fd.as_raw_fd(),
                    &response as *const _ as *const libc::c_void,
                    std::mem::size_of::<fan::Response>(),
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("write fanotify permission response");
            }
        }
        // SAFETY: the kernel opened this fd for us with the event.
        let fd = (meta.fd >= 0).then(|| unsafe { fs::File::from_raw_fd(meta.fd) });
        if meta.mask & fan::FAN_Q_OVERFLOW != 0 {
            self.summary.overflows += 1;
            (self.out)(json!({
                "schema": SCHEMA,
                "kind": "watch_overflow",
                "severity": "warning",
                "evidence": "fanotify queue overflow: events were dropped; coverage has a hole",
                "ts_unix": now_unix(),
            }));
            return Ok(());
        }
        // Who first, before a short-lived reader is gone.
        let known_reader = reader_allowlisted(self.opts, self_pid, meta.pid);
        let reader = (!known_reader).then(|| Reader::of(meta.pid));
        let Some(hit) = self.identify(group, fd.as_ref()) else {
            self.gap("an event could not be matched to a file");
            return Ok(());
        };
        drop(fd);
        if matches!(hit, Hit::Ignored) {
            return Ok(());
        }
        let Some(reader) = reader else {
            self.summary.suppressed += 1;
            return Ok(());
        };
        match hit {
            Hit::Source {
                source,
                path,
                resolved,
            } => self.on_source(source, path, resolved, meta.mask, &reader),
            Hit::App { owned, home, file } => {
                self.on_app_file(owned, home, file, meta.mask, &reader)
            }
            Hit::Ignored => {}
        }
        Ok(())
    }

    fn gap(&mut self, evidence: &str) {
        self.summary.gaps += 1;
        // Counted every time, printed once: a file that keeps failing
        // must not flood the log.
        if self.summary.gaps == 1 {
            (self.out)(json!({
                "schema": SCHEMA,
                "kind": "watch_gap",
                "severity": "warning",
                "evidence": evidence,
                "ts_unix": now_unix(),
            }));
        }
    }

    fn print_read(&mut self, warning: bool, event: Value) {
        self.summary.events += 1;
        self.summary.warnings += u64::from(warning);
        let severity = if warning { "warning" } else { "info" };
        (self.out)(merged(
            json!({"schema": SCHEMA, "severity": severity, "ts_unix": now_unix()}),
            event,
        ));
    }

    fn on_source(
        &mut self,
        source: &'static str,
        path: PathBuf,
        resolved: Option<PathBuf>,
        mask: u64,
        reader: &Reader,
    ) {
        let now = Instant::now();
        // A path the operator asked for is never routine to them.
        let routine = self.opts.paths.is_empty() && watch_sources::is_routine(source);
        let mut print = true;
        if routine {
            *self.summary.routine.entry(source).or_default() += 1;
            print = self.opts.show_routine
                && self
                    .readers
                    .entry(reader.key())
                    .or_default()
                    .routine_shown
                    .insert(source);
        }
        if print {
            let mut event = merged(
                json!({
                    "kind": "fingerprint_read",
                    "source": source,
                    "path": path,
                    "mask": mask_names(mask),
                    "permission": self.opts.permission,
                }),
                reader.describe(),
            );
            if let Some(resolved) = resolved {
                event["resolved_path"] = json!(resolved);
            }
            self.print_read(!routine, event);
        }
        // Without a pid (FID mode) reads cannot be added up per process.
        if reader.pid <= 0 || fingerprint::source_by_id(source).is_none() {
            return;
        }
        let state = self.readers.entry(reader.key()).or_default();
        state.last = Some(now);
        state.sources.retain(|_, at| now - *at <= SWEEP_WINDOW);
        let new = state.sources.insert(source, now).is_none();
        let sweep = fingerprint::assess_sweep(state.sources.keys().copied());
        if new && sweep.is_sweep() {
            let sources = fingerprint::distinct_source_ids(state.sources.keys().copied());
            let event = merged(
                json!({
                    "kind": "fingerprint_sweep",
                    "sources": sources,
                    "count": sweep.count,
                    "stable_id_count": sweep.stable_count,
                    "weight": sweep.weight,
                    "window_secs": SWEEP_WINDOW.as_secs(),
                }),
                reader.describe(),
            );
            self.print_read(true, event);
        }
    }

    fn on_app_file(&mut self, owned: Owned, home: usize, file: Ident, mask: u64, reader: &Reader) {
        let owner =
            app_files::owner_match(owned.app, reader.exe.as_deref(), reader.script.as_deref());
        if let Some(owner) = owner {
            *self.summary.owner_reads.entry(owned.app).or_default() += 1;
            // Reading its own files is not news, but who was taken for
            // the owner is: a program posing as the app passes here, and
            // this line is what gives it away.
            let state = self.readers.entry(reader.key()).or_default();
            state.last = Some(Instant::now());
            if state.owner_of.insert(owned.app) {
                (self.out)(merged(
                    json!({
                        "schema": SCHEMA,
                        "kind": "owner_recognized",
                        "severity": "info",
                        "app": owned.app,
                        "basis": owner.basis,
                        "install": owner.install,
                        "ts_unix": now_unix(),
                    }),
                    reader.describe(),
                ));
            }
            return;
        }
        // Context, not an excuse: a helper the app starts can be someone
        // else's code, so what it reads is reported like anyone's.
        let started_by_owner = reader
            .ancestors
            .iter()
            .any(|exe| app_files::owner_match(owned.app, Some(exe), None).is_some());
        let warning = matches!(
            owned.kind,
            app_files::CREDENTIALS | app_files::CONVERSATIONS
        );
        // One line per process and rule: reading a thousand saved
        // conversations is one fact with a count, not a thousand lines.
        // A first actual read after a mere open is news, so it prints.
        let row = self
            .app_rows
            .entry((reader.key(), owned, home))
            .or_default();
        let news = mask & !row.mask != 0;
        row.mask |= mask;
        if row.exe.is_none() {
            row.exe = reader.exe_name();
            row.script = reader.script.as_deref().and_then(basename);
        }
        if row.files.len() < MAX_FILES_PER_ROW {
            row.files.insert(file);
        }
        if news {
            let event = merged(
                json!({
                    "kind": "other_app_read",
                    "source": owned.kind,
                    "app": owned.app,
                    "path": owned.shown(),
                    "home_uid": self.homes.get(home).map(|h| h.uid),
                    "mask": mask_names(mask),
                    "started_by_owner": started_by_owner,
                    "reader_identified": reader.exe.is_some(),
                }),
                reader.describe(),
            );
            self.print_read(warning, event);
        }
    }

    fn announce(&mut self, missing: &[PathBuf], over_limit: usize, apps_unavailable: Option<&str>) {
        let present: BTreeSet<&str> = self.watched.iter().map(|w| w.target.source).collect();
        let default_sources = self.opts.paths.is_empty() && self.opts.set != Set::OtherApps;
        let absent: Vec<&str> = watch_sources::FILES
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| default_sources && !present.contains(id))
            .collect();
        let not_visible: BTreeMap<&str, &str> = watch_sources::NOT_FILES
            .iter()
            .filter(|_| default_sources)
            .copied()
            .collect();
        let apps: Vec<Value> = self
            .homes
            .iter()
            .enumerate()
            .map(|(i, home)| {
                let folders: BTreeSet<&str> = self
                    .app_dirs
                    .values()
                    .filter(|d| d.home == i && d.depth == 0 && !d.rel.is_empty())
                    .map(|d| d.rel.as_str())
                    .collect();
                json!({
                    "home_uid": home.uid,
                    "folders": folders.iter().map(|f| format!("~/{f}")).collect::<Vec<_>>(),
                    "folder_count": self.app_dirs.values().filter(|d| d.home == i).count(),
                })
            })
            .collect();
        if self.mode == Mode::Fid
            || !self.unwatched.is_empty()
            || self.app_dirs_capped
            || apps_unavailable.is_some()
        {
            let evidence = if self.mode == Mode::Fid {
                "CAP_SYS_ADMIN group refused (container/user namespace?); \
                 using FAN_REPORT_FID with one group per path. Notify-only: \
                 permission events unavailable in this mode, and readers \
                 cannot be named. Paths that could not be marked are \
                 listed as unwatched."
            } else {
                "part of the default set is not covered; see unwatched, \
                 over_limit, app_files_capped and app_files_unavailable"
            };
            (self.out)(json!({
                "schema": SCHEMA,
                "kind": "watch_degraded",
                "severity": "warning",
                "mode": self.mode.as_str(),
                "evidence": evidence,
                "unwatched": self.unwatched,
                // How many of those were left out by the limit on files.
                "over_limit": over_limit,
                "app_files_capped": self.app_dirs_capped,
                "app_files_unavailable": apps_unavailable,
                "ts_unix": now_unix(),
            }));
        }
        (self.out)(json!({
            "schema": SCHEMA,
            "kind": "watch_started",
            "mode": self.mode.as_str(),
            "permission": self.opts.permission,
            "paths": self.watched.iter().map(|w| &w.target.path).collect::<Vec<_>>(),
            "sources": present,
            "sources_absent_here": absent,
            "sources_not_visible": not_visible,
            "app_files": apps,
            "unwatched": self.unwatched,
            "missing": missing,
            "pid": std::process::id(),
            "ts_unix": now_unix(),
        }));
    }

    fn finish(mut self) -> Summary {
        let mut rows: Vec<_> = self.app_rows.iter().collect();
        rows.sort_by_key(|((key, owned, home), _)| (*key, *owned, *home));
        let rows: Vec<Value> = rows
            .into_iter()
            .map(|(((pid, _), owned, home), row)| {
                json!({
                    "pid": pid,
                    "exe": row.exe,
                    "script": row.script,
                    "source": owned.kind,
                    "app": owned.app,
                    "path": owned.shown(),
                    "home_uid": self.homes.get(*home).map(|h| h.uid),
                    "files": row.files.len(),
                    "files_capped": row.files.len() >= MAX_FILES_PER_ROW,
                    "mask": mask_names(row.mask),
                })
            })
            .collect();
        (self.out)(json!({
            "schema": SCHEMA,
            "kind": "watch_summary",
            "mode": self.mode.as_str(),
            "events": self.summary.events,
            "warnings": self.summary.warnings,
            "suppressed": self.summary.suppressed,
            "overflows": self.summary.overflows,
            "gaps": self.summary.gaps,
            "routine_reads": self.summary.routine,
            "owner_reads": self.summary.owner_reads,
            "other_app_reads": rows,
            "other_app_reads_incomplete": self.app_rows_dropped,
            "app_files_capped": self.app_dirs_capped,
            "ts_unix": now_unix(),
        }));
        std::mem::take(&mut self.summary)
    }

    fn watch_until_done(&mut self) -> Result<()> {
        let self_pid = std::process::id() as i32;
        let deadline = (self.opts.duration_ms > 0)
            .then(|| Instant::now() + Duration::from_millis(self.opts.duration_ms));
        let mut next_refresh = Instant::now() + REFRESH;
        let mut buf = vec![0u8; 64 * 1024];
        while !STOP.load(Ordering::Relaxed) {
            if Instant::now() >= next_refresh {
                self.refresh();
                next_refresh = Instant::now() + REFRESH;
            }
            let mut timeout_ms = 250;
            if let Some(deadline) = deadline {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                timeout_ms = left.as_millis().clamp(1, 250) as i32;
            }
            let mut pollfds: Vec<libc::pollfd> = self
                .groups
                .iter()
                .map(|g| libc::pollfd {
                    fd: g.fd.as_raw_fd(),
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
            for (group, pollfd) in pollfds.iter().enumerate() {
                if pollfd.revents & libc::POLLIN != 0
                    && self.drain(group, pollfd.fd, &mut buf, self_pid)?
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Read one group until it is empty, or for one refresh interval so
    /// that a busy group cannot starve the rest. True: `max_events`
    /// was reached.
    fn drain(&mut self, group: usize, fd: i32, buf: &mut [u8], self_pid: i32) -> Result<bool> {
        let started = Instant::now();
        while started.elapsed() < REFRESH && !STOP.load(Ordering::Relaxed) {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EAGAIN) => break,
                    Some(libc::EINTR) => continue,
                    Some(libc::EBADF | libc::EFAULT | libc::EINVAL) => {
                        return Err(err).context("read fanotify events");
                    }
                    // The kernel failed to open this one event's file
                    // for us and has dropped the event. One odd file
                    // must not end the watch for everything else.
                    _ => {
                        self.gap(
                            "the kernel could not open an event's file; that read is not described",
                        );
                        continue;
                    }
                }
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
                self.handle_event(group, &meta, self_pid)?;
                offset += event_len;
                if self.opts.max_events > 0 && self.summary.events >= self.opts.max_events {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

/// Run the watch. Returns the summary; the caller maps it to an exit
/// code (0 nothing worth a warning, 2 activity seen, 1 could not
/// watch).
pub fn run(opts: &Opts) -> Result<Summary> {
    stop_on_signals();
    run_to(opts, &mut emit)
}

fn run_to(opts: &Opts, out: &mut dyn FnMut(Value)) -> Result<Summary> {
    if opts.allow_pid.iter().any(|pid| *pid <= 0) {
        bail!("--allow-pid must be a positive pid (0 marks unattributed events, not a reader)");
    }
    require_root(unsafe { libc::geteuid() })?;
    let wanted = wanted_targets(opts, Path::new("/"))?;
    run_targets(opts, wanted, out)
}

fn run_targets(opts: &Opts, wanted: Wanted, out: &mut dyn FnMut(Value)) -> Result<Summary> {
    let Wanted {
        targets,
        over_limit,
        missing,
    } = wanted;
    let wants_apps = opts.paths.is_empty() && opts.set != Set::Fingerprint;
    let mut watcher = Watcher::open(opts, targets, out)?;
    let over_limit_count = over_limit.len();
    watcher.unwatched.extend(over_limit);
    let mut apps_unavailable = None;
    if wants_apps {
        if watcher.mode == Mode::Fid {
            apps_unavailable = Some(
                "readers cannot be named in this mode, so an app reading its \
                 own files would look like any other program",
            );
        } else if opts.permission {
            apps_unavailable = Some("not part of the --permission measurement");
        } else {
            let homes = if opts.homes.is_empty() {
                app_files::homes_from_passwd(
                    &fs::read_to_string("/etc/passwd").context("read /etc/passwd")?,
                )
            } else {
                opts.homes
                    .iter()
                    .map(|dir| {
                        app_files::home_at(dir).with_context(|| {
                            format!("--home {} is not a home folder", dir.display())
                        })
                    })
                    .collect::<Result<_>>()?
            };
            watcher.watch_homes(homes);
        }
    }
    if watcher.watched.is_empty() && watcher.app_dirs.is_empty() {
        bail!(
            "nothing to watch ({} missing, {} could not be marked{}); refusing to report coverage over nothing",
            missing.len(),
            watcher.unwatched.len(),
            apps_unavailable
                .map(|why| format!("; other apps' files: {why}"))
                .unwrap_or_default()
        );
    }
    watcher.announce(&missing, over_limit_count, apps_unavailable);
    watcher.watch_until_done()?;
    Ok(watcher.finish())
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
    fn exit_code_ignores_routine_and_owner_reads() {
        let mut quiet = Summary {
            events: 3,
            ..Summary::default()
        };
        quiet.routine.insert("resolv_conf", 9);
        quiet.owner_reads.insert("claude-code", 9);
        assert!(!quiet.saw_activity());
        quiet.warnings = 1;
        assert!(quiet.saw_activity());
        assert!(
            Summary {
                gaps: 1,
                ..Summary::default()
            }
            .saw_activity()
        );
    }

    /// However many devices a machine has, the default set stays
    /// bounded, and the cut takes routine sources before hardware IDs.
    #[test]
    fn default_set_is_bounded() {
        let s = Scratch::new("bounded");
        s.file("etc/machine-id", "made up\n");
        for i in 0..MAX_DEFAULT_TARGETS + 50 {
            s.file(&format!("sys/bus/pci/devices/{i}/config"), "");
        }
        let wanted = wanted_targets(&Opts::default(), &s.0).unwrap();
        assert_eq!(wanted.targets.len(), MAX_DEFAULT_TARGETS);
        assert_eq!(wanted.targets[0].source, "machine_id");
        // 1 + 2048 + 50 files exist; what does not fit is not forgotten.
        assert_eq!(wanted.over_limit.len(), 51);
        assert!(wanted.over_limit.iter().all(|p| p.ends_with("config")));
    }

    /// Files past the limit are named in the output, never dropped in
    /// silence. Runs without root too, in the fallback mode.
    #[test]
    fn files_past_the_limit_are_listed_as_unwatched() {
        let s = Scratch::new("overlimit");
        let watched = s.file("machine-id", "made up\n");
        if let Err(e) = fanotify_init(fan::FAN_CLASS_NOTIF | fan::FAN_REPORT_FID) {
            eprintln!("skipping: no fanotify here: {e:#}");
            return;
        }
        let left_out = s.file("left-out", "\n");
        let wanted = Wanted {
            targets: vec![Target {
                source: "machine_id",
                path: watched,
                via: Via::File,
            }],
            over_limit: vec![left_out.clone()],
            missing: Vec::new(),
        };
        let opts = Opts {
            set: Set::Fingerprint,
            duration_ms: 50,
            ..Opts::default()
        };
        let mut lines = Vec::new();
        run_targets(&opts, wanted, &mut |line| lines.push(line)).unwrap();
        let degraded = of_kind(&lines, "watch_degraded")[0];
        assert_eq!(degraded["severity"], "warning");
        assert_eq!(degraded["over_limit"], 1);
        for line in [degraded, of_kind(&lines, "watch_started")[0]] {
            assert_eq!(line["unwatched"], json!([left_out]), "{line}");
        }
    }

    #[test]
    fn stat_parsing_survives_odd_process_names() {
        let tail = "S 41 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 1";
        assert_eq!(parse_stat(&format!("7 (cat) {tail}")), Some((41, 987654)));
        assert_eq!(
            parse_stat(&format!("7 (x) R 9 (y)) {tail}")),
            Some((41, 987654))
        );
        assert_eq!(parse_stat("garbage"), None);
    }

    // Live tests. They need root and a kernel that grants the
    // privileged fanotify group; anywhere else they say so and pass.
    // Every reader is a made-up app (a renamed copy of the shell), every
    // file is fake, and every home folder is a scratch one.

    fn live() -> bool {
        let ok = unsafe { libc::geteuid() } == 0 && fanotify_init(fan::FAN_CLASS_NOTIF).is_ok();
        if !ok {
            eprintln!("skipping live fanotify test: no privileged fanotify here");
        }
        ok
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("bhote-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Scratch(fs::canonicalize(dir).unwrap())
        }

        fn file(&self, rel: &str, text: &str) -> PathBuf {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path
        }

        /// A made-up app: the system shell under another name.
        fn app(&self, rel: &str) -> PathBuf {
            let path = self.file(rel, "");
            fs::copy(fs::canonicalize("/bin/sh").unwrap(), &path).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Read one line of each file inside the app itself, then stay
    /// alive long enough to be identified. Returns the app's pid.
    fn read_with(app: &Path, files: &[&Path]) -> i64 {
        let mut command = std::process::Command::new(app);
        command
            .arg("-c")
            .arg("for f in \"$@\"; do read -r line < \"$f\"; done; sleep 0.4; :")
            .arg("made-up-app")
            .args(files);
        // Another test's fork can briefly hold a just-written copy open.
        let mut child = loop {
            match command.spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                started => break started.unwrap(),
            }
        };
        let pid = child.id();
        child.wait().unwrap();
        pid.into()
    }

    /// Run a watch, act once it has started, return its output.
    fn observe(
        opts: Opts,
        targets: Option<Vec<Target>>,
        act: impl FnOnce() + Send + 'static,
    ) -> (Vec<Value>, Summary) {
        let (started, go) = std::sync::mpsc::channel();
        let actor = std::thread::spawn(move || {
            go.recv().unwrap();
            act();
        });
        let mut seen = Vec::new();
        let mut out = |line: Value| {
            if line["kind"] == "watch_started" {
                started.send(()).unwrap();
            }
            seen.push(line);
        };
        let summary = match targets {
            Some(targets) => {
                let wanted = Wanted {
                    targets,
                    ..Wanted::default()
                };
                run_targets(&opts, wanted, &mut out)
            }
            None => run_to(&opts, &mut out),
        }
        .unwrap();
        actor.join().unwrap();
        (seen, summary)
    }

    fn of_kind<'a>(lines: &'a [Value], kind: &str) -> Vec<&'a Value> {
        lines.iter().filter(|l| l["kind"] == kind).collect()
    }

    /// The bug this guards: the kernel reports `/sys/class/net/lo/address`
    /// as `/sys/devices/virtual/net/lo/address`, and the event came out
    /// as `unknown`.
    #[test]
    fn live_real_sysfs_read_keeps_its_name() {
        let path = PathBuf::from("/sys/class/net/lo/address");
        if !live() || !path.exists() {
            return;
        }
        let target = path.clone();
        let (lines, summary) = observe(
            Opts {
                paths: vec![path],
                duration_ms: 5_000,
                max_events: 1,
                ..Opts::default()
            },
            None,
            move || {
                read_with(Path::new("/bin/sh"), &[&target]);
            },
        );
        let read = of_kind(&lines, "fingerprint_read")[0];
        assert_eq!(read["source"], "mac_address", "{read}");
        assert_eq!(read["path"], "/sys/class/net/lo/address");
        assert_eq!(read["resolved_path"], "/sys/devices/virtual/net/lo/address");
        assert_eq!(summary.warnings, 1);
    }

    /// The same for hardware this machine may not have: a small tree
    /// shaped like sysfs, class links and all.
    #[test]
    fn live_every_linked_device_read_keeps_its_name() {
        if !live() {
            return;
        }
        let s = Scratch::new("sysfs");
        let mut expected = Vec::new();
        for (class, device, file, source) in [
            ("net/eth9", "pci0/net/eth9", "address", "mac_address"),
            ("dmi/id", "virtual/dmi/id", "product_uuid", "dmi"),
            (
                "drm/card0-DP-1",
                "pci0/drm/card0/card0-DP-1",
                "edid",
                "display_edid",
            ),
            (
                "power_supply/BAT0",
                "acpi/power_supply/BAT0",
                "serial_number",
                "battery",
            ),
            ("tpm/tpm0", "platform/tpm/tpm0", "tpm_version_major", "tpm"),
            ("block/dm-0", "virtual/block/dm-0", "dm/uuid", "luks_uuid"),
            (
                "block/nvme0n1",
                "pci0/nvme/nvme0/nvme0n1",
                "wwid",
                "block_device",
            ),
        ] {
            let real = s.file(&format!("sys/devices/{device}/{file}"), "made up\n");
            let link = s.0.join("sys/class").join(class);
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(s.0.join("sys/devices").join(device), &link).unwrap();
            expected.push((source, link.join(file), real));
        }
        let (targets, _) = watch_sources::default_targets(&s.0);
        assert_eq!(targets.len(), expected.len(), "{targets:?}");
        let files: Vec<PathBuf> = expected.iter().map(|(_, _, real)| real.clone()).collect();
        let (lines, _) = observe(
            Opts {
                set: Set::Fingerprint,
                duration_ms: 1_200,
                ..Opts::default()
            },
            Some(targets),
            move || {
                let files: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
                read_with(Path::new("/bin/sh"), &files);
            },
        );
        for (source, link, real) in expected {
            let read = of_kind(&lines, "fingerprint_read")
                .into_iter()
                .find(|l| l["resolved_path"] == json!(real))
                .unwrap_or_else(|| panic!("no event for {source}"));
            assert_eq!(read["source"], source);
            assert_eq!(read["path"], json!(link));
        }
        // Three or more hardware IDs in one process is a sweep.
        assert!(!of_kind(&lines, "fingerprint_sweep").is_empty());
    }

    /// Default set, real machine: one innocent program that looks up a
    /// name and the time stays out of the warnings, and one that adds
    /// hardware IDs to the same reads does not.
    #[test]
    fn live_routine_reads_warn_only_as_part_of_a_sweep() {
        let ids = ["/etc/machine-id", "/proc/sys/kernel/random/boot_id"];
        let everyday = ["/etc/hosts", "/proc/cpuinfo", "/proc/meminfo"];
        if !live() || !ids.iter().chain(&everyday).all(|p| Path::new(p).exists()) {
            return;
        }
        let pids = std::sync::Arc::new(std::sync::Mutex::new((0, 0)));
        let shared = pids.clone();
        let (lines, summary) = observe(
            Opts {
                set: Set::Fingerprint,
                duration_ms: 2_000,
                ..Opts::default()
            },
            None,
            move || {
                let plain: Vec<&Path> = everyday.iter().map(Path::new).collect();
                let sweep: Vec<&Path> = ids.iter().chain(&everyday).map(Path::new).collect();
                let sh = Path::new("/bin/sh");
                *shared.lock().unwrap() = (read_with(sh, &plain), read_with(sh, &sweep));
            },
        );
        let (innocent, sweeper) = *pids.lock().unwrap();
        assert!(
            !lines.iter().any(|l| l["pid"] == innocent),
            "routine reads must not print: {lines:?}"
        );
        assert!(summary.routine["cpuinfo"] >= 2, "{:?}", summary.routine);
        let sweeps = of_kind(&lines, "fingerprint_sweep");
        let last = sweeps.iter().rfind(|l| l["pid"] == sweeper).unwrap();
        for id in ["machine_id", "boot_id", "hosts_file", "cpuinfo", "meminfo"] {
            assert!(
                last["sources"].as_array().unwrap().contains(&json!(id)),
                "{id}: {last}"
            );
        }
    }

    /// A made-up app reads another app's login, settings and saved
    /// conversation; the owner reads the same files.
    #[test]
    fn live_other_apps_files_are_split_and_owners_are_not_flagged() {
        if !live() {
            return;
        }
        let s = Scratch::new("apps");
        let secret = "FAKE-TOKEN-DO-NOT-LOG";
        let login = s.file("home/.claude/.credentials.json", secret);
        let account = s.file("home/.claude.json", secret);
        let settings = s.file("home/.claude/settings.json", "{}\n");
        let chat = s.file("home/.claude/projects/-secret-plan/one.jsonl", "hi\n");
        let codex = s.file("home/.codex/auth.json", secret);
        let unrelated = s.file("home/.bashrc", "\n");
        let odd = s.file("home/.claude/something-new/x", "\n");
        let home = s.0.join("home");
        let owner = s.app("home/.local/share/claude/versions/9.9.9");
        let reader = s.app("bin/parcelpal");
        let new_chat = home.join(".claude/projects/-secret-plan/two.jsonl");
        let pids = std::sync::Arc::new(std::sync::Mutex::new((0, 0)));
        let shared = pids.clone();
        let (lines, summary) = observe(
            Opts {
                set: Set::OtherApps,
                homes: vec![home],
                duration_ms: 2_000,
                ..Opts::default()
            },
            None,
            move || {
                // Created and replaced after the start.
                fs::write(&new_chat, "later\n").unwrap();
                let fresh = account.with_extension("tmp");
                fs::write(&fresh, secret).unwrap();
                fs::rename(&fresh, &account).unwrap();
                let own: [&Path; 3] = [&login, &settings, &chat];
                let all: [&Path; 8] = [
                    &login, &account, &settings, &chat, &new_chat, &codex, &unrelated, &odd,
                ];
                *shared.lock().unwrap() = (read_with(&owner, &own), read_with(&reader, &all));
            },
        );
        let (owner, reader) = *pids.lock().unwrap();
        let text = json!(lines).to_string();
        assert!(!text.contains(secret), "contents must never be logged");
        assert!(!text.contains("secret-plan"), "project names must not leak");
        assert!(
            !text.contains(".bashrc"),
            "unrelated files are not reported"
        );

        let reads = of_kind(&lines, "other_app_read");
        assert!(reads.iter().all(|l| l["pid"] != owner), "{reads:?}");
        assert!(summary.owner_reads["claude-code"] >= 3);
        let recognized = of_kind(&lines, "owner_recognized");
        assert_eq!(recognized.len(), 1, "{recognized:?}");
        assert_eq!(recognized[0]["exe"], "9.9.9");
        // A scratch folder sits under /tmp, which others can write to.
        assert_eq!(recognized[0]["install"], "user");

        for (path, kind, app, severity) in [
            (
                "~/.claude/.credentials.json",
                app_files::CREDENTIALS,
                "claude-code",
                "warning",
            ),
            (
                "~/.claude.json",
                app_files::CREDENTIALS,
                "claude-code",
                "warning",
            ),
            (
                "~/.codex/auth.json",
                app_files::CREDENTIALS,
                "codex",
                "warning",
            ),
            (
                "~/.claude/settings.json",
                app_files::SETTINGS,
                "claude-code",
                "info",
            ),
            (
                "~/.claude/projects/*",
                app_files::CONVERSATIONS,
                "claude-code",
                "warning",
            ),
            (
                "~/.claude/(other)",
                app_files::UNLISTED,
                "claude-code",
                "info",
            ),
        ] {
            let read = reads
                .iter()
                .find(|l| l["path"] == path)
                .unwrap_or_else(|| panic!("no event for {path}: {reads:?}"));
            assert_eq!(
                (&read["source"], &read["app"], &read["severity"]),
                (&json!(kind), &json!(app), &json!(severity)),
                "{path}"
            );
            assert_eq!(read["exe"], "parcelpal");
            assert_eq!(read["pid"], reader);
        }
        let summary = of_kind(&lines, "watch_summary")[0];
        let chats = summary["other_app_reads"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == "~/.claude/projects/*")
            .unwrap();
        assert_eq!(chats["files"], 2, "the later transcript counts too");
    }

    /// Links into and out of an app's folder: a linked settings file is
    /// still seen, and a link cannot aim the watcher at someone else's
    /// files. A named pipe in the folder cannot hang it.
    #[test]
    fn live_links_and_pipes_in_a_home_folder() {
        if !live() {
            return;
        }
        let s = Scratch::new("links");
        let dotfile = s.file("home/dotfiles/CLAUDE.md", "notes\n");
        let skill = s.file("home/dotfiles/skills/deploy/SKILL.md", "steps\n");
        s.file("home/.claude/settings.json", "{}\n");
        let foreign = s.file("other/private.txt", "x\n");
        let home = s.0.join("home");
        let link = |to: PathBuf, at: &str| {
            std::os::unix::fs::symlink(to, home.join(".claude").join(at)).unwrap();
        };
        link(dotfile.clone(), "CLAUDE.md");
        link(home.join("dotfiles/skills"), "skills");
        link(s.0.join("other"), "plugins");
        // Give the "other person's" folder and file another owner.
        for p in [s.0.join("other"), foreign.clone()] {
            std::os::unix::fs::chown(&p, Some(12_345), None).unwrap();
        }
        let pipe = home.join(".claude/pipe");
        let c_pipe = CString::new(pipe.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_pipe.as_ptr(), 0o600) }, 0);
        let reader = s.app("bin/parcelpal");
        let (lines, _) = observe(
            Opts {
                set: Set::OtherApps,
                homes: vec![home],
                duration_ms: 1_800,
                ..Opts::default()
            },
            None,
            move || {
                // Open and close the pipe without waiting for a writer.
                drop(
                    fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(&pipe),
                );
                read_with(&reader, &[&dotfile, &skill, &foreign]);
            },
        );
        let paths: Vec<&str> = of_kind(&lines, "other_app_read")
            .iter()
            .filter(|l| l["exe"] == "parcelpal")
            .map(|l| l["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"~/.claude/CLAUDE.md"), "{paths:?}");
        assert!(paths.contains(&"~/.claude/skills/*"), "{paths:?}");
        assert!(!paths.contains(&"~/.claude/plugins/*"), "{paths:?}");
    }

    /// Saving usually writes a new file over the old name, which leaves
    /// the mark on the old one. The watch has to move with the name.
    #[test]
    fn live_watch_survives_replaced_files() {
        if !live() {
            return;
        }
        let s = Scratch::new("replace");
        let path = s.file("machine-id", "one\n");
        let target = path.clone();
        let (lines, _) = observe(
            Opts {
                paths: vec![path],
                duration_ms: 4_000,
                max_events: 1,
                ..Opts::default()
            },
            None,
            move || {
                let fresh = target.with_extension("new");
                fs::write(&fresh, "two\n").unwrap();
                fs::rename(&fresh, &target).unwrap();
                std::thread::sleep(REFRESH + Duration::from_millis(500));
                read_with(Path::new("/bin/sh"), &[&target]);
            },
        );
        let read = of_kind(&lines, "fingerprint_read")[0];
        assert_eq!(read["source"], "machine_id", "{read}");
    }
}
