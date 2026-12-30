//! The `ProcSource` seam: everything above this file talks to "a /proc-shaped directory of
//! PIDs", never to the filesystem directly. That's what lets tests point at
//! `tests/fixtures/proc/` instead of the real `/proc` — no root, no live system, no
//! nondeterminism from whatever happens to be running on the test box.
//!
//! System-wide health reads (CPU/Memory/Disk/Network) and optional `/sys` probes (Temp/GPU)
//! live on the same trait so fixture tests stay root-free.

use std::ffi::CString;
use std::io;
use std::path::PathBuf;

/// A source of `/proc/[pid]/*`-shaped data plus system-wide health signals. Implemented by
/// [`FsProcSource`] for both the real `/proc`+`/sys` and fixture trees.
pub trait ProcSource {
    /// PIDs currently visible under this source — i.e. immediate subdirectories whose name
    /// is a bare integer, mirroring `/proc`'s mix of PID and non-PID entries (`self`,
    /// `sys`, `net`, ...).
    fn pids(&self) -> io::Result<Vec<u32>>;

    /// Raw contents of `/proc/[pid]/stat`.
    fn stat(&self, pid: u32) -> io::Result<String>;

    /// Raw contents of `/proc/[pid]/status`.
    fn status(&self, pid: u32) -> io::Result<String>;

    /// Read the target of `/proc/[pid]/exe`. Callers must tolerate permission and lifecycle
    /// failures; an unavailable executable is valid identity evidence.
    fn exe(&self, _pid: u32) -> io::Result<PathBuf> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "executable identity is unavailable from this source",
        ))
    }

    /// Raw contents of `/proc/[pid]/cgroup`. Callers must tolerate this failing even for a
    /// PID that was just listed — the process can exit between the directory listing and
    /// this read, same as any other `/proc` race.
    fn cgroup(&self, pid: u32) -> io::Result<String>;

    /// Inode numbers of the socket file descriptors this PID holds — the targets of
    /// `/proc/[pid]/fd/*` symlinks that look like `socket:[inode]`. This is the OBS join
    /// key that lets the socket table (`crate::socket`) attribute connections to processes,
    /// the same technique `ss`/`lsof` use. Callers must tolerate failures: a permission-
    /// denied fd walk or a PID that exited mid-walk is "no sockets attributable", not an
    /// error. Default: unsupported (sources that never walk fd).
    fn socket_fd_inodes(&self, _pid: u32) -> io::Result<Vec<u64>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "socket fd inode walk is unavailable from this source",
        ))
    }

    /// Raw contents of `/proc/[pid]/io` (OBS). Callers must tolerate failure: an
    /// unreadable file (permission boundary, PID exited mid-walk) means "no I/O attributable",
    /// never a fabricated zero. Default: unsupported (sources that never read per-process io).
    fn process_io(&self, _pid: u32) -> io::Result<String> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "per-process io counters are unavailable from this source",
        ))
    }

    /// Raw contents of `/proc/[pid]/maps` (OBS). Callers must tolerate failure: an
    /// unreadable file (permission boundary, PID exited mid-walk) means "no mappings
    /// attributable", never a fabricated empty map set. Default: unsupported (sources that
    /// never read per-process maps).
    fn maps(&self, _pid: u32) -> io::Result<String> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "per-process memory maps are unavailable from this source",
        ))
    }

    /// Raw contents of `/proc/uptime` (OBS): seconds since boot, the clock a process's
    /// `start_time` ticks are relative to, so runtime = uptime - start. Default: unsupported
    /// (runtimes then render as unavailable, never a guess).
    fn uptime(&self) -> io::Result<String> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "uptime is unavailable from this source",
        ))
    }

    /// Raw bytes of `/proc/[pid]/environ` (OBS, NUL-separated `KEY=VALUE`). Readable only
    /// for the caller's own processes without privilege; callers must tolerate failure (it is
    /// counted as skipped, never fatal and never root-gated). Default: unsupported.
    fn environ(&self, _pid: u32) -> io::Result<Vec<u8>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "process environment is unavailable from this source",
        ))
    }

    /// Raw contents of system-wide `/proc/stat` (not a per-PID file — same name, different
    /// root). Its first line is the aggregate `cpu ...` tick counters `health::HealthEngine`
    /// deltas across two samples to get a utilization rate; per-core `cpuN` lines are present
    /// too but unused here (see `health::parse`).
    fn proc_stat_all(&self) -> io::Result<String>;

    /// Raw contents of system-wide `/proc/meminfo`. `health::HealthEngine` reads `MemTotal`/
    /// `MemAvailable` from it — a level, not a delta, so (unlike `proc_stat_all`) a single
    /// read is enough.
    fn meminfo(&self) -> io::Result<String>;

    /// Raw contents of `/proc/net/dev` (interface rx/tx byte and error counters).
    fn net_dev(&self) -> io::Result<String>;

    /// Root filesystem capacity as fixture-friendly text (`TotalKb:` / `AvailableKb:` lines).
    /// Live [`FsProcSource`] synthesizes this from `statvfs("/")`; fixtures ship a file.
    fn fs_usage(&self) -> io::Result<String>;

    /// Millidegree Celsius readings from hwmon `temp*_input` nodes under the sys root.
    /// Empty `Ok(vec![])` means "no sensors found" (caller maps to Unavailable) — distinct
    /// from `Err` (sys root missing / unreadable).
    fn hwmon_temp_inputs(&self) -> io::Result<Vec<u32>>;

    /// First readable GPU busy percentage from known DRM sysfs paths, if any.
    fn gpu_busy_percent(&self) -> io::Result<Option<u32>>;
}

/// Filesystem-backed [`ProcSource`] — either the real `/proc`+`/sys` ([`FsProcSource::live`])
/// or synthetic fixture trees ([`FsProcSource::new`] / [`FsProcSource::with_sys`]).
pub struct FsProcSource {
    root: PathBuf,
    sys_root: PathBuf,
    /// When true, `fs_usage` uses live `statvfs("/")` instead of reading `fs_usage` under root.
    live_fs: bool,
}

impl FsProcSource {
    /// A `/proc`-shaped source rooted at an arbitrary directory (fixtures in tests). Sys
    /// probes default to `<root>/../sys` if that exists, else a non-existent sibling path
    /// (so Temp/GPU stay Unavailable unless [`Self::with_sys`] is used).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let sibling_sys = root
            .parent()
            .map(|p| p.join("sys"))
            .unwrap_or_else(|| PathBuf::from("sys"));
        Self {
            root,
            sys_root: sibling_sys,
            live_fs: false,
        }
    }

    /// Override the sysfs root (fixtures: `tests/fixtures/sys`).
    pub fn with_sys(mut self, sys_root: impl Into<PathBuf>) -> Self {
        self.sys_root = sys_root.into();
        self
    }

    /// The real, live `/proc` and `/sys` on this machine.
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/proc"),
            sys_root: PathBuf::from("/sys"),
            live_fs: true,
        }
    }

    fn pid_path(&self, pid: u32, leaf: &str) -> PathBuf {
        self.root.join(pid.to_string()).join(leaf)
    }

    fn live_fs_usage_text() -> io::Result<String> {
        let path = CString::new("/").expect("static path");
        // SAFETY: `statvfs` writes into a zeroed `statvfs` we own; `path` is a valid C string.
        let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(path.as_ptr(), &mut buf) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let frsize = buf.f_frsize as u64;
        let total_kb = (buf.f_blocks as u64).saturating_mul(frsize) / 1024;
        let available_kb = (buf.f_bavail as u64).saturating_mul(frsize) / 1024;
        Ok(format!(
            "TotalKb: {total_kb}\nAvailableKb: {available_kb}\n"
        ))
    }
}

/// Parse a `socket:[inode]` fd symlink target, returning the inode number. Anything that is
/// not exactly that shape (pipes, files, `anon_inode:*`, …) yields `None` and is skipped.
fn parse_socket_inode(target: &std::path::Path) -> Option<u64> {
    let raw = target.to_str()?;
    let rest = raw.strip_prefix("socket:[")?;
    let digits = rest.strip_suffix(']')?;
    digits.parse().ok()
}

impl ProcSource for FsProcSource {
    fn pids(&self) -> io::Result<Vec<u32>> {
        let mut pids = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if !is_dir {
                continue;
            }
            if let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            {
                pids.push(pid);
            }
        }
        pids.sort_unstable();
        Ok(pids)
    }

    fn stat(&self, pid: u32) -> io::Result<String> {
        std::fs::read_to_string(self.pid_path(pid, "stat"))
    }

    fn status(&self, pid: u32) -> io::Result<String> {
        std::fs::read_to_string(self.pid_path(pid, "status"))
    }

    fn exe(&self, pid: u32) -> io::Result<PathBuf> {
        std::fs::read_link(self.pid_path(pid, "exe"))
    }

    fn cgroup(&self, pid: u32) -> io::Result<String> {
        std::fs::read_to_string(self.pid_path(pid, "cgroup"))
    }

    fn socket_fd_inodes(&self, pid: u32) -> io::Result<Vec<u64>> {
        let mut inodes = Vec::new();
        for entry in std::fs::read_dir(self.pid_path(pid, "fd"))? {
            let entry = entry?;
            // Only regular symlinks matter; non-socket fds (pipes, files, …) simply don't
            // match the `socket:[inode]` pattern and are skipped.
            if let Ok(target) = std::fs::read_link(entry.path())
                && let Some(inode) = parse_socket_inode(&target) {
                    inodes.push(inode);
                }
        }
        inodes.sort_unstable();
        Ok(inodes)
    }

    fn process_io(&self, pid: u32) -> io::Result<String> {
        std::fs::read_to_string(self.pid_path(pid, "io"))
    }

    fn maps(&self, pid: u32) -> io::Result<String> {
        std::fs::read_to_string(self.pid_path(pid, "maps"))
    }

    fn uptime(&self) -> io::Result<String> {
        std::fs::read_to_string(self.root.join("uptime"))
    }

    fn environ(&self, pid: u32) -> io::Result<Vec<u8>> {
        std::fs::read(self.pid_path(pid, "environ"))
    }

    fn proc_stat_all(&self) -> io::Result<String> {
        std::fs::read_to_string(self.root.join("stat"))
    }

    fn meminfo(&self) -> io::Result<String> {
        std::fs::read_to_string(self.root.join("meminfo"))
    }

    fn net_dev(&self) -> io::Result<String> {
        std::fs::read_to_string(self.root.join("net").join("dev"))
    }

    fn fs_usage(&self) -> io::Result<String> {
        if self.live_fs {
            Self::live_fs_usage_text()
        } else {
            std::fs::read_to_string(self.root.join("fs_usage"))
        }
    }

    fn hwmon_temp_inputs(&self) -> io::Result<Vec<u32>> {
        let hwmon = self.sys_root.join("class").join("hwmon");
        if !hwmon.is_dir() {
            return Ok(Vec::new());
        }
        let mut temps = Vec::new();
        for entry in std::fs::read_dir(&hwmon)? {
            let entry = entry?;
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            for file in std::fs::read_dir(entry.path())? {
                let file = file?;
                let name = file.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("temp") && name.ends_with("_input")
                    && let Ok(raw) = std::fs::read_to_string(file.path())
                        && let Ok(v) = raw.trim().parse::<u32>() {
                            temps.push(v);
                        }
            }
        }
        Ok(temps)
    }

    fn gpu_busy_percent(&self) -> io::Result<Option<u32>> {
        let drm = self.sys_root.join("class").join("drm");
        if !drm.is_dir() {
            return Ok(None);
        }
        // Prefer cardN (not renderD*) device/gpu_busy_percent (AMD); also try card*/device
        // paths that expose a bare gpu_busy_percent.
        let mut candidates: Vec<PathBuf> = Vec::new();
        for entry in std::fs::read_dir(&drm)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("card") || name.contains('-') {
                continue;
            }
            candidates.push(entry.path().join("device").join("gpu_busy_percent"));
        }
        candidates.sort();
        for path in candidates {
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(v) = raw.trim().parse::<u32>() {
                    return Ok(Some(v));
                }
        }
        Ok(None)
    }
}
