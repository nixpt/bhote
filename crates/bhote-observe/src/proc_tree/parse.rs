//! Parsing for the three `/proc/[pid]/*` files this crate reads. Kept free of I/O — every
//! function here takes an already-read `&str` and returns parsed data or `None`, so it's
//! testable with inline string literals as well as fixture files.

/// The fields we care about from `/proc/[pid]/stat`. See `man 5 proc`.
pub(crate) struct StatFields {
    pub comm: String,
    pub ppid: u32,
    pub utime: u64,
    pub stime: u64,
    /// Field 22: process start time in clock ticks since system boot.
    pub start_time_ticks: Option<u64>,
}

/// Parse `/proc/[pid]/stat`.
///
/// Field 2 (`comm`) is parenthesized and can itself contain spaces and parentheses (a
/// process can `prctl(PR_SET_NAME, ...)` to basically anything) — the kernel's own
/// documented-safe approach is to split on the *last* `)` in the line, not the first, so
/// that's what this does too.
pub(crate) fn parse_stat(raw: &str) -> Option<StatFields> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    if close < open {
        return None;
    }
    let comm = raw[open + 1..close].to_string();

    // Everything after `)` is space-separated, starting at field 3 (`state`). Index 0 here
    // is therefore `state`, index 1 is `ppid`, index 11 is `utime`, index 12 is `stime`.
    let fields: Vec<&str> = raw[close + 1..].split_whitespace().collect();
    let ppid: u32 = fields.get(1)?.parse().ok()?;
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    // Field 22 is index 19 after the state field (field 3 at index 0).
    let start_time_ticks = fields.get(19).and_then(|value| value.parse().ok());

    Some(StatFields {
        comm,
        ppid,
        utime,
        stime,
        start_time_ticks,
    })
}

/// Parse the real UID from `/proc/[pid]/status`.
pub(crate) fn parse_uid(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Parse `/proc/[pid]/maps` (OBS).
///
/// Each line is `start-end perms offset dev inode [pathname]` — only the first five
/// whitespace fields are structural; the pathname is optional and may itself contain spaces
/// (`/opt/My App/lib.so`), so everything after the fifth field is joined verbatim. Kernel
/// output is always well-formed, so `None` means "unreadable" in the caller's eyes — an
/// honest absence, never a fabricated map set.
pub fn parse_process_maps(raw: &str) -> Option<Vec<super::types::MemoryMap>> {
    let mut maps = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let range = fields.next()?;
        let perms = fields.next()?;
        let offset = fields.next()?;
        let _dev = fields.next()?;
        let _inode = fields.next()?;
        let pathname = fields.collect::<Vec<_>>().join(" ");
        let (start, end) = range.split_once('-')?;
        maps.push(super::types::MemoryMap {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
            perms: perms.to_string(),
            offset: u64::from_str_radix(offset, 16).ok()?,
            pathname,
        });
    }
    Some(maps)
}

pub(crate) fn parse_vm_rss_kb(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let digits = rest.split_whitespace().next()?;
            return digits.parse().ok();
        }
    }
    None
}

/// Parse `/proc/[pid]/io` (OBS). The file is a fixed set of `key: value` lines; a
/// partial or malformed file yields `None` — never a fabricated partial counter.
pub(crate) fn parse_process_io(raw: &str) -> Option<super::types::ProcessIo> {
    let mut io = super::types::ProcessIo::default();
    let mut saw_read = false;
    let mut saw_write = false;
    for line in raw.lines() {
        let (key, value) = line.split_once(':')?;
        let parsed = value.trim().parse::<u64>().ok()?;
        match key.trim() {
            "rchar" => io.rchar = parsed,
            "wchar" => io.wchar = parsed,
            "read_bytes" => {
                io.read_bytes = parsed;
                saw_read = true;
            }
            "write_bytes" => {
                io.write_bytes = parsed;
                saw_write = true;
            }
            "cancelled_write_bytes" => io.cancelled_write_bytes = parsed,
            _ => {}
        }
    }
    // The kernel-accounted pair is the headline: without both, the read is partial or
    // truncated — report nothing rather than fabricate a measured zero.
    (saw_read && saw_write).then_some(io)
}

/// Parse the cgroup v2 unified-hierarchy line out of `/proc/[pid]/cgroup`: `0::/path`.
/// M0 is unified-hierarchy only (see ticket non-goals) — a v1/hybrid line (`N:controller:/path`
/// with `N != 0`) is deliberately not matched here.
pub(crate) fn parse_cgroup_v2(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            return Some(path.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_stat_line() {
        let raw = "100 (bash) S 1 100 100 0 -1 4194560 10 0 0 0 50 10 0 0 20 0 1 0 999 0 0 0";
        let fields = parse_stat(raw).unwrap();
        assert_eq!(fields.comm, "bash");
        assert_eq!(fields.ppid, 1);
        assert_eq!(fields.utime, 50);
        assert_eq!(fields.stime, 10);
        assert_eq!(fields.start_time_ticks, Some(999));
    }

    #[test]
    fn parses_stat_line_with_parens_and_spaces_in_comm() {
        // Real-world case: (sd-pam) is itself a process name that already contains parens.
        let raw = "300 ((sd-pam)) S 100 100 1 0 -1 1077936128 0 0 0 0 5 2 0 0 20 0 1 0 0 0 0 0";
        let fields = parse_stat(raw).unwrap();
        assert_eq!(fields.comm, "(sd-pam)");
        assert_eq!(fields.ppid, 100);
        assert_eq!(fields.utime, 5);
        assert_eq!(fields.stime, 2);
        assert_eq!(fields.start_time_ticks, Some(0));
    }

    #[test]
    fn stat_missing_fields_is_none() {
        assert!(parse_stat("1 (systemd) S 0").is_none());
        assert!(parse_stat("no parens here").is_none());
    }

    #[test]
    fn parses_uid() {
        assert_eq!(
            parse_uid("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_uid("Name:\tbash\n"), None);
    }

    #[test]
    fn parses_vm_rss() {
        let raw = "Name:\tbash\nVmPeak:\t    2048 kB\nVmRSS:\t    1024 kB\nThreads:\t1\n";
        assert_eq!(parse_vm_rss_kb(raw), Some(1024));
    }

    #[test]
    fn vm_rss_absent_is_none() {
        let raw = "Name:\tkworker\n";
        assert_eq!(parse_vm_rss_kb(raw), None);
    }

    #[test]
    fn parses_process_io_all_counters() {
        let raw = "rchar: 1000\nwchar: 2000\nsyscr: 5\nsyscw: 7\nread_bytes: 3000\nwrite_bytes: 4000\ncancelled_write_bytes: 500\n";
        let io = parse_process_io(raw).unwrap();
        assert_eq!(io.rchar, 1000);
        assert_eq!(io.wchar, 2000);
        assert_eq!(io.read_bytes, 3000);
        assert_eq!(io.write_bytes, 4000);
        assert_eq!(io.cancelled_write_bytes, 500);
    }

    #[test]
    fn parse_process_io_garbage_is_none() {
        // A line without ':' is a structurally invalid io file — parse must fail, not
        // silently produce partial counters.
        assert_eq!(parse_process_io("not an io file"), None);
        assert_eq!(parse_process_io("rchar: 1\nread_bytes\n"), None);
    }

    #[test]
    fn parse_process_io_empty_is_none() {
        // An empty/blank file means a truncated or vanished read, not "zero bytes accounted"
        // — reporting nothing is the honest choice (the kernel-accounted pair is absent).
        assert_eq!(parse_process_io(""), None);
        assert_eq!(parse_process_io("rchar: 1000\nwchar: 2000\n"), None);
    }

    #[test]
    fn parses_cgroup_v2_unified_line() {
        let raw = "0::/user.slice/user-1000.slice/session-1.scope\n";
        assert_eq!(
            parse_cgroup_v2(raw).as_deref(),
            Some("/user.slice/user-1000.slice/session-1.scope")
        );
    }

    #[test]
    fn ignores_v1_hybrid_lines() {
        // M0 is v2-unified only (ticket non-goal) -- a v1 line (nonzero hierarchy ID) with
        // no "0::" line present must not match.
        let raw = "1:cpu,cpuacct:/user.slice\n2:memory:/user.slice\n";
        assert_eq!(parse_cgroup_v2(raw), None);
    }

    #[test]
    fn parses_maps_lines_with_pathname_and_anon() {
        let raw = "\
55f1a3b00000-55f1a3c00000 r-xp 00000000 00:1e 12345                   /usr/bin/lightdm
7f0000000000-7f0000100000 r-xp 00000000 00:1e 23456                   /usr/lib/x86_64-linux-gnu/libc.so.6
7f0000200000-7f0000300000 rw-p 00000000 00:00 0
7fff00000000-7fff00001000 rw-p 00000000 00:00 0                          [stack]
";
        let maps = parse_process_maps(raw).unwrap();
        assert_eq!(maps.len(), 4);
        assert_eq!(maps[0].start, 0x55f1a3b00000);
        assert_eq!(maps[0].end, 0x55f1a3c00000);
        assert_eq!(maps[0].perms, "r-xp");
        assert_eq!(maps[0].offset, 0);
        assert_eq!(maps[0].pathname, "/usr/bin/lightdm");
        // Anonymous regions have no pathname field at all; special regions keep `[stack]`.
        assert_eq!(maps[2].pathname, "");
        assert_eq!(maps[3].pathname, "[stack]");
    }

    #[test]
    fn maps_pathname_may_contain_spaces() {
        let raw = "7f0000000000-7f0000100000 rw-p 00000000 00:00 0  /opt/My App/lib helper.so\n";
        let maps = parse_process_maps(raw).unwrap();
        assert_eq!(maps.len(), 1);
        assert_eq!(maps[0].pathname, "/opt/My App/lib helper.so");
    }

    #[test]
    fn maps_missing_fields_is_none() {
        assert!(parse_process_maps("55f1a3b00000-55f1a3c00000 r-xp\n").is_none());
        assert!(parse_process_maps("not-a-range r-xp 0 00:00 0\n").is_none());
    }

    #[test]
    fn maps_empty_input_is_an_empty_list() {
        assert_eq!(parse_process_maps(""), Some(vec![]));
        assert_eq!(parse_process_maps("\n\n"), Some(vec![]));
    }
}
