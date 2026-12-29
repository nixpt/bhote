//! `bhote snapshot-baseline` — safely age out stale "ungoverned"
//! snapper snapshots.
//!
//! Snapper's own timers already bound snapshots tagged
//! `cleanup=timeline` / `cleanup=number` by count. They never touch a
//! snapshot with an *empty* cleanup field — snapper's convention for a
//! manually created, permanent snapshot (e.g. a hand-made "baseline"
//! marker). Left alone, those pin deleted data via btrfs copy-on-write
//! indefinitely and can silently fill a disk.
//!
//! Policy (deliberately conservative — disk hygiene, not
//! disaster-recovery pruning):
//! - Only ever considers snapshots with an empty cleanup field.
//! - Only acts on a config if its oldest ungoverned snapshot exceeds
//!   `--max-age-days` (default 30).
//! - Never just deletes: creates one fresh replacement baseline first,
//!   so a config is never left with zero anchor snapshots mid-run.
//! - Then deletes the ungoverned snapshots older than the threshold
//!   (the fresh one is age 0, so it is never a deletion target).
//! - Every action is logged to stdout (and `--log-file` if given);
//!   nothing here is silent. `--dry-run` reports and changes nothing.
//!
//! Creating/deleting snapshots normally needs root (or a
//! polkit-approved caller), so a real run refuses to start unprivileged;
//! `--dry-run` is allowed for anyone. Designed to be installed as a
//! root-owned systemd system timer, the same trust model as snapper's
//! own timers.

use anyhow::{Context, Result, bail};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub number: u64,
    /// Creation time as seconds since the Unix epoch (UTC).
    pub epoch: i64,
    /// Snapper cleanup algorithm; empty means ungoverned/permanent.
    pub cleanup: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// No ungoverned snapshots, or the oldest is under the threshold.
    Nothing { reason: String },
    /// Create a fresh baseline, then delete these stale numbers.
    Cycle {
        stale: Vec<u64>,
        oldest_age_days: i64,
    },
}

/// Decide what to do for one config. Pure: no I/O, fully testable.
pub fn plan(snapshots: &[Snapshot], now_epoch: i64, max_age_days: i64) -> Plan {
    let ungoverned: Vec<&Snapshot> = snapshots
        .iter()
        .filter(|s| s.number != 0 && s.cleanup.trim().is_empty())
        .collect();
    if ungoverned.is_empty() {
        return Plan::Nothing {
            reason: "no ungoverned (permanent) snapshots found — nothing to do".into(),
        };
    }
    let oldest_age_days = ungoverned
        .iter()
        .map(|s| (now_epoch - s.epoch) / 86_400)
        .max()
        .unwrap_or(0);
    if oldest_age_days < max_age_days {
        return Plan::Nothing {
            reason: format!(
                "{} ungoverned snapshot(s), oldest is {oldest_age_days}d old, \
                 under the {max_age_days}d threshold — nothing to do",
                ungoverned.len()
            ),
        };
    }
    let mut stale: Vec<u64> = ungoverned
        .iter()
        .filter(|s| (now_epoch - s.epoch) / 86_400 >= max_age_days)
        .map(|s| s.number)
        .collect();
    stale.sort_unstable();
    Plan::Cycle {
        stale,
        oldest_age_days,
    }
}

/// Parse `snapper --csvout -c <config> list` output. Columns:
/// config,subvolume,number,default,active,type,pre-number,date,user,
/// used-space,cleanup,description,userdata. Rows with an unparseable
/// number or date are skipped defensively (never aged, never deleted).
pub fn parse_csv_list(csv: &str) -> Vec<Snapshot> {
    let mut out = Vec::new();
    for (i, line) in csv.lines().enumerate() {
        if i == 0 || line.trim().is_empty() {
            continue; // header
        }
        let fields = split_csv(line);
        if fields.len() < 11 {
            continue;
        }
        let Ok(number) = fields[2].trim().parse::<u64>() else {
            continue;
        };
        let Some(epoch) = parse_datetime(&fields[7]) else {
            continue;
        };
        out.push(Snapshot {
            number,
            epoch,
            cleanup: fields[10].trim().to_string(),
        });
    }
    out
}

/// Minimal CSV splitter: comma-separated, double-quoted fields may
/// contain commas and `""` escapes.
fn split_csv(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    fields.push(cur);
    fields
}

/// Parse `YYYY-MM-DD[ T]HH:MM:SS` (time optional) as UTC epoch seconds.
/// Snapper reports local time; the offset is immaterial against a
/// multi-day threshold.
pub fn parse_datetime(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = match s.split_once([' ', 'T']) {
        Some((d, t)) => (d, Some(t.trim())),
        None => (s, None),
    };
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (mut hh, mut mm, mut ss) = (0i64, 0i64, 0i64);
    if let Some(t) = time.filter(|t| !t.is_empty()) {
        let mut parts = t.split(':');
        hh = parts.next()?.parse().ok()?;
        mm = parts.next().unwrap_or("0").parse().ok()?;
        ss = parts
            .next()
            .unwrap_or("0")
            .trim_end_matches(|c: char| !c.is_ascii_digit())
            .parse()
            .unwrap_or(0);
    }
    Some(days_from_civil(year, month, day) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` (UTC) for an epoch second, for the baseline description.
pub fn format_date(epoch: i64) -> String {
    let z = epoch.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

pub struct Options {
    pub dry_run: bool,
    pub max_age_days: i64,
    pub configs: Vec<String>,
    pub snapper_bin: PathBuf,
    pub log_file: Option<PathBuf>,
    pub now_epoch: i64,
}

fn is_root() -> bool {
    // Linux: first field of the Uid line in /proc/self/status is the
    // real uid. No libc dependency needed for one check.
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status.lines().any(|line| {
        line.strip_prefix("Uid:")
            .and_then(|rest| rest.split_whitespace().next())
            == Some("0")
    })
}

struct Logger {
    file: Option<std::fs::File>,
}

impl Logger {
    fn log(&mut self, msg: &str) {
        println!("{msg}");
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "{msg}");
        }
    }
}

fn run_snapper(bin: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("run {} {}", bin.display(), args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "{} {} failed ({}): {}",
            bin.display(),
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run one baseline cycle over the configured snapper configs.
pub fn run(opts: &Options) -> Result<()> {
    if !opts.dry_run && !is_root() {
        bail!(
            "snapshot-baseline must run as root (snapper create/delete needs it); \
             use --dry-run to preview"
        );
    }
    let log_handle = match &opts.log_file {
        Some(path) => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
            Some(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .with_context(|| format!("open log {}", path.display()))?,
            )
        }
        None => None,
    };
    let mut log = Logger { file: log_handle };
    log.log(&format!(
        "=== snapshot-baseline: start (dry_run={} max_age_days={} configs={}) ===",
        opts.dry_run,
        opts.max_age_days,
        opts.configs.join(" ")
    ));

    for cfg in &opts.configs {
        log.log(&format!("--- config: {cfg} ---"));
        let csv = run_snapper(&opts.snapper_bin, &["--csvout", "-c", cfg, "list"])?;
        let snapshots = parse_csv_list(&csv);
        match plan(&snapshots, opts.now_epoch, opts.max_age_days) {
            Plan::Nothing { reason } => log.log(&format!("{cfg}: {reason}")),
            Plan::Cycle {
                stale,
                oldest_age_days,
            } => {
                let desc = format!("bhote baseline {}", format_date(opts.now_epoch));
                let stale_list = stale
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                log.log(&format!(
                    "{cfg}: oldest ungoverned snapshot is {oldest_age_days}d old; \
                     stale: [{stale_list}]"
                ));
                if opts.dry_run {
                    log.log(&format!(
                        "{cfg}: DRY RUN — would create snapshot ('{desc}'), \
                         then delete: {stale_list}"
                    ));
                    continue;
                }
                // Fresh baseline FIRST: a config is never left with
                // zero anchor snapshots, even if the delete fails.
                let created = run_snapper(
                    &opts.snapper_bin,
                    &[
                        "-c",
                        cfg,
                        "create",
                        "--description",
                        &desc,
                        "--print-number",
                    ],
                )?;
                log.log(&format!(
                    "{cfg}: created fresh baseline #{}",
                    created.trim()
                ));
                let mut args: Vec<&str> = vec!["-c", cfg, "delete"];
                let stale_strs: Vec<String> = stale.iter().map(u64::to_string).collect();
                args.extend(stale_strs.iter().map(String::as_str));
                run_snapper(&opts.snapper_bin, &args)?;
                log.log(&format!(
                    "{cfg}: deleted stale ungoverned snapshot(s): {stale_list}"
                ));
                log.log(&format!("{cfg}: done"));
            }
        }
    }
    log.log("=== snapshot-baseline: finished ===");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;
    // 2030-01-15T00:00:00Z
    const NOW: i64 = 1_894_665_600;

    fn snap(number: u64, age_days: i64, cleanup: &str) -> Snapshot {
        Snapshot {
            number,
            epoch: NOW - age_days * DAY,
            cleanup: cleanup.to_string(),
        }
    }

    #[test]
    fn datetime_roundtrip() {
        assert_eq!(parse_datetime("1970-01-01 00:00:00"), Some(0));
        assert_eq!(parse_datetime("2030-01-15"), Some(NOW));
        assert_eq!(format_date(NOW), "2030-01-15");
        assert_eq!(parse_datetime("not a date"), None);
    }

    #[test]
    fn plan_ignores_governed_and_current() {
        let snaps = vec![
            snap(0, 900, ""),
            snap(1, 900, "timeline"),
            snap(2, 900, "number"),
        ];
        assert!(matches!(plan(&snaps, NOW, 30), Plan::Nothing { .. }));
    }

    #[test]
    fn plan_waits_under_threshold() {
        let snaps = vec![snap(1, 10, "")];
        assert!(matches!(plan(&snaps, NOW, 30), Plan::Nothing { .. }));
    }

    #[test]
    fn plan_cycles_only_stale_ungoverned() {
        // Oldest exceeds the threshold, so the cycle runs — but only
        // snapshots older than the threshold are deleted; a younger
        // ungoverned snapshot is kept.
        let snaps = vec![
            snap(1, 90, ""),
            snap(2, 45, ""),
            snap(3, 5, ""),
            snap(4, 90, "timeline"),
        ];
        match plan(&snaps, NOW, 30) {
            Plan::Cycle {
                stale,
                oldest_age_days,
            } => {
                assert_eq!(stale, vec![1, 2]);
                assert_eq!(oldest_age_days, 90);
            }
            other => panic!("expected cycle, got {other:?}"),
        }
    }

    #[test]
    fn parses_snapper_csv() {
        let csv = "config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata\n\
            home,/home,0,yes,yes,single,,2030-01-15 00:00:00,root,,,current,\n\
            home,/home,7,no,no,single,,2029-10-17 00:00:00,root,,,baseline,note\n\
            home,/home,8,no,no,single,,2029-10-17 00:00:00,root,,timeline,auto,\n\
            home,/home,9,no,no,single,,garbage,root,,,broken,\n";
        let snaps = parse_csv_list(csv);
        assert_eq!(snaps.len(), 3);
        assert_eq!(snaps[1].number, 7);
        assert_eq!(snaps[1].cleanup, "");
        assert_eq!(snaps[2].cleanup, "timeline");
    }

    #[test]
    fn dry_run_and_cycle_order_with_fake_snapper() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bhote-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let calls = dir.join("calls.log");
        let fake = dir.join("snapper");
        // Fake snapper: lists one 90-day-old ungoverned snapshot,
        // records every invocation.
        let script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> '{}'\n\
             case \"$*\" in\n\
             *list*) printf 'config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata\\nhome,/home,7,no,no,single,,2029-10-17 00:00:00,root,,,baseline,\\n' ;;\n\
             *create*) echo 42 ;;\n\
             esac\n",
            calls.display()
        );
        std::fs::write(&fake, script).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

        let base = Options {
            dry_run: true,
            max_age_days: 30,
            configs: vec!["home".to_string()],
            snapper_bin: fake.clone(),
            log_file: None,
            now_epoch: NOW,
        };
        run(&base).unwrap();
        let recorded = std::fs::read_to_string(&calls).unwrap();
        assert!(recorded.contains("list"), "{recorded}");
        assert!(
            !recorded.contains("create"),
            "dry-run must not create: {recorded}"
        );
        assert!(
            !recorded.contains("delete"),
            "dry-run must not delete: {recorded}"
        );

        // A real run needs root; only exercise the mutation order when
        // the test itself runs privileged. The plan/order logic is
        // covered above either way.
        if is_root() {
            std::fs::write(&calls, "").unwrap();
            let real = Options {
                dry_run: false,
                ..base
            };
            run(&real).unwrap();
            let recorded = std::fs::read_to_string(&calls).unwrap();
            let create_at = recorded.find("create").expect("create called");
            let delete_at = recorded.find("delete").expect("delete called");
            assert!(
                create_at < delete_at,
                "baseline must be created first: {recorded}"
            );
            assert!(recorded.contains("delete 7"), "{recorded}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
