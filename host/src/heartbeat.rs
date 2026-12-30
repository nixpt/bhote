//! Heartbeat: periodic self-check emitting NDJSON, plus dead-man stale check.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct Opts {
    pub watch: bool,
    pub interval_secs: u64,
    pub count: Option<u64>,
    pub trap_dir: Option<PathBuf>,
    pub scan_dir: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub check_stale: Option<PathBuf>,
    pub max_age_secs: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn trap_status(dir: &Path) -> Value {
    if !dir.is_dir() {
        return json!({"status":"missing","dir":dir.display().to_string()});
    }
    // PR6 canary traps write `.bhote-trap-manifest.json`; accept the
    // plain name too so either producer reads as armed.
    let manifest = [".bhote-trap-manifest.json", "manifest.json"]
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file());
    let entries = fs::read_dir(dir).map(|r| r.count()).unwrap_or(0);
    json!({
        "status": if manifest.is_some() {"armed"} else {"present_no_manifest"},
        "manifest": manifest.as_ref().map(|path| path.display().to_string()),
        "dir": dir.display().to_string(),
        "entries": entries,
    })
}

fn scan_summary(dir: &Path) -> Value {
    if !dir.is_dir() {
        return json!({"status":"missing","dir":dir.display().to_string()});
    }
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut symlinks = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                // DirEntry::file_type does not follow symlinks: a symlinked
                // directory is counted, never descended into, so a symlink
                // loop under --scan-dir cannot spin heartbeat forever.
                match e.file_type() {
                    Ok(ft) if ft.is_dir() => stack.push(e.path()),
                    Ok(ft) if ft.is_symlink() => symlinks += 1,
                    Ok(ft) if ft.is_file() => {
                        files += 1;
                        if let Ok(m) = e.metadata() {
                            bytes += m.len();
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    json!({"status":"ok","dir":dir.display().to_string(),"files":files,"bytes":bytes,"symlinks":symlinks})
}

pub fn beat(opts: &Opts, seq: u64) -> Value {
    json!({
        "kind": "heartbeat",
        "schema": "bhote.heartbeat.v1",
        "ts_unix": now_unix(),
        "seq": seq,
        "status": "ok",
        "trap": opts.trap_dir.as_deref().map(trap_status),
        "scan": opts.scan_dir.as_deref().map(scan_summary),
        "registry": {"status":"stub","detail":"registry sync not implemented; see docs/REGISTRY.md"},
    })
}

pub fn check_stale(file: &Path, max_age_secs: u64, now: u64) -> Result<Value> {
    let text = fs::read_to_string(file)
        .with_context(|| format!("read heartbeat file {}", file.display()))?;
    let last = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("heartbeat file is empty"))?;
    let v: Value = serde_json::from_str(last).context("parse last heartbeat line")?;
    let ts = v
        .get("ts_unix")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow::anyhow!("heartbeat missing ts_unix"))?;
    let age = now.saturating_sub(ts);
    Ok(json!({
        "kind":"heartbeat_stale_check",
        "file":file.display().to_string(),
        "last_ts_unix":ts,
        "age_secs":age,
        "max_age_secs":max_age_secs,
        "stale": age > max_age_secs,
    }))
}

pub fn run(opts: Opts) -> Result<ExitCode> {
    if let Some(file) = &opts.check_stale {
        let v = check_stale(file, opts.max_age_secs, now_unix())?;
        println!("{v}");
        return Ok(if v["stale"].as_bool().unwrap_or(true) {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }
    if opts.interval_secs == 0 {
        bail!("--interval must be >= 1");
    }
    let mut seq = 0u64;
    loop {
        seq += 1;
        let line = beat(&opts, seq).to_string();
        println!("{line}");
        std::io::stdout().flush().ok();
        if let Some(out) = &opts.out {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(out)
                .with_context(|| format!("open heartbeat out {}", out.display()))?;
            writeln!(f, "{line}")?;
        }
        if !opts.watch || opts.count.is_some_and(|c| seq >= c) {
            break;
        }
        std::thread::sleep(Duration::from_secs(opts.interval_secs));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> Opts {
        Opts {
            watch: false,
            interval_secs: 1,
            count: None,
            trap_dir: None,
            scan_dir: None,
            out: None,
            check_stale: None,
            max_age_secs: 300,
        }
    }

    #[test]
    fn beat_shape() {
        let v = beat(&opts(), 1);
        assert_eq!(v["kind"], "heartbeat");
        assert_eq!(v["registry"]["status"], "stub");
        assert!(v["ts_unix"].as_u64().unwrap() > 0);
    }

    #[test]
    fn stale_detected_and_fresh_ok() {
        let dir = std::env::temp_dir().join(format!("bhote-hb-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("hb.ndjson");
        fs::write(&f, "{\"kind\":\"heartbeat\",\"ts_unix\":1000}\n").unwrap();
        assert!(
            check_stale(&f, 60, 2000).unwrap()["stale"]
                .as_bool()
                .unwrap()
        );
        assert!(
            !check_stale(&f, 60, 1030).unwrap()["stale"]
                .as_bool()
                .unwrap()
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scan_counts_files() {
        let dir = std::env::temp_dir().join(format!("bhote-hb-scan-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.txt"), "hello").unwrap();
        let v = scan_summary(&dir);
        assert_eq!(v["files"], 1);
        assert_eq!(v["bytes"], 5);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn trap_status_recognizes_both_manifest_names() {
        let dir = std::env::temp_dir().join(format!("bhote-hb-trap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(trap_status(&dir)["status"], "present_no_manifest");
        // PR6 canary-trap manifest name.
        fs::write(dir.join(".bhote-trap-manifest.json"), "{}").unwrap();
        let v = trap_status(&dir);
        assert_eq!(v["status"], "armed");
        assert!(
            v["manifest"]
                .as_str()
                .unwrap()
                .ends_with(".bhote-trap-manifest.json")
        );
        fs::remove_file(dir.join(".bhote-trap-manifest.json")).unwrap();
        fs::write(dir.join("manifest.json"), "{}").unwrap();
        assert_eq!(trap_status(&dir)["status"], "armed");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scan_does_not_follow_symlink_loop() {
        let dir = std::env::temp_dir().join(format!("bhote-hb-loop-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), "hello").unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("sub/loop")).unwrap();
        std::os::unix::fs::symlink(dir.join("a.txt"), dir.join("link.txt")).unwrap();
        let v = scan_summary(&dir);
        assert_eq!(v["files"], 1);
        assert_eq!(v["bytes"], 5);
        assert_eq!(v["symlinks"], 2);
        fs::remove_dir_all(&dir).ok();
    }
}
