//! Input-watch: keyboard/mouse tracking detection (Umber-Finch class).
//!
//! Surfaces: evdev `/dev/input/*`, `/dev/uinput` injection, X11
//! XRecord/XInput global capture, Wayland keyboard/pointer protocols,
//! `/proc/*/fd` holders of input devices, and egress correlation
//! (a process holding an input device *and* a socket is exfil-shaped).
//! Canary decoy input files have no genuine reader. A deny profile
//! fragment lets safe-exec/zandbox runs block input devices outright.
//! Limit: a root/kernel keylogger is below this layer — detect+contain.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const SCHEMA: &str = "bhote.input_watch.v1";

/// Processes with a genuine reason to hold input devices.
pub const DEFAULT_ALLOW: &[&str] = &[
    "systemd-logind", "Xorg", "Xwayland", "gnome-shell", "kwin_wayland",
    "kwin_x11", "sway", "Hyprland", "weston", "libinput", "seatd",
    "gdm", "sddm", "lightdm", "pipewire", "wireplumber",
];

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: &'static str,
    pub kind: &'static str,
    pub evidence: String,
    pub score: u32,
}

/// (needle, kind, severity, score) scanned in binaries/scripts.
pub const PATTERNS: &[(&str, &str, &str, u32)] = &[
    ("/dev/input/event", "evdev_open", "high", 60),
    ("/dev/input/by-id", "evdev_enumerate", "medium", 40),
    ("/dev/input/mice", "evdev_mouse", "high", 60),
    ("/dev/uinput", "uinput_inject", "high", 65),
    ("XRecordEnableContext", "x11_xrecord", "critical", 85),
    ("XRecordCreateContext", "x11_xrecord", "critical", 85),
    ("XISelectEvents", "x11_xinput_global", "high", 70),
    ("XQueryPointer", "x11_pointer_poll", "medium", 35),
    ("XQueryKeymap", "x11_keymap_poll", "high", 70),
    ("libinput_path_add_device", "libinput_capture", "high", 60),
    ("wl_keyboard", "wayland_keyboard", "medium", 30),
    ("zwp_virtual_keyboard", "wayland_virtual_keyboard", "high", 65),
    ("EVIOCGRAB", "evdev_exclusive_grab", "high", 70),
    ("getevent", "android_getevent", "medium", 40),
];

pub fn scan_bytes(data: &[u8]) -> Vec<Finding> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    for (needle, kind, sev, score) in PATTERNS {
        if text.contains(needle) {
            out.push(Finding { severity: sev, kind, evidence: (*needle).into(), score: *score });
        }
    }
    // Correlation: input capture + network in same artifact = exfil shape.
    let has_input = !out.is_empty();
    let has_net = ["socket", "connect(", "https://", "curl ", "wget "]
        .iter().any(|n| text.contains(n));
    if has_input && has_net {
        out.push(Finding { severity: "critical", kind: "input_plus_egress",
            evidence: "input capture and network egress in same artifact".into(), score: 90 });
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct Holder {
    pub pid: u32,
    pub process: String,
    pub device: String,
    pub has_socket: bool,
    pub allowlisted: bool,
    pub score: u32,
    pub classification: &'static str,
}

pub fn classify_holder(process: &str, device: &str, has_socket: bool, allow: &[String]) -> Holder {
    let base = Path::new(process).file_name().map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| process.into());
    let allowlisted = DEFAULT_ALLOW.contains(&base.as_str()) || allow.iter().any(|a| a == &base);
    let mut score = if allowlisted { 0 } else { 50 };
    if device.contains("uinput") && !allowlisted { score += 15; }
    if has_socket && !allowlisted { score += 35; } // input + egress
    let score = score.min(100);
    Holder { pid: 0, process: base, device: device.into(), has_socket, allowlisted, score,
        classification: if score >= 70 { "malicious" } else if score >= 30 { "suspicious" } else { "genuine" } }
}

/// Scan /proc/*/fd for holders of input devices (proc_root injectable).
pub fn scan_holders(proc_root: &Path, allow: &[String]) -> Vec<Holder> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(proc_root) else { return out };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<u32>() else { continue };
        let fd_dir = e.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else { continue };
        let mut devices = Vec::new();
        let mut has_socket = false;
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if t.starts_with("/dev/input/") || t == "/dev/uinput" {
                    devices.push(t.into_owned());
                } else if t.starts_with("socket:[") {
                    has_socket = true;
                }
            }
        }
        if devices.is_empty() { continue; }
        let process = fs::read_link(e.path().join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| fs::read_to_string(e.path().join("comm"))
                .unwrap_or_default().trim().to_string());
        for d in devices {
            let mut h = classify_holder(&process, &d, has_socket, allow);
            h.pid = pid;
            out.push(h);
        }
    }
    out.sort_by_key(|h| std::cmp::Reverse(h.score));
    out
}

/// Deny profile fragment: merge into bhote.zandbox_profile.v1 deny_read.
pub fn deny_profile() -> serde_json::Value {
    serde_json::json!({
        "schema": SCHEMA, "kind": "input_deny_profile",
        "deny_read": ["/dev/input", "/dev/uinput"],
        "note": "merge deny_read into bhote.zandbox_profile.v1; use --allow-ro strict mode so Landlock truly blocks (readonly_root cannot subtract)",
    })
}

// ---- canary traps: decoy input-device files, no genuine reader ----
fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}
const CANARIES: &[(&str, &str)] = &[
    ("by-id/usb-keyboard-event-kbd", "BHOTE_CANARY_INPUT keyboard decoy\n"),
    ("by-id/usb-mouse-event-mouse", "BHOTE_CANARY_INPUT mouse decoy\n"),
    ("event-canary", "BHOTE_CANARY_INPUT evdev decoy\n"),
];
fn manifest_path(dir: &Path) -> PathBuf { dir.join(".bhote-input-trap-manifest.json") }

pub fn trap_plant(dir: &Path) -> Result<()> {
    let mut entries = Vec::new();
    for (rel, content) in CANARIES {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap())?;
        fs::write(&p, content)?;
        let md = fs::metadata(&p)?;
        entries.push(serde_json::json!({"rel_path": rel, "sha256": sha256_hex(content.as_bytes()),
            "atime": md.atime(), "mtime": md.mtime()}));
    }
    fs::write(manifest_path(dir), serde_json::to_string_pretty(
        &serde_json::json!({"schema": SCHEMA, "entries": entries}))?)?;
    Ok(())
}

pub fn trap_check(dir: &Path) -> Result<Vec<Finding>> {
    let raw = fs::read_to_string(manifest_path(dir)).context("no input trap manifest; plant first")?;
    let v: serde_json::Value = serde_json::from_str(&raw)?;
    let mut out = Vec::new();
    for e in v["entries"].as_array().cloned().unwrap_or_default() {
        let rel = e["rel_path"].as_str().unwrap_or("");
        if rel.contains("..") || rel.starts_with('/') { bail!("crafted manifest rel_path: {rel}"); }
        let p = dir.join(rel);
        match fs::read(&p) {
            Err(_) => out.push(Finding { severity: "critical", kind: "canary_input_missing",
                evidence: rel.into(), score: 95 }),
            Ok(data) => {
                let md = fs::metadata(&p)?;
                if sha256_hex(&data) != e["sha256"].as_str().unwrap_or("") {
                    out.push(Finding { severity: "critical", kind: "canary_input_modified",
                        evidence: rel.into(), score: 95 });
                } else if md.atime() > e["atime"].as_i64().unwrap_or(0) {
                    out.push(Finding { severity: "critical", kind: "canary_input_accessed",
                        evidence: rel.into(), score: 95 });
                }
            }
        }
    }
    Ok(out)
}

pub fn cmd_input_watch(action: &str, paths: &[PathBuf], allow: &[String], json: bool) -> Result<ExitCode> {
    let mut stdout = std::io::stdout().lock();
    match action {
        "holders" => {
            let holders = scan_holders(Path::new("/proc"), allow);
            let worst = holders.iter().map(|h| h.score).max().unwrap_or(0);
            if json {
                writeln!(stdout, "{}", serde_json::json!({"schema": SCHEMA, "ok": worst < 70, "holders": holders}))?;
            } else {
                for h in &holders {
                    writeln!(stdout, "{} pid={} {} {} socket={} score={}",
                        h.classification, h.pid, h.process, h.device, h.has_socket, h.score)?;
                }
                if holders.is_empty() { writeln!(stdout, "no input-device holders visible")?; }
            }
            Ok(ExitCode::from(if worst >= 70 { 1 } else { 0 }))
        }
        "scan" => {
            if paths.is_empty() { bail!("input-watch scan needs at least one path"); }
            let mut all = Vec::new();
            for p in paths {
                let data = fs::read(p).with_context(|| format!("read {}", p.display()))?;
                for f in scan_bytes(&data) {
                    all.push(serde_json::json!({"path": p.display().to_string(),
                        "severity": f.severity, "kind": f.kind, "evidence": f.evidence, "score": f.score}));
                }
            }
            let worst = all.iter().filter_map(|f| f["score"].as_u64()).max().unwrap_or(0);
            writeln!(stdout, "{}", serde_json::json!({"schema": SCHEMA, "ok": worst < 70, "findings": all}))?;
            Ok(ExitCode::from(if worst >= 70 { 1 } else { 0 }))
        }
        "profile" => { writeln!(stdout, "{}", serde_json::to_string_pretty(&deny_profile())?)?; Ok(ExitCode::SUCCESS) }
        "trap-plant" => { let d = paths.first().context("trap-plant needs <dir>")?; trap_plant(d)?;
            writeln!(stdout, "input canaries planted in {}", d.display())?; Ok(ExitCode::SUCCESS) }
        "trap-check" => { let d = paths.first().context("trap-check needs <dir>")?;
            let f = trap_check(d)?;
            writeln!(stdout, "{}", serde_json::json!({"schema": SCHEMA, "ok": f.is_empty(), "findings": f}))?;
            Ok(ExitCode::from(if f.is_empty() { 0 } else { 1 })) }
        other => bail!("unknown input-watch action: {other} (holders|scan|profile|trap-plant|trap-check)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn scan_finds_xrecord_and_egress() {
        let f = scan_bytes(b"XRecordEnableContext socket https://example.invalid");
        assert!(f.iter().any(|x| x.kind == "x11_xrecord"));
        assert!(f.iter().any(|x| x.kind == "input_plus_egress" && x.score >= 90));
    }
    #[test] fn scan_clean() { assert!(scan_bytes(b"hello world").is_empty()); }
    #[test] fn holder_allowlisted_genuine() {
        let h = classify_holder("/usr/lib/systemd/systemd-logind", "/dev/input/event3", true, &[]);
        assert_eq!(h.classification, "genuine"); assert_eq!(h.score, 0);
    }
    #[test] fn holder_unknown_plus_socket_malicious() {
        let h = classify_holder("/tmp/.hidden/agent", "/dev/input/event3", true, &[]);
        assert_eq!(h.classification, "malicious"); assert!(h.score >= 70);
    }
    #[test] fn holders_from_fake_proc() {
        let base = std::env::temp_dir().join(format!("bhote-iw-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fd = base.join("4242/fd"); fs::create_dir_all(&fd).unwrap();
        std::os::unix::fs::symlink("/dev/input/event3", fd.join("5")).unwrap();
        std::os::unix::fs::symlink("socket:[123]", fd.join("6")).unwrap();
        fs::write(base.join("4242/comm"), "sneaky\n").unwrap();
        let hs = scan_holders(&base, &[]);
        assert_eq!(hs.len(), 1); assert_eq!(hs[0].pid, 4242);
        assert!(hs[0].has_socket); assert_eq!(hs[0].classification, "malicious");
        let _ = fs::remove_dir_all(&base);
    }
    #[test] fn trap_roundtrip_and_tamper() {
        let base = std::env::temp_dir().join(format!("bhote-iw-trap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base); fs::create_dir_all(&base).unwrap();
        trap_plant(&base).unwrap();
        assert!(trap_check(&base).unwrap().is_empty());
        fs::write(base.join("event-canary"), "tampered").unwrap();
        assert!(!trap_check(&base).unwrap().is_empty());
        let _ = fs::remove_dir_all(&base);
    }
    #[test] fn profile_denies_input() {
        let p = deny_profile();
        assert!(p["deny_read"].as_array().unwrap().iter().any(|v| v == "/dev/input"));
    }
}
