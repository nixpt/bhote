//! `bhote run` / `bhote session run` with `egress_mode=proxy_allowlist`.
//! Nothing here leaves the machine: the names are reserved example names
//! and every connection is refused before it is dialed.

use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "bhote-egress-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn profile(&self, extra: Value) -> String {
        let mut p = json!({
            "schema": "bhote.zandbox_profile.v1",
            "target": "made-up",
            "net_ns": true,
            "egress_mode": "proxy_allowlist",
            "allow_egress": ["api.example.com"],
            "readonly_root": true,
        });
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        let path = self.path("profile.json");
        std::fs::write(&path, p.to_string()).unwrap();
        path
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

fn bhote(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bhote"))
        .args(args)
        .output()
        .unwrap()
}

/// True, with a note, when this machine does not allow the namespace.
/// The system is asked, not bhote: a mistake in bhote must fail, not skip.
/// BHOTE_REQUIRE_NETNS=1 (set in CI) turns a skip into a failure.
fn cannot_confine(out: &Output) -> bool {
    let allowed = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "true"])
        .status()
        .is_ok_and(|status| status.success());
    if allowed || std::env::var_os("BHOTE_REQUIRE_NETNS").is_some() {
        return false;
    }
    assert!(!out.status.success(), "launched without a namespace");
    eprintln!(
        "SKIPPED, not tested here: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

const ASK_FOR_UNLISTED: &str = r#"
exec 3<>/dev/tcp/127.0.0.1/3128 || exit 9
printf 'CONNECT other.example.net:443 HTTP/1.1\r\n\r\n' >&3
read -r line <&3; echo "$line"
(exec 4<>/dev/tcp/192.0.2.1/443) && echo "went out directly"
exit 7
"#;

fn check_run(prefix: &[&str]) {
    let dir = Dir::new();
    let profile = dir.profile(json!({}));
    let log = dir.path("egress.ndjson");
    let mut args = prefix.to_vec();
    args.extend(["--profile", &profile, "--egress-log", &log]);
    let ledger = dir.path("ledger.ndjson");
    if prefix.contains(&"session") {
        args.extend(["--ledger", &ledger]);
    }
    args.extend(["--", "/bin/bash", "-c", ASK_FOR_UNLISTED]);
    let out = bhote(&args);
    if cannot_confine(&out) {
        return;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "{stdout}{stderr}");
    assert!(stdout.contains("403"), "{stdout}{stderr}");
    assert!(!stdout.contains("went out"), "{stdout}");
    assert!(
        stderr.contains("was refused other.example.net:443"),
        "{stderr}"
    );
    let log = std::fs::read_to_string(&log).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(last["kind"], "egress_summary");
    assert_eq!(last["total_bytes_sent"], 0);
    assert_eq!(last["refused"][0]["destination"], "other.example.net:443");
    assert_eq!(last["direct_attempts"], 1);
}

#[test]
fn run_enforces_the_allowlist() {
    check_run(&["run"]);
}

#[test]
fn session_run_enforces_the_allowlist() {
    check_run(&["session", "run"]);
}

#[test]
fn no_command_trades_the_allowlist_for_the_open_network() {
    let dir = Dir::new();
    let profile = dir.profile(json!({}));
    let ledger = dir.path("ledger.ndjson");
    for prefix in [
        vec!["run", "--profile", &profile],
        vec!["session", "run", "--profile", &profile, "--ledger", &ledger],
    ] {
        let mut args = prefix.clone();
        args.extend(["--no-net-ns", "--", "/bin/echo", "launched"]);
        let out = bhote(&args);
        assert!(!out.status.success(), "{prefix:?}");
        assert!(out.stdout.is_empty(), "{prefix:?} launched the program");
    }
}

#[test]
fn settings_that_would_do_nothing_are_refused() {
    let dir = Dir::new();
    for extra in [
        json!({"egress_mode": "isolated", "allow_egress": [], "upload_limit_mb": 5}),
        json!({"egress_mode": "isolated", "allow_egress": [], "allow_unix_sockets": true}),
        json!({"upload_limit_mb": 0}),
    ] {
        let profile = dir.profile(extra.clone());
        let out = bhote(&["run", "--profile", &profile, "--", "/bin/echo", "launched"]);
        assert!(!out.status.success(), "{extra}");
        assert!(out.stdout.is_empty(), "{extra}");
    }
    let profile = dir.profile(json!({"egress_mode": "isolated", "allow_egress": []}));
    let log = dir.path("log");
    let out = bhote(&[
        "run",
        "--profile",
        &profile,
        "--egress-log",
        &log,
        "--",
        "/bin/echo",
        "launched",
    ]);
    assert!(!out.status.success());
}

#[test]
fn a_terminated_run_still_reports() {
    let dir = Dir::new();
    let profile = dir.profile(json!({}));
    let log = dir.path("egress.ndjson");
    let child = Command::new(env!("CARGO_BIN_EXE_bhote"))
        .args(["run", "--profile", &profile, "--egress-log", &log])
        .args(["--", "/bin/bash", "-c", "echo up; sleep 30"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    // SAFETY: signalling our own child.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let out = child.wait_with_output().unwrap();
    if cannot_confine(&out) {
        return;
    }
    assert_eq!(out.status.code(), Some(128 + libc::SIGTERM));
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains("egress_summary"), "{log}");
}
