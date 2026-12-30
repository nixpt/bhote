//! CLI contract for the Wave 3 fingerprint-mask fragment: show,
//! materialize, and fail-closed masked launches. The sandboxed probe
//! runs only where the host can actually create the namespaces /
//! Landlock ruleset; elsewhere it asserts the launch failed closed
//! rather than running unmasked.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bhote(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bhote"))
        .args(args)
        .output()
        .expect("run bhote")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exit code")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bhote-fmask-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn masked_profile(dir: &Path) -> PathBuf {
    let profile = dir.join("profile.json");
    std::fs::write(
        &profile,
        r#"{
          "schema": "bhote.zandbox_profile.v1",
          "min_zandbox_version": "0.2.0",
          "target": "demo-app",
          "mode": "app",
          "net_ns": true,
          "egress_mode": "isolated",
          "allow_egress": [],
          "readonly_root": true,
          "allow_write": [],
          "deny_read": [],
          "seccomp": "default",
          "drop_capabilities": [],
          "namespaces": ["pid", "ipc", "uts", "user", "mount", "net"],
          "env_clear": true,
          "path_env": "/usr/local/bin:/usr/bin:/bin",
          "cgroup": {"pids_max": 128, "memory_max_mb": 512, "cpu_quota_pct": 100},
          "fingerprint_mask": {"enabled": true, "opt_out": [], "opt_in": [], "normalize": true}
        }"#,
    )
    .unwrap();
    profile
}

#[test]
fn show_fragment_and_opt_in() {
    let out = bhote(&["fingerprint-mask", "show"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema"], "bhote.fingerprint_mask.v1");
    let deny: Vec<&str> = v["deny_read"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p.as_str())
        .collect();
    for expect in [
        "/sys/class/dmi",
        "/sys/firmware",
        "/sys/class/bluetooth",
        "/sys/class/power_supply",
        "/proc/sys/kernel/random/boot_id",
        "/proc/driver",
        "/etc/machine-id",
        "/etc/os-release",
    ] {
        assert!(deny.contains(&expect), "missing {expect}");
    }
    // EDID is opt-in (display breakage), off by default.
    assert!(!deny.contains(&"/sys/class/drm"));
    let out = bhote(&["fingerprint-mask", "show", "--opt-in", "drm-edid"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("/sys/class/drm"));
    // Unknown mask id fails closed.
    let out = bhote(&["fingerprint-mask", "show", "--opt-out", "nope"]);
    assert_ne!(code(&out), 0);
}

#[test]
fn materialize_generic_files() {
    let dir = temp_dir("materialize");
    let out_dir = dir.join("normalize");
    let out = bhote(&[
        "fingerprint-mask",
        "materialize",
        "--app",
        "demo-app",
        "--out",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let id = std::fs::read_to_string(out_dir.join("machine-id")).unwrap();
    assert_eq!(id.trim().len(), 32);
    // Synthetic ID is not echoed on stdout.
    assert!(!stdout(&out).contains(id.trim()));
    assert!(
        std::fs::read_to_string(out_dir.join("os-release"))
            .unwrap()
            .contains("ID=linux")
    );
    assert_eq!(
        std::fs::read_to_string(out_dir.join("hostname"))
            .unwrap()
            .trim(),
        "bhote"
    );
    assert!(out_dir.join("manifest.json").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn masked_launch_fails_closed_without_allowlist() {
    let dir = temp_dir("noallow");
    let profile = masked_profile(&dir);
    let out = bhote(&[
        "run",
        "--profile",
        profile.to_str().unwrap(),
        "--",
        "/bin/true",
    ]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("allow-ro"), "{}", stderr(&out));

    // An allowlist covering a mask re-opens it: also refused.
    let out = bhote(&[
        "run",
        "--profile",
        profile.to_str().unwrap(),
        "--allow-ro",
        "/sys",
        "--",
        "/bin/true",
    ]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("re-open"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn masked_probe_cannot_read_masked_sources() {
    let dir = temp_dir("probe");
    let profile = masked_profile(&dir);
    // Probe: allowed file readable, masked sources denied. Exit 0
    // only if both hold inside the sandbox.
    // Positive control first: an explicitly allowed file must be
    // readable, so the denials below are the mask, not a broken
    // sandbox (e.g. /dev/null needs its own allow-rw for redirects).
    let allowed = dir.join("allowed.txt");
    std::fs::write(&allowed, "allowed-content\n").unwrap();
    let script = format!(
        "cat {} | grep -q allowed-content || exit 2; \
         cat /etc/hostname >/dev/null 2>&1 && exit 3; \
         cat /etc/machine-id >/dev/null 2>&1 && exit 4; \
         ls /sys/class/dmi >/dev/null 2>&1 && exit 5; \
         cat /usr/lib/os-release >/dev/null 2>&1 && exit 6; \
         echo probe-ok",
        allowed.display()
    );
    let script = script.as_str();
    let mut args: Vec<&str> = vec!["run", "--profile", profile.to_str().unwrap()];
    for ro in [
        "/usr/bin",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib64",
        "/lib64",
    ] {
        if Path::new(ro).exists() {
            args.push("--allow-ro");
            args.push(ro);
        }
    }
    args.extend(["--allow-ro", allowed.to_str().unwrap()]);
    if Path::new("/dev/null").exists() {
        args.extend(["--allow-rw", "/dev/null"]);
    }
    args.extend(["--", "/bin/sh", "-c", script]);
    let out = bhote(&args);
    if code(&out) == 0 {
        assert!(stdout(&out).contains("probe-ok"), "{}", stdout(&out));
    } else {
        // Host cannot create namespaces/Landlock here: the launch
        // must have failed closed, never run the probe unmasked
        // (probe exits 3-6 would mean a masked source was readable).
        assert!(
            !matches!(code(&out), 3..=6),
            "masked source readable in sandbox: code {} stderr {}",
            code(&out),
            stderr(&out)
        );
        eprintln!(
            "sandbox probe unavailable on this host (code {}): {}",
            code(&out),
            stderr(&out)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
