//! CLI contract for `resource-watch` and `checkpoint`: fake-/proc
//! escalation in dry-run (no real process is ever signalled), the
//! enforce arming check, and the teardown gate refusing an
//! unverified checkpoint.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bhote-rw-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn resource_watch_dry_run_escalates_fake_orphan() {
    let dir = temp_dir("orphan");
    let proc_root = dir.join("proc");
    let pid_dir = proc_root.join("424242");
    std::fs::create_dir_all(&pid_dir).unwrap();
    // utime+stime = 168_000 ticks; seeded state sampled 120 s ago
    // at 0 ticks => 1400% of one core at 100 Hz.
    let mut fields = vec!["R", "1", "424242", "424242", "0"];
    fields.extend(["0"; 6]);
    fields.extend(["168000", "0"]);
    fields.extend(["0"; 6]);
    fields.push("777");
    std::fs::write(
        pid_dir.join("stat"),
        format!("424242 (browser) {}\n", fields.join(" ")),
    )
    .unwrap();
    std::fs::write(
        pid_dir.join("status"),
        "Name:\tbrowser\nUid:\t1000\t1000\t1000\t1000\n",
    )
    .unwrap();
    std::fs::write(pid_dir.join("cmdline"), b"browser\0--headless\0").unwrap();

    let now = now_unix();
    let state = dir.join("state.json");
    std::fs::write(
        &state,
        format!(
            "{{\"schema\":\"bhote.resource_watch_state.v1\",\"procs\":{{\"424242:777\":{{\
             \"pid\":424242,\"starttime\":777,\"comm\":\"browser\",\
             \"prev_cpu_ticks\":0,\"prev_ts_unix\":{},\
             \"burn_since_unix\":{},\"stage\":\"warned\",\"stage_since_unix\":{},\
             \"last_cpu_pct\":1400.0,\"last_gpu_mem_mib\":null}}}},\
             \"stale_locks_reported\":[]}}",
            now - 120,
            now - 3600,
            now - 3600
        ),
    )
    .unwrap();

    let out = bhote(&[
        "resource-watch",
        "--proc-root",
        proc_root.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--sample-secs",
        "0",
        "--sustain-secs",
        "60",
        "--warn-grace-secs",
        "60",
        "--enforce",
        "--dry-run",
        "--enforce-uncovered",
        "--no-gpu",
        "--uid",
        "1000",
    ]);
    assert_eq!(
        code(&out),
        1,
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout(&out);
    assert!(text.contains("\"kind\":\"sigterm\""), "{text}");
    assert!(text.contains("\"action\":\"dry_run\""), "{text}");
    assert!(text.contains("\"orphan\":true"), "{text}");
    assert!(text.contains("\"kind\":\"summary\""), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn resource_watch_enforce_without_coverage_refused() {
    let out = bhote(&["resource-watch", "--enforce", "--sample-secs", "0"]);
    assert_eq!(code(&out), 1);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("coverage source"), "{stderr}");
}

#[test]
fn checkpoint_gate_refuses_corrupted_teardown() {
    let dir = temp_dir("gate");
    let ckpt = dir.join("ckpt");
    std::fs::create_dir_all(&ckpt).unwrap();
    let header = br#"{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#;
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(&[0u8; 4]);
    std::fs::write(ckpt.join("model.safetensors"), &bytes).unwrap();
    let manifest = dir.join("manifest.ndjson");

    let out = bhote(&[
        "checkpoint",
        "record",
        "--manifest",
        manifest.to_str().unwrap(),
        "--run-id",
        "run-1",
        ckpt.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stdout(&out));
    assert!(stdout(&out).contains("\"verified\":true"));

    // Verified: gate runs the command.
    let marker = dir.join("torn-down");
    let out = bhote(&[
        "checkpoint",
        "gate",
        "--manifest",
        manifest.to_str().unwrap(),
        "--purpose",
        "teardown",
        ckpt.to_str().unwrap(),
        "--",
        "touch",
        marker.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "{}", stdout(&out));
    assert!(marker.exists());

    // Corrupt the weights (truncate the data section): gate must
    // refuse and the command must not run.
    std::fs::write(ckpt.join("model.safetensors"), &bytes[..bytes.len() - 4]).unwrap();
    let marker2 = dir.join("torn-down-2");
    let out = bhote(&[
        "checkpoint",
        "gate",
        "--manifest",
        manifest.to_str().unwrap(),
        "--purpose",
        "teardown",
        ckpt.to_str().unwrap(),
        "--",
        "touch",
        marker2.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("\"command_executed\":false"));
    assert!(!marker2.exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refusing teardown"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn help_lists_new_commands() {
    let out = bhote(&["--help"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("resource-watch"), "{text}");
    assert!(text.contains("checkpoint"), "{text}");
}
