//! Real programs under `bhote run`, reaching for sign-in files in a
//! made-up home folder. The files hold the word `fake`.
//!
//! The profile asks for no namespaces, so these tests also run where
//! ordinary users may not create them. They need Landlock; without it
//! bhote refuses to launch, and the tests fail rather than pass quietly.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("bhote-home-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let h = Home(fs::canonicalize(d).unwrap());
        for f in [
            ".npmrc",
            ".aws/credentials",
            ".config/gh/hosts.yml",
            ".config/gh/config.yml",
            ".config/app/settings",
            "notes.txt",
            "work/a/one.txt",
            "work/b/two.txt",
        ] {
            let p = h.0.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, format!("fake {f}\n")).unwrap();
        }
        symlink(h.0.join(".npmrc"), h.0.join("looks-harmless")).unwrap();
        h
    }

    fn path(&self, rel: &str) -> String {
        self.0.join(rel).to_string_lossy().into_owned()
    }

    fn profile(&self, extra: &str) -> PathBuf {
        let p = self.0.join("work/profile.json");
        fs::write(
            &p,
            format!(
                r#"{{"schema":"bhote.zandbox_profile.v1","min_zandbox_version":"0.2.0","target":"t","net_ns":false,"readonly_root":true,"allow_write":["{}"],"seccomp":"off","namespaces":["none"]{extra}}}"#,
                self.path("work")
            ),
        )
        .unwrap();
        p
    }

    fn run(&self, sub: &[&str], profile: &Path, args: &[&str], cmd: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bhote"))
            .args(sub)
            .arg("--profile")
            .arg(profile)
            .args(args)
            .arg("--")
            .args(cmd)
            .env("HOME", &self.0)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn sign_in_files_are_out_of_reach_and_the_rest_is_not() {
    let h = Home::new("default");
    let p = h.profile("");
    let through_proc = format!("/proc/self/root{}", h.path(".npmrc"));
    for f in [
        h.path(".npmrc"),
        h.path(".aws/credentials"),
        h.path(".config/gh/hosts.yml"),
        h.path("looks-harmless"),
        through_proc,
    ] {
        let o = h.run(&["run"], &p, &[], &["/bin/cat", &f]);
        assert!(
            !o.status.success() && out(&o).is_empty(),
            "{f} was read: {o:?}"
        );
        // Other logins of whoever runs the tests may be listed as well.
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        for id in ["aws", "github", "npm"] {
            assert!(said.contains(id), "{said}");
        }
    }
    for f in [
        "notes.txt",
        ".config/gh/config.yml",
        ".config/app/settings",
        "work/a/one.txt",
    ] {
        let o = h.run(&["run"], &p, &[], &["/bin/cat", &h.path(f)]);
        assert_eq!(out(&o), format!("fake {f}\n"), "{o:?}");
    }
    // Names stay visible.
    let o = h.run(
        &["run"],
        &p,
        &[],
        &["/bin/ls", "-A", &h.0.to_string_lossy()],
    );
    assert!(out(&o).contains(".npmrc"), "{o:?}");
}

#[test]
fn a_login_can_be_allowed_by_name_or_by_path() {
    let h = Home::new("allowed");
    let p = h.profile(r#","allow_credentials":["npm"]"#);
    assert_eq!(
        out(&h.run(&["run"], &p, &[], &["/bin/cat", &h.path(".npmrc")])),
        "fake .npmrc\n"
    );
    assert_eq!(
        out(&h.run(
            &["run"],
            &p,
            &[],
            &["/bin/cat", &h.path(".aws/credentials")]
        )),
        ""
    );
    let p = h.profile("");
    let file = h.path(".aws/credentials");
    let o = h.run(
        &["run"],
        &p,
        &[
            "--allow-ro",
            &file,
            "--allow-ro",
            "/usr",
            "--allow-ro",
            "/lib",
            "--allow-ro",
            "/lib64",
        ],
        &["/usr/bin/cat", &file],
    );
    assert_eq!(out(&o), "fake .aws/credentials\n", "{o:?}");
    // The home folder as a whole does not name them.
    let home = h.0.to_string_lossy().into_owned();
    let o = h.run(&["run"], &p, &["--allow-rw", &home], &["/bin/cat", &file]);
    assert_eq!(out(&o), "", "{o:?}");
    // A typo must not pass for permission.
    let p = h.profile(r#","allow_credentials":["nmp"]"#);
    let o = h.run(&["run"], &p, &[], &["/bin/true"]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("unknown login `nmp`"),
        "{o:?}"
    );
}

#[test]
fn normal_file_work_still_works() {
    let h = Home::new("work");
    let p = h.profile("");
    let script = "cd \"$0\" && ln a/one.txt b/moved.txt && rm a/one.txt && cat b/moved.txt && echo new > c.txt && cat c.txt";
    let o = h.run(
        &["run"],
        &p,
        &[],
        &["/bin/sh", "-c", script, &h.path("work")],
    );
    assert_eq!(out(&o), "fake work/a/one.txt\nnew\n", "{o:?}");
    // The file cannot be pulled into a readable folder either.
    let home = h.0.to_string_lossy().into_owned();
    let script = "mv .aws/credentials work/k; ln .npmrc work/n; cat work/k work/n; echo done";
    let o = h.run(
        &["run"],
        &p,
        &["--allow-rw", &home],
        &["/bin/sh", "-c", &format!("cd '{home}'; {script}")],
    );
    assert_eq!(out(&o), "done\n", "{o:?}");
}

#[test]
fn session_run_blocks_too_and_still_writes_its_ledger() {
    let h = Home::new("session");
    let p = h.profile("");
    let ledger = h.path("ledger.jsonl");
    let o = h.run(
        &["session", "run"],
        &p,
        &["--ledger", &ledger],
        &["/bin/cat", &h.path(".npmrc")],
    );
    assert_eq!(out(&o), "", "{o:?}");
    let text = fs::read_to_string(&ledger).unwrap();
    assert!(text.contains("\"exit\""), "{text} {o:?}");
}

#[test]
fn nothing_changes_without_sign_in_files() {
    let h = Home::new("empty");
    for f in [".npmrc", ".aws/credentials", ".config/gh/hosts.yml"] {
        fs::remove_file(h.0.join(f)).unwrap();
    }
    fs::remove_dir(h.0.join(".aws")).unwrap();
    let o = h.run(
        &["run"],
        &h.profile(""),
        &[],
        &["/bin/cat", &h.path("notes.txt")],
    );
    assert_eq!(out(&o), "fake notes.txt\n");
}
