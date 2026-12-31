//! Keeps sign-in files out of reach of a program under `bhote run`.
//!
//! A `readonly_root` profile lets the program read everything the user
//! can read, and Landlock has no way to say "all of `/` except this".
//! So this module says it the long way round: it walks from `/` down to
//! each sign-in file and allows everything beside the path, but not the
//! file. That is one more Landlock layer. Layers only ever take away,
//! so it cannot loosen the profile's own rules.
//!
//! bhote puts the layer on itself just before it starts the program,
//! and the program inherits it. Nothing has to be passed to the
//! sandbox library, no mount or privilege is needed, and there is no
//! moment when the program runs without it.
//!
//! What follows from working this way:
//!
//! * File names stay visible; contents do not.
//! * In the folders on the way to a sign-in file (the home folder
//!   itself, `~/.config`), a file created or replaced after launch
//!   cannot be read. Files inside other folders are not affected.
//! * A copy of the file somewhere else is not covered.

use crate::credential_files::{LOGINS, Login, by_id};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

// The same numbers on every architecture.
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;
const READ_FILE: u64 = 1 << 2;
/// Moving files between folders. Every Landlock layer refuses it unless
/// the layer allows it, so this one has to.
const REFER: u64 = 1 << 13;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// A profile naming a login that does not exist must not look as if it
/// allowed something.
pub fn validate_allow(ids: &[String]) -> Result<()> {
    for id in ids {
        if by_id(id).is_none() {
            let known: Vec<_> = LOGINS.iter().map(|l| l.id).collect();
            bail!(
                "allow_credentials: unknown login `{id}` (known: {})",
                known.join(", ")
            );
        }
    }
    Ok(())
}

/// What to keep out of reach, by login id. Only files that exist: real
/// paths, and every other path the same file can be reached by.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub blocked: BTreeMap<&'static str, BTreeSet<PathBuf>>,
}

impl Plan {
    pub fn paths(&self) -> BTreeSet<&Path> {
        self.blocked
            .values()
            .flatten()
            .map(PathBuf::as_path)
            .collect()
    }
}

/// Home folders whose sign-in files this user could read.
fn homes() -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = std::env::var_os("HOME")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    for line in fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
    {
        let f: Vec<&str> = line.split(':').collect();
        let (Some(Ok(id)), Some(dir)) = (f.get(2).map(|u| u.parse::<u32>()), f.get(5)) else {
            continue;
        };
        // Root can read everyone's; anyone else has their own.
        if id == uid || (uid == 0 && id >= 1000 && id != 65534) {
            homes.push(PathBuf::from(dir));
        }
    }
    let mut seen = BTreeSet::new();
    homes
        .into_iter()
        .filter_map(|h| fs::canonicalize(h).ok())
        .filter(|h| h != Path::new("/") && h.is_dir() && seen.insert(h.clone()))
        .collect()
}

fn login_paths(
    login: &Login,
    homes: &[PathBuf],
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for home in homes {
        for rel in login.home {
            out.push(home.join(rel));
        }
    }
    for rel in login.home {
        if let (Some(rest), Some(dir)) = (rel.strip_prefix(".config/"), env("XDG_CONFIG_HOME")) {
            out.push(PathBuf::from(dir).join(rest));
        }
        if let (Some(rest), Some(dir)) = (rel.strip_prefix(".local/share/"), env("XDG_DATA_HOME")) {
            out.push(PathBuf::from(dir).join(rest));
        }
    }
    for (var, rest) in login.moved_by {
        if let Some(value) = env(var).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(value);
            out.push(if rest.is_empty() { p } else { p.join(rest) });
        }
    }
    out
}

/// `opened` are the paths the operator listed by hand. One of them that
/// is a sign-in file, or lies inside its folder, was allowed by name. A
/// wider one, such as the home folder, was not.
fn plan_for(
    homes: &[PathBuf],
    env: &dyn Fn(&str) -> Option<OsString>,
    allow: &[String],
    opened: &[PathBuf],
    mounts: &[Mount],
) -> Plan {
    let opened: Vec<PathBuf> = opened
        .iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect();
    let mut plan = Plan::default();
    for login in LOGINS.iter().filter(|l| !allow.iter().any(|a| a == l.id)) {
        for path in login_paths(login, homes, env) {
            let Ok(real) = fs::canonicalize(&path) else {
                continue; // not there, or not reachable for this user
            };
            // A variable or a link must not make bhote block half the disk.
            if homes.iter().any(|h| h.starts_with(&real)) || real.parent().is_none() {
                continue;
            }
            if opened.iter().any(|o| o.starts_with(&real)) {
                continue;
            }
            let set = plan.blocked.entry(login.id).or_default();
            set.extend(other_ways_to(&real, mounts));
            set.insert(real);
        }
    }
    plan
}

/// One line of `/proc/self/mountinfo`: this folder of that device shows
/// up here.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    device: String,
    root: PathBuf,
    point: PathBuf,
}

fn parse_mounts(text: &str) -> Vec<Mount> {
    fn unescape(s: &str) -> PathBuf {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\'
                && let Some(n) = s
                    .get(i + 1..i + 4)
                    .and_then(|o| u8::from_str_radix(o, 8).ok())
            {
                out.push(n);
                i += 4;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        PathBuf::from(OsString::from_vec(out))
    }
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(' ').skip(2);
            Some(Mount {
                device: f.next()?.to_string(),
                root: unescape(f.next()?),
                point: unescape(f.next()?),
            })
        })
        .collect()
}

/// The same folder can be mounted twice (image-based systems do this
/// with `/var`), and a rule on one path says nothing about the other.
fn other_ways_to(real: &Path, mounts: &[Mount]) -> Vec<PathBuf> {
    let Some(own) = mounts
        .iter()
        .filter(|m| real.starts_with(&m.point))
        .max_by_key(|m| m.point.components().count())
    else {
        return Vec::new();
    };
    let Ok(rest) = real.strip_prefix(&own.point) else {
        return Vec::new();
    };
    let on_device = own.root.join(rest);
    let same = |p: &Path| {
        matches!((fs::metadata(p), fs::metadata(real)),
            (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino())
    };
    mounts
        .iter()
        .filter(|m| m.device == own.device)
        .filter_map(|m| Some(m.point.join(on_device.strip_prefix(&m.root).ok()?)))
        .filter(|p| p != real && same(p))
        .collect()
}

/// Everything beside the paths to `blocked`, as few rules as possible.
fn beside(blocked: &BTreeSet<&Path>) -> Vec<PathBuf> {
    fn walk(dir: &Path, blocked: &BTreeSet<&Path>, out: &mut Vec<PathBuf>) {
        // A folder that cannot be listed keeps its other contents closed.
        let mut names: BTreeSet<OsString> = fs::read_dir(dir)
            .map(|d| d.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        names.extend(blocked.iter().filter_map(|b| {
            b.strip_prefix(dir)
                .ok()?
                .components()
                .next()
                .map(|c| c.as_os_str().to_owned())
        }));
        for name in names {
            let path = dir.join(name);
            if blocked.contains(path.as_path()) {
                continue;
            }
            if blocked.iter().any(|b| b.starts_with(&path)) {
                walk(&path, blocked, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(Path::new("/"), blocked, &mut out);
    out
}

fn open_path(path: &Path) -> Option<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // Links are not followed: a link beside a sign-in file could point
    // at it, and a rule for the link would then open the file.
    // SAFETY: c is a valid C string; the descriptor is ours.
    unsafe {
        let fd = libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        (fd >= 0).then(|| OwnedFd::from_raw_fd(fd))
    }
}

/// Puts the layer on the calling thread and everything it starts later.
fn restrict(plan: &Plan) -> Result<()> {
    // SAFETY: the version query takes no pointer.
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            RULESET_VERSION,
        )
    };
    if abi < 1 {
        bail!(
            "this kernel has no Landlock: {}",
            std::io::Error::last_os_error()
        );
    }
    let rights = if abi >= 2 {
        READ_FILE | REFER
    } else {
        READ_FILE
    };
    let attr = RulesetAttr {
        handled_access_fs: rights,
    };
    // SAFETY: attr is valid for the size given; the descriptor is ours.
    let ruleset = unsafe {
        let fd = libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr,
            size_of::<RulesetAttr>(),
            0u32,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("landlock_create_ruleset");
        }
        OwnedFd::from_raw_fd(fd as i32)
    };
    for path in beside(&plan.paths()) {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_symlink() {
            continue;
        }
        let Some(fd) = open_path(&path) else { continue };
        let rule = PathBeneathAttr {
            allowed_access: if meta.is_dir() { rights } else { READ_FILE },
            parent_fd: fd.as_raw_fd(),
        };
        // SAFETY: rule is valid; both descriptors are ours. A refusal
        // leaves that one path closed, which is the safe way to fail.
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset.as_raw_fd(),
                RULE_PATH_BENEATH,
                &rule,
                0u32,
            );
        }
    }
    // SAFETY: plain calls with integer arguments.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error()).context("no_new_privs");
        }
        if libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) != 0 {
            return Err(std::io::Error::last_os_error()).context("landlock_restrict_self");
        }
    }
    Ok(())
}

/// Call right before launching. From here on this process and the
/// program it starts cannot read the sign-in files, except the ones the
/// profile allows by name.
pub fn shut_out(allow: &[String], opened: &[PathBuf], best_effort: bool) -> Result<()> {
    let mounts = parse_mounts(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let plan = plan_for(
        &homes(),
        &|v: &str| std::env::var_os(OsStr::new(v)),
        allow,
        opened,
        &mounts,
    );
    if plan.blocked.is_empty() {
        return Ok(());
    }
    let ids: Vec<_> = plan.blocked.keys().copied().collect();
    match restrict(&plan) {
        Ok(()) => {
            eprintln!(
                "bhote: note: sign-in files kept out of reach: {}. If the program needs one, list it in the profile's allow_credentials.",
                ids.join(", ")
            );
            Ok(())
        }
        Err(e) if best_effort => {
            eprintln!(
                "bhote: warning: the program CAN read these sign-in files: {} ({e:#})",
                ids.join(", ")
            );
            Ok(())
        }
        Err(e) => Err(e).context("could not keep sign-in files out of reach; refusing to launch"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bhote-guard-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(d).unwrap()
    }

    fn put(p: PathBuf) -> PathBuf {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "fake").unwrap();
        p
    }

    const NO_ENV: &dyn Fn(&str) -> Option<OsString> = &|_| None;

    #[test]
    fn plan_holds_what_exists_minus_what_was_named() {
        let home = temp("plan");
        put(home.join(".aws/credentials"));
        put(home.join(".npmrc"));
        put(home.join("notes.txt"));
        let homes = [home.clone()];
        let ids = |allow: &[&str], opened: &[PathBuf]| -> Vec<&'static str> {
            let allow: Vec<String> = allow.iter().map(|s| s.to_string()).collect();
            plan_for(&homes, NO_ENV, &allow, opened, &[])
                .blocked
                .into_keys()
                .collect()
        };
        assert_eq!(ids(&[], &[]), ["aws", "npm"]);
        assert_eq!(ids(&["npm"], &[]), ["aws"]);
        // Listing the file, or something inside its folder, names it.
        assert_eq!(ids(&[], &[home.join(".aws/credentials")]), ["npm"]);
        // Listing the whole home folder does not.
        assert_eq!(ids(&[], std::slice::from_ref(&home)), ["aws", "npm"]);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn moved_and_linked_files_are_found_where_they_are() {
        let home = temp("moved");
        let elsewhere = temp("elsewhere");
        let key = put(elsewhere.join("aws-keys"));
        put(elsewhere.join("dots/hosts.yml"));
        fs::create_dir_all(home.join(".config")).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("dots"), home.join(".config/gh")).unwrap();
        let k = key.clone();
        let env =
            move |v: &str| (v == "AWS_SHARED_CREDENTIALS_FILE").then(|| k.clone().into_os_string());
        let plan = plan_for(std::slice::from_ref(&home), &env, &[], &[], &[]);
        assert_eq!(
            plan.paths(),
            BTreeSet::from([key.as_path(), elsewhere.join("dots/hosts.yml").as_path()])
        );
        // A variable pointing at the home folder itself blocks nothing.
        let h = home.clone();
        let env = move |v: &str| (v == "GNUPGHOME").then(|| h.clone().into_os_string());
        assert!(
            !plan_for(std::slice::from_ref(&home), &env, &[], &[], &[])
                .blocked
                .contains_key("gpg")
        );
        fs::remove_dir_all(home).unwrap();
        fs::remove_dir_all(elsewhere).unwrap();
    }

    #[test]
    fn rules_cover_everything_beside_the_file() {
        let home = temp("beside");
        let secret = put(home.join(".config/gh/hosts.yml"));
        put(home.join(".config/gh/config.yml"));
        put(home.join("work/a.txt"));
        let rules = beside(&BTreeSet::from([secret.as_path()]));
        assert!(rules.contains(&home.join("work")));
        assert!(rules.contains(&home.join(".config/gh/config.yml")));
        assert!(rules.contains(&PathBuf::from("/proc")));
        assert!(!rules.iter().any(|r| secret.starts_with(r)), "{rules:?}");
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn mount_table_is_read_and_unescaped() {
        let m =
            parse_mounts("36 35 98:0 /var /mnt/my\\040disk rw,noatime master:1 - ext4 /dev/x rw\n");
        assert_eq!(
            m,
            [Mount {
                device: "98:0".into(),
                root: "/var".into(),
                point: "/mnt/my disk".into()
            }]
        );
    }

    #[test]
    fn unknown_login_is_refused() {
        assert!(validate_allow(&["npm".into(), "aws".into()]).is_ok());
        assert!(
            validate_allow(&["nmp".into()])
                .unwrap_err()
                .to_string()
                .contains("nmp")
        );
    }
}
