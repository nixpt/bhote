//! Files that belong to one app and are read by another: the
//! `other_app_*` half of `bhote watch`.
//!
//! The kinds are split because they mean different things:
//!
//! * `other_app_credentials` — sign-in tokens and account records. No
//!   other program should read these without asking.
//! * `other_app_settings` — configuration, instructions, skills. Tools
//!   often import these on purpose, and that can be welcome.
//! * `other_app_conversations` — saved conversations, prompts and the
//!   files pasted into them. Neither a login nor a setting, and often
//!   more private than both.
//! * `other_app_unlisted` — anything else in the app's folders. No rule
//!   says what it is, so the name says that instead of guessing.
//!
//! These are deliberately not in `fingerprint::SOURCES`. That table
//! feeds static scanning and gate scores, and a file name inside a
//! package cannot say whether the package owns that file: scoring it
//! would flag every tool's own installer. Only a running process shows
//! who the reader is, so the kinds exist only here.
//!
//! The table names the app whose files are protected, because a path
//! cannot be described without it. Nothing here names, ranks or
//! accuses the app that reads them.
//!
//! To add an app, add one `App` row with its folders, its credential
//! and settings paths, and what its own executable looks like. Anything
//! under its folders that no rule lists is `other_app_unlisted`.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const CREDENTIALS: &str = "other_app_credentials";
pub const SETTINGS: &str = "other_app_settings";
pub const CONVERSATIONS: &str = "other_app_conversations";
pub const UNLISTED: &str = "other_app_unlisted";

#[derive(Debug)]
pub struct App {
    /// The app whose files these are.
    pub id: &'static str,
    /// Folders under the home folder, watched with everything in them.
    pub folders: &'static [&'static str],
    /// `(path under home, kind)`. A trailing `/` means the whole folder
    /// and a leading `*` in the file name matches any prefix. First
    /// match wins.
    pub rules: &'static [(&'static str, &'static str)],
    /// File names of the app's own executable.
    pub exe_names: &'static [&'static str],
    /// Folder fragments that only the app's own install has.
    pub exe_paths: &'static [&'static str],
}

/// Paths checked against each app's public documentation on
/// 2026-12-31; docs/WATCH.md links the pages.
#[rustfmt::skip]
pub const APPS: &[App] = &[
    App {
        id: "claude-code",
        folders: &[".claude"],
        rules: &[
            // Holds account details and personal MCP servers next to
            // plain preferences, so the stricter kind applies.
            (".claude.json", CREDENTIALS),
            (".claude/.credentials.json", CREDENTIALS),
            // Earlier copies of ~/.claude.json.
            (".claude/backups/", CREDENTIALS),
            (".claude/settings.json", SETTINGS),
            (".claude/settings.local.json", SETTINGS),
            (".claude/keybindings.json", SETTINGS),
            (".claude/CLAUDE.md", SETTINGS),
            (".claude/rules/", SETTINGS),
            (".claude/skills/", SETTINGS),
            (".claude/commands/", SETTINGS),
            (".claude/agents/", SETTINGS),
            (".claude/output-styles/", SETTINGS),
            (".claude/workflows/", SETTINGS),
            (".claude/themes/", SETTINGS),
            (".claude/plugins/", SETTINGS),
            (".claude/history.jsonl", CONVERSATIONS),
            (".claude/projects/", CONVERSATIONS),
            (".claude/file-history/", CONVERSATIONS),
            (".claude/paste-cache/", CONVERSATIONS),
            (".claude/uploads/", CONVERSATIONS),
            (".claude/plans/", CONVERSATIONS),
            (".claude/tasks/", CONVERSATIONS),
            (".claude/agent-memory/", CONVERSATIONS),
        ],
        exe_names: &["claude"],
        exe_paths: &["/.local/share/claude/versions/", "/@anthropic-ai/claude-code", "/anthropic.claude-code-"],
    },
    App {
        id: "codex",
        folders: &[".codex"],
        rules: &[
            (".codex/auth.json", CREDENTIALS),
            (".codex/config.toml", SETTINGS),
            (".codex/*.config.toml", SETTINGS),
            (".codex/hooks.json", SETTINGS),
            (".codex/AGENTS.md", SETTINGS),
            (".codex/skills/", SETTINGS),
            (".codex/prompts/", SETTINGS),
            (".codex/rules/", SETTINGS),
            (".codex/history.jsonl", CONVERSATIONS),
            (".codex/sessions/", CONVERSATIONS),
            (".codex/archived_sessions/", CONVERSATIONS),
        ],
        exe_names: &["codex"],
        exe_paths: &["/@openai/codex"],
    },
    App {
        id: "opencode",
        folders: &[".local/share/opencode", ".config/opencode"],
        rules: &[
            // One database holds saved keys and tokens beside everything
            // else; auth.json is the older place for them.
            (".local/share/opencode/opencode.db", CREDENTIALS),
            (".local/share/opencode/opencode.db-wal", CREDENTIALS),
            (".local/share/opencode/auth.json", CREDENTIALS),
            (".config/opencode/", SETTINGS),
        ],
        exe_names: &["opencode"],
        exe_paths: &["/opencode-ai/"],
    },
];

/// One of an app's files, described without the file's own name when
/// that name could give something away: names under a conversation
/// folder spell out projects, so events report the rule that matched
/// (`~/.claude/projects/*`), never the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Owned {
    pub app: &'static str,
    pub kind: &'static str,
    /// Rule path under home, or a folder with `(other)` when unlisted.
    rule: &'static str,
    listed: bool,
}

impl Owned {
    pub fn shown(&self) -> String {
        match (self.listed, self.rule.ends_with('/')) {
            (true, true) => format!("~/{}*", self.rule),
            (true, false) => format!("~/{}", self.rule),
            (false, _) => format!("~/{}/(other)", self.rule),
        }
    }
}

fn rule_matches(rule: &str, rel: &str) -> bool {
    if rule.ends_with('/') {
        return rel.starts_with(rule);
    }
    match rule.split_once('*') {
        Some((dir, suffix)) => rel
            .strip_prefix(dir)
            .is_some_and(|name| !name.contains('/') && name.ends_with(suffix)),
        None => rel == rule,
    }
}

/// What a path under a home folder is, or `None` when no listed app
/// owns it.
pub fn classify(rel: &str) -> Option<Owned> {
    for app in APPS {
        if let Some((rule, kind)) = app.rules.iter().find(|(r, _)| rule_matches(r, rel)) {
            return Some(Owned {
                app: app.id,
                kind,
                rule,
                listed: true,
            });
        }
        for folder in app.folders {
            if rel
                .strip_prefix(folder)
                .is_some_and(|rest| rest.starts_with('/'))
            {
                return Some(Owned {
                    app: app.id,
                    kind: UNLISTED,
                    rule: folder,
                    listed: false,
                });
            }
        }
    }
    None
}

/// The same from an absolute path, for `--path` files: finds where the
/// home folder must end. Returns the home folder too.
pub fn classify_path(path: &Path) -> Option<(PathBuf, Owned)> {
    let mut home = path.parent();
    while let Some(dir) = home {
        let rel = path.strip_prefix(dir).ok()?.to_string_lossy();
        if let Some(owned) = classify(&rel) {
            return Some((dir.to_path_buf(), owned));
        }
        home = dir.parent();
    }
    None
}

/// True when some rule names a file directly in the home folder.
pub fn has_home_level_files() -> bool {
    APPS.iter()
        .flat_map(|a| a.rules)
        .any(|(rule, _)| !rule.contains('/'))
}

/// How a reader was recognized as the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerMatch {
    /// `executable`: the kernel's own record of the running file.
    /// `script`: an interpreter whose first argument is the app's
    /// script. The process writes that argument itself, so it is the
    /// weaker of the two.
    pub basis: &'static str,
    /// `system`: only root can replace that file. `user`: anything
    /// running as that user could have put it there. `unknown`: the
    /// file is gone or sits in another mount namespace.
    pub install: &'static str,
}

/// Does the reader belong to `app`? The process name (comm) is never
/// used, because any process can rename itself. What is used can still
/// be imitated by a program that installs itself in the app's place,
/// so callers report every recognized owner instead of hiding it.
pub fn owner_match(app: &str, exe: Option<&Path>, script: Option<&Path>) -> Option<OwnerMatch> {
    let app = APPS.iter().find(|a| a.id == app)?;
    let in_install = |p: &Path| {
        let p = p.to_string_lossy();
        app.exe_paths.iter().any(|fragment| p.contains(fragment))
    };
    if let Some(exe) = exe
        && (in_install(exe)
            || exe
                .file_name()
                .is_some_and(|n| app.exe_names.iter().any(|own| n == *own)))
    {
        return Some(OwnerMatch {
            basis: "executable",
            install: install_kind(exe),
        });
    }
    let script = script.filter(|s| in_install(s))?;
    Some(OwnerMatch {
        basis: "script",
        install: install_kind(script),
    })
}

/// Who could have replaced this file.
pub fn install_kind(path: &Path) -> &'static str {
    let mut current = Some(path);
    while let Some(p) = current {
        let Ok(meta) = fs::metadata(p) else {
            return "unknown";
        };
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return "user";
        }
        current = p.parent();
    }
    "system"
}

/// A home folder whose apps' files are watched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    pub uid: u32,
    pub path: PathBuf,
}

/// Every person's home folder on this machine, root's included: `watch`
/// runs as root, so "the home folder" cannot simply mean the caller's.
/// Reads the passwd format; an account counts when its folder exists
/// and belongs to it. Accounts from a directory service are not listed
/// there and need `--home`.
pub fn homes_from_passwd(passwd: &str) -> Vec<Home> {
    let mut homes: Vec<Home> = Vec::new();
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let (Some(uid), Some(dir)) = (fields.get(2), fields.get(5)) else {
            continue;
        };
        let Ok(uid) = uid.parse::<u32>() else {
            continue;
        };
        // 1..1000 are services.
        if (1..1000).contains(&uid) || uid == 65534 {
            continue;
        }
        if let Some(home) = home_at(Path::new(dir)).filter(|h| h.uid == uid)
            && !homes.iter().any(|h| h.path == home.path)
        {
            homes.push(home);
        }
    }
    homes
}

/// A home folder named by the operator. Its owner is whoever owns it.
pub fn home_at(dir: &Path) -> Option<Home> {
    let path = fs::canonicalize(dir).ok()?;
    let meta = fs::metadata(&path).ok()?;
    (meta.is_dir() && path != Path::new("/")).then(|| Home {
        uid: meta.uid(),
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_well_formed() {
        for app in APPS {
            assert!(!app.exe_names.is_empty(), "{} has no owner", app.id);
            for (rule, kind) in app.rules {
                assert!(
                    [CREDENTIALS, SETTINGS, CONVERSATIONS].contains(kind),
                    "{rule}: {kind}"
                );
                assert!(!rule.starts_with('/') && !rule.contains(".."), "{rule}");
                assert!(
                    !rule.contains('/')
                        || app
                            .folders
                            .iter()
                            .any(|f| rule.starts_with(&format!("{f}/"))),
                    "{rule} is outside {}'s watched folders",
                    app.id
                );
            }
            assert!(
                app.rules.iter().any(|(_, k)| *k == CREDENTIALS),
                "{}",
                app.id
            );
        }
        // Kept out of the scored table on purpose (see module docs).
        for kind in [CREDENTIALS, SETTINGS, CONVERSATIONS, UNLISTED] {
            assert!(crate::fingerprint::source_by_id(kind).is_none(), "{kind}");
        }
    }

    #[test]
    fn kinds_split_logins_settings_and_everything_else() {
        for (rel, kind, shown) in [
            (".claude.json", CREDENTIALS, "~/.claude.json"),
            (
                ".claude/.credentials.json",
                CREDENTIALS,
                "~/.claude/.credentials.json",
            ),
            (".claude/settings.json", SETTINGS, "~/.claude/settings.json"),
            (
                ".claude/skills/deploy/SKILL.md",
                SETTINGS,
                "~/.claude/skills/*",
            ),
            (
                ".claude/projects/-home-u-secret-plan/a.jsonl",
                CONVERSATIONS,
                "~/.claude/projects/*",
            ),
            (".claude/brand-new-thing/x", UNLISTED, "~/.claude/(other)"),
            (".codex/auth.json", CREDENTIALS, "~/.codex/auth.json"),
            (
                ".codex/review.config.toml",
                SETTINGS,
                "~/.codex/*.config.toml",
            ),
            (
                ".local/share/opencode/opencode.db",
                CREDENTIALS,
                "~/.local/share/opencode/opencode.db",
            ),
            (
                ".config/opencode/opencode.jsonc",
                SETTINGS,
                "~/.config/opencode/*",
            ),
        ] {
            let owned = classify(rel).unwrap_or_else(|| panic!("{rel} not owned"));
            assert_eq!((owned.kind, owned.shown().as_str()), (kind, shown), "{rel}");
        }
        for rel in [".bashrc", ".claude.jsonx", ".claudette/x", "notes/.claude"] {
            assert_eq!(classify(rel), None, "{rel}");
        }
        let (home, owned) = classify_path(Path::new("/srv/h/.claude/.credentials.json")).unwrap();
        assert_eq!(home, Path::new("/srv/h"));
        assert_eq!(owned.kind, CREDENTIALS);
        assert!(classify_path(Path::new("/etc/passwd")).is_none());
    }

    #[test]
    fn owner_is_the_executable_never_the_process_name() {
        let exe = |p: &str| owner_match("claude-code", Some(Path::new(p)), None);
        assert!(exe("/home/u/.local/share/claude/versions/2.1.0").is_some());
        assert!(exe("/usr/bin/claude").is_some());
        assert!(exe("/usr/bin/cat").is_none());
        assert!(exe("/home/u/bin/claude-helper").is_none());
        // Another listed app is still another app.
        assert!(exe("/usr/bin/codex").is_none());
        let node = Path::new("/usr/bin/node");
        let script = Path::new("/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js");
        let m = owner_match("claude-code", Some(node), Some(script)).unwrap();
        assert_eq!(m.basis, "script");
        assert!(owner_match("claude-code", Some(node), Some(Path::new("/tmp/x.js"))).is_none());
        assert!(owner_match("claude-code", None, None).is_none());
    }

    #[test]
    fn homes_are_people_whose_folder_is_theirs() {
        let dir = std::env::temp_dir().join(format!("bhote-homes-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let uid = fs::metadata(&dir).unwrap().uid();
        let d = dir.display();
        let passwd = format!(
            "me:x:{uid}:0::{d}:/bin/sh\nwrong:x:{}:0::{d}:/bin/sh\ngone:x:{uid}:0::{d}/none:/bin/sh\n\
             svc:x:33:33::{d}:/bin/false\nbroken line\n",
            uid + 5000
        );
        let homes = homes_from_passwd(&passwd);
        if uid == 0 || uid >= 1000 {
            assert_eq!(homes.len(), 1, "{homes:?}");
            assert_eq!(homes[0].uid, uid);
        }
        assert!(home_at(Path::new("/")).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }
}
