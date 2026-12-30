//! Default-deny environment scrubbing for child processes.
//!
//! Wave 2 of the Linux fingerprint guards design: a guarded child
//! (`safe-exec`, or a `zandbox` profile run) must not inherit the
//! caller's environment by default. The inherited environment is a
//! fingerprint surface — display server and desktop
//! (`XDG_SESSION_TYPE`, `XDG_CURRENT_DESKTOP`), username (`USER`),
//! locale and timezone (`LANG`, `LC_*`, `TZ`), remote-session markers
//! (`SSH_*`), CI markers (`CI`, `GITHUB_ACTIONS`, …), proxy settings
//! (`*_PROXY`), code-injection hooks (`LD_PRELOAD`,
//! `LD_LIBRARY_PATH`, `NODE_OPTIONS`), and container/sandbox markers
//! (`container`, `FLATPAK_ID`, `SNAP`, …) — plus, in practice,
//! whatever secrets the caller happens to have exported.
//!
//! The scrub is an allowlist, not a denylist: the child receives a
//! synthetic `PATH` and nothing else, unless the caller explicitly
//! declares a passthrough variable (`--env-allow NAME`, or the
//! profile's `env_allow` list). Declaring a variable re-opens exactly
//! that field; there is no implicit passthrough, and a declared
//! variable that is unset in the caller is simply absent in the
//! child (never invented).

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};

/// The only variable a scrubbed child gets without a declaration.
/// Matches the `path_env` the Crush profile emitter writes.
pub const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Environment names that fingerprint the session, the user, the
/// locale, the network posture, or the containment — the fields the
/// scrub closes. Used to name scrubbed variables in reports and to
/// flag profile passthroughs that re-open a fingerprint field.
/// Matching is by exact name, plus the prefix/suffix rules in
/// [`is_fingerprint_env`]; this list is illustrative, not the
/// mechanism (the mechanism is default-deny).
pub const FINGERPRINT_ENV: &[&str] = &[
    // Display server / desktop session
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_DESKTOP",
    "XDG_SESSION_CLASS",
    "XDG_SESSION_ID",
    "DESKTOP_SESSION",
    "GDMSESSION",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    // Username / home
    "USER",
    "USERNAME",
    "LOGNAME",
    "HOME",
    // Locale / timezone
    "LANG",
    "LANGUAGE",
    "TZ",
    // Remote session
    "SSH_CONNECTION",
    "SSH_CLIENT",
    "SSH_TTY",
    "SSH_AUTH_SOCK",
    // CI markers
    "CI",
    "CONTINUOUS_INTEGRATION",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "CIRCLECI",
    "TRAVIS",
    "BUILDKITE",
    "JENKINS_URL",
    "TF_BUILD",
    // Proxy settings (suffix rule covers the rest)
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    // Code-injection hooks
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "RUBYOPT",
    "PERL5OPT",
    "JAVA_TOOL_OPTIONS",
    // Container / sandbox markers
    "container",
    "FLATPAK_ID",
    "SNAP",
    "SNAP_NAME",
    "APPIMAGE",
    "WSL_DISTRO_NAME",
    "WSL_INTEROP",
];

/// Whether `name` is a known fingerprint-bearing environment
/// variable: an exact [`FINGERPRINT_ENV`] entry, or a member of a
/// fingerprint family (`LC_*`, `SSH_*`, `XDG_*`, `*_PROXY` in any
/// case, `LD_*`).
pub fn is_fingerprint_env(name: &str) -> bool {
    if FINGERPRINT_ENV.contains(&name) {
        return true;
    }
    if name.starts_with("LC_")
        || name.starts_with("SSH_")
        || name.starts_with("XDG_")
        || name.starts_with("LD_")
    {
        return true;
    }
    name.to_ascii_uppercase().ends_with("_PROXY")
}

/// A passthrough name the caller may declare: a plain shell-style
/// identifier. Anything else (`A=B`, `A B`, empty, leading digit)
/// is rejected rather than silently dropped, so a typo in
/// `--env-allow` cannot look like it worked.
pub fn is_valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Validate declared passthrough names, returning the first invalid
/// one. Duplicates are fine (deduplicated downstream).
pub fn validate_allow<'a>(allow: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    for name in allow {
        if !is_valid_name(name) {
            return Err(name.to_string());
        }
    }
    Ok(())
}

/// Build the child's environment: synthetic `PATH` (`path_env`, or
/// [`DEFAULT_PATH`] when empty) plus each declared passthrough that
/// is present in `caller`. Everything else is dropped, fingerprint
/// field or not.
///
/// A declared `PATH` passthrough overrides the synthetic value —
/// the caller asked for their `PATH` by name. Order is stable:
/// `PATH` first, then passthroughs in declaration order,
/// deduplicated.
pub fn scrubbed_env(
    caller: impl IntoIterator<Item = (OsString, OsString)>,
    allow: &[String],
    path_env: &str,
) -> Vec<(OsString, OsString)> {
    let caller: Vec<(OsString, OsString)> = caller.into_iter().collect();
    let lookup = |name: &str| -> Option<OsString> {
        caller
            .iter()
            .find(|(k, _)| k == OsStr::new(name))
            .map(|(_, v)| v.clone())
    };
    let mut out: Vec<(OsString, OsString)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    // PATH is always present: declared passthrough wins, else the
    // synthetic value (profile `path_env`, or the default).
    let path_value = if allow.iter().any(|n| n == "PATH") {
        lookup("PATH")
    } else {
        None
    }
    .unwrap_or_else(|| {
        if path_env.is_empty() {
            OsString::from(DEFAULT_PATH)
        } else {
            OsString::from(path_env)
        }
    });
    out.push((OsString::from("PATH"), path_value));
    seen.insert("PATH".to_string());
    for name in allow {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(value) = lookup(name) {
            out.push((OsString::from(name), value));
        }
    }
    out
}

/// [`scrubbed_env`] over the current process environment.
pub fn scrubbed_env_from_caller(allow: &[String], path_env: &str) -> Vec<(OsString, OsString)> {
    scrubbed_env(std::env::vars_os(), allow, path_env)
}

/// Names present in `caller` that the scrub would drop, restricted
/// to known fingerprint fields — for naming what was closed in a
/// report without dumping the caller's whole environment.
pub fn scrubbed_fingerprint_names(
    caller: impl IntoIterator<Item = (OsString, OsString)>,
    allow: &[String],
) -> Vec<String> {
    let mut names: Vec<String> = caller
        .into_iter()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|name| is_fingerprint_env(name) && !allow.iter().any(|a| a == name))
        .collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    fn names(env: &[(OsString, OsString)]) -> Vec<String> {
        env.iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn default_deny_keeps_only_synthetic_path() {
        let env = scrubbed_env(
            caller(&[
                ("PATH", "/example/bin:/usr/bin"),
                ("XDG_SESSION_TYPE", "wayland"),
                ("XDG_CURRENT_DESKTOP", "GNOME"),
                ("USER", "someone"),
                ("LANG", "en_US.UTF-8"),
                ("LC_MESSAGES", "de_DE.UTF-8"),
                ("TZ", "America/Chicago"),
                ("SSH_CONNECTION", "10.0.0.1 22 10.0.0.2 22"),
                ("CI", "true"),
                ("HTTPS_PROXY", "http://proxy:3128"),
                ("LD_PRELOAD", "/tmp/hook.so"),
                ("NODE_OPTIONS", "--require /tmp/hook.js"),
                ("container", "podman"),
                ("HOME", "/example/home"),
                ("API_KEY", "secret"),
            ]),
            &[],
            "",
        );
        assert_eq!(names(&env), ["PATH"]);
        assert_eq!(env[0].1, OsStr::new(DEFAULT_PATH));
    }

    #[test]
    fn declared_passthrough_and_profile_path() {
        let env = scrubbed_env(
            caller(&[
                ("PATH", "/caller/bin"),
                ("TERM", "xterm-256color"),
                ("USER", "someone"),
            ]),
            &[
                "TERM".to_string(),
                "TERM".to_string(),
                "MISSING".to_string(),
            ],
            "/opt/app/bin:/usr/bin",
        );
        // Profile path_env wins over caller PATH (not declared);
        // declared TERM passes once; unset MISSING is absent, not
        // invented; undeclared USER stays scrubbed.
        assert_eq!(names(&env), ["PATH", "TERM"]);
        assert_eq!(env[0].1, OsStr::new("/opt/app/bin:/usr/bin"));
        assert_eq!(env[1].1, OsStr::new("xterm-256color"));
    }

    #[test]
    fn declared_path_overrides_synthetic() {
        let env = scrubbed_env(
            caller(&[("PATH", "/caller/bin:/usr/bin")]),
            &["PATH".to_string()],
            "/opt/app/bin",
        );
        assert_eq!(names(&env), ["PATH"]);
        assert_eq!(env[0].1, OsStr::new("/caller/bin:/usr/bin"));
    }

    #[test]
    fn fingerprint_families() {
        for name in [
            "XDG_SESSION_TYPE",
            "XDG_CURRENT_DESKTOP",
            "XDG_RUNTIME_DIR",
            "USER",
            "LANG",
            "LC_ALL",
            "LC_TIME",
            "TZ",
            "SSH_CONNECTION",
            "SSH_AUTH_SOCK",
            "CI",
            "GITHUB_ACTIONS",
            "HTTP_PROXY",
            "https_proxy",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "NODE_OPTIONS",
            "container",
            "FLATPAK_ID",
        ] {
            assert!(is_fingerprint_env(name), "{name} should be fingerprint");
        }
        for name in ["PATH", "TERM", "API_KEY", "EDITOR"] {
            assert!(
                !is_fingerprint_env(name),
                "{name} should not be fingerprint"
            );
        }
    }

    #[test]
    fn scrubbed_names_named_for_report() {
        let dropped = scrubbed_fingerprint_names(
            caller(&[
                ("USER", "someone"),
                ("LANG", "en_US.UTF-8"),
                ("TERM", "xterm"),
                ("API_KEY", "secret"),
            ]),
            &["LANG".to_string()],
        );
        // Declared LANG is not scrubbed; TERM/API_KEY are dropped by
        // default-deny but are not fingerprint fields, so unnamed.
        assert_eq!(dropped, ["USER"]);
    }

    #[test]
    fn allow_names_validated() {
        assert!(validate_allow(["TERM", "_X1", "A"]).is_ok());
        for bad in ["", "1A", "A=B", "A B", "A-B", "A.B"] {
            assert_eq!(validate_allow([bad]), Err(bad.to_string()), "{bad:?}");
        }
    }
}
