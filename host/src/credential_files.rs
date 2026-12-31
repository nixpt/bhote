//! Where sign-in files live: one list, used by every check that cares.
//!
//! * [`crate::credential_guard`] keeps these files out of reach of a
//!   program started under `bhote run`.
//! * [`crate::install_chain`] and [`crate::workflow_check`] look for
//!   code that names them.
//!
//! Naming one of these files is not a sign of harm. A cloud
//! command-line program reads its own login and has to. The checks
//! count how many *different* logins one piece of code goes for, and
//! what it does next.
//!
//! To add a login, add one [`Login`] row. `home` paths are relative to
//! the home folder; a trailing `/` means the whole folder.

use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug)]
pub struct Login {
    /// Stable name, used in findings and in a profile's
    /// `allow_credentials`.
    pub id: &'static str,
    /// What it signs in to, for people.
    pub what: &'static str,
    pub home: &'static [&'static str],
    /// Variables that move the file or folder somewhere else, and what
    /// to add to their value.
    pub moved_by: &'static [(&'static str, &'static str)],
    /// How code names it, after [`normalize_paths`].
    pub named: &'static [&'static str],
}

#[rustfmt::skip]
pub const LOGINS: &[Login] = &[
    Login { id: "ssh", what: "SSH keys",
        home: &[".ssh/"], moved_by: &[],
        named: &[".ssh/id_", ".ssh/*", "/.ssh/", "~/.ssh", "/.ssh"] },
    Login { id: "gpg", what: "GPG keys",
        home: &[".gnupg/"], moved_by: &[("GNUPGHOME", "")],
        named: &[".gnupg/", "/.gnupg"] },
    Login { id: "npm", what: "npm tokens",
        home: &[".npmrc", ".yarnrc.yml", ".config/pnpm/auth.ini"],
        moved_by: &[("NPM_CONFIG_USERCONFIG", ""), ("npm_config_userconfig", "")],
        named: &[".npmrc"] },
    Login { id: "pypi", what: "PyPI tokens",
        home: &[".pypirc"], moved_by: &[], named: &[".pypirc"] },
    Login { id: "cargo", what: "crates.io tokens",
        home: &[".cargo/credentials.toml", ".cargo/credentials"],
        moved_by: &[("CARGO_HOME", "credentials.toml"), ("CARGO_HOME", "credentials")],
        named: &[".cargo/credentials"] },
    Login { id: "rubygems", what: "RubyGems tokens",
        home: &[".gem/credentials", ".local/share/gem/credentials"], moved_by: &[],
        named: &[".gem/credentials", "gem/credentials"] },
    Login { id: "aws", what: "AWS keys",
        home: &[".aws/"],
        moved_by: &[("AWS_SHARED_CREDENTIALS_FILE", ""), ("AWS_CONFIG_FILE", "")],
        named: &[".aws/credentials", ".aws/config", ".aws/sso", "/.aws/*"] },
    Login { id: "gcloud", what: "Google Cloud logins",
        home: &[".config/gcloud/"],
        moved_by: &[("CLOUDSDK_CONFIG", ""), ("GOOGLE_APPLICATION_CREDENTIALS", "")],
        named: &[".config/gcloud", "gcloud/application_default_credentials.json", "gcloud/credentials.db"] },
    Login { id: "azure", what: "Azure logins",
        home: &[".azure/"], moved_by: &[("AZURE_CONFIG_DIR", "")],
        named: &[".azure/"] },
    Login { id: "github", what: "GitHub command-line logins",
        home: &[".config/gh/hosts.yml", ".config/hub"],
        moved_by: &[("GH_CONFIG_DIR", "hosts.yml")],
        named: &["gh/hosts.yml", "gh auth token"] },
    Login { id: "git", what: "saved git passwords",
        home: &[".git-credentials", ".config/git/credentials"], moved_by: &[],
        named: &[".git-credentials", "git/credentials", "git credential fill"] },
    Login { id: "netrc", what: "saved logins for many sites",
        home: &[".netrc"], moved_by: &[("NETRC", "")], named: &[".netrc"] },
    Login { id: "docker", what: "container registry logins",
        home: &[".docker/config.json", ".config/containers/auth.json"],
        moved_by: &[("DOCKER_CONFIG", "config.json"), ("REGISTRY_AUTH_FILE", "")],
        named: &[".docker/config.json", "containers/auth.json"] },
    Login { id: "kube", what: "Kubernetes logins",
        home: &[".kube/"], moved_by: &[],
        named: &[".kube/config", "serviceaccount/token"] },
    Login { id: "terraform", what: "Terraform tokens",
        home: &[".terraform.d/credentials.tfrc.json", ".terraformrc"], moved_by: &[],
        named: &["credentials.tfrc.json"] },
    Login { id: "vault", what: "Vault tokens",
        home: &[".vault-token"], moved_by: &[], named: &[".vault-token"] },
    // The next three use the same names as `watch --set other-apps`.
    Login { id: "claude-code", what: "Claude Code sign-in",
        home: &[".claude.json", ".claude/.credentials.json", ".claude/backups/"], moved_by: &[],
        named: &[".claude/.credentials.json"] },
    Login { id: "codex", what: "Codex sign-in",
        home: &[".codex/auth.json"], moved_by: &[("CODEX_HOME", "auth.json")],
        named: &[".codex/auth.json"] },
    Login { id: "opencode", what: "opencode sign-in",
        home: &[".local/share/opencode/auth.json", ".local/share/opencode/opencode.db", ".local/share/opencode/opencode.db-wal"],
        moved_by: &[], named: &["opencode/auth.json", "opencode/opencode.db"] },
    Login { id: "browser", what: "browser passwords and sign-in cookies",
        home: &[".mozilla/firefox/", ".config/google-chrome/", ".config/chromium/", ".config/BraveSoftware/",
                ".config/microsoft-edge/", ".config/vivaldi/", "snap/firefox/common/.mozilla/firefox/",
                "snap/chromium/common/chromium/", ".var/app/org.mozilla.firefox/.mozilla/firefox/"],
        moved_by: &[],
        named: &["/Login Data", "logins.json", "key4.db", "cookies.sqlite"] },
    Login { id: "keyring", what: "saved passwords and password stores",
        home: &[".local/share/keyrings/", ".password-store/", ".local/share/kwalletd/"], moved_by: &[],
        named: &["share/keyrings", ".password-store", "/kwalletd"] },
    Login { id: "wallet", what: "cryptocurrency wallets",
        home: &[".electrum/wallets/", ".bitcoin/wallets/", ".bitcoin/wallet.dat", ".ethereum/keystore/", ".config/solana/id.json"],
        moved_by: &[],
        named: &[".electrum/wallets", "wallet.dat", ".ethereum/keystore", "solana/id.json"] },
];

pub fn by_id(id: &str) -> Option<&'static Login> {
    LOGINS.iter().find(|l| l.id == id)
}

/// Programs build paths in pieces: `join(home, ".aws", "credentials")`,
/// `home / ".aws" / "credentials"`, `home + "/.aws/" + name`. Joining the
/// pieces first lets one list of names cover all of them.
pub fn normalize_paths(text: &str) -> String {
    static JOINED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"["'`]\s*[,/]\s*[rfb]?["'`]"#).unwrap());
    static ADDED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["'`]\s*\+\s*["'`]"#).unwrap());
    static DOUBLED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/{2,}").unwrap());
    let text = text.replace("\\\\", "/");
    let text = JOINED.replace_all(&text, "/");
    let text = ADDED.replace_all(&text, "");
    DOUBLED.replace_all(&text, "/").into_owned()
}

/// Which logins this (normalized) text names, in list order.
pub fn named_in(normalized: &str) -> Vec<&'static str> {
    LOGINS
        .iter()
        .filter(|l| l.named.iter().any(|n| normalized.contains(n)))
        .map(|l| l.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_well_formed() {
        let mut ids: Vec<_> = LOGINS.iter().map(|l| l.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), LOGINS.len(), "ids are unique");
        for l in LOGINS {
            assert!(!l.home.is_empty() && !l.named.is_empty(), "{}", l.id);
            for h in l.home {
                assert!(!h.starts_with('/') && !h.contains(".."), "{h}");
            }
        }
    }

    #[test]
    fn paths_built_in_pieces_are_found() {
        for (code, id) in [
            (r#"join(homedir(), ".aws", "credentials")"#, "aws"),
            (r#"Path.home() / ".aws" / "credentials""#, "aws"),
            (r#"h + "/.config/" + "gh/hosts.yml""#, "github"),
            (r"C:\\Users\\u\\.docker\\config.json", "docker"),
            ("cat ~/.npmrc", "npm"),
            ("$HOME/.ssh/id_ed25519", "ssh"),
        ] {
            assert_eq!(named_in(&normalize_paths(code)), [id], "{code}");
        }
        for clean in [
            "const aws = require('aws-sdk')",
            "npm run build",
            "ssh-keygen",
            "./config.json",
        ] {
            assert!(named_in(&normalize_paths(clean)).is_empty(), "{clean}");
        }
    }
}
