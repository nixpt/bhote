//! What a piece of code goes for and what it does next.
//!
//! Each sign is ordinary on its own. Programs read their own login,
//! post to servers and copy their environment all day. The callers look
//! at the combination, and at whether the code starts by itself.

use crate::credential_files;
use regex::{Regex, RegexSet};
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// Signs found in one or more texts that run together.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Signs {
    /// Ids from [`credential_files::LOGINS`], plus `cloud-metadata`.
    pub logins: BTreeSet<&'static str>,
    /// The whole environment is collected, not single variables.
    pub whole_env: bool,
    /// A secret-finding tool is started.
    pub secret_finder: bool,
    /// Memory of another process is read to find secrets.
    pub runner_memory: bool,
    /// Something is sent out, not only fetched.
    pub sends: bool,
    /// Publishes packages, or adds workflows or runners.
    pub spreads: bool,
    /// Code is fetched and then started.
    pub fetches_code: bool,
    /// Code is unpacked from a disguise and then started, or its names
    /// were scrambled.
    pub hidden: bool,
    /// A downloaded script goes straight into a shell.
    pub runs_fetched: bool,
}

impl Signs {
    pub fn add(&mut self, o: &Signs) {
        self.logins.extend(&o.logins);
        self.whole_env |= o.whole_env;
        self.secret_finder |= o.secret_finder;
        self.runner_memory |= o.runner_memory;
        self.sends |= o.sends;
        self.spreads |= o.spreads;
        self.fetches_code |= o.fetches_code;
        self.hidden |= o.hidden;
        self.runs_fetched |= o.runs_fetched;
    }

    /// How many different things are collected.
    pub fn sources(&self) -> usize {
        self.logins.len() + usize::from(self.whole_env) + usize::from(self.secret_finder)
    }

    pub fn leaves(&self) -> bool {
        self.sends || self.spreads
    }

    /// For people: what is collected, by kind.
    pub fn collected(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !self.logins.is_empty() {
            let names: Vec<_> = self
                .logins
                .iter()
                .map(|id| credential_files::by_id(id).map_or("cloud server logins", |l| l.what))
                .collect();
            parts.push(names.join(", "));
        }
        if self.whole_env {
            parts.push("the whole environment".into());
        }
        if self.secret_finder {
            parts.push("whatever a secret-finding tool turns up".into());
        }
        parts.join(", ")
    }
}

fn set(patterns: &[&str]) -> RegexSet {
    RegexSet::new(patterns).unwrap()
}

static WHOLE_ENV: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        r"JSON\.stringify\(\s*(?:\{\s*\.\.\.)?process\.env\s*[,)}]",
        r"Object\.(?:entries|keys|values|assign)\(\s*(?:\{\s*\}\s*,\s*)?process\.env\s*\)",
        r"json\.dumps\(\s*(?:dict\()?\s*os\.environ\b",
        r"(?:dict|str|repr)\(\s*os\.environ\s*\)",
        r"(?m)(?:^|[;&|(`]\s*)(?:env|printenv|export -p)\s*(?:\||>)",
        r"\$\((?:env|printenv|export -p)\s*[|)]",
        r"(?:env|std::env)::vars(?:_os)?\(\)\s*\.\s*(?:collect|map)",
    ])
});

static SENDS: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        r#"method['"]?\s*[:=]\s*['"`](?:POST|PUT|PATCH)['"`]"#,
        r"\b(?:axios|got|superagent|needle|request|requests|session|client|httpx|http)\.(?:post|put|patch)\(",
        r#"\.request\(\s*['"](?:POST|PUT)['"]"#,
        r"\burlopen\([^)\n]*\bdata\s*=",
        r"\bsendBeacon\(",
        r"\bcurl\b[^\n|;]*\s(?:--data(?:-\w+)?|--json|--form(?:-string)?|--upload-file|-X\s*(?:POST|PUT)|-[a-zA-Z]*[dFT])\b",
        r"\bwget\b[^\n|;]*--post-(?:data|file)",
        r"\bcurl\b[^\n|;]*\s(?:-A|--user-agent|-e|--referer|-b|--cookie)\s*['\x22]?\$",
        r"(?i)\bInvoke-(?:WebRequest|RestMethod)\b[^\n|;]*-Method\s+['\x22]?(?:POST|PUT)",
        r"/dev/tcp/",
        r"\b(?:ncat|netcat|nc)\s+(?:-\w+\s+)*[\w.$\{\}-]+\s+\d+",
        r"\bgh\s+(?:repo\s+create|gist\s+create|release\s+upload|api\s[^\n]*(?:-X|--method)\s*(?:POST|PUT))",
        r"\b(?:createForAuthenticatedUser|createOrUpdateFileContents|createInOrg)\(",
        r"\bgit\s+push\b",
        r"\b(?:ureq|reqwest|minreq)::(?:\w+::)*post\(",
        r"\bTcpStream::connect\(",
    ])
});

static SPREADS: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        r"\bnpm(?:\.cmd)?['\x22]?[\s,]+\[?\s*['\x22]?publish\b",
        r"\.github/workflows/",
        r"actions/runner/releases|RUNNER_ALLOW_RUNASROOT",
        r"\btwine\s+upload\b",
    ])
});

static METADATA: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        r"169\.254\.169\.254",
        r"169\.254\.170\.2\b",
        r"metadata\.google\.internal",
        r"AWS_CONTAINER_CREDENTIALS_",
    ])
});

static FINDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:trufflehog|gitleaks|noseyparker)\b").unwrap());

static MEMORY: LazyLock<RegexSet> =
    LazyLock::new(|| set(&[r"/proc/[^\s'\x22]*/mem\b", r"Runner\.Worker|\bisSecret\b"]));

static FETCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:curl|wget|https?\.get\(|https?\.request\(|fetch\(|axios|got\(|urlretrieve\(|urlopen\(|requests\.get\()").unwrap()
});
static START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"chmod(?:Sync)?\b|\bspawn(?:Sync)?\(|\bexec(?:File)?(?:Sync)?\(|\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|subprocess\.|os\.system\(").unwrap()
});

static SCRAMBLED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b_0x[0-9a-f]{4,}\b").unwrap());
static UNPACK_RUN: LazyLock<RegexSet> = LazyLock::new(|| {
    set(&[
        r"\b(?:eval|new Function|Function|exec)\(\s*(?:atob|Buffer\.from|base64\.b64decode|zlib\.|marshal\.loads|bytes\.fromhex|codecs\.decode|String\.fromCharCode)",
        r"base64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:(?:bash|sh|zsh)\b|(?:python3?|node|perl)\s*(?:-\s*)?(?:$|[\n;&|)]))",
        r"\beval\s+['\x22]?\$\([^)\n]*base64\s+(?:-d|-D|--decode)",
        r"\b(?:bash|sh)\s+-c\s+['\x22]?\$\([^)\n]*base64\s+(?:-d|-D|--decode)",
        r"\b(?:bash|sh)\s+<\([^)\n]*base64\s+(?:-d|-D|--decode)",
    ])
});

static FETCHED_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+(?:-E\s+)?)?(?:ba|z)?sh\b|\b(?:ba|z)?sh\s+(?:-c\s+['\x22]?\$\(|<\()\s*(?:curl|wget)\b").unwrap()
});

/// Drops whole-line comments: a comment that names a file reads nothing.
fn without_comments(text: &str) -> String {
    text.lines()
        .filter(|l| {
            let t = l.trim_start();
            !(t.starts_with("//")
                || t.starts_with('#') && !t.starts_with("#!")
                || t.starts_with("* ")
                || t == "*")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn look(text: &str) -> Signs {
    let code = credential_files::normalize_paths(&without_comments(text));
    let mut s = Signs {
        logins: credential_files::named_in(&code).into_iter().collect(),
        ..Signs::default()
    };
    if METADATA.is_match(&code) {
        s.logins.insert("cloud-metadata");
    }
    s.whole_env = WHOLE_ENV.is_match(&code);
    s.secret_finder = FINDER.is_match(&code);
    s.runner_memory = MEMORY.matches(&code).iter().count() == 2;
    s.sends = SENDS.is_match(&code);
    s.spreads = SPREADS.is_match(&code);
    s.fetches_code = FETCH.is_match(&code) && START.is_match(&code);
    s.hidden = SCRAMBLED.find_iter(&code).take(20).count() == 20 || UNPACK_RUN.is_match(&code);
    s.runs_fetched = FETCHED_SHELL.is_match(&code);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_code_shows_no_combination() {
        // Passing the environment on to a child is not collecting it.
        let s = look("spawn('make', { env: { ...process.env, CC: 'gcc' } })");
        assert!(!s.whole_env && !s.leaves());
        // Printing one variable, or setting one for a command.
        assert!(!look("env FOO=1 make\nprintenv HOME").whole_env);
        // Reading memory of a process without looking for secrets.
        assert!(!look("cat /proc/self/mem").runner_memory);
        // Decoding into a file.
        assert!(!look("echo $K | base64 -d > key.p12").hidden);
        // Decoding data that a visible program then reads.
        assert!(!look("cat x | base64 -d | python3 -c 'import sys'\n").hidden);
        assert!(look("cat x | base64 -d | python3\n").hidden);
        // Named only in a comment.
        assert!(
            look("// reads ~/.npmrc\n# and ~/.aws/credentials")
                .logins
                .is_empty()
        );
        // A plain download.
        assert!(!look("curl -fsSL https://example.org/x.tgz -o x.tgz").sends);
    }

    #[test]
    fn each_sign_is_seen() {
        assert!(look("const all = JSON.stringify(process.env)").whole_env);
        assert!(look("printenv | sort").whole_env);
        assert!(look("json.dumps(dict(os.environ))").whole_env);
        assert!(look("fetch(u, { method: 'POST', body })").sends);
        assert!(look("curl -sS -d @out.txt https://example.org").sends);
        assert!(look("curl -X POST https://example.org").sends);
        assert!(look("execSync('npm publish')").spreads);
        assert!(look("echo aGk= | base64 -d | bash").hidden);
        assert!(look("open(f'/proc/{pid}/mem') # x\nif 'isSecret' in data").runner_memory);
        assert_eq!(
            look("get('http://169.254.169.254/latest')")
                .logins
                .into_iter()
                .collect::<Vec<_>>(),
            ["cloud-metadata"]
        );
    }
}
