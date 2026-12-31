# Credential theft: what bhote stops, shows and misses

Passwords, keys and tokens are now stolen by code people install or
review every day: packages, build workflows, editor settings. This page
describes how that works, what bhote does about it, and where it is
blind. It describes behavior, not who did it, and stays at the level a
defender needs.

## How it works, in five steps

The public reports listed at the end differ in detail and agree on the
shape.

| Step | What was seen | What bhote has |
|---|---|---|
| 1. Get in | A pull request whose code or title runs in a workflow with secrets; a stolen account pushes a workflow; the tag of a popular action is moved to other code | `scan-theft`: *exposure* findings; a note for actions used by a movable name |
| 2. Start | npm `preinstall`/`postinstall`, a `.pth` file, an editor task or coding-agent hook that runs when a folder is opened, the next workflow run | `scan-theft` and `gate` begin at exactly these places |
| 3. Collect | Files with npm, GitHub, cloud and SSH logins, the whole environment, cloud metadata addresses, the workflow runner's memory, the repository's history | *theft* findings; `run` keeps the files out of reach and starts with an empty environment |
| 4. Send | A web request, a new public repository, an artifact, the workflow's own log in encoded form | *theft* findings when combined with step 3; isolated profiles have no network |
| 5. Spread | Publish the victim's packages, add workflows or runners to other projects | Counted as a way out, like step 4 |

No single step is proof. Cloud tools read their login, telemetry sends
requests, native modules download files at install. bhote looks for
steps that belong together.

## Checking code: `bhote scan-theft [PATH]`

```bash
bhote scan-theft .                        # a repository
bhote scan-theft ./unpacked-package
bhote scan-theft .github/workflows/x.yml  # one workflow
```

Nothing is executed and nothing is sent. Output is one JSON finding per
line, then a `bhote.scan_theft.v1` summary that also counts what could
not be read. Exit 0: nothing found. Exit 1: theft. Exit 2: a doubt.
`bhote gate` includes the same findings.

The first word of a finding says how sure bhote is:

| Finding | Meaning | Points |
|---|---|---|
| `theft_…` | Collects secrets **and** sends them away | 75–90, blocks |
| `possible_…` | Part of that; an honest reason is as likely | 40, warns |
| `exposure_…` | Honest, but lets a stranger in where secrets are | 10–40 |
| `unclear_…` | bhote could not read it and can't tell | 10–30 |
| `note_…` | Worth knowing | 0 |

Only `theft_…` can block by itself. All the others together count as
much as the worst of them, so many small doubts about a large project
never become an accusation. In `gate`, doubts of 10 points or less are
shown and not counted.

### Workflow files

Theft:

- `theft_workflow_secrets_sent`: secrets in the data of a request.
  Every secret at once, to anywhere; two or more that belong to other
  services than the one they go to, or that go to a bare address; or
  any secret to a service that shows whatever it is sent. Also every
  secret saved as an artifact. A secret in a login header is what
  secrets are for and is not reported.
- `theft_workflow_secrets_in_log`: secrets printed in encoded form,
  which GitHub's masking misses.
- `theft_workflow_runner_memory`, `theft_workflow_history`,
  `theft_workflow_logins`: the runner's memory, the whole history
  searched for keys, or several login files, and data sent.

Exposure, on events that strangers can cause (`pull_request_target`,
`issue_comment`, `issues`, `discussion`, `workflow_run`, …):

- `exposure_workflow_stranger_code`: fetches the code of a pull request
  and runs it with secrets or a writing token in reach.
- `exposure_workflow_stranger_text`: pastes a title, comment or branch
  name into a command. Worst on a machine of your own.

A condition, an approval or a checkout version that refuses such code
lowers the finding, and the text says that bhote cannot judge whether
it holds. Settings on GitHub's side are not visible in the file.

`unclear_workflow` means the file could not be read. bhote has its own
small YAML reader that refuses what it does not fully understand
instead of guessing.

### Code that starts by itself

`theft_install_chain`: something that starts without being asked (npm
install scripts, `binding.gyp`, `setup.py`, `.pth` files, `build.rs`,
editor tasks on folder open, coding-agent session hooks) leads to code
that collects several logins, or logins and the environment, and sends
data or publishes. bhote follows the files the script names.

A script or workflow step that starts a whole program (more than 12
files) is judged file by file, because a large program always reads
something and sends something somewhere. Code that nothing starts by
itself is not judged.

## Running programs: sign-in files out of reach

Under `bhote run` and `bhote session run` a program cannot read the
sign-in files in [`credential_files.rs`](../host/src/credential_files.rs):
SSH, GPG, npm, PyPI, crates.io, RubyGems, AWS, Google Cloud, Azure,
GitHub, saved git passwords, `.netrc`, container registries, Kubernetes,
Terraform, Vault, Claude Code, Codex, opencode, browsers, password
stores and wallets. This also holds for `readonly_root` profiles, which
otherwise let a program read every file you can.

A program that needs its own login gets it by name:

```json
"allow_credentials": ["npm", "github"]
```

Listing the file or its folder in `allow_read`, `allow_write`,
`--allow-ro` or `--allow-rw` allows it too. Listing the whole home
folder does not. `bhote profile-diff` reports an added name as widening.
bhote prints one line saying which logins it closed. **This is on by
default and can stop a tool that worked before**; the line says what to
add.

It is one more Landlock layer, so it needs no root and no namespaces.
What to know:

- File names stay visible; contents do not.
- In the folders on the way to a sign-in file (your home folder itself,
  `~/.config`), a file created or replaced after launch cannot be read
  by that program. Files inside other folders are not affected.
- Without Landlock bhote refuses to launch; with `--best-effort` it
  launches and says that the files are readable.

## What it misses

Checking code:

- **Code that is not there yet.** A script fetched at run time, or an
  action whose tag is moved later. bhote notes that something is
  fetched, never what.
- **Hidden code.** Scrambled code is reported as "can't tell" when it
  looks scrambled. Careful disguise is not noticed.
- **Compiled programs**, which are only named.
- **Actions themselves.** Only the workflow is read, not the code of the
  actions it uses, nor `action.yml` files, nor scripts from elsewhere.
- **Indirect paths.** A stranger's text that arrives through an
  artifact, another action's output or a reusable workflow. On GitHub's
  own public test files for these two problems bhote found 14 of 23
  files that run a stranger's code and 29 of 62 that paste a stranger's
  text. A tool made for reviewing workflows finds more.
- **One secret to an unknown server.** It looks the same as signing in.
- **Other languages than shell** are searched for telling words, not
  understood. The rules are public, and someone who reads them can write
  around them.

Running programs:

- Programs not started through bhote.
- Copies: backups, project `.env` files, logins in files bhote does not
  know.
- Services that hand out secrets on request, such as a desktop keyring
  or an SSH agent, when a program can reach them.
- Anything stolen before bhote ran. If something was, change the
  passwords and tokens; removing the code does not take them back.

## How often it is wrong

Measured on 2026-12-31 on the workflow files of 188 well-known public
projects (3,985 files), and on the published packages of 94 well-known
npm projects, 52 of which run something at install:

| | Called theft | Warned about | Could not read |
|---|---|---|---|
| 188 projects | 0 | 0 | 0 |
| 94 packages | 0 | 2 | 0 |

The last 61 projects (1,104 files) were tried only after the rules were
written. The two warnings are large tools whose install script starts
much of the tool. 11 projects got a small *exposure* or *unclear*
finding below the warning line. Large projects are looked after better
than most, so expect more on others.

The YAML reader gave the same result as a full YAML library on every
workflow file.

## Next steps, not built

- Look inside `action.yml` and at reusable workflows of the same
  repository.
- Python and Rust packages from registries, measured as npm was.
- Decoy tokens: `bhote trap` can plant files; a decoy npm or cloud token
  beside the real one would raise an alarm when read.
- One list for `watch --set other-apps` and `credential_files.rs`.

## Sources

Behavior was taken from these public reports. No malware was downloaded
or run, and the test samples are texts that do not work as programs.

- Package worms: [Wiz, September 2025](https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack),
  [Datadog, November 2025](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/),
  [Unit 42, August 2026](https://unit42.paloaltonetworks.com/chaindrop-npm-worm-analysis/)
- Moved action tags and logs: [Unit 42, March 2025](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/),
  [Wiz, March 2026](https://www.wiz.io/blog/trivy-compromised-teampcp-supply-chain-attack)
- A title that ran as a command: [Nx's own account, August 2025](https://nx.dev/blog/s1ngularity-postmortem)
- Workflows pushed from stolen accounts: [CSA, October 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-ghostaction-returns-github-workflow-theft/),
  [OX Security, November 2026](https://www.ox.security/blog/thousands-of-github-accounts-hijacked-with-wfx-loot-ci-secret-stealing-malware-via-github-actions-npm/)
- GitHub's changes: [checkout refuses strangers' code](https://blog.github.com/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout/),
  [`pull_request_target` blocked by default](https://blog.github.com/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/)
- [GitHub on script injection](https://docs.github.com/en/actions/concepts/security/script-injections)
