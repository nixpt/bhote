# bhote on pull requests: the GitHub action

Four checks on every pull request. Each can be switched, and none of
them starts anything from the pull request.

| Input | Looks for | Values | Unless you say otherwise |
|---|---|---|---|
| `diff-audit` | Removed asserts, skipped tests, weakened sandbox guards | `true`, `false` | `true`, and it fails the run (`strict: "false"` only reports) |
| `theft` | Workflows and install scripts that steal logins, or let strangers at them | `off`, `warn`, `fail` | `off` |
| `secrets` | Keys and tokens left in the code | `off`, `warn`, `fail` | `off` |
| `prompts` | Hidden or steering text in files that coding agents read | `off`, `warn`, `fail` | `off` |

The three newer checks are off until you name them, so a project that
already uses the action sees no change.

## Set it up

```yaml
name: bhote
on: pull_request
permissions:
  contents: read
jobs:
  bhote:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0              # bhote compares with the base branch
          persist-credentials: false
      - uses: nixpt/bhote@vX.Y.Z      # the newest release, or its commit
        with:
          theft: fail
          secrets: warn
          prompts: warn
```

Use `pull_request`, not `pull_request_target`. bhote needs no secrets
and no right to write, so a stranger's pull request is checked with the
same read-only token as any other.

The checks need a Linux x86-64 runner such as `ubuntu-latest`.

## What fails a run

Only what is **new**: findings that were already there when the branch
left the base are counted, shown as "older" and never fail anything.
Without a base (on `push` or `schedule`) the whole project counts.

| Level | What it is | `fail` mode | `warn` mode |
|---|---|---|---|
| Certain | Secrets collected **and** sent away; a complete private key or a key with its own format; direction-changing characters, invisible tags, or many zero-width characters | fails | shown as a warning |
| To look at | An honest reason is as likely; anything of this kind in tests, examples and docs | shown | shown |
| Small | Weak signs, made-up looking keys | shown small | shown small |

If bhote can't do its work (no history in the checkout, the download
failed, an unknown value), the step fails and says why. It never passes
for a check that did not run.

`secrets: fail` is for projects without test keys outside their test
folders. A list of paths to leave alone goes in `.bhote/secrets-ignore`,
one per line. The list of the **base branch** counts, so a pull request
can't excuse itself.

## Findings in GitHub's Security tab

The action writes a SARIF file, and GitHub's own action uploads it. This
is optional and needs one more permission:

```yaml
on:
  pull_request:
  push:
    branches: [main]                  # so GitHub knows what is old
permissions:
  contents: read
  security-events: write
jobs:
  bhote:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: nixpt/bhote@vX.Y.Z
        id: bhote
        with:
          diff-audit: ${{ github.event_name == 'pull_request' }}
          theft: fail
          secrets: warn
          prompts: warn
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.bhote.outputs.sarif-file != '' }}
        with:
          sarif_file: ${{ steps.bhote.outputs.sarif-file }}
          category: bhote
```

- On a pull request from a fork, GitHub cuts the token down to reading.
  GitHub's documentation says that code scanning still accepts results
  from a `pull_request` run. If it does not in your project, only the
  upload step fails; bhote's own step has already decided.
- Private projects need GitHub Code Security for this tab.
- The file holds everything found, old findings included, because GitHub
  works out by itself which ones a pull request adds. `diff-audit` is
  not in it: its findings are about a change, not about the code.
- A leaked secret is listed by file, line and kind. Its value is never
  written anywhere, not in the log, the summary or the files.

## Outputs

| Output | What |
|---|---|
| `result` | `pass` or `fail` for theft, secrets and prompts together; empty when all are off |
| `findings-file` | JSON file, schema `bhote.ci_check.v1` |
| `sarif-file` | The same as SARIF 2.1.0 |
| `report`, `exit-code` | From `diff-audit`, as before |

## How the program gets there

The three newer checks are one command, `bhote ci-check`. Compiling
bhote takes minutes, so a release builds it once:

1. `release.yml` works out the next version and builds a static program
   in a job that can only read.
2. The next job writes its SHA-256 into `action/program.txt`, commits,
   tags, and attaches the program to the release.
3. A run downloads that file and compares it with `action/program.txt`
   **before** starting it. A mismatch stops the step.

The checksum is in the action's own commit. If you use the action by
commit, `nixpt/bhote@<40 letters and digits>`, nobody can hand you
another program later, not even by replacing the release file. By tag
you trust whoever can move the tag.

It says the program is the one the release made, not that nobody
tampered with the release itself. To use a program you built, give its
path as `bhote-program`.

Between releases, `main` points at the program of the last release.

## Safe with strangers' pull requests

- Files are read from git's store. Nothing is checked out again, no link
  is followed, no filter or hook named by the project runs.
- Values reach the scripts as variables, never pasted into a command.
- File names and texts are cleaned before they are printed. GitHub's log
  obeys lines such as `::error::` and `##[command]`, and a file can be
  named like one.
- `diff-audit` ignores `.gitattributes` of the change. Before, one line
  there (`* -diff`) could hide every file from it.

## What it misses

- **A pull request that removes bhote.** On `pull_request` GitHub runs
  the workflow file as the pull request has it, so its author can edit
  bhote out of it. Make the check required, and let an owner review
  changes in `.github/` (`CODEOWNERS`).
- **A secret added and removed again** inside one pull request. It stays
  in the history. Only the end state is read.
- **Secrets with no known shape** and no telling name beside them,
  secrets in binary files, and files over 8 MB (named in the log).
  Agent files over 512 KB give a warning and are not read.
- **Actions, submodules and code fetched later.** See
  [CREDENTIAL-THEFT.md](CREDENTIAL-THEFT.md#what-it-misses) for the
  limits of the theft check, which are larger than those here.
- **Steering text in plain, polite words.** The prompt check knows
  hidden characters and a list of phrases. A calm sentence that tells an
  agent to do something harmful looks like any instruction. It also
  reads only files that agents load by themselves, not every README, and
  does not follow `@imports`.

A pass means that nothing known was found.

## How often it is wrong

Measured on 2026-12-31 with all three newer checks set to `fail`.

| | Projects | Changes | Would have failed | Got a warning |
|---|---|---|---|---|
| Last changes of public projects | 53 | 1,325 | 0 | 2 |
| The same, tried after the rules were set | 30 | 450 | 0 | 0 |

The two warnings are the words "do not tell the user" in a collection of
skills. Read as whole projects instead of changes, 3 of the 83 would fail,
each for a private key that is a test or documentation sample and lies
among the code. That is why `secrets: warn` is the suggestion, and why
only new findings count.

In the other direction, bhote's own tests hold made-up pull requests:
the publicly reported ways to steal through a workflow or an install
script, twelve kinds of keys, and five ways to hide text. All are found.
They were written with the rules at hand, so that says little about
attacks nobody has thought of.

## Listing it on GitHub's Marketplace

Only the owner can do this. GitHub publishes at once, without a review.
Its rules: the project is public, `action.yml` lies at the top, and the
`name` in it is not used by another listed action, a GitHub user or a
category. GitHub also asks that the project holds only what the action
needs. bhote's project is the whole tool; that is a judgment to make
before listing.

1. Merge this, and let `release.yml` finish. Check that the release has
   the file `bhote-linux-x86_64` and that `action/program.txt` on the
   tag names its checksum.
2. Try that tag in another project, in one pull request that is fine and
   one that is not.
3. Turn on two-factor sign-in for the owner's GitHub account.
4. Open the release, choose **Edit**, and tick **Publish this Action to
   the GitHub Marketplace**. (GitHub's page describes the box on a new
   release, and the same box on the edit page.) The first time, a link there leads to the
   GitHub Marketplace Developer Agreement. Read and accept it yourself.
5. Fix what GitHub marks in `action.yml`, if anything. If the name is
   taken, change `name:` and release again.
6. Choose a category, such as Security, and save.

Releases made by `release.yml` are not listed by themselves. As far as
GitHub's page tells, the box has to be ticked for each version that
should show there.
