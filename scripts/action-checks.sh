#!/usr/bin/env bash
# The newer checks of bhote's GitHub action: credential theft, leaked
# secrets and hidden prompts. Gets the bhote program of this version of
# the action and starts `bhote ci-check`.
#
# Nothing of the pull request is run, and nothing it says is pasted into
# a command here: values arrive in variables, and file contents only
# ever reach bhote.
#
# Env:
#   THEFT SECRETS PROMPTS   off|warn|fail
#   BASE_REF       commit to compare with; empty means the whole project
#   BHOTE_DIR      bhote checkout (default: this script's repo root)
#   BHOTE_PROGRAM  a bhote program to use instead of downloading one
#   WORKSPACE      project to check (default: $GITHUB_WORKSPACE or .)
#
# A finding does not fail this step. It is handed on as `result`, so the
# other checks still run, and the action's last step fails.
set -euo pipefail

THEFT="${THEFT:-off}"
SECRETS="${SECRETS:-off}"
PROMPTS="${PROMPTS:-off}"
BASE_REF="${BASE_REF:-}"
BHOTE_DIR="${BHOTE_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
BHOTE_PROGRAM="${BHOTE_PROGRAM:-}"
WORKSPACE="${WORKSPACE:-${GITHUB_WORKSPACE:-.}}"
RELEASES="https://github.com/nixpt/bhote/releases/download"

die() {
  echo "::error title=bhote could not check this::$*"
  exit 1
}

for mode in "$THEFT" "$SECRETS" "$PROMPTS"; do
  case "$mode" in
    off | warn | fail) ;;
    *) die "theft, secrets and prompts must each be off, warn or fail" ;;
  esac
done

OUT="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/bhote.XXXXXXXX")"

if [ -z "$BHOTE_PROGRAM" ]; then
  if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
    die "these checks need a Linux x86-64 runner, such as ubuntu-latest"
  fi
  # The checksum is part of the action itself. Whoever pins the action to
  # a commit pins the program with it, even if a release file is replaced.
  field() { sed -n "s/^$1=//p" "$BHOTE_DIR/action/program.txt"; }
  version="$(field version)"
  asset="$(field asset)"
  sha256="$(field sha256)"
  if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$asset" =~ ^[a-z0-9_-]+$ && "$sha256" =~ ^[0-9a-f]{64}$ ]]; then
    die "this version of the action has no ready-made bhote program. Use a release tag"
  fi
  BHOTE_PROGRAM="$OUT/bhote"
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 4 --retry-connrefused --connect-timeout 20 --max-time 180 \
    --output "$BHOTE_PROGRAM" "$RELEASES/v$version/$asset" ||
    die "the bhote program could not be downloaded"
  if ! echo "$sha256  $BHOTE_PROGRAM" | sha256sum --check --status; then
    rm -f "$BHOTE_PROGRAM"
    die "the downloaded bhote program is not the one this action was released with. It was not started"
  fi
  chmod 0700 "$BHOTE_PROGRAM"
fi

args=(ci-check --repo "$WORKSPACE" --format github
  --theft "$THEFT" --secrets "$SECRETS" --prompts "$PROMPTS"
  --json "$OUT/findings.json" --sarif "$OUT/bhote.sarif")
[ -z "$BASE_REF" ] || args+=("--base=$BASE_REF")
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || args+=(--summary "$GITHUB_STEP_SUMMARY")

code=0
# A change can be built to be slow to read. Ten minutes is far more than
# any project tried needed, and running out of time is not a pass.
timeout --kill-after=10 600 "$BHOTE_PROGRAM" "${args[@]}" </dev/null || code=$?
case "$code" in
  124 | 137) die "reading this change took longer than ten minutes" ;;
  0) result=pass ;;
  1) result=fail ;;
  *) exit "$code" ;;
esac
# A crash before the files were written must not read as a verdict.
if [ ! -s "$OUT/findings.json" ] || [ ! -s "$OUT/bhote.sarif" ]; then
  die "bhote stopped before it was done"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "result=$result"
    echo "findings-file=$OUT/findings.json"
    echo "sarif-file=$OUT/bhote.sarif"
  } >>"$GITHUB_OUTPUT"
fi
