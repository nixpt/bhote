#!/usr/bin/env bash
# bhote diff-audit PR gate: audit `git diff $BASE_REF...HEAD` with
# capsules/diff_audit.crush (zero network; fs confined to a temp root
# holding only the diff). Exit 1 on high/critical findings when STRICT=true.
#
# Env:
#   BASE_REF   git ref to diff against (required, e.g. origin/main or a SHA)
#   STRICT     true|false (default true)
#   BHOTE_DIR  bhote checkout (default: this script's repo root)
#   CRUSH_RUN  crush-run binary (default: crush-run on PATH)
#   WORKSPACE  repo to audit (default: $GITHUB_WORKSPACE or .)
set -euo pipefail

BASE_REF="${BASE_REF:?BASE_REF is required (e.g. origin/main)}"
STRICT="${STRICT:-true}"
BHOTE_DIR="${BHOTE_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
CRUSH_RUN="${CRUSH_RUN:-crush-run}"
WORKSPACE="${WORKSPACE:-${GITHUB_WORKSPACE:-.}}"

# glob is audit.crush's only dependency; pin the capsule.lock rev.
GLOB_URL="https://github.com/nixpt/glob-crush"
GLOB_REV="4166ae6ab8657d3291ea3600edb5ef19b6025728"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

git -C "$WORKSPACE" diff --no-color "$BASE_REF...HEAD" > "$TMP/pr.diff"
if [ ! -s "$TMP/pr.diff" ]; then
  echo '{"ok":true,"finding_count":0,"findings":[],"note":"empty diff"}'
  exit 0
fi

git init -q "$TMP/glob"
git -C "$TMP/glob" remote add origin "$GLOB_URL"
git -C "$TMP/glob" fetch -q --depth 1 origin "$GLOB_REV"
git -C "$TMP/glob" checkout -q FETCH_HEAD

ARGS=(run -L "$BHOTE_DIR/src" -L "$TMP/glob/src"
  --fs --fs-root "$TMP" --max-steps 5000000
  "$BHOTE_DIR/capsules/diff_audit.crush")
if [ "$STRICT" = "true" ]; then
  ARGS+=(-- --strict pr.diff)
else
  ARGS+=(pr.diff)
fi

set +e
"$CRUSH_RUN" "${ARGS[@]}" < /dev/null | tee "$TMP/report.json"
code=${PIPESTATUS[0]}
set -e

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## bhote diff-audit"
    echo '```json'
    cat "$TMP/report.json"
    echo '```'
  } >> "$GITHUB_STEP_SUMMARY"
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "report=$(cat "$TMP/report.json")" >> "$GITHUB_OUTPUT"
  echo "exit-code=$code" >> "$GITHUB_OUTPUT"
fi
exit "$code"
