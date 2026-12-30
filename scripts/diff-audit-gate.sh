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
#   GLOB_DIR   glob-crush checkout override (default: vendored copy in
#              vendor/glob, hash-verified; no network fetch either way)
set -euo pipefail

BASE_REF="${BASE_REF:?BASE_REF is required (e.g. origin/main)}"
STRICT="${STRICT:-true}"
BHOTE_DIR="${BHOTE_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
CRUSH_RUN="${CRUSH_RUN:-crush-run}"
WORKSPACE="${WORKSPACE:-${GITHUB_WORKSPACE:-.}}"

# glob is audit.crush's only dependency. It is vendored (vendor/glob,
# glob-crush v0.1.0 @ capsule.lock rev 4166ae6) and hash-verified here,
# so the gate performs no network fetch at all. GLOB_DIR may point at
# an explicit local checkout/cache instead; that is the operator's
# supply-chain call and skips the vendored hash pin.
GLOB_SHA256="a608b373ba7c0b3e2975527ce825e39ee06bd71f0806448965928a7b3828e52e"
if [ -z "${GLOB_DIR:-}" ]; then
  GLOB_DIR="$BHOTE_DIR/vendor/glob"
  actual="$(sha256sum "$GLOB_DIR/src/glob.crush" | cut -d' ' -f1)"
  if [ "$actual" != "$GLOB_SHA256" ]; then
    echo "vendored glob.crush hash mismatch: $actual != $GLOB_SHA256" >&2
    exit 1
  fi
fi
if [ ! -f "$GLOB_DIR/src/glob.crush" ]; then
  echo "glob dependency not found at $GLOB_DIR/src/glob.crush" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

git -C "$WORKSPACE" diff --no-color "$BASE_REF...HEAD" > "$TMP/pr.diff"
if [ ! -s "$TMP/pr.diff" ]; then
  echo '{"ok":true,"finding_count":0,"findings":[],"note":"empty diff"}'
  exit 0
fi

ARGS=(run -L "$BHOTE_DIR/src" -L "$GLOB_DIR/src"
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
