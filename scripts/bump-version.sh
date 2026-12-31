#!/usr/bin/env bash
# scripts/bump-version.sh — bump bhote's version, refresh locks, commit, tag, and release.
# Adapted from nixpt/crush-ast's retired scripts/bump-version.sh (commit 87fc3b0~1).
#
# Bump type inferred from conventional-commit messages since the last v* tag:
#   BREAKING CHANGE / `feat!:` / `fix!:`  -> major (-> minor while major is 0)
#   feat:                                 -> minor
#   fix: / perf: / refactor: / revert:    -> patch
#
# Overrides:
#   BUMPVER_VERSION=X.Y.Z      set an explicit target version (skips commit-type gate)
#   BUMPVER_RELEASE_ALL=1      bump patch even when no feat:/fix:/breaking commit exists
#   BUMPVER_ALLOW_MAJOR=1      allow 0.x -> 1.0.0 on breaking changes
#   BUMPVER_DRY_RUN=1          print what would happen without editing or pushing
#   BUMPVER_MAIN_BRANCH=NAME   override branch check (default: main or master)
#   BUMPVER_SKIP_RELEASE=1     push commit + tag without calling `gh release create`
#   BUMPVER_PRINT_NEXT=1       print the next version on stdout and stop (nothing when
#                              there is nothing to release)
#   BUMPVER_SET_ONLY=1         write the version files and stop: no commit, tag or push
#   BUMPVER_PROGRAM=FILE       the ready-made bhote program for the GitHub action: its
#                              checksum goes into action/program.txt in the tagged commit,
#                              and the file is attached to the release
#
# Version surfaces updated together:
#   capsule.toml ([capsule] version)
#   host/Cargo.toml ([package] version) and host/Cargo.lock (bhote-host)
#   Cargo.toml / VERSION / CHANGELOG.md if present at the repo root
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DRY_RUN="${BUMPVER_DRY_RUN:-0}"
GIT_USER="${BUMPVER_GIT_USER:-bhote-release}"
GIT_EMAIL="${BUMPVER_GIT_EMAIL:-release@bhote.local}"

log() { printf 'bump-version: %s\n' "$*" >&2; }

CUR_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo HEAD)"
if [ -n "${BUMPVER_MAIN_BRANCH:-}" ]; then
  MAIN_BRANCH="$BUMPVER_MAIN_BRANCH"
  if [ "$CUR_BRANCH" != "$MAIN_BRANCH" ] && [ "${GITHUB_ACTIONS:-}" != "true" ]; then
    log "on '$CUR_BRANCH', not '$MAIN_BRANCH' — skipping (set BUMPVER_MAIN_BRANCH to override)."
    exit 0
  fi
elif [ "$CUR_BRANCH" != "main" ] && [ "$CUR_BRANCH" != "master" ]; then
  log "on '$CUR_BRANCH', not main or master — skipping (set BUMPVER_MAIN_BRANCH to force)."
  exit 0
else
  MAIN_BRANCH="$CUR_BRANCH"
fi

LAST_TAG="$(git describe --tags --match 'v[0-9]*' --abbrev=0 HEAD 2>/dev/null || true)"
if [ -z "$LAST_TAG" ] && [ -z "${BUMPVER_VERSION:-}" ]; then
  log "no prior v* tag found — nothing to bump (initial release). Tag v0.1.0 by hand or pass BUMPVER_VERSION."
  exit 0
fi

read_toml_version() {
  local file="$1" section="$2"
  [ -f "$file" ] || return 0
  awk -v sec="[$section]" '
    $0 == sec { f=1; next }
    /^\[/     { f=0 }
    f && /^[[:space:]]*version[[:space:]]*=/ {
      v=$0
      sub(/^[^=]*=[[:space:]]*"?/, "", v)
      sub(/".*/, "", v)
      gsub(/[[:space:]]/, "", v)
      print v
      exit
    }
  ' "$file"
}

write_toml_version() {
  local file="$1" section="$2" nextver="$3"
  [ -f "$file" ] || return 0
  awk -v sec="[$section]" -v nextver="$nextver" '
    $0 == sec { f=1; print; next }
    /^\[/     { f=0; print; next }
    f && /^[[:space:]]*version[[:space:]]*=/ { print "version = \"" nextver "\""; next }
    { print }
  ' "$file" > "${file}.tmp"
  if [ ! -s "${file}.tmp" ]; then
    log "write_toml_version: empty output for $file, refusing to overwrite"
    rm -f "${file}.tmp"
    exit 1
  fi
  mv "${file}.tmp" "$file"
}

read_version() {
  if [ -f capsule.toml ] && grep -q '^\[capsule\]' capsule.toml 2>/dev/null; then
    read_toml_version capsule.toml capsule
  elif [ -f host/Cargo.toml ] && grep -q '^\[package\]' host/Cargo.toml 2>/dev/null; then
    read_toml_version host/Cargo.toml package
  elif [ -f Cargo.toml ] && grep -q '^\[workspace\.package\]' Cargo.toml 2>/dev/null; then
    read_toml_version Cargo.toml workspace.package
  elif [ -f Cargo.toml ] && grep -q '^\[package\]' Cargo.toml 2>/dev/null; then
    read_toml_version Cargo.toml package
  elif [ -f VERSION ]; then
    tr -d '[:space:]' < VERSION
  fi
}

CUR="$(read_version)"
if [ -z "$CUR" ]; then
  log "no version surface found (capsule.toml, host/Cargo.toml, Cargo.toml, or VERSION)"
  exit 1
fi

if [ -n "${BUMPVER_VERSION:-}" ]; then
  NEXT="${BUMPVER_VERSION#v}"
  if ! [[ "$NEXT" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    log "invalid BUMPVER_VERSION='$BUMPVER_VERSION' (expected X.Y.Z)"
    exit 1
  fi
  bump="explicit"
else
  SUBJECT_LINES="$(git log --pretty=format:'%s' "${LAST_TAG}..HEAD" 2>/dev/null || true)"
  BODY_LINES="$(git log --pretty=format:'%b' "${LAST_TAG}..HEAD" 2>/dev/null || true)"

  # Never mint an empty patch bump when HEAD is already at LAST_TAG (or only has release commits).
  NON_RELEASE_SUBJECTS="$(printf '%s\n' "$SUBJECT_LINES" | grep -vE '^[[:space:]]*$|^chore\(release\):' || true)"
  if [ -z "$NON_RELEASE_SUBJECTS" ]; then
    log "no new non-release commits since ${LAST_TAG} — nothing to release"
    exit 0
  fi

  is_breaking() {
    printf '%s' "$SUBJECT_LINES" | grep -qE '^[a-z]+(\([^)]*\))?!:' && return 0
    printf '%s' "$BODY_LINES"    | grep -qE '^BREAKING[[:space:]]CHANGE:' && return 0
    return 1
  }
  has_feat() { printf '%s' "$SUBJECT_LINES" | grep -qE '^feat(\([^)]*\))?!?:'; }
  has_fix()  { printf '%s' "$SUBJECT_LINES" | grep -qE '^fix(\([^)]*\))?!?:'; }

  if [ "${BUMPVER_RELEASE_ALL:-0}" != "1" ] && ! is_breaking && ! has_feat && ! has_fix; then
    log "no feat:/fix:/breaking commits since ${LAST_TAG} — nothing to release"
    exit 0
  fi

  bump="patch"
  if is_breaking; then
    bump="major"
  elif has_feat; then
    bump="minor"
  fi

  IFS='.' read -r MA MI PA <<<"$CUR"
  if [ "$bump" = "major" ] && [ "$MA" = "0" ] && [ "${BUMPVER_ALLOW_MAJOR:-0}" != "1" ]; then
    log "breaking change on 0.x: bumping minor, not major — 1.0.0 needs BUMPVER_ALLOW_MAJOR=1"
    bump="minor"
  fi
  case "$bump" in
    major) MA=$((MA+1)); MI=0;  PA=0  ;;
    minor) MI=$((MI+1)); PA=0  ;;
    patch) PA=$((PA+1)) ;;
  esac
  NEXT="${MA}.${MI}.${PA}"
fi

if git rev-parse -q --verify "refs/tags/v${NEXT}" >/dev/null 2>&1; then
  log "tag v${NEXT} already exists — refusing to overwrite"
  exit 1
fi

HOST_CUR="$(read_toml_version host/Cargo.toml package)"
if [ "$NEXT" = "$CUR" ] && [ -z "${BUMPVER_VERSION:-}" ] && { [ -z "$HOST_CUR" ] || [ "$NEXT" = "$HOST_CUR" ]; }; then
  log "next == current ($CUR); nothing to bump."
  exit 0
fi

log "last tag=${LAST_TAG:-none}  current=$CUR  host_current=${HOST_CUR:-none}  bump=$bump  next=$NEXT"

if [ "${BUMPVER_PRINT_NEXT:-0}" = "1" ]; then
  printf '%s\n' "$NEXT"
  exit 0
fi

PROGRAM="${BUMPVER_PROGRAM:-}"
if [ -n "$PROGRAM" ]; then
  if ! [[ "$(basename "$PROGRAM")" =~ ^[a-z0-9_-]+$ ]]; then
    log "BUMPVER_PROGRAM: the file name may only have a-z, 0-9, _ and -"
    exit 1
  fi
  PROGRAM_SHA256="$(sha256sum < "$PROGRAM" | cut -d' ' -f1)"
  # Not started here, not even to ask its version: this is the script that
  # may push. Whoever builds the program checks that.
fi

if [ "$DRY_RUN" = "1" ]; then
  log "DRY_RUN=1 — would update manifests, refresh locks, commit, and tag v${NEXT}."
  exit 0
fi

# Update every version surface belonging to bhote.
write_toml_version capsule.toml capsule "$NEXT"
write_toml_version host/Cargo.toml package "$NEXT"
if [ -f Cargo.toml ]; then
  write_toml_version Cargo.toml workspace.package "$NEXT"
  write_toml_version Cargo.toml package "$NEXT"
fi
if [ -f VERSION ]; then
  printf '%s\n' "$NEXT" > VERSION
fi

# Refresh host/Cargo.lock (offline metadata update first; fall back to targeted member rewrite).
if [ -f host/Cargo.toml ] && [ -f host/Cargo.lock ]; then
  if command -v cargo >/dev/null 2>&1; then
    log "refreshing host/Cargo.lock (cargo update --offline --workspace)..."
    cargo update --manifest-path host/Cargo.toml --offline --workspace >/dev/null 2>&1 || true
  fi
  HOST_NAME="$(awk '/^\[package\]/{f=1;next}/^\[/{f=0}f&&/^name[[:space:]]*=/{v=$0;sub(/^[^=]*=[[:space:]]*"?/,"",v);sub(/".*/,"",v);gsub(/[[:space:]]/,"",v);print v;exit}' host/Cargo.toml)"
  if [ -n "$HOST_NAME" ]; then
    awk -v nm="$HOST_NAME" -v nxt="$NEXT" '
      /^\[\[package\]\]/ { for (i=0;i<nb;i++) print buf[i]; nb=0; inpkg=1; hit=0 }
      inpkg {
        buf[nb++]=$0
        if ($0 == "name = \"" nm "\"") hit=1
        if ($0 == "") {
          for (i=0;i<nb;i++) {
            l=buf[i]
            if (hit && l ~ /^version = "[^"]*"$/) l="version = \"" nxt "\""
            print l
          }
          nb=0; inpkg=0; hit=0
        }
        next
      }
      { print }
      END {
        for (i=0;i<nb;i++) {
          l=buf[i]
          if (hit && l ~ /^version = "[^"]*"$/) l="version = \"" nxt "\""
          print l
        }
      }
    ' host/Cargo.lock > host/Cargo.lock.tmp
    if [ -s host/Cargo.lock.tmp ]; then
      mv host/Cargo.lock.tmp host/Cargo.lock
    else
      rm -f host/Cargo.lock.tmp
    fi
  fi
fi

if [ "${BUMPVER_SET_ONLY:-0}" = "1" ]; then
  log "version files set to ${NEXT}; nothing committed"
  exit 0
fi

# The action downloads its program by this version and checksum. Both are
# in the tagged commit, so a pinned action can't be given another program.
if [ -n "$PROGRAM" ]; then
  {
    echo "# The bhote program this version of the action downloads. The release"
    echo "# writes the three lines below; do not edit them by hand."
    echo "version=$NEXT"
    echo "asset=$(basename "$PROGRAM")"
    echo "sha256=$PROGRAM_SHA256"
  } > action/program.txt
fi

# Append mechanical CHANGELOG.md entry only if CHANGELOG.md already exists.
if [ -f CHANGELOG.md ]; then
  ENTRY_FILE="$(mktemp)"
  {
    printf '## [%s] - %s\n\n' "$NEXT" "$(date -u +%Y-%m-%d)"
    if [ -n "$LAST_TAG" ]; then
      git log --pretty=format:'- %s' "${LAST_TAG}..HEAD" 2>/dev/null | grep -vE '^- chore\(release\):' || true
    else
      git log --pretty=format:'- %s' HEAD 2>/dev/null | grep -vE '^- chore\(release\):' || true
    fi
    printf '\n\n'
  } > "$ENTRY_FILE"
  if grep -qiE '^##[[:space:]]*\[unreleased\]' CHANGELOG.md; then
    awk -v entryfile="$ENTRY_FILE" '
      BEGIN { while ((getline line < entryfile) > 0) entry = entry line "\n" }
      { print }
      tolower($0) ~ /^##[[:space:]]*\[unreleased\]/ && !done { print ""; printf "%s", entry; done=1 }
    ' CHANGELOG.md > CHANGELOG.md.tmp
  else
    awk -v entryfile="$ENTRY_FILE" '
      BEGIN { while ((getline line < entryfile) > 0) entry = entry line "\n" }
      !done && /^##[[:space:]]/ { printf "%s", entry; done=1 }
      { print }
      END { if (!done) printf "%s", entry }
    ' CHANGELOG.md > CHANGELOG.md.tmp
  fi
  if [ -s CHANGELOG.md.tmp ]; then
    mv CHANGELOG.md.tmp CHANGELOG.md
  else
    rm -f CHANGELOG.md.tmp
  fi
  rm -f "$ENTRY_FILE"
  log "appended CHANGELOG.md entry for v${NEXT}"
fi

# Stage each file individually so a missing or ignored file never aborts atomically.
for f in capsule.toml host/Cargo.toml host/Cargo.lock Cargo.toml Cargo.lock VERSION CHANGELOG.md action/program.txt; do
  [ -f "$f" ] && ! git check-ignore -q "$f" && git add "$f"
done

if git diff --cached --quiet; then
  log "no version files changed — tagging HEAD directly as v${NEXT}"
else
  git -c user.name="$GIT_USER" -c user.email="$GIT_EMAIL" \
    commit -m "chore(release): v${NEXT} [skip ci]" >/dev/null
fi
git -c user.name="$GIT_USER" -c user.email="$GIT_EMAIL" \
  tag -a "v${NEXT}" -m "bhote v${NEXT}"
log "tagged v${NEXT}"

if git remote get-url origin >/dev/null 2>&1; then
  # Push branch commit FIRST; refuse to push the tag if branch push fails.
  if ! git push origin "HEAD:${MAIN_BRANCH}"; then
    log "ERROR: bump-commit push to ${MAIN_BRANCH} was refused — NOT pushing tag v${NEXT}."
    log "drop local tag with: git tag -d v${NEXT}"
    exit 1
  fi
  git push origin "v${NEXT}"
  log "pushed ${MAIN_BRANCH} + v${NEXT} to origin"
  if [ "${BUMPVER_SKIP_RELEASE:-0}" != "1" ] && command -v gh >/dev/null 2>&1; then
    if gh release create "v${NEXT}" ${PROGRAM:+"$PROGRAM"} --title "v${NEXT}" --generate-notes --verify-tag --latest; then
      log "created GitHub Release v${NEXT} (latest)"
    elif [ -n "$PROGRAM" ]; then
      # Without the file the tagged action can't get its program.
      log "ERROR: gh release create failed. The tag is out, but the action's program is not attached."
      log "Attach it by hand: gh release create v${NEXT} $(basename "$PROGRAM") --generate-notes --verify-tag"
      log "sha256 $PROGRAM_SHA256"
      exit 1
    else
      log "gh release create failed (non-fatal) — tag+push already succeeded"
    fi
  fi
else
  log "no 'origin' remote — commit+tag are local only."
fi
