#!/bin/sh
# Install bhote privilege-split units. Run as root; does not enable
# anything unless --enable is passed. Config in /etc/bhote must be
# root-owned 0644 (dogs cannot rewrite their own rules); sign it with
# bhote sign-manifest where available and verify before enabling.
#
# Units reference subcommands from companion PRs (egress-proxy #1,
# trap #6, registry validator #7, heartbeat #8, classify #9, pack #10)
# -- install is harmless before they merge, but only enable a unit
# once its subcommand is in the installed binary. See
# docs/PRIVILEGE-SPLIT.md for per-unit prerequisites.
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
BIN=${BHOTE_BIN:-./host/target/release/bhote}
install -m0755 "$BIN" /usr/local/bin/bhote
install -m0644 deploy/sysusers.d/bhote.conf /usr/lib/sysusers.d/bhote.conf
install -m0644 deploy/tmpfiles.d/bhote.conf /usr/lib/tmpfiles.d/bhote.conf
systemd-sysusers
systemd-tmpfiles --create
install -d -m0755 -o root -g root /etc/bhote /etc/bhote/registry
# Egress allowlist: seed fail-closed (example.invalid only) if absent,
# never overwrite an operator-edited file.
install -m0644 deploy/egress.env.example /etc/bhote/egress.env.example
if [ ! -e /etc/bhote/egress.env ]; then
  install -m0644 deploy/egress.env.example /etc/bhote/egress.env
  echo "seeded /etc/bhote/egress.env fail-closed; edit the allowlist before enabling bhote-egress-proxy"
fi
# Registry validator comes from companion PR #7; install it (and its
# unit) only when present in this checkout, so we never ship a unit
# pointing at a file that was never installed.
HAVE_VALIDATOR=0
if [ -f scripts/validate-registry.py ]; then
  install -d -m0755 /usr/local/share/bhote
  install -m0644 scripts/validate-registry.py /usr/local/share/bhote/validate-registry.py
  HAVE_VALIDATOR=1
else
  echo "note: scripts/validate-registry.py not in this checkout (companion PR #7); skipping bhote-registry-validate.service" >&2
fi
for u in deploy/systemd/*; do
  if [ "$(basename "$u")" = bhote-registry-validate.service ] && [ "$HAVE_VALIDATOR" != 1 ]; then
    continue
  fi
  install -m0644 "$u" "/etc/systemd/system/$(basename "$u")"
done
systemctl daemon-reload
if [ "${1:-}" = "--enable" ]; then
  systemctl enable --now bhote-egress-proxy.service \
    bhote-heartbeat.timer bhote-trap-check.timer bhote-pack.timer
fi
echo "installed; review /etc/bhote config (root-owned, signed) and per-unit prerequisites in docs/PRIVILEGE-SPLIT.md before enabling"
