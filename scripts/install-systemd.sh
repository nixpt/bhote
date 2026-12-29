#!/bin/sh
# Install bhote privilege-split units. Run as root; does not enable timers
# unless --enable is passed. Config in /etc/bhote must be root-owned 0644
# (dogs cannot rewrite their own rules); sign it with bhote sign-manifest
# where available and verify before enabling.
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
BIN=${BHOTE_BIN:-./host/target/release/bhote}
install -m0755 "$BIN" /usr/local/bin/bhote
install -m0644 deploy/sysusers.d/bhote.conf /usr/lib/sysusers.d/bhote.conf
install -m0644 deploy/tmpfiles.d/bhote.conf /usr/lib/tmpfiles.d/bhote.conf
systemd-sysusers
systemd-tmpfiles --create
for u in deploy/systemd/*; do install -m0644 "$u" "/etc/systemd/system/$(basename "$u")"; done
install -d -m0755 -o root -g root /etc/bhote
systemctl daemon-reload
if [ "${1:-}" = "--enable" ]; then
  systemctl enable --now bhote-pack.service bhote-egress-proxy.service \
    bhote-heartbeat.timer bhote-trap-check.timer bhote-scan.timer
fi
echo "installed; review /etc/bhote config (root-owned, signed) before enabling"
