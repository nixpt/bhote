# Privilege split

Root is the biggest target, so only enforcement runs as root; analysis
runs as the unprivileged `bhote` user, itself sandboxed.

| Unit | User | Why |
|---|---|---|
| bhote-pack | root, CAP_DAC_READ_SEARCH+FOWNER | territories, quorum alarm |
| bhote-egress-proxy | root, CAP_NET_ADMIN+BIND | allowlist proxy, future veth/nft |
| bhote-heartbeat(.timer) | root, CAP_DAC_READ_SEARCH | trap status, dead-man |
| bhote-trap-check(.timer) | root, CAP_DAC_OVERRIDE+FOWNER | canary decoys |
| quarantine (CLI) | root when invoked | chmod/vault other users' files |
| bhote-scan(.timer) | bhote, no caps, AF_UNIX only | read-only analysis |
| bhote-classify | bhote, no caps | NDJSON verdicts |
| bhote-registry-validate | bhote, no caps, offline | schema/signature check |
| diff-audit (CI) | CI user | never root |

Hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`,
`LockPersonality`, `RestrictSUIDSGID` everywhere; unprivileged units add
`CapabilityBoundingSet=` (empty), `PrivateDevices`, `RestrictAddressFamilies=AF_UNIX`,
`UMask=0077`.

Config: `/etc/bhote/*` root-owned `0644`, directory root-owned — the
unprivileged dogs cannot rewrite their own rules. Sign config with
`bhote sign-manifest` (ed25519 bridge) and verify in install/CI where
available. State `/var/lib/bhote` 0750 root:bhote, traps 0700 root.

Install: `sudo scripts/install-systemd.sh [--enable]`
(sysusers + tmpfiles + units; enabling is opt-in).

Note: units reference subcommands from companion PRs (pack, egress-proxy,
trap, heartbeat, classify, registry) — enable each unit as its PR merges.
