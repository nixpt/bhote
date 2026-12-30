# Egress allowlist

Default is **isolated**: `net_ns: true`, no route out, exfiltration has
nowhere to go. Some apps legitimately need a few endpoints. The allowlist
mode for those is domain-based, because nftables filters IPs/CIDRs and CDN
addresses rotate.

## Profile spec

```json
{
  "egress_mode": "proxy_allowlist",
  "allow_egress": ["api.example.com", "*.cdn.example.com:8443"],
  "net_ns": true
}
```

- Entries are `host[:port]` or `*.domain[:port]`; a missing port means 443.
  `*.example.com` matches subdomains, not `example.com` itself.
- IP literals, URLs, paths, and bare hostnames are rejected. An IP
  allowlist silently becomes an allowlist for whoever owns that address next.
- `egress_mode: "isolated"` requires an empty `allow_egress`;
  `"proxy_allowlist"` requires a non-empty list and `net_ns: true`.
  The host validates this on every profile load and refuses contradictions.
- `capsules/profile_emit.crush` already emits these fields
  (`proxy_allowlist` when its `allow_egress` argument is non-empty).

## What works today

`bhote egress-proxy` is a real, tested host-side HTTP CONNECT proxy:

```sh
bhote egress-proxy --allow api.example.com --allow '*.cdn.example.com:8443' \
  --listen 127.0.0.1:3128
```

It tunnels only allowlisted authorities, answers `403` for everything else,
supports no other method, and logs one NDJSON event per connection to
stderr: `{"kind":"egress_connect","allowed":true,"host":...,"port":...}`.

Resolved addresses are vetted after DNS: only globally routable unicast
addresses are ever dialed. A name resolving to loopback, RFC1918,
link-local (including cloud metadata), CGNAT, documentation, multicast, or
other non-global space is refused (`403`), so an attacker-controlled
subdomain matching a wildcard entry cannot tunnel to internal services.
The CONNECT request head is capped at 16 KiB, enforced while reading
(`431` past the cap), so one long header line cannot grow memory.

Opt-in CNAME-cloaking guard (Wave 7): `--cloaking-check` resolves
each allowlisted host's CNAME chain and logs `cloaking_suspected`
NDJSON when a first-party-looking subdomain chains to a different
registrable domain (a third party wearing a first-party name);
`--deny-cloaked` also refuses it (`403`). Lookup failures are
fail-soft (logged, connection proceeds). CDN delegation has the
same DNS shape, so deny is opt-in only — see
[WEB-FINGERPRINT.md](WEB-FINGERPRINT.md) for limits and
`--dns-resolver`.

## What does not work yet (fail closed)

`bhote run` **refuses to launch** a `proxy_allowlist` profile. The missing
piece is the wiring that lets the child's isolated network namespace reach
the proxy without gaining a general route out — a veth pair with the proxy
bound to the host-side address, plus nftables rules dropping everything
except proxy-bound traffic, so a child that ignores `HTTPS_PROXY` still
cannot dial out directly. That needs privileged setup and careful teardown
(no leaked interfaces/rules on crash), so it is its own slice.

Until then the refusal is deliberate. The alternatives are worse: silently
running isolated makes the app fail mysteriously, and honouring
`--no-net-ns` would bypass the allowlist entirely (`bhote run` refuses that
combination too).

## Planned wiring

1. Host creates veth pair, moves one end into the child net namespace
   (address e.g. `10.99.0.2/30`, gateway `10.99.0.1`).
2. Proxy binds `10.99.0.1:3128`; child env gets
   `HTTPS_PROXY=http://10.99.0.1:3128` (and `NO_PROXY` cleared).
3. nftables in the child namespace: default-drop output except to
   `10.99.0.1:3128`; host side: no forwarding from the veth.
4. Teardown on child exit or host crash: delete veth + ruleset, revoke
   egress before quarantine (see DESIGN.md).
