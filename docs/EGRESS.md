# Egress: what may leave, and how much

A program run under bhote reaches the network in one of two ways.

- **`isolated`** (the default): `net_ns: true` and no route out.
- **`proxy_allowlist`**: only the names on a list, through bhote's own
  proxy, with every upload counted.

The list holds names, not IP ranges, because the addresses behind a CDN
change and belong to somebody else next month.

## Profile spec

```json
{
  "egress_mode": "proxy_allowlist",
  "allow_egress": ["api.example.com", "*.cdn.example.com:8443"],
  "net_ns": true,
  "upload_warn_mb": 50,
  "upload_limit_mb": 200
}
```

- Entries are `host[:port]` or `*.domain[:port]`; a missing port means 443.
  `*.example.com` matches subdomains, not `example.com` itself.
- IP literals, URLs, paths, and bare hostnames are rejected. An IP
  allowlist silently becomes an allowlist for whoever owns that address next.
- `egress_mode: "isolated"` requires an empty `allow_egress`;
  `"proxy_allowlist"` requires a non-empty list and `net_ns: true`.
  The host validates this on every profile load and refuses contradictions.
- `upload_warn_mb` says so once when a run has sent this much in total
  (default 50, `0` = never). It cuts nothing.
- `upload_limit_mb` is the most a run may send in total. Past it bhote
  closes every tunnel and opens no new one. There is no limit by default.
- `allow_unix_sockets` (default `false`) lets the program talk to host
  services over Unix sockets. See "What it does not catch".
- The last three are refused in an `isolated` profile, where they would do
  nothing and look like protection.
- `capsules/profile_emit.crush` already emits the first three fields
  (`proxy_allowlist` when its `allow_egress` argument is non-empty).

## Running a program behind the list

```sh
bhote run --profile my-app.json --egress-log ~/my-app-egress.ndjson -- my-app
```

`bhote session run` and wrapped commands do the same. It works as an
ordinary user.

- The program sees only its own loopback. bhote's proxy answers on
  `127.0.0.1:3128` in there; `HTTPS_PROXY` and its relatives point to it,
  and `NODE_USE_ENV_PROXY=1` tells Node to read them.
- A program that ignores those variables has no route, so it fails instead
  of going around the list.
- An unlisted name gets `403`, before bhote looks the name up.
- If bhote itself is killed, the program is left with no network.
- Ctrl-C and `SIGTERM` stop the program and still write the summary.

### What it records

One JSON line per event, on stderr or in `--egress-log`:

| `kind` | when |
|---|---|
| `egress_connect` | a tunnel opened (`allowed: true`) or was refused, with the reason |
| `egress_closed` | a tunnel ended: `bytes_sent`, `bytes_received` |
| `egress_upload_warning` | the run passed `upload_warn_mb` |
| `egress_upload_limit` | the run reached `upload_limit_mb` |
| `egress_summary` | the run ended: totals per destination, refusals, `direct_attempts` |

- Use `--egress-log` when it matters. The program shares stderr with bhote
  and can print a line that looks like one of these. The log file is
  refused inside any directory the program may write to.
- Byte counts include TLS overhead. bhote does not decrypt anything, so it
  can say how much went where, never what it was.
- `direct_attempts` counts connections tried without the proxy, from the
  kernel's counters for that namespace. The kernel keeps no address, so
  bhote can't tell where they were going. `null` means the counters could
  not be read, which is not the same as zero.
- Long labels in a host name are described, not repeated, because data can
  be hidden in a name.
- Counts are per run. bhote does not tell apart the processes inside one.

### How it works

bhote makes the network namespace, brings up its loopback and opens the
listener inside it, then takes the listening descriptor out to its own
side. A socket stays in the namespace it was made in, so bhote accepts the
program's connections there and dials out from the host.

This replaced an earlier plan for a veth pair with nftables rules, which
needed root and careful clean-up after a crash. Here there is nothing to
clean up: the namespace ends with its last process.

A network namespace does not cover Unix sockets on disk, so a small
seccomp filter leaves only IPv4, IPv6 and netlink sockets, plus connected
`socketpair`s, which runtimes use for their own children. It also refuses
`io_uring`, which opens sockets without the calls a filter can see. The
filter is written for x86_64 and aarch64; elsewhere bhote refuses to
launch. In a `proxy_allowlist` profile `seccomp: "default"` means
zandbox's application set, because its default set has no sockets at all.

If the namespace cannot be made, bhote refuses to launch and names the
step that failed. Some distributions block it for ordinary users with
`kernel.apparmor_restrict_unprivileged_userns=1`.

## What it does not catch

- **A leak through an allowed name.** If a code host or a model provider is
  on the list, data can go to somebody else's account there. Size is the
  only sign, and a small secret has no size worth noticing.
- **Uploads below the limit**, all at once or a little on every run. Totals
  start again with each run.
- **What was sent.** The tunnel is encrypted end to end.
- **A listed CDN used to reach another site on it.** bhote checks the name
  in the request, not the one inside the encrypted connection.
- **Data left for another program.** Anything written to an `allow_write`
  directory can be picked up by a program that is not under bhote, such as
  a sync client.
- **Host services, with `allow_unix_sockets`.** A desktop bus or a
  container daemon can send data for the program.
- **Programs not started under bhote.**

`isolated` profiles have the Unix socket gap too, if they use
`seccomp: "application"`. With `seccomp: "default"` they have no sockets
of any kind.

Programs that only speak plain `http://`, UDP, QUIC or SSH do not work
behind the list. Neither do programs that ignore proxy settings.

## The proxy on its own

`bhote egress-proxy` serves the same proxy without a sandbox, for programs
that choose to use it:

```sh
bhote egress-proxy --allow api.example.com --allow '*.cdn.example.com:8443' \
  --listen 127.0.0.1:3128
```

It tunnels only allowlisted authorities, answers `403` for everything
else, supports no method but CONNECT, and logs `egress_connect` and
`egress_closed` events to stderr.

Resolved addresses are vetted after DNS: only globally routable unicast
addresses are ever dialed. A name resolving to loopback, RFC1918,
link-local (including cloud metadata), CGNAT, documentation, multicast, or
other non-global space is refused (`403`), so an attacker-controlled
subdomain matching a wildcard entry cannot tunnel to internal services.
The CONNECT request head is capped at 16 KiB, enforced while reading
(`431` past the cap), so one long header line cannot grow memory. At most
256 tunnels are open at once (`503` past that).

Opt-in CNAME-cloaking guard (Wave 7), for the standalone proxy only:
`--cloaking-check` resolves each allowlisted host's CNAME chain and logs
`cloaking_suspected` NDJSON when a first-party-looking subdomain chains to
a different registrable domain (a third party wearing a first-party name);
`--deny-cloaked` also refuses it (`403`). Lookup failures are
fail-soft (logged, connection proceeds). CDN delegation has the
same DNS shape, so deny is opt-in only — see
[WEB-FINGERPRINT.md](WEB-FINGERPRINT.md) for limits and
`--dns-resolver`.

## Next

1. Name the destination of a direct attempt. The namespace can treat every
   address as its own and hand the connection to bhote, which would also
   let programs that ignore proxy settings work behind the list.
2. Join a private read reported by `bhote watch` with what the same
   program sent afterwards. It needs root and says "possible", not "sent".
3. Keep totals across runs, for slow leaks.
