# Web fingerprint guards (Wave 7)

Generalized browser-fingerprinting guards: sources and behavior
only, no company or product targeting. The Linux waves ask what a
program reads from the host; this wave asks what web content probes
from the browser, and how the result leaves.

One source alone is usually innocent — a chart exports a canvas, a
call app enumerates media devices, a game reads screen metrics. The
signal is the sweep (many distinct sources in one artifact) plus the
egress shape around it: cloaked third-party hosts, fat beacons,
telemetry before login. Scoring follows that throughout.

## Scanner sources

18 web sources join the 42 Linux sources in the shared pattern table
(`host/src/fingerprint.rs`, mirrored in `src/scanner.crush`,
parity-tested; registry `source` enum and
[COVERAGE.md](COVERAGE.md) carry the same ids). Needles name
readback/enumeration APIs, not generic rendering calls, to keep
false positives sane.

| id | weight | class | needles (examples) |
|---|---|---|---|
| `web_canvas` | 15 | stable_id | `toDataURL`, `convertToBlob` |
| `web_webgl` | 15 | stable_id | unmasked vendor/renderer constants, `getParameter(` |
| `web_audio` | 15 | stable_id | `OfflineAudioContext`, analyser, dynamics compressor |
| `web_fonts` | 15 | stable_id | `queryLocalFonts`, `document.fonts.check` |
| `web_automation` | 10 | posture_probe | `navigator.webdriver`, plugins/mimeTypes, `hardwareConcurrency`, `deviceMemory`, headless marker |
| `web_private_browsing` | 10 | posture_probe | filesystem-API and private-mode probe markers |
| `web_adblock` | 10 | posture_probe | ad-blocker detection markers |
| `web_client_hints` | 10 | posture_probe | `getHighEntropyValues`, `userAgentData` |
| `web_webrtc` | 10 | posture_probe | peer-connection / ICE-candidate local-address probe |
| `web_speech_voices` | 10 | posture_probe | voice enumeration |
| `web_media_devices` | 10 | posture_probe | `enumerateDevices` |
| `web_beacon` | 10 | posture_probe | `sendBeacon`, tracking-pixel / 1x1 image, keepalive fetch |
| `web_device_check` | 10 | posture_probe | generic device-check / visitor-id endpoint markers |
| `web_pre_login_telemetry` | 10 | posture_probe | pre-login / pre-session telemetry markers |
| `web_screen` | 5 | category | screen/window metrics, `devicePixelRatio` |
| `web_battery` | 5 | category | battery status API |
| `web_timezone_language` | 5 | category | `navigator.language(s)`, timezone offset (Intl timezone rides the Linux `locale_env` source via `resolvedOptions`) |
| `web_input_capability` | 5 | category | touch/pointer capability |

Stable-ish rendering identity (canvas/WebGL/audio/fonts) outweighs
probing, which outweighs category fields — the same weighting shape
as the Linux table, so sweep scoring (`fingerprint_sweep_count` /
`fingerprint_sources` / `fingerprint_sweep_weight`) works unchanged
over the union. The install gate and Crush scanner emit
`fingerprint_web_*` findings like any other source.

Static strings only: constructed or obfuscated API names are
invisible to this layer, as with the Linux pack. Timing (telemetry
*before* login) cannot be seen statically either — the scanner
matches markers; the classifier field below carries observed timing.

## Beacon URL analysis

`bhote web-check --url <url>` (library:
`web_fingerprint::analyze_beacon_url`) scores a URL's shape offline;
nothing is fetched. A URL is beacon-like when traits combine:

- a pixel/beacon/track/collect/telemetry/ping-style path (or 1x1
  image) carrying **3+ query parameters**, or
- such a path carrying a **long encoded parameter value** (32+
  chars of base64/hex alphabet, or dense percent-encoding), or
- **8+ parameters** including an encoded value on any path.

A bare image, a bare search URL, and a lone opaque token on an
ordinary path stay unflagged. Output JSON reports `beacon_like`,
`param_count`, `encoded_params`, and reasons; exit 2 when flagged.
Feed `param_count` to the classifier as `beacon_params`.

## CNAME cloaking

A first-party-looking subdomain (`metrics.example.com`) whose CNAME
chain ends under a different registrable domain
(`collector.third-party.example.net`) is a third party wearing a
first-party name: domain-based blocking sees a first party, and
cookies scoped to the site can ride along. `assess_cloaking` is the
pure check (hostname + chain in, verdict out); apex delegation,
same-domain chains, and empty chains are unflagged.

```sh
bhote web-check --host metrics.example.com            # queries DNS
bhote web-check --host metrics.example.com \
  --cname collector.third-party.example.net          # offline
```

The egress proxy can check every allowlisted CONNECT host:

```sh
bhote egress-proxy --allow '*.example.com' --cloaking-check
bhote egress-proxy --allow '*.example.com' --deny-cloaked \
  --dns-resolver 192.0.2.53
```

`--cloaking-check` logs `cloaking_suspected` NDJSON (host, chain,
both registrable domains) and still tunnels. `--deny-cloaked`
refuses with 403. Lookup failures are fail-soft in both modes:
logged as `cloaking_check_failed`, connection proceeds — DNS
trouble must not become an outage, and "unknown" is never reported
as "clean". The resolver defaults to the first nameserver in
`/etc/resolv.conf`; `--dns-resolver IP[:port]` overrides. std has no
CNAME API, so the check is a minimal UDP DNS client
(`web_fingerprint::query_cname_chain`, one query per hop, 2s
timeout, chain capped at 8 hops).

Limits, honestly:

- **CDN delegation has the identical DNS shape.** `www.example.com`
  CNAMEing to a provider domain flags too. That is why deny is
  opt-in: enable it only where allowlisted subdomains are
  first-party served, or allowlist exact hosts you have vetted.
- Registrable-domain splitting uses a small built-in multi-part
  suffix list (`co.uk`, `com.au`, …), not the full public suffix
  list; exotic suffixes can mis-split.
- The checked chain is not pinned to the addresses dialed
  afterwards (a fast-flux/rebinding race remains); resolved
  addresses are still vetted as global-only by the proxy.
- Plain-HTTP beacon URLs inside a CONNECT tunnel are invisible to
  the proxy (TLS); beacon analysis is for URLs observed elsewhere
  (logs, scanner output, classifier feeds).

## Classify fields

`bhote classify` events gain four optional fields (unknown web ids
are rejected, like unknown Linux ids):

- `web_fingerprint_sources`: web source ids, unioned with
  `fingerprint_sources` for sweep scoring — splitting a sweep
  across fields sheds no weight, and a combined Linux+web sweep
  outscores either half.
- `cloaked_egress`: +15, +10 more correlated with a sweep,
  pre-login telemetry, or a fat beacon.
- `beacon_params`: +10 at 4–7 parameters, +15 at 8+, +10 more
  after a sweep.
- `pre_login_telemetry`: +10, +10 more correlated with a sweep or
  cloaked egress.

Automation/headless probing (`web_automation` in either list, or
named by the resource) is a named +10 signal. A single canvas
readback scores 0 — genuine. A stable-ish web sweep with a beacon
and pre-login telemetry is suspicious; adding cloaked egress,
automation probing, and unallowlisted egress is malicious. Fixtures:
`fixtures/access_{genuine,suspicious,malicious}.ndjson` carry one
web line each; `fixtures/web_fingerprint_bundle/` is the 10-source
scanner fixture (sweep weight 110) both scanners must agree on.

## The honest alternative

`web_device_check` probing is flagged because it is typically covert:
the user never sees what was collected or why. A service that needs a
device check for a declared anti-fraud purpose can instead ask the
user to issue a signed, category-only, short-lived attestation with
visible consent — `bhote attest issue|verify`, SDF/1
`bhote.device-check` v1. See [ATTESTATION.md](ATTESTATION.md),
including how an attestation links to a registry entry or signed
exception (`exception_ref` / `doc_id`) so a reviewed integration is
auditable rather than allowlisted on faith.
