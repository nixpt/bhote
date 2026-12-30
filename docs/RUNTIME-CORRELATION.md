# Runtime correlation (Wave 8)

Generalized runtime guards: sources and behavior only, no company
or product targeting. The earlier waves ask what an artifact
*references* (scanner/gate), what a profile *denies* (mask), and
how one access event *scores* (`bhote classify`). This wave asks
what a running process *did*, in order, inside one time window:
read a sweep of fingerprint sources, then egress / touch input
devices / beacon through a cloaked host. That sequence, per PID,
is the exfiltration shape static analysis cannot see — constructed
or obfuscated source paths are invisible to the scanner, but the
reads themselves are not invisible to a runtime observer.

## Shape

```
producer (fanotify watch / eBPF ring buffer / any NDJSON emitter)
  -> bhote.runtime_event.v1 NDJSON
  -> bhote correlate            (always compiled, unprivileged)
  -> bhote.runtime_correlation.v1 NDJSON alerts
```

The correlation core (`host/src/runtime_correlation.rs`) is **not**
feature-gated: the default build compiles and unit-tests it, and
`bhote correlate` scores recorded or piped events with no
privilege. Live observation is the privileged part and stays with
the producers (below). No producer means no events and no alerts —
correlation never fabricates a clean bill from silence; it only
scores what it is fed, and malformed input fails loud.

## Events in (`bhote.runtime_event.v1`)

One JSON object per line:

```json
{"pid":4242,"ts":1000,"kind":"fingerprint_read","source":"machine_id","comm":"example-app"}
{"pid":4242,"ts":1001,"kind":"fingerprint_read","path":"/sys/class/dmi/id/product_serial"}
{"pid":4242,"ts":1010,"kind":"egress","host":"collector.example"}
```

| field | meaning |
|---|---|
| `pid` | process id (non-zero, required) |
| `ts` | seconds, epoch or monotonic (producer's choice, consistent, non-decreasing per PID); absent = inherit the previous event's `ts`, so a timestamp-less stream accumulates as one window |
| `kind` | see table below (required) |
| `source` | fingerprint source id (`machine_id`, `web_canvas`, …) for `fingerprint_read`; validated against the shared 60-source table |
| `path` | path read, for producers that observe paths; attributed through the same needle table the scanners use (`/sys/class/net/eth0/address` → `mac_address`) |
| `host` | egress destination host/IP for egress-shaped kinds |
| `comm` | process name, echoed in alerts (latest wins) |
| `uid` | owning uid; `0` feeds classify's root+sweep combination |
| `beacon_params` | query-parameter count for `beacon` |
| `allowlisted` | this egress destination is operator-allowlisted: it neither corroborates a sweep nor scores as unallowlisted egress |
| `schema` | optional; when present must be `bhote.runtime_event.v1` |

Kinds: `fingerprint_read` (the only kind that adds sweep sources),
`egress`, `cloaked_egress` (first-party subdomain CNAMEing to a
third party — see [WEB-FINGERPRINT.md](WEB-FINGERPRINT.md)),
`beacon`, `pre_login_telemetry`, `input_access` (input-device
access, e.g. `/dev/input/event*` holders from `input-watch`),
`persistent_token_write`, `canary_hit`, and `process_exit`
(retires the PID so reuse starts clean — producers that can see
exits should emit it).

Fail-closed, like `classify`: unknown/misspelled fields, unknown
kinds, unknown source ids, a `fingerprint_read` that attributes to
no known source, a backwards per-PID timestamp, or more than
65,536 tracked PIDs (producer flood or missing `process_exit`
events) are errors with the line number, never silently dropped
weight.

## Scoring

Per PID, distinct fingerprint sources and corroborating signals
accumulate in a sliding window (default 300 s, `--window-secs`);
older reads/signals are pruned before each evaluation. The
accumulated state is scored **through `bhote classify`** — same
sweep weights (stable IDs above category fields), same 30/70
suspicious/malicious thresholds — plus two runtime floors classify
cannot express from a single event:

- **Observed sweep alone is at least suspicious.** A sweep is
  ≥4 distinct sources with summed weight ≥40, or ≥3 stable IDs,
  read by one PID inside the window. Five category fields
  (distro/locale/CPU/…, weight 25) deliberately do not qualify.
- **Observed sweep + corroboration in-window is malicious.**
  Corroboration is unallowlisted `egress`/`cloaked_egress`/`beacon`,
  `input_access`, a beacon carrying ≥4 query parameters, or
  `pre_login_telemetry`. Allowlisted egress does not corroborate.

Below the sweep definition the classify score stands as-is (two
stable IDs + egress alerts suspicious, not malicious). Correlation
also needs identity context: egress or input access with no sweep
behind it is the egress/input guards' job and does not alert here.
A `canary_hit` needs no context — decoys have no genuine reader —
and floors at malicious like in classify.

Alerts fire **once per escalation**: suspicious when the sweep
forms, malicious when corroboration lands, nothing for re-reads at
the same level. When the window drains below the alerted level the
episode resets, so a later re-escalation alerts again.

## Alerts out (`bhote.runtime_correlation.v1`)

```json
{"schema":"bhote.runtime_correlation.v1","ok":false,"kind":"runtime_sweep_egress","severity":"high","classification":"malicious","score":70,"pid":4242,"comm":"example-app","ts":1010.0,"window_secs":300.0,"fingerprint_sources":["machine_id","dmi","gpu_uuid","mac_address"],"fingerprint_sweep_count":4,"fingerprint_sweep_weight":90,"stable_id_count":4,"signals":["egress"],"egress_hosts":["collector.example"],"egress_host_count":1,"beacon_params":0,"reasons":["…"],"evidence":"pid 4242 read 4 distinct fingerprint sources (4 stable IDs, weight 90) within 300s; corroborating signals: egress"}
```

Kinds: `runtime_fingerprint_sweep`, `runtime_sweep_egress`,
`runtime_sweep_input_access`, `runtime_sweep_cloaked_egress`,
`runtime_canary_hit`, `runtime_correlation` (below-sweep
correlations that still cross a threshold). Egress hosts are named
up to 16, with `egress_host_count` reporting the true total.

## CLI

```bash
bhote correlate --input events.ndjson            # exit 1 on malicious
bhote correlate --strict < events.ndjson         # exit 1 on any alert
bhote correlate --window-secs 60 --fail-on suspicious < events.ndjson
bhote correlate --fail-on never < events.ndjson  # report only
```

`--fail-on malicious|suspicious|never` mirrors `bhote classify`
(default `malicious`); `--strict` is fail-on-suspicious. Fixture:
`fixtures/runtime_correlation.ndjson` (sweep suspicious, then
egress malicious, same PID).

## eBPF bridge (`--features ebpf`)

`bhote ebpf-watch` feeds the same core, so a BPF producer gets
correlation without a second process:

- `--eval` NDJSON accepts correlation kinds alongside the
  threshold kinds (`fault|read|write`): lines whose `kind` is a
  runtime kind carry the runtime-event shape above; threshold
  lines keep the pid-event shape. `--window-secs` and `--strict`
  apply to both alert families.
- The pinned ring buffer gains correlation wire kinds in
  `BpfPidEvent{pid,kind,value}`: `4` fingerprint_read (`value` =
  index into the `fingerprint::SOURCES` table), `5` egress,
  `6` cloaked_egress, `7` beacon (`value` = query-parameter
  count), `8` pre_login_telemetry, `9` input_access,
  `10` persistent_token_write, `11` canary_hit, `12`
  process_exit. Kinds `1`–`3` keep the one-shot fault/read/write
  threshold policy. Timestamps are seconds since watch start. An
  out-of-range source index or a correlator error (backwards
  timestamp, PID flood) emits a `runtime_unknown_source_index` /
  `runtime_correlation_error` alert instead of being dropped.

The wire format carries no host/path strings, so ring-buffer
egress alerts name signals and sources but no destination host;
producers that know the host should emit NDJSON (or a future
string-carrying map) instead.

## Privilege boundary (fail-closed, unprivileged)

Correlation itself needs no privilege and grants none: it reads
events, prints alerts, sets an exit code. It does not kill,
block, or signal anything — enforcement stays with the guards
that already own it (egress proxy, delete-guard, resource-watch,
pack quorum). Producing live events is where privilege lives:
fanotify and BPF map access require whatever the kernel and the
producer's pin permissions demand (typically root or
`CAP_BPF`/`CAP_PERFMON` for the producer, read access to the pin
for `ebpf-watch`). An unprivileged `ebpf-watch --map-pin` open
fails loud with the path and OS error — never as a silent empty
watch that looks like a clean host. Recorded-event replay
(`bhote correlate`, `ebpf-watch --eval`) is the unprivileged
path and the one CI should use.

## Limits

- **Producer-shaped blindness.** Correlation sees only what the
  producer emits: a producer that misses reads (sampling, ring
  buffer overrun, paths it cannot attribute) produces a thinner
  sweep, and unattributable `fingerprint_read` events are
  rejected rather than guessed at. Source-index wire events are
  only as honest as the producer's table version.
- **Per-PID, not per-tree.** A sweep split across a parent and
  short-lived children accumulates per PID and may stay under the
  sweep definition in each. Lineage-aware accumulation is future
  work; `process_exit` handling at least keeps PID reuse honest.
- **Window trade-off.** Slow-drip collection spread past
  `--window-secs` never accumulates; a wider window remembers
  more innocent inventory tooling. 300 s is a starting point, not
  a law.
- **No purpose model.** Unlike classify's declared-purpose
  offsets, runtime events carry no declaration, so a legitimate
  hardware-inventory process that sweeps and uploads will alert
  malicious. Allowlist its egress (`allowlisted:true` from the
  producer, or the egress guard's allowlist upstream) or accept
  the alert as a true positive about behavior, not intent.
- **Web sources are producer-reported.** `web_*` reads happen
  inside a browser; a producer must surface them (extension,
  instrumentation, log mining) before correlation can weigh them
  next to Linux reads.
