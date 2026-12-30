# Resource watch & checkpoint provenance

Two guards for expensive compute, built from generalized incident
shapes that recur wherever agents or scripts drive long jobs:

1. **The orphan burner.** A process keeps burning CPU or holding a
   GPU long after whatever started it is gone — a GPU lock held by a
   dead session, a browser process at ~1400% CPU (fourteen cores)
   for hours, a worker reparented to init. The explanations offered
   afterwards ("the process died", "forgot to close it") are not
   evidence either way. What matters is observable: sustained burn
   with no live session, heartbeat, or supervising lock holder
   accounting for it.
2. **The unverified checkpoint.** A fine-tuning run of many hours
   finishes; the checkpoint is uploaded and the rented GPU machine
   torn down on the assumption the artifact is good. Later it turns
   out truncated or unloadable, and the original — the only copy —
   is gone with the machine. Verification has to happen *before*
   upload/teardown, and teardown has to refuse when it fails.

`bhote resource-watch` handles the first, `bhote checkpoint` the
second. Both emit NDJSON (`bhote.resource_watch.v1` /
`bhote.checkpoint.v1`) so existing log tails and pack/heartbeat
consumers can ingest them.

## Resource watch

### What counts as a runaway

A process is a candidate only when **both** hold, continuously:

- **Burning or holding:** CPU at or above `--cpu-threshold-pct`
  (percent of one core, default 90; 1400 means fourteen cores), or
  GPU memory at or above `--gpu-mem-threshold-mib` (default 256)
  per the probe, or — when GPU accounting is unavailable — holding
  a GPU device fd (`/dev/nvidia*`, `/dev/kfd`, render node) open.
  An idle process squatting on the GPU blocks everyone else's work,
  so holding counts even at zero CPU.
- **Uncovered:** no live coverage accounts for it (below).

Orphanhood (parent gone / reparented to init) is recorded as
evidence, never a trigger by itself: plenty of legitimate daemons
have `ppid 1`, and plenty of runaways still have a parent.

### Coverage: how legitimate long work proves itself

Any one of these covers a process and its descendants:

- **Session ledger** (`--session-ledger <file>`): an open
  `bhote session` record (start with no exit) whose runner pid is
  still alive and is the burner or its ancestor. An open session
  whose runner is *dead* covers nothing — that is exactly the
  orphan shape — and is reported as `stale_session` evidence.
- **Heartbeat** (`--heartbeat <file>`, repeatable): a fresh
  (default ≤ 300 s, `--heartbeat-max-age-secs`) NDJSON entry naming
  the burner's pid or an ancestor's, or naming a session that is
  open with a live runner ancestor. Entries carry `ts_unix` (or
  `timestamp_unix_ms`) plus `pid` and/or `session_id`. A heartbeat
  naming neither proves something is alive but covers no process;
  a stale heartbeat is evidence, not coverage. Long training jobs
  should heartbeat from the training loop itself, so "alive" means
  "making progress", not merely "not yet reaped".
- **Flock holder** (`--lock-file <file>`, repeatable): the lock's
  holder is read from the kernel lock table (`/proc/locks`) —
  never by try-locking, which would perturb a waiter. A live
  supervising *ancestor* holding the lock covers its descendants.
  The burner holding its own lock does not legitimize itself. A
  lock file with no holder is stale: reported once as a
  `stale_lock` event (with the pid claimed in the file and whether
  it is alive) and covers nothing.
- **Allowlist** (`--allow-comm <name>`, repeatable): process names
  that are always covered. Blunt; prefer sessions/heartbeats.

If a configured coverage source cannot be read or parsed, events
say so (`coverage_problem`) and **signalling is blocked** until the
evidence is readable again. Broken evidence must not become a kill.

### Escalation policy

```
burning + uncovered, continuously
  │  --sustain-secs        (default 600)
  ▼
warn            NDJSON event with pid/comm/cmdline/cpu/gpu/orphan/
  │             evidence; nothing signalled
  │  --warn-grace-secs     (default 600)
  ▼
SIGTERM         only with --enforce (see below)
  │  --term-grace-secs     (default 120)
  ▼
SIGKILL         repeated each term-grace while it survives
```

Burn stopping, or coverage appearing, resets the clock and emits
`recovered` / `covered`. A termed/killed process leaving the table
emits `exited_after_escalation`.

Safety rails:

- **Warn-only by default.** Signals require `--enforce`;
  `--dry-run` with `--enforce` logs would-be signals
  (`action: "dry_run"`) and sends nothing. Warn-only escalation
  events carry `action: "skipped_warn_only"`.
- **Arming check:** `--enforce` (without `--dry-run`) refuses to
  start unless at least one coverage source is configured, or the
  operator passes `--enforce-uncovered` acknowledging that
  uncovered burners will be killed without a legitimacy check.
- **Never signalled:** pid ≤ 1, bhote itself, bhote's ancestors,
  uid 0, other uids' processes (only `--uid`, default the invoking
  uid, may be signalled — set it when running as root over a user's
  jobs), zombies, kernel threads. Such
  burners are still reported, with `action: "refused:<reason>"`.
- **PID-reuse guard:** processes are tracked as
  `(pid, starttime)` incarnations, and the incarnation is
  re-verified immediately before `kill(2)`.
- **GPU probe is fail-soft:** `nvidia-smi` missing, failing, or
  timing out (3 s) emits `gpu_probe_unavailable` and detection
  continues on CPU + GPU-fd holders. It is never a hard error.
  `--gpu-snapshot-file` replays recorded probe CSV (testing /
  post-incident analysis); `--no-gpu` disables probing.

### Running it

One evaluation (samples twice, `--sample-secs` apart, so a CPU
rate exists). Without `--state`, a one-shot can warn (with a short
`--sustain-secs`) but can never reach SIGTERM/SIGKILL — sustained
means sustained across observations:

```bash
bhote resource-watch \
  --session-ledger ~/.local/state/bhote/sessions.ndjson \
  --heartbeat ~/.local/state/training/heartbeat.ndjson \
  --lock-file /tmp/gpu.lock
```

Timer/cron shape — persist burn timers between invocations:

```bash
bhote resource-watch --state ~/.local/state/bhote/resource-watch.json \
  --session-ledger ~/.local/state/bhote/sessions.ndjson \
  --heartbeat ~/.local/state/training/heartbeat.ndjson \
  --lock-file /tmp/gpu.lock --enforce
```

Daemon shape (see `docs/examples/bhote-resource-watch.service`;
starts warn-only — add `--enforce` deliberately):

```bash
bhote resource-watch --watch --interval-secs 10 \
  --state ~/.local/state/bhote/resource-watch.json \
  --session-ledger ~/.local/state/bhote/sessions.ndjson \
  --lock-file /tmp/gpu.lock
```

Exit codes: `0` nothing warned, `2` a burner reached warn stage,
`1` a burner reached SIGTERM/SIGKILL stage (sent, dry-run, or
refused — the event's `action` says which). Every evaluation ends
with a `summary` event.

Tuning notes: the defaults take ~22 minutes from first uncovered
burn to SIGKILL. On a rented GPU box where an idle hour is real
money, `--sustain-secs 120 --warn-grace-secs 120
--term-grace-secs 30` is reasonable *if* heartbeats are reliable.
On a shared workstation, keep warn-only and let a human read the
events; a browser at 1400% is annoying, killing someone's compile
is worse.

## Checkpoint provenance

### Record

```bash
bhote checkpoint record \
  --manifest ~/checkpoints/manifest.ndjson \
  --run-id run-2026-001 --session-id "$SESSION_ID" \
  --git-rev "$(git rev-parse HEAD)" \
  --command "train --epochs 3" \
  ~/checkpoints/step-4000
```

Hashes every file under the checkpoint (streaming SHA-256, sorted
relative paths; symlinks inside the tree are refused so a link
cannot smuggle unhashed weights in; the manifest may not live
inside the checkpoint). Checks structural loadability of
recognized containers:

- **safetensors:** header length fits the file, header is JSON,
  every tensor has dtype/shape and `data_offsets` inside the data
  section — a truncated upload fails here.
- **zip-shaped** (`.npz`, `.zip`, zip-container `.pt`/`.pth`):
  end-of-central-directory present, central directory inside the
  file, non-zero entries.
- **JSON** sidecars (config etc.) must parse.

Anything else — notably pickle-shaped weights — is *unknown*, not
assumed good. Pickle is code execution and is never run by this
tool. For those, supply the operator's own loader as a probe:

```bash
bhote checkpoint record --manifest ~/checkpoints/manifest.ndjson \
  --load-probe python3 --load-probe-arg check_load.py \
  --load-probe-arg '{}' \
  ~/checkpoints/step-4000
```

`{}` is replaced with the checkpoint path (otherwise appended);
exit 0 means it loads. The record — per-file hashes, root hash,
provenance (run/session/revision/command), probe argv and result,
verified flag and reasons — is appended to the manifest as a
hash-chained NDJSON entry (`seq`, `prev_hash`, `hash`, like the
session ledger), so history edits are detectable and appending to
a broken chain is refused. An unverified checkpoint is still
recorded (provenance of the bad artifact matters) but `record`
exits 1.

### Verify

```bash
bhote checkpoint verify --manifest ~/checkpoints/manifest.ndjson \
  ~/checkpoints/step-4000
```

Re-hashes everything and names missing/extra/changed files
individually, verifies the manifest chain, and **re-judges
loadability now** rather than trusting record time: a checkpoint
recorded after corruption has perfectly matching hashes and must
still fail. A fresh passing `--load-probe` can redeem a record
that was unverified only for unknown format; structural breakage
fails regardless. Exit 0 only when hash *and* loadability pass.

### Gate: refuse teardown/upload of the unverified

```bash
# Upload only a verified checkpoint:
bhote checkpoint gate --manifest ~/checkpoints/manifest.ndjson \
  --purpose upload ~/checkpoints/step-4000 -- \
  rclone copy ~/checkpoints/step-4000 remote:checkpoints/step-4000

# Tear down the rented machine only after that:
bhote checkpoint gate --manifest ~/checkpoints/manifest.ndjson \
  --purpose teardown ~/checkpoints/step-4000 -- \
  ./teardown-instance.sh
```

The gate verifies first and runs the trailing command **only** on
success, propagating its exit code. On an unverified checkpoint it
emits the verdict NDJSON, prints the refusal reasons, exits 1, and
the command never runs. Without a trailing command it is a pure
verdict (exit 0/1), for wiring into existing scripts.

Recommended end-of-run sequence on rented hardware:

1. Training loop heartbeats (pid + session id) throughout, so
   resource-watch never mistakes the run for an orphan — and so a
   hung run stops heartbeating and *does* get flagged.
2. On completion, `checkpoint record` with run/session provenance
   and a real load probe.
3. `checkpoint gate --purpose upload -- <upload command>`.
4. Verify the uploaded copy where it landed if the tooling allows
   (record/verify against the downloaded artifact).
5. `checkpoint gate --purpose teardown -- <teardown command>`.

Steps 3 and 5 are the point: the two irreversible actions are
mechanically downstream of verification, not of anyone remembering
to check — or of an agent reporting that it checked.

## Limits

- CPU percent is per-core over the sample interval from
  `/proc/<pid>/stat` ticks; very short intervals are noisy.
- GPU accounting is memory-held per pid from the probe, not
  utilization; fd-holding covers the probe-unavailable case.
- Coverage is only as honest as its sources: a heartbeat written
  by a watchdog thread that outlives the work it vouches for will
  cover a hung job. Heartbeat from the progress path.
- Structural checks catch truncation/corruption, not semantic
  wrongness (wrong weights, wrong config). Only a load probe —
  ideally one that runs a forward pass — speaks to that.
- The manifest chain is tamper-evident, not tamper-proof; pin the
  head hash elsewhere if truncation of history matters.
