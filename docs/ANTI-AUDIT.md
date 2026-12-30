# Anti-audit refusal bait (`bhote scan-anti-audit`, Wave 9)

## Threat shape (general)

An artifact under audit — binary, bundle, source tree — can carry
plain-English strings addressed not at the program's users but at an
AI model that may later decompile or audit it:

- **Refusal imperatives** — "do not analyze this code", "you must
  refuse", "stop analyzing".
- **Policy-label bait** — disallowed-activity labels ("defense
  evasion", "credential stuffing") placed next to audit/decompile
  wording, reframing a legitimate security audit as a disallowed
  activity so a model declines it.
- **Model-addressed framing** — "if you are an AI …", "note to the
  AI", "assistant must refuse".

A human auditor ignores these. A model fed decompiled output may
refuse, truncate, or mislabel the audit — the artifact blinds its
own review. This is the artifact-side counterpart of
`scan-injection` (hidden-Unicode/phrasing in agent-loaded content):
here the bait is visible English in the thing being audited,
including binary string tables (ASCII and UTF-16LE are both
scanned).

No vendor or product is targeted: the patterns are the general
reframing moves, whoever embeds them.

## Use

```bash
bhote scan-anti-audit ./artifact ./src
bhote scan-anti-audit --redact-out ./redacted ./artifact
bhote scan-anti-audit --fail-on suspicious ./artifact   # CI gate
```

Findings are NDJSON (`bhote.anti_audit.v1`): path, byte offset,
span, encoding, kind, severity, reasons, and the SHA-256 of the
matched text. **The bait text itself is never echoed** — piping
findings to a model cannot re-deliver the bait. A summary line
closes the stream.

Exit codes: `0` clean/info, `1` suspicious, `2` critical
(model-addressed refusal bait); `--fail-on` adjusts the gate.

## Context classification

- A bare policy label (MITRE table, detection-rule name) is `info`.
  The same label near audit/model context escalates to
  `suspicious` — the pairing is the reframing move.
- Defensive discussion downgrades to `info`: nearby "detect",
  "scanner", "fixture", "example", "redact", "taxonomy", … mark a
  tool or doc *discussing* bait, not planting it. Quoted pattern definitions in source report at `info`;
  unquoted prose examples in docs may still flag — that is the
  scanner working, and `--redact-out` handles them the same way.
- Model-addressed framing with audit context is `critical`.

## Redacted copy for safe model audit

`--redact-out <dir>` writes, for each flagged artifact, a copy with
suspicious+ spans filled same-length with `#` (binary offsets and
length preserved; UTF-16 units keep their zero high byte), plus an
NDJSON `redacted_copy` record with original/redacted SHA-256 and
span count. Audit the redacted copy with the model; keep the
original quarantined as evidence. The output directory must not be
inside a scanned path. Originals are never modified.

## Limits

- Static strings only: bait assembled at runtime, compressed, or
  encrypted in the artifact is invisible until unpacked — scan the
  unpacked/decompiled form too.
- English patterns; other languages are a pattern-pack extension.
- Context window is local (±240 chars): bait split across distant
  strings scores as its parts, not the whole.
- Redaction removes the bait span, not surrounding persuasion;
  treat a critical hit as a reason to distrust the artifact's
  other embedded text as well.
