# bhote Behavior Registry — design

A shared, signed registry of **behavior indicators**, similar in spirit to a
virus database: users can check a bundle against known-bad behaviors and
contribute new observations. It records *what software did*, never accusations
against a company, product, or person.

> Behavior, not companies. An entry says "artifact with hash H exhibited
> behavior B under conditions C, evidence E" — not "vendor V is malicious".
> Product/company names, if present at all, are unverified context supplied by
> the reporter and must not be the basis for matching or enforcement.

## Why

Fingerprinting, hidden payloads, canary touches, and unexpected egress have
happened before and will happen again, across vendors. bhote already emits
inspectable NDJSON/JSON findings; the registry is the shared memory of those
findings so one user's scan protects everyone.

## Entry model

One JSON file per entry, validated by
[`registry/schema.json`](../registry/schema.json)
(`bhote.registry_entry.v1`):

- `id` — content-addressed: `bhote-<sha256(canonical entry without id/signature)[:16]>`
- `indicators[]` — typed, matchable facts:
  - `file_hash` — sha256 (+ optional size, path hint)
  - `canary_hit` — decoy kind touched (never the canary value)
  - `egress_attempt` — host/port/protocol observed (no payloads)
  - `fingerprint_api` — fingerprint source referenced. Prefer the
    canonical `source` kind (42 Linux source kinds: `machine_id`,
    `dmi`, `tpm`, `gpu_uuid`, `display_edid`, … `wsl_probe`) with its
    `source_class` (`stable_id` | `posture_probe` | `category`);
    `api` may carry the exact path/API/env identifier observed.
    Legacy entries with only `api` still validate, but `api` is an
    identifier, not free text — no spaces, so no vendor/product
    attribution can ride in as an indicator. Unknown `source` kinds
    and class mismatches are rejected. Kind list and per-source
    coverage audit: [COVERAGE.md](COVERAGE.md)
  - `finding_kind` — a bhote scanner/audit kind (e.g. `obfuscated_exec`)
- `evidence` — reproducible bundle: bhote version, command, findings JSON
  hash, environment (OS/arch), timestamps, optional archive URL + its sha256.
  No personal data, no secrets, no canary values, no payload contents.
- `reporter` — pseudonym + ed25519 public key. Real identity not required.
- `signature` — ed25519 over the canonical entry (id/signature excluded),
  domain-separated `bhote.registry_entry.v1\n`. See bhote ed25519 manifest
  signing for the same pattern.
- `status` — `active | disputed | retracted | superseded`, with `history[]`
  append-only transitions.

Validate entries with `scripts/validate-registry.py [FILE|DIR ...]`
(stdlib-only mirror of `registry/schema.json` constraints; signature/id
crypto verification is the host's job). A directory argument expands
recursively to its `*.json` entries (`schema.json` skipped), so the
systemd unit's `validate-registry.py /etc/bhote/registry` shape works.
`registry/examples/invalid/` holds one violated-constraint fixture per
file and `scripts/test_validate_registry.py` pins validator/schema sync
— note that validating this repo's own `registry/` directory therefore
fails by design (it contains those invalid fixtures).

Examples: [`registry/examples/sample-bundle.json`](../registry/examples/sample-bundle.json)
(built from `fixtures/sample_bundle`, unsigned fixture key — illustrative only)
and [`registry/examples/fingerprint-sweep.json`](../registry/examples/fingerprint-sweep.json)
(synthetic entry listing 12 distinct fingerprint sources, illustrative only).

## Submission flow

1. Reporter runs bhote locally; findings stay local until they choose to share.
2. `bhote registry pack` (proposed) builds an entry from a findings report,
   strips paths/usernames, hashes evidence, signs with the reporter's key.
3. Submission = pull request adding one file under `registry/entries/`, or a
   future signed HTTP endpoint with identical validation.
4. CI validates: schema, id recomputation, signature, evidence hash,
   indicator sanity, no forbidden fields (canary values, secrets, PII patterns).
5. Maintainer review checks reproducibility, not reputation: can a third party
   re-run the stated command on the stated artifact and get the stated finding?
6. Merge = published. Consumers sync the repo/feed and match locally;
   matching never phones home.

## Governance

- **Reproducible evidence required.** No evidence bundle, no entry.
- **Behavior only.** Entries naming a company/product as the offender are
  rejected or rewritten to artifact+behavior form.
- **No payloads/secrets.** Hashes and metadata only; canary values never leave
  the reporter's machine (a hit is reported by decoy kind + trap id hash).
- **Dispute/removal:** anyone may open a dispute with counter-evidence
  (e.g. fixed version hash, false-positive repro). Disputed entries are marked
  `disputed` immediately, reviewed, then `retracted`/`superseded` or restored.
  Retractions stay in history — silent deletion is forbidden, so consumers can
  audit what changed. Legal/privacy removals redact the minimum necessary and
  leave a tombstone with reason category.
- **Reporter accountability:** pseudonymous keys accumulate history; keys that
  submit fabricated evidence are blocklisted by key, not by identity.
- **Severity is advisory.** Consumers decide policy (warn/quarantine/block);
  the registry never auto-executes anything.

## Consumer matching (proposed)

`bhote registry check <bundle>` hashes files, compares indicators, and emits
findings in the usual `{kind, severity, path, evidence}` shape with
`kind=registry_match` and the entry id as evidence. Offline-first: sync is a
git pull or signed snapshot; verification of every entry signature happens
locally before matching.

## Open questions

- Snapshot signing key ceremony / maintainer key rotation.
- Feed format: git repo vs signed NDJSON snapshots vs both.
- Indicator expiry: hashes are forever; egress hosts may be reassigned —
  consider `observed_at` + staleness warnings.

## Honest device-check attestation

A declared, consented, category-only device check is the alternative
to the covert probing many registry entries record. It is a signed
SDF/1 document (`bhote.device-check` v1) issued and verified with
`bhote attest issue|verify` (optional `attest` feature); see
[ATTESTATION.md](ATTESTATION.md). The link between the two systems is
explicit and auditable in both directions: an attestation may carry
`exception_ref` naming a registry entry id (or an `EX-<digits>`
signed-exception id), and a signed exception suppressing a device-check finding for a
reviewed integration should cite the attestation `doc_id` in its
`reason`. Neither side bypasses the other — an attestation does not
suppress findings by itself, and an exception does not make an
unconsented probe honest.
