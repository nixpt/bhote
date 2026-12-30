# Honest device-check attestation (`bhote attest`)

Anti-fraud device checks do not have to be covert. The usual shape — a
page or app silently probing rendering surfaces, fonts, hardware
identifiers, and environment quirks, then shipping the result to a
collector the user never sees — builds a stable identifier without
declaration or consent. bhote flags that behavior (see
[WEB-FINGERPRINT.md](WEB-FINGERPRINT.md) and the fingerprint waves).
This document describes the honest alternative bhote ships: a
**declared-purpose, category-only, short-lived signed document** the
user issues explicitly, and a verifier that checks it without any
probing of its own.

General behavior only: nothing here targets a company, product, or
service. Any service that needs a device check for fraud prevention,
account recovery, abuse prevention, or transaction risk can ask for
one of these instead of fingerprinting; any user can refuse, and the
refusal is visible rather than silently worked around.

## The document: `bhote.device-check` v1 (SDF/1)

The wire format is SDF/1 from
[`xip-core`](https://crates.io/crates/xip-core) 0.1.0 (optional
`attest` cargo feature, off by default so the stock binary keeps its
minimal dependency set). bhote registers its own SDF type,
`bhote.device-check` v1, in a registry value passed to
`xip_core::sdf::{sign, verify}` — no global state, nothing to edit
upstream. Signing input, canonical JSON (RFC 8785 JCS), strict
parsing, and `verify_strict` are SDF/1's; bhote adds the member
shapes SDF/1 deliberately leaves to the type.

Closed schema — common SDF members plus exactly:

| member | shape |
|---|---|
| `exp` | required; `exp - iat` must be 1..=3600 seconds |
| `purpose` | one of `fraud-prevention`, `account-recovery`, `abuse-prevention`, `transaction-risk` |
| `audience` | service identifier, 1–128 chars of `[A-Za-z0-9._:-]`; the verifier must present the same audience |
| `consent` | must be `true` |
| `consent_text` | the exact user-visible consent text, generated canonically from the document's own fields (below) |
| `checks` | exactly the five category members below, each from its enum |
| `nonce` | optional verifier challenge token, 16–128 chars of `[A-Za-z0-9_-]` |
| `exception_ref` | optional behavior-registry entry id or signed-exception id (below) |

`checks` is category-only. Every value must come from a small enum,
on both the issuing and verifying side, so an identifier cannot ride
along in a category's clothing:

| field | values |
|---|---|
| `platform` | `linux` `macos` `windows` `android` `ios` `other` `unknown` |
| `form_factor` | `desktop` `laptop` `server` `phone` `tablet` `unknown` |
| `virtualization` | `bare-metal` `vm` `container` `unknown` |
| `automation` | `none-detected` `automation-detected` `unknown` |
| `input_capability` | `keyboard-pointer` `touch` `mixed` `unknown` |

There is deliberately **no** machine-id, serial, MAC, GPU/display
identifier, canvas/WebGL/audio/font hash, exact OS or browser
version, screen geometry, timezone, language, hostname, or username
field — and no free-text field where one could hide. An extra member
at the top level is refused by the closed SDF schema; an extra member
inside `checks` is refused by bhote's shape validation after the
signature check. `unknown` is a first-class value: the issuer states
a category only when it actually knows it. Local detection is coarse
and honest (build-target platform; container/VM only when a marker is
plainly present; everything else `unknown` unless the user declares
it with a flag). Nothing is probed covertly to fill these in.

## Consent is in the signed bytes

The consent text is generated deterministically from purpose,
audience, checks, and expiry, e.g.:

> I consent to share a signed device check with example-service for
> fraud-prevention. It contains only these categories:
> platform=linux, form_factor=laptop, virtualization=unknown,
> automation=unknown, input_capability=keyboard-pointer. It contains
> no stable device identifier. It expires at unix time 1791288600.

`bhote attest issue` prints this text (and the issuer DID) to stderr
before signing and **refuses to sign without an explicit `--consent`
flag** (exit 2, nothing written). The signed document embeds the
exact text; the verifier recomputes it from the verified fields and
refuses a document whose embedded text describes a different
disclosure than the fields carry. Consent therefore cannot be
detached from, or quietly narrowed relative to, what was signed.

## Issue and verify

```bash
# Build with the optional feature (xip-core from crates.io).
cargo build --release --manifest-path host/Cargo.toml --features attest

# Issuer key: the same Ed25519 key file format as `bhote keygen`.
# Its did:key is the issuer identity verifiers pin.
./host/target/release/bhote keygen \
  --private-key ./attest.key --public-key ./attest.pub

# Issue. Without --consent this prints the consent text and refuses.
./host/target/release/bhote attest issue \
  --key-file ./attest.key \
  --purpose fraud-prevention \
  --audience example-service \
  --nonce <verifier-challenge-token> \
  --consent \
  --out ./device-check.json

# Verify. Anchors are pinned out of band; there is no default trust.
# Prints bhote.attest_verify.v1 JSON; exit 0 valid, 1 refused.
./host/target/release/bhote attest verify \
  --file ./device-check.json \
  --anchor did:key:z... \
  --audience example-service \
  --purpose fraud-prevention \
  --nonce <verifier-challenge-token>
```

Verification checks, in order: SDF/1 strict parse, closed schema,
signature (`verify_strict`, key derived from the document's signer
entry, signer must be the issuer), pinned-anchor trust (a valid
signature by an unpinned key is `untrusted-signer`), expiry, then
bhote's shapes: purpose list, audience match, `consent == true`,
category enums, lifetime cap, consent-text recomputation, and any
expected `nonce` / `exception_ref`. The JSON report carries
`doc_id` (`sha256:...` of the SDF signing input), the matched
`anchor`, and the verified fields — trust the anchor, not fields
inside the document, as the issuer identity.

Replay and cross-service reuse are bounded by construction: the
audience binds the document to one service, the lifetime is at most
one hour (default ten minutes), and a verifier that issues a `nonce`
challenge gets a document that answers that challenge only.

## Registry and exception link

A device check that is declared, consented, and category-only is the
behavior the fingerprint guards exist to steer toward, so it has a
first-class link into bhote's existing machinery instead of being an
exception nobody can audit:

- `exception_ref` names the behavior-registry entry
  ([REGISTRY.md](REGISTRY.md), `bhote-<hash>` ids) or signed
  exception-manifest entry (`bhote exceptions`, e.g. `EX-001`) under
  which the attestation is issued. A verifier can require a specific
  reference with `--exception-ref`.
- The verify report's `doc_id` is the handle to cite from the other
  direction: a signed exception that suppresses a
  `fingerprint_web_device_check` finding for a reviewed integration
  should name the attestation `doc_id` (and its `exception_ref`) in
  the exception `reason`, so the suppression points at a concrete,
  expiring, consented document rather than a blanket allowlist.

The link is a reference, not a bypass: an attestation does not
suppress findings by itself, and an exception does not make an
unconsented probe honest. Each side stays independently verifiable
and expiring.

## Limits, honestly

- **Self-asserted categories.** The signature proves who said it and
  that it was not altered. It does not prove the categories are true:
  a key holder can declare `automation=none-detected` while
  automating. Treat the document as a signed statement with
  accountability (a pinned, revocable-by-distrust issuer key), not as
  a measurement.
- **No uniqueness, no personhood.** One person can hold many keys and
  one key can be copied. This is not proof of a unique device or a
  unique human, and must not be sold as either. Verifiers still need
  their own rate limits, account signals, and abuse policy; the
  attestation replaces the *covert identifier*, not the whole
  anti-fraud stack.
- **No hardware root of trust.** There is no TPM/secure-enclave
  attestation here. Where a platform offers one, it can anchor the
  issuer key in a future version; v1 deliberately does not pretend.
- **Categories still carry some entropy.** Five coarse categories
  distinguish far less than a fingerprint sweep, but combined with
  network and account signals they are not zero-information. That is
  why purpose, audience, consent, and short expiry are mandatory
  rather than decorative — and why `unknown` must stay acceptable to
  verifiers, so users are never forced to disclose more to pass.
- **Key custody is the issuer's problem.** Anyone holding the private
  key can issue as that DID. Keep it `0600` (bhote's keygen does),
  and verifiers should pin anchors they obtained out of band and be
  ready to drop one.
- **Refusal must remain possible.** If a service treats "no
  attestation" as "guilty" and offers no other path, the consent is
  coerced and the honesty is theater. The mechanism cannot enforce
  that; it can only make the honest path cheap and auditable.

## Why not just fingerprint less?

Because the failure mode is not only how much is collected, but that
collection is invisible, unbounded, and reusable across contexts
forever. A signed, expiring, audience-bound declaration inverts each
of those: the user sees the exact disclosure, the service gets a
statement it can verify and log, and both sides can point at the same
`doc_id` in a dispute. That is the trade this feature exists to make
available.
