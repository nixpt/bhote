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
| `audience` | the site's web origin in canonical form, at most 267 characters ([below](#the-audience-is-a-web-origin)); the verifier must present the same audience |
| `consent` | must be `true` |
| `consent_text` | the exact user-visible consent text, generated canonically from the document's own fields (below) |
| `checks` | exactly the five category members below, each from its enum |
| `nonce` | optional verifier challenge token, 16–128 chars of `[A-Za-z0-9_-]`; shown in the consent text |
| `exception_ref` | optional behavior-registry entry id (`bhote-` + 16 lowercase hex) or signed-exception id (`EX-` + 1–6 digits), nothing else; shown in the consent text |

SDF/1 lets every type carry an optional `nbf`. This type refuses it:
any past integer would pass, so it could hold a number the user was
never shown.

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
field — and no free-text field where one could hide. The two members
that hold a value from outside bhote, `nonce` and `exception_ref`, are
length- and character-limited and printed in full in the consent text
(see the limits below for what that does not prevent). An extra member
at the top level is refused by the closed SDF schema; an extra member
inside `checks` is refused by bhote's shape validation after the
signature check. `unknown` is a first-class value: the issuer states
a category only when it actually knows it. Local detection is coarse
and honest (build-target platform; container/VM only when a marker is
plainly present; everything else `unknown` unless the user declares
it with a flag). Nothing is probed covertly to fill these in.

## The audience is a web origin

The audience names the site by its address, in exactly one spelling:

```text
https://<host>[:<port>]        https://shop.example
                               https://shop.example:8443
```

- **Scheme:** `https` only.
- **Host:** a full domain name in lowercase ASCII, at most 253
  characters, with labels of 1–63 characters that don't start or end
  with `-`. International names use their `xn--` form, which must decode
  as punycode.
- **Port:** 1–65535 without leading zeros. 443 is the default and must
  be left out.
- **Nothing else:** no trailing `/` or `.`, path, query, user name or IP
  address.

Anything else is refused, on both sides, and never tidied up.
`https://Shop.example`, `https://shop.example/` and
`https://shop.example:443` all mean `https://shop.example`, but the exact
bytes go into the signing key. If bhote repaired them and another program
repaired them slightly differently, one person would get two IDs at one
site. A page's own `location.origin` is already in this form.

Four kinds of address that browsers do open are refused as well:

- names without a dot, like `https://intranet`, because they are a
  different machine on every network
- names under `localhost`
- names with an underscore, which IDNA host names can't have
- names whose last part starts with a digit, which no public domain does
  and browsers may read as an IP address

They can be allowed later without changing any ID. The reverse is not
true, so v1 starts strict. What bhote does **not** check is whether an
`xn--` name is one that IDNA allows, because that needs Unicode tables.
Two sites can't be mixed up through that gap: different bytes are
different names in DNS.

For testing a site on your own machine, `--dev-localhost` also accepts
`http://localhost` and `http://127.0.0.1`, with an optional port other
than 80. It is off by default, and `verify` needs it too.

## One key per site and key history

A signature needs a public key, and a public key is an identifier. If
one key signed for every site, two sites could compare documents and
match the person, whatever the categories say. So the key file is a
**master key that never signs**. For each audience and lineage bhote
derives a separate Ed25519 key:

```text
seed = HKDF-SHA256(salt = "bhote.device-check/audience-key/v2",
                   ikm  = 32-byte master key,
                   info = len(audience) || audience ||
                          len(lineage)  || lineage)
```

`audience` is the origin's ASCII bytes, `lineage` is 32 bytes, and each
length is 4 bytes, big-endian. With the lengths in front, no two
different pairs can give the same input.

- **Across sites:** documents for `https://shop.example` and
  `https://bank.example` carry unrelated DIDs. Nobody without the master
  key can tell that they come from one key file, not even someone holding
  its public key. Subdomains, `www.` and other ports are different sites
  here.
- **Within one site:** the DID is the same every time. That is what
  lets a site pin it, and it means **that site can recognize you on
  every visit**. The consent text says so and shows the DID.
- **After a domain changes hands:** the new owner has different keys, so
  a different lineage, and sees a different DID for the same person.

### The lineage

A site's **lineage** is the SHA-256 of the first key that was confirmed
for its origin, over the raw 32 bytes of its Ed25519 public key. It is
written `sha256:` plus 64 lowercase hex digits. The hash of empty input
is refused, because that is what a failed `... | sha256sum` prints. When a site changes keys
and the new key is vouched for by the old one, the lineage stays the
same. A key that nothing vouches for starts a new lineage.

bhote does not fetch, pin or check a site's keys yet, so `--lineage` is
**what you say it is**. The protection above holds only if the value
really comes from the site's first key and you keep using it. It is
required, and leaving it out is an error: an ID made from the address
alone is what the lineage exists to prevent.

The lineage is not in the document. It differs between people, depending
on whether they first came before or after a site's keys changed, so
signing it would tell the site something about them. The site has no use
for it either: it pins the DID. For the same reason `verify` takes no
lineage. `attest issue` prints it to stderr, beside the consent text.

`bhote attest did --key-file K --audience A --lineage L` prints the DID
for one site, which is what that site pins as `--anchor`. What this
costs:

- An issuer known to several sites gives each its own DID. There is
  no single DID to publish, and the key file's own public key
  (`attest.pub`) is not an anchor.
- If a site moves to another address, or loses its keys and starts over
  with new ones, its users' DIDs change and it has to pin them again.
- Replacing the key file changes the DID at every site at once.
- A backup needs the lineages as well as the key file. For a site that
  has changed keys since you first used it, today's key gives another DID.

The salt, the encoding and the exact bytes are frozen by a test, because
changing any of them would silently change every pinned DID.

**IDs from earlier builds of this branch are gone.** The v1 derivation
took a free-form service name and no lineage. Every DID it gave has
changed, no option brings it back, and documents issued for such names
are refused. A site that pinned one has to pin the new one. No release
contained v1, so the document itself stays `bhote.device-check` v1.

## Consent is in the signed bytes

The consent text is generated deterministically from every member that
can vary: the signer's DID, purpose, audience, checks, issue and expiry
times, and `nonce` and `exception_ref` when present. For example:

> I consent to share a signed device check with https://shop.example for
> fraud-prevention. The only device details it states are these
> categories: platform=linux, form_factor=laptop,
> virtualization=unknown, automation=unknown,
> input_capability=keyboard-pointer. It is signed as did:key:z6Mk...,
> an ID made for https://shop.example only: https://shop.example can
> recognize me by it each time I use it there, and other services get a
> different ID. It repeats the challenge the service gave me: challenge-token-0123456789.
> It names the registry or exception entry bhote-0123456789abcdef. It is
> issued at unix time 1791288000 and expires at unix time 1791288600.

`bhote attest issue` prints this text (and the issuer DID) to stderr
before signing and **refuses to sign without an explicit `--consent`
flag** (exit 2, nothing written). A draft with a refused value fails
before the text is shown. The signed document embeds the
exact text; the verifier recomputes it from the verified fields and
refuses a document whose embedded text describes a different
disclosure than the fields carry. Consent therefore cannot be
detached from, or quietly narrowed relative to, what was signed.

## Issue and verify

```bash
# Build with the optional feature (xip-core from crates.io).
cargo build --release --manifest-path host/Cargo.toml --features attest

# Master key: the same Ed25519 key file format as `bhote keygen`.
# It never signs directly, and attest.pub is not an anchor.
./host/target/release/bhote keygen \
  --private-key ./attest.key --public-key ./attest.pub

# The site's lineage, from its public key file as `bhote keygen` writes it.
LINEAGE="sha256:$(xxd -r -p ./site.pub | sha256sum | cut -d' ' -f1)"

# The issuer DID for one site, for that site to pin.
./host/target/release/bhote attest did \
  --key-file ./attest.key \
  --audience https://shop.example \
  --lineage "$LINEAGE"

# Issue. Without --consent this prints the consent text and refuses.
./host/target/release/bhote attest issue \
  --key-file ./attest.key \
  --purpose fraud-prevention \
  --audience https://shop.example \
  --lineage "$LINEAGE" \
  --nonce <verifier-challenge-token> \
  --consent \
  --out ./device-check.json

# Verify. Anchors are pinned out of band; there is no default trust.
# Prints bhote.attest_verify.v1 JSON; exit 0 valid, 1 refused.
./host/target/release/bhote attest verify \
  --file ./device-check.json \
  --anchor did:key:z... \
  --audience https://shop.example \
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
  ([REGISTRY.md](REGISTRY.md), `bhote-<16 hex>` ids) or signed
  exception-manifest entry (`bhote exceptions`, e.g. `EX-001`) under
  which the attestation is issued. A verifier can require a specific
  reference with `--exception-ref`. `bhote exceptions` itself accepts
  any non-empty id, but only `EX-` plus 1–6 digits can be cited here,
  so an exception that an attestation refers to needs an id of that
  form.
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
- **A per-service ID is still an ID.** Separate keys stop services from
  matching people by signer. They do not make a person anonymous to one
  service, and services can still match people by other means: an email
  address, an IP address, or two documents issued at the same moment.
- **Check the address.** Sites that agree to ask for the same audience get
  the same DID, and bhote does not know which page you are on. The consent
  text shows the address: refuse one that is not the site you are using.
  An `xn--` name is shown as it is, not as the letters it stands for.
- **A lineage is only as good as its source.** Someone who takes over a
  domain and also has its old keys still looks like the same site.
- **A verifier cannot see how a key was made.** A different issuer
  program could sign for every service with one key and still print
  this text. The separation protects people who issue with bhote; it is
  not something a service can prove about a document.
- **`nonce` and `exception_ref` can still act as tags.** A service picks
  the nonce, so it can be unique to a visit or a person, and 16 hex
  digits are enough to be unique too. bhote checks the form, not whether
  a registry entry exists. Neither is filled in from the device and both
  are shown before signing, so do not agree to a reference you cannot
  look up.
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
