# bhote-secrets

Zero-network regex secrets scanner (`BH-SEC-*`) and VCS `.gitignore` hygiene auditor (`BH-VCS-001`).

Part of [`nixpt/bhote`](https://github.com/nixpt/bhote).

## Features

- Streaming bounded-memory line windows with redacted evidence (`[REDACTED:BH-SEC-NNN]`) and truncated SHA-256 `evidence_hash` digests.
- Symlink-safe directory traversal with `.bhote/secrets-ignore` support and `BHOTE_SECRETS_CEILING_BYTES` ceiling override.
- `VcsAuditor` detects files covered by `.gitignore` that are still tracked by git (`git ls-files -i -c --exclude-standard`) and cross-references them against secret rules.
