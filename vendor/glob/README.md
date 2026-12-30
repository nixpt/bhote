# Vendored: glob-crush

`src/glob.crush` is vendored verbatim from
[nixpt/glob-crush](https://github.com/nixpt/glob-crush) so the diff-audit
GitHub Action needs **no network fetch at runtime** (the audit's
zero-network framing must cover its own dependency, not just the capsule).

- Upstream: `https://github.com/nixpt/glob-crush`
- Version/tag: `v0.1.0`
- Rev: `4166ae6ab8657d3291ea3600edb5ef19b6025728` (the `capsule.lock` pin)
- `src/glob.crush` SHA-256:
  `a608b373ba7c0b3e2975527ce825e39ee06bd71f0806448965928a7b3828e52e`
  (verified by `scripts/diff-audit-gate.sh` on every run)
- License: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE` alongside)

To update: copy the new upstream `src/glob.crush` at the new
`capsule.lock` rev, update the rev + SHA-256 here and in
`scripts/diff-audit-gate.sh`, and re-run the gate. Do not edit the
vendored file in place — local changes belong upstream.
