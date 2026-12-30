# Install gate — Play Protect for Linux

Every MuseRunner update gets scanned by Play Protect before install on
Android. Linux has fragments (fwupd, PackageKit, Discover) but no
equivalent pre-install gate for tarballs, AppImages, and loose binaries.
`bhote gate` is that gate, bhote-shaped: inspect before install, never
execute the artifact, verdict with reasons.

```bash
bhote gate ./app-1.2.3.tar.gz
bhote gate ./App.AppImage --expect-sha256 <pinned>
bhote gate ./unpacked-dir --quarantine-on-block
```

Artifacts: `.tar`, `.tar.gz`/`.tgz`, `.AppImage`, ELF/loose binary, or a
directory. Output is NDJSON: one finding per line, then a final
`bhote.gate.v1` verdict line with artifact SHA-256 (directory digest =
hash of sorted `relpath + per-file hash` lines), files scanned, score,
classification, and signature status.

## Scoring

Same thresholds as the access classifier: score < 30 `genuine`/`allow`
(exit 0), 30–69 `suspicious`/`warn` (exit 2), ≥ 70 `malicious`/`block`
(exit 1). Signals: fingerprint APIs (`/etc/machine-id`, `/dev/tpm`,
DMI) with a sweep bonus, credential access (`/etc/shadow`, ssh keys),
obfuscated exec, pipe-to-shell, injection (`LD_PRELOAD`), hidden ELF
under script/media extensions, setuid, world-writable executables,
archive path traversal, high-entropy blobs, canary hits.

## Signature / manifest checks

- `<artifact>.sha256` or sibling `SHA256SUMS`: verified against the
  artifact hash; mismatch is decisive (block).
- `manifest.json` inside a directory artifact (`{"files": {rel: sha}}`):
  every listed hash verified; mismatch blocks.
- Detached `.sig`/`.asc`/`.minisig`: presence reported as
  `present_unverified` — cryptographic verification belongs to the
  signing bridge/minisign, never a silent pass.
- `--expect-sha256` pins the expected digest; mismatch blocks.

## Quarantine

`--quarantine-on-block` moves a blocked artifact file into the reversible
quarantine vault (0o700/0o000, manifest stored, `bhote restore <id>`
undoes it). Directories are reported, not moved.

## Limits

Static only: no execution, no unpacking to disk (archives are read in
memory, capped at 4096 entries / 64 MiB scanned per file, fail-closed
past the cap). AppImage payloads are scanned as bytes; squashfs
extraction is future work. A clean verdict means "no known-bad signals",
not "proven safe" — pair with `bhote run` sandboxing after install.
