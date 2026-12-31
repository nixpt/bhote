# Install gate — Play Protect for Linux

Every Android app update gets scanned by Play Protect before install. Linux has fragments (fwupd, PackageKit, Discover) but no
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
classification, signature status, and the fingerprint sweep summary
(`fingerprint_sweep_count` + `fingerprint_sources` +
`fingerprint_sweep_weight`).

## Scoring

Same thresholds as the access classifier: score < 30 `genuine`/`allow`
(exit 0), 30–69 `suspicious`/`warn` (exit 2), ≥ 70 `malicious`/`block`
(exit 1). Signals: the 42-source Linux fingerprint pack
(`host/src/fingerprint.rs`: machine/boot IDs, DMI, TPM, GPU UUID,
display EDID, battery/MAC/LUKS identifiers, EFI/ACPI, lockdown/taint,
container/VM/anti-debug probing, session/locale/proxy environment,
…), one `fingerprint_<source>` finding per distinct source per file,
weighted with stable hardware IDs (15–25) above category fields
(5), plus a distinct-source sweep bonus scored exactly as
`bhote classify` scores it (a quarter of the summed source weights,
capped at 40; a single source scores only its own weight, and a
category-only sweep stays low-severity). Also credential access (`/etc/shadow`, ssh keys),
obfuscated exec, pipe-to-shell, injection (`LD_PRELOAD`), hidden ELF
under script/media extensions, setuid, world-writable executables,
archive path traversal, high-entropy blobs, canary hits.

Credential theft is judged as a chain, not by single words: code that
starts by itself at install and both collects logins and sends data, or
a GitHub workflow that sends secrets away, blocks by itself. Doubts are
reported with their reason; those of 10 points or less are shown and not
counted. The same check runs alone as `bhote scan-theft`. See
[CREDENTIAL-THEFT.md](CREDENTIAL-THEFT.md).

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
