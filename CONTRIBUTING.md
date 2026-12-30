# Contributing to bhote

Thank you for contributing to `bhote`!

## Repository Layout

| Path | Purpose |
|---|---|
| `src/`, `capsules/` | Zero-network Crush capsules (`scan`, `diff-audit`, `profile_emit`, `report`) |
| `host/` | Rust host CLI & enforcer (`bhote` binary, `zandbox >= 0.2.0` + `noonoo`) |
| `crates/bhote-agent-audit/` | AI-agent permission/settings config auditor & repair (`~/.claude`, `~/.cece`, `~/.config/opencode`) |
| `crates/bhote-secrets/` | Regex secrets scanner (`BH-SEC-*`) and VCS `.gitignore` hygiene auditor (`BH-VCS-*`) |
| `crates/bhote-posture/` | Declarative TOML/JSON host-posture policy evaluator (`process_allowlist`, `process_denylist`, `child_guard`, `network_guard`) |
| `registry/` | Fingerprint-source behavior registry schema, entries, and validator (`scripts/test_validate_registry.py`) |
| `policies/`, `deploy/` | Example posture/pack policies and systemd privilege-split units |
| `docs/` | Architecture, threat model, Linux guards, and CLI guides |

## Contribution Rules

1. **Public & self-contained**: `nixpt/bhote` must remain 100% free of private repository dependencies or internal codenames. All Rust crates and Crush capsules must build from public sources.
2. **Zero-network**: Do not add HTTP clients or outbound network calls to capsules or default host commands.
3. **Test fixtures & Push Protection**: Never commit literal strings that resemble live API keys or webhook URLs in tests or fixtures. Split synthetic test tokens with `concat!(...)` (see `crates/bhote-secrets/src/secrets.rs`).
4. **No hand-edited versions**: Version bumps in `capsule.toml`, `host/Cargo.toml`, and `host/Cargo.lock` are managed automatically on `main` by `.github/workflows/release.yml` (`scripts/bump-version.sh`).

## Local Verification

Run the full check suite before opening a PR:

```bash
# 1. Host binary (default + yara + ebpf features)
cargo test --manifest-path host/Cargo.toml
cargo clippy --manifest-path host/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path host/Cargo.toml --features ebpf
cargo clippy --manifest-path host/Cargo.toml --all-targets --features ebpf -- -D warnings

# 2. Workspace crates
for crate in bhote-agent-audit bhote-secrets bhote-posture; do
  cargo test --manifest-path "crates/$crate/Cargo.toml"
  cargo clippy --manifest-path "crates/$crate/Cargo.toml" --all-targets -- -D warnings
done

# 3. Crush capsule suite (requires crush-run on PATH or CRUSH_RUN=...)
./test.sh

# 4. Registry schema & fixture validator
python3 scripts/test_validate_registry.py
```

## Pull Requests

- Target `main` with focused, well-tested changes.
- Ensure all CI jobs (`Host runner`, `Capsules (setup-crush v0.13.0)`, and `Capsules (--fs-read-only full suite)`) are green before merging.
