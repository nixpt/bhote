# bhote-agent-audit

Capability-based sentinel that discovers, audits, and losslessly repairs AI-agent permission/settings configs (`~/.claude/settings*.json`, project `.claude/settings*.json`, `~/.cece`, `~/.config/opencode`) against a TOML policy.

Part of [`nixpt/bhote`](https://github.com/nixpt/bhote).

## Features

- Zero-network, pure Rust library (`MIT OR Apache-2.0`).
- Classifies tool grants into `Safe`, `Privileged`, and `Dangerous`.
- Detects unbounded wildcards, duplicate/subsumed rules, dead managed paths, and `/tmp` scratch grants (`BH-AGT-001`..`BH-AGT-008`).
- Lossless in-place repair (`write_fixed`) preserving non-permission keys and `deny` rules.
