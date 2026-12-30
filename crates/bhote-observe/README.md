# bhote-observe

Zero-network, ownership-aware Linux system observability and cross-source verification library.

Part of [`nixpt/bhote`](https://github.com/nixpt/bhote).

## Features

- **Minimal footprint**: depends only on `libc` (no `serde`, no network stack).
- **Process tree & ownership (`proc_tree`)**: builds process trees from `/proc`, resolves cgroup/session owners, computes I/O & memory rollups, and scores process safety.
- **Cross-source verification (`verify`)**: cross-checks `/proc`, cgroup accounting, socket inodes, and declared capsule capabilities to surface hidden or inconsistent state.
- **Health & socket correlation (`health`, `socket`, `activity`, `graph`, `timeline`)**: subsystem health thresholds and `/proc/net` inode-to-PID correlation.
