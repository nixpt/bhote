# bhote-posture

Zero-network declarative host-posture policy engine (`*.toml` and `*.json`) backed directly by Linux `/proc/<pid>/stat` and `/proc/net/tcp{,6}`.

Part of [`nixpt/bhote`](https://github.com/nixpt/bhote).

## Supported Rules

- `process_allowlist`: only listed process names may run.
- `process_denylist`: listed process names must not be running.
- `child_guard`: forbid a `parent` process from spawning listed `forbid_children`.
- `network_guard`: forbid (`deny = true`) or require (`deny = false`) a TCP listening port.
