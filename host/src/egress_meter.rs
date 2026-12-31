//! What left, where to, and how much of it.
//!
//! The proxy tunnels encrypted bytes it does not read, so it can never
//! say *what* was sent. It can count. Volume is what gives an upload
//! away when the destination itself is allowed: model traffic is small,
//! a repository with its history is not.
//!
//! Counts cover everything the program pushes into its tunnels, so they
//! include TLS overhead and are a little above the size of the data.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Distinct destinations tracked one by one. The program picks these
/// names, so the table must not grow without end.
const MAX_TRACKED: usize = 256;
/// Per-connection log lines before only the totals are kept.
const MAX_CONNECTION_EVENTS: u64 = 10_000;
/// A label this long is not a name somebody typed. It may be data placed
/// in a host name, so it is described instead of repeated.
const LONG_LABEL: usize = 24;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UploadPolicy {
    /// Say so once when this much has been sent in total.
    pub warn_bytes: Option<u64>,
    /// Never send more than this in total. The total counts, not each
    /// destination, so spreading an upload over many names does not help.
    pub limit_bytes: Option<u64>,
}

#[derive(Debug)]
pub enum Sink {
    Stderr,
    File(File),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Traffic {
    connections: u64,
    sent: u64,
    received: u64,
}

#[derive(Debug, Default)]
struct Refusal {
    attempts: u64,
    /// Why the latest attempt was refused.
    reason: String,
}

#[derive(Debug)]
struct State {
    allowed: BTreeMap<String, Traffic>,
    refused: BTreeMap<String, Refusal>,
    total_sent: u64,
    warned: bool,
    limit_hit: bool,
    connection_events: u64,
    sink: Sink,
}

/// Shared by every connection of one run.
#[derive(Debug)]
pub struct Meter {
    policy: UploadPolicy,
    state: Mutex<State>,
}

/// Printable form of a host name chosen by the sandboxed program.
pub fn display_host(host: &str) -> String {
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':'))
    {
        return format!("(not a host name, {} bytes)", host.len());
    }
    host.to_ascii_lowercase()
        .split('.')
        .map(|label| {
            if label.len() >= LONG_LABEL {
                format!("({}-character label)", label.len())
            } else {
                label.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn endpoint(host: &str, port: u16) -> String {
    format!("{}:{port}", display_host(host))
}

/// The entry for `key`, or one shared entry once the table is full.
fn slot<'a, V: Default>(map: &'a mut BTreeMap<String, V>, key: &str) -> &'a mut V {
    let key = if map.contains_key(key) || map.len() < MAX_TRACKED {
        key
    } else {
        "(other destinations)"
    };
    map.entry(key.to_string()).or_default()
}

/// Bytes for people: `5.1 GiB`.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

impl State {
    fn emit(&mut self, event: &Value) {
        let line = format!("{event}\n");
        if let Sink::File(file) = &mut self.sink {
            match file.write_all(line.as_bytes()) {
                Ok(()) => return,
                Err(err) => {
                    eprintln!("bhote: egress log failed ({err}); continuing on stderr");
                    self.sink = Sink::Stderr;
                }
            }
        }
        eprint!("{line}");
    }

    fn emit_connection(&mut self, event: &Value) {
        self.connection_events += 1;
        match self.connection_events {
            n if n < MAX_CONNECTION_EVENTS => self.emit(event),
            MAX_CONNECTION_EVENTS => self.emit(&json!({
                "kind": "egress_events_truncated",
                "detail": "too many connections to log one by one; totals are still counted",
            })),
            _ => {}
        }
    }
}

impl Meter {
    pub fn new(policy: UploadPolicy, sink: Sink) -> Self {
        Self {
            policy,
            state: Mutex::new(State {
                allowed: BTreeMap::new(),
                refused: BTreeMap::new(),
                total_sent: 0,
                warned: false,
                limit_hit: false,
                connection_events: 0,
                sink,
            }),
        }
    }

    /// Count only, log to stderr: what the standalone proxy does.
    pub fn stderr() -> Self {
        Self::new(UploadPolicy::default(), Sink::Stderr)
    }

    // A panicking connection thread must not switch counting off.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn emit(&self, event: &Value) {
        self.lock().emit(event);
    }

    fn connection_event(host: &str, port: u16, allowed: bool, detail: &str) -> Value {
        json!({
            "kind": "egress_connect",
            "allowed": allowed,
            "host": display_host(host),
            "port": port,
            "detail": detail,
        })
    }

    pub fn connected(&self, host: &str, port: u16) {
        let mut state = self.lock();
        slot(&mut state.allowed, &endpoint(host, port)).connections += 1;
        state.emit_connection(&Self::connection_event(
            host,
            port,
            true,
            "tunnel established",
        ));
    }

    pub fn refused(&self, host: &str, port: u16, detail: &str) {
        let mut state = self.lock();
        let refusal = slot(&mut state.refused, &endpoint(host, port));
        refusal.attempts += 1;
        refusal.reason = detail.to_string();
        state.emit_connection(&Self::connection_event(host, port, false, detail));
    }

    /// Whether the upload limit has already been reached.
    pub fn limit_hit(&self) -> bool {
        self.lock().limit_hit
    }

    /// Ask to send `n` more bytes. `false` means the limit would be
    /// passed: send none of them and close the tunnel.
    #[must_use]
    pub fn may_send(&self, host: &str, port: u16, n: u64) -> bool {
        let mut state = self.lock();
        let total = state.total_sent.saturating_add(n);
        if let Some(limit) = self.policy.limit_bytes
            && (state.limit_hit || total > limit)
        {
            if !state.limit_hit {
                state.limit_hit = true;
                let sent = state.total_sent;
                state.emit(&json!({
                    "kind": "egress_upload_limit",
                    "host": display_host(host),
                    "port": port,
                    "total_bytes_sent": sent,
                    "limit_bytes": limit,
                    "detail": "upload limit reached: tunnel closed, nothing more will be sent",
                }));
                eprintln!(
                    "bhote: egress: upload limit of {} reached while sending to {}; no more data will leave",
                    human_bytes(limit),
                    endpoint(host, port),
                );
            }
            return false;
        }
        state.total_sent = total;
        let traffic = slot(&mut state.allowed, &endpoint(host, port));
        traffic.sent = traffic.sent.saturating_add(n);
        if let Some(warn) = self.policy.warn_bytes
            && !state.warned
            && total >= warn
        {
            state.warned = true;
            state.emit(&json!({
                "kind": "egress_upload_warning",
                "host": display_host(host),
                "port": port,
                "total_bytes_sent": total,
                "warn_bytes": warn,
            }));
            eprintln!(
                "bhote: egress: {} sent so far, now to {}",
                human_bytes(total),
                endpoint(host, port),
            );
        }
        true
    }

    pub fn received(&self, host: &str, port: u16, n: u64) {
        slot(&mut self.lock().allowed, &endpoint(host, port)).received += n;
    }

    pub fn closed(&self, host: &str, port: u16, sent: u64, received: u64) {
        self.lock().emit_connection(&json!({
            "kind": "egress_closed",
            "host": display_host(host),
            "port": port,
            "bytes_sent": sent,
            "bytes_received": received,
        }));
    }

    /// Totals for the run, largest upload first. `direct_attempts` counts
    /// connections tried without the proxy; `None` is "can't tell".
    pub fn summary(&self, target: &str, direct_attempts: Option<u64>) -> Value {
        let state = self.lock();
        let mut allowed: Vec<_> = state.allowed.iter().collect();
        allowed.sort_by_key(|(_, t)| std::cmp::Reverse(t.sent));
        json!({
            "kind": "egress_summary",
            "target": target,
            "total_bytes_sent": state.total_sent,
            "upload_limit_hit": state.limit_hit,
            "destinations": allowed.iter().map(|(name, t)| json!({
                "destination": name,
                "connections": t.connections,
                "bytes_sent": t.sent,
                "bytes_received": t.received,
            })).collect::<Vec<_>>(),
            "refused": state.refused.iter().map(|(name, r)| json!({
                "destination": name,
                "attempts": r.attempts,
                "reason": r.reason,
            })).collect::<Vec<_>>(),
            "direct_attempts": direct_attempts,
        })
    }

    /// Write the summary, plus one plain line when something was refused.
    pub fn finish(&self, target: &str, direct_attempts: Option<u64>) {
        let summary = self.summary(target, direct_attempts);
        self.emit(&summary);
        let state = self.lock();
        if !state.refused.is_empty() {
            let shown: Vec<String> = state
                .refused
                .iter()
                .take(5)
                .map(|(name, r)| format!("{name} ({})", r.reason))
                .collect();
            let more = state.refused.len() - shown.len();
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            eprintln!(
                "bhote: egress: `{target}` was refused {}{more}",
                shown.join(", "),
            );
        }
        if let Some(n @ 1..) = direct_attempts {
            eprintln!(
                "bhote: egress: `{target}` tried the network {n} time(s) without the proxy; nothing got out, and bhote can't tell where to"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meter(warn: Option<u64>, limit: Option<u64>) -> Meter {
        Meter::new(
            UploadPolicy {
                warn_bytes: warn,
                limit_bytes: limit,
            },
            Sink::Stderr,
        )
    }

    #[test]
    fn limit_covers_the_total_across_destinations_and_stays_shut() {
        let m = meter(None, Some(100));
        assert!(m.may_send("a.example.com", 443, 60));
        assert!(m.may_send("b.example.com", 443, 40), "exactly the limit");
        assert!(!m.may_send("c.example.com", 443, 1));
        assert!(m.limit_hit());
        // A smaller request must not slip through afterwards.
        assert!(!m.may_send("a.example.com", 443, 0));
        let s = m.summary("t", None);
        assert_eq!(s["total_bytes_sent"], 100);
        assert_eq!(s["upload_limit_hit"], true);
    }

    #[test]
    fn a_refused_chunk_is_not_counted_as_sent() {
        let m = meter(None, Some(100));
        assert!(m.may_send("a.example.com", 443, 30));
        assert!(!m.may_send("a.example.com", 443, 500));
        assert_eq!(m.summary("t", None)["total_bytes_sent"], 30);
    }

    #[test]
    fn without_a_limit_nothing_is_cut() {
        let m = meter(Some(10), None);
        assert!(m.may_send("a.example.com", 443, u64::MAX));
        assert!(m.may_send("a.example.com", 443, 5));
        assert!(!m.limit_hit());
    }

    #[test]
    fn summary_puts_the_largest_upload_first() {
        let m = meter(None, None);
        for (host, n) in [("small.example.com", 5), ("big.example.com", 500)] {
            m.connected(host, 443);
            assert!(m.may_send(host, 443, n));
            m.received(host, 443, 7);
        }
        m.refused("evil.example.net", 443, "not in allowlist");
        m.refused("evil.example.net", 443, "not in allowlist");
        let s = m.summary("t", None);
        assert_eq!(s["destinations"][0]["destination"], "big.example.com:443");
        assert_eq!(s["destinations"][0]["bytes_sent"], 500);
        assert_eq!(s["destinations"][0]["bytes_received"], 7);
        assert_eq!(s["destinations"][0]["connections"], 1);
        assert_eq!(s["refused"][0]["destination"], "evil.example.net:443");
        assert_eq!(s["refused"][0]["attempts"], 2);
        assert_eq!(s["refused"][0]["reason"], "not in allowlist");
    }

    #[test]
    fn names_that_may_carry_data_are_not_repeated() {
        assert_eq!(display_host("API.Example.com."), "api.example.com");
        assert_eq!(display_host("203.0.113.7"), "203.0.113.7");
        let secret = "FAKEFAKEFAKEFAKEFAKEFAKE0123";
        let shown = display_host(&format!("{secret}.evil.example.net"));
        assert_eq!(shown, "(28-character label).evil.example.net");
        let shown = display_host("a line\nof text");
        assert!(!shown.contains("line"), "{shown}");
        assert!(!display_host(&"a.".repeat(200)).contains("a.a"));
    }

    #[test]
    fn a_flood_of_names_stays_bounded() {
        let m = meter(None, None);
        for i in 0..2000 {
            m.refused(&format!("n{i}.example.net"), 443, "not in allowlist");
        }
        let s = m.summary("t", None);
        let rows = s["refused"].as_array().unwrap();
        assert!(rows.len() <= MAX_TRACKED + 1, "{}", rows.len());
        let attempts: u64 = rows.iter().map(|r| r["attempts"].as_u64().unwrap()).sum();
        assert_eq!(attempts, 2000);
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(192 * 1024), "192.0 KiB");
        assert_eq!(human_bytes(50 << 20), "50.0 MiB");
    }
}
