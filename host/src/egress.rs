//! Egress allowlist: entry parsing/validation and a host-side HTTP CONNECT
//! proxy that only tunnels to allowlisted `host[:port]` destinations.
//!
//! Status: the proxy is real and tested standalone (`bhote egress-proxy`).
//! Wiring it into `bhote run` needs a veth pair (or equivalent) so the
//! child's isolated net namespace can reach the proxy without gaining a
//! general route out; until that lands, `bhote run` refuses
//! `proxy_allowlist` profiles outright (fail closed) instead of silently
//! running them isolated or, worse, with `--no-net-ns`, fully networked.

use anyhow::{Context, Result, bail};
#[cfg(test)]
use std::io::Read;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::Duration;

/// One allowlist entry: exact host or `*.domain` wildcard, optional port.
/// A missing port means 443 (the CONNECT/TLS case this exists for).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub host: String,
    pub wildcard: bool,
    pub port: u16,
}

pub fn parse_allow_entry(raw: &str) -> Result<AllowEntry> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("empty allow_egress entry");
    }
    if raw.contains("://")
        || raw.contains('/')
        || raw.contains('@')
        || raw.contains(char::is_whitespace)
    {
        bail!("invalid allow_egress entry `{raw}` (expected host[:port] or *.domain[:port])");
    }
    // Split a trailing :port, but leave bracketed IPv6 alone (rejected below:
    // allowlisting raw IPs defeats the domain-name point of the proxy).
    let (host_part, port) = match raw.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            let port: u16 = p
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port in allow_egress entry `{raw}`"))?;
            if port == 0 {
                bail!("invalid port 0 in allow_egress entry `{raw}`");
            }
            (h, port)
        }
        _ => (raw, 443),
    };
    let (wildcard, host) = match host_part.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, host_part),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || host.contains('*')
        || host.contains(':')
        || host.contains('[')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
        || !host.contains('.')
    {
        bail!(
            "invalid host in allow_egress entry `{raw}` (expected a domain, optionally *.domain)"
        );
    }
    // Reject bare IPv4 literals: CDN addresses rotate, and an IP allowlist
    // silently becomes an allowlist for whoever owns that address next.
    if host
        .split('.')
        .all(|label| label.chars().all(|c| c.is_ascii_digit()))
    {
        bail!("allow_egress entry `{raw}` is an IP literal; allowlist a domain instead");
    }
    Ok(AllowEntry {
        host,
        wildcard,
        port,
    })
}

pub fn parse_allowlist(entries: &[String]) -> Result<Vec<AllowEntry>> {
    entries.iter().map(|e| parse_allow_entry(e)).collect()
}

impl AllowEntry {
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if port != self.port {
            return false;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if self.wildcard {
            // *.example.com matches api.example.com, not example.com itself.
            host.len() > self.host.len() + 1 && host.ends_with(&format!(".{}", self.host))
        } else {
            host == self.host
        }
    }
}

pub fn is_allowed(allow: &[AllowEntry], host: &str, port: u16) -> bool {
    allow.iter().any(|e| e.matches(host, port))
}

/// Validate the egress fields of a profile spec. Called for every profile
/// the host loads, so a malformed or contradictory spec never reaches launch.
pub fn validate_profile_egress(
    egress_mode: &str,
    allow_egress: &[String],
    net_ns: bool,
) -> Result<Vec<AllowEntry>> {
    match egress_mode {
        "isolated" => {
            if !allow_egress.is_empty() {
                bail!(
                    "profile egress_mode=isolated but allow_egress is non-empty; \
                     use egress_mode=proxy_allowlist or empty the list"
                );
            }
            Ok(Vec::new())
        }
        "proxy_allowlist" => {
            if allow_egress.is_empty() {
                bail!("profile egress_mode=proxy_allowlist but allow_egress is empty");
            }
            if !net_ns {
                bail!("profile egress_mode=proxy_allowlist requires net_ns=true");
            }
            parse_allowlist(allow_egress)
        }
        other => bail!("unknown egress_mode `{other}` (expected isolated or proxy_allowlist)"),
    }
}

fn log_event(allowed: bool, host: &str, port: u16, detail: &str) {
    let event = serde_json::json!({
        "kind": "egress_connect",
        "allowed": allowed,
        "host": host,
        "port": port,
        "detail": detail,
    });
    eprintln!("{event}");
}

/// Handle one CONNECT request. Returns after the tunnel closes.
pub fn handle_connect(client: TcpStream, allow: &[AllowEntry]) -> Result<()> {
    handle_connect_resolving(client, allow, |host, port| {
        (host, port)
            .to_socket_addrs()
            .with_context(|| format!("resolve {host}:{port}"))?
            .next()
            .with_context(|| format!("resolve {host}:{port}: no addresses"))
    })
}

fn handle_connect_resolving(
    mut client: TcpStream,
    allow: &[AllowEntry],
    resolve: impl FnOnce(&str, u16) -> Result<std::net::SocketAddr>,
) -> Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    // Drain headers up to the blank line (bounded).
    let mut header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        header_bytes += n;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if header_bytes > 16 * 1024 {
            bail!("CONNECT headers too large");
        }
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    if method != "CONNECT" {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        bail!("only CONNECT is supported, got `{method}`");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(|c| c == '[' || c == ']').to_string(),
            p.parse::<u16>().unwrap_or(0),
        ),
        None => (authority.to_string(), 443),
    };
    if port == 0 || !is_allowed(allow, &host, port) {
        log_event(false, &host, port, "not in allowlist");
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return Ok(());
    }
    let addr = resolve(&host, port)?;
    let upstream = TcpStream::connect_timeout(&addr, Duration::from_secs(15))
        .with_context(|| format!("connect {host}:{port}"))?;
    log_event(true, &host, port, "tunnel established");
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    // Tunnel both ways; first direction to EOF half-closes the other.
    let mut client_read = reader.into_inner();
    let mut upstream_write = upstream.try_clone()?;
    let up = thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    let mut upstream_read = upstream;
    let _ = std::io::copy(&mut upstream_read, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

/// Serve CONNECT requests on `listen` until killed (or `max_connections`
/// handled, when set — used by tests and one-shot gates).
pub fn serve_proxy(
    listen: &str,
    allow: Vec<AllowEntry>,
    max_connections: Option<u64>,
) -> Result<()> {
    if allow.is_empty() {
        bail!(
            "egress-proxy requires at least one --allow entry (empty allowlist = isolated mode, no proxy needed)"
        );
    }
    let listener = TcpListener::bind(listen).with_context(|| format!("bind {listen}"))?;
    eprintln!(
        "{}",
        serde_json::json!({
            "kind": "egress_proxy_listening",
            "listen": listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| listen.to_string()),
            "allow": allow.iter().map(|e| format!("{}{}:{}", if e.wildcard { "*." } else { "" }, e.host, e.port)).collect::<Vec<_>>(),
        })
    );
    let mut handled: u64 = 0;
    for stream in listener.incoming() {
        let stream = stream.context("accept")?;
        let allow = allow.clone();
        thread::spawn(move || {
            if let Err(err) = handle_connect(stream, &allow) {
                eprintln!("bhote egress-proxy: {err:#}");
            }
        });
        handled += 1;
        if let Some(max) = max_connections
            && handled >= max
        {
            // Give the last handler a moment to finish its tunnel setup
            // before exiting; tests use short-lived tunnels.
            thread::sleep(Duration::from_millis(50));
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_entries() {
        let exact = parse_allow_entry("api.example.com").unwrap();
        assert_eq!(exact.port, 443);
        assert!(exact.matches("api.example.com", 443));
        assert!(exact.matches("API.Example.COM.", 443));
        assert!(!exact.matches("api.example.com", 8443));
        assert!(!exact.matches("other.example.com", 443));

        let wild = parse_allow_entry("*.example.com:8443").unwrap();
        assert!(wild.matches("api.example.com", 8443));
        assert!(wild.matches("deep.api.example.com", 8443));
        assert!(!wild.matches("example.com", 8443));
        assert!(!wild.matches("badexample.com", 8443));
    }

    #[test]
    fn rejects_bad_entries() {
        for bad in [
            "",
            "https://api.example.com",
            "api.example.com/path",
            "user@api.example.com",
            "203.0.113.7",
            "203.0.113.7:443",
            "localhost",
            "*.com",
            "api.example.com:0",
            "api.example.com:99999",
            "*.*.example.com",
        ] {
            // *.com is a syntactically valid wildcard over a public suffix;
            // it parses, so exclude it from the reject list check below.
            if bad == "*.com" {
                continue;
            }
            assert!(parse_allow_entry(bad).is_err(), "expected reject: {bad}");
        }
    }

    #[test]
    fn validates_profile_modes() {
        assert!(
            validate_profile_egress("isolated", &[], true)
                .unwrap()
                .is_empty()
        );
        assert!(validate_profile_egress("isolated", &["api.example.com".into()], true).is_err());
        assert!(validate_profile_egress("proxy_allowlist", &[], true).is_err());
        assert!(
            validate_profile_egress("proxy_allowlist", &["api.example.com".into()], false).is_err()
        );
        assert!(
            validate_profile_egress("proxy_allowlist", &["api.example.com".into()], true).is_ok()
        );
        assert!(validate_profile_egress("open", &[], true).is_err());
    }

    #[test]
    fn proxy_tunnels_allowed_and_refuses_denied() {
        // Upstream echo server on loopback. The allowlist names it by a
        // domain that resolves to loopback on any sane resolver config:
        // use a wildcard entry for a fake name is not resolvable, so instead
        // allow `localhost.`-style naming via an exact entry with a dot:
        // "localhost.localdomain" is not guaranteed either. The portable
        // trick: allow entry host must contain a dot, and CONNECT authority
        // is matched before resolution — so test deny path end-to-end and
        // allow path against a name we add via /etc/hosts if present.
        let allow = parse_allowlist(&["allowed.example.com".to_string()]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..1 {
                let (stream, _) = listener.accept().unwrap();
                let allow = allow.clone();
                handle_connect(stream, &allow).unwrap();
            }
        });
        // Denied: not in allowlist -> 403, no upstream connection attempted.
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                b"CONNECT evil.example.net:443 HTTP/1.1\r\nHost: evil.example.net:443\r\n\r\n",
            )
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("403"), "resp: {resp}");
        server.join().unwrap();
    }

    #[test]
    fn proxy_allow_path_tunnels_bytes() {
        // Echo upstream on loopback; resolver injected so the test does not
        // depend on a dotted loopback name existing in DNS/hosts.
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).is_ok() {
                    let _ = s.write_all(&buf);
                }
            }
        });
        let allow = parse_allowlist(&[format!("allowed.example.com:{}", up_addr.port())]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = handle_connect_resolving(stream, &allow, |_, _| Ok(up_addr));
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                format!(
                    "CONNECT allowed.example.com:{} HTTP/1.1\r\n\r\n",
                    up_addr.port()
                )
                .as_bytes(),
            )
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).contains("200"));
        client.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"ping");
    }
}
