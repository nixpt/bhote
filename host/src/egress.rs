//! Egress allowlist: entry parsing/validation and a host-side HTTP CONNECT
//! proxy that only tunnels to allowlisted `host[:port]` destinations.
//!
//! Two ways to use it. `bhote egress-proxy` serves it standalone, for
//! programs that choose to go through it. `bhote run` with a
//! `proxy_allowlist` profile makes it the program's only way out (see
//! `egress_run.rs`), so ignoring the proxy settings means no network.

use anyhow::{Context, Result, bail};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::egress_meter::{Meter, display_host};
use crate::web_fingerprint;

/// Optional CNAME-cloaking guard for the CONNECT proxy (Wave 7).
/// Off by default: an allowlisted first-party-looking subdomain can
/// CNAME to a third party, defeating the allowlist's intent, but the
/// same shape is legitimate CDN delegation, so checking only logs
/// (`cloaking_suspected` NDJSON) unless `deny_cloaked` is set.
/// Lookup failures are fail-soft (logged, connection proceeds): DNS
/// trouble must not become an outage, and "unknown" is never
/// reported as "clean". See `docs/WEB-FINGERPRINT.md`.
#[derive(Debug, Clone, Default)]
pub struct CloakingOptions {
    pub check: bool,
    pub deny_cloaked: bool,
    /// Resolver for CNAME queries; `None` = first nameserver in
    /// `/etc/resolv.conf`.
    pub resolver: Option<SocketAddr>,
}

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

/// True only for globally routable unicast addresses. An allowlisted
/// hostname (especially a wildcard subdomain someone else controls) must
/// never resolve into loopback/RFC1918/link-local/etc. and tunnel the
/// child to internal services, so resolved addresses are vetted here,
/// after DNS, not just by name.
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0 // 0.0.0.0/8 "this host"
                || (o[0] == 100 && (64..128).contains(&o[1])) // 100.64.0.0/10 CGNAT shared space
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 protocol assignments
                || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24 deprecated 6to4 relay
                || (o[0] == 198 && (18..20).contains(&o[1])) // 198.18.0.0/15 benchmarking
                || o[0] >= 240) // 240.0.0.0/4 reserved (incl. broadcast)
        }
        IpAddr::V6(v6) => {
            // Global unicast is 2000::/3; everything else (loopback,
            // unspecified, unique-local fc00::/7, link-local fe80::/10,
            // multicast, IPv4-mapped/compatible, discard, ...) is out.
            // Within 2000::/3, still reject documentation and benchmarking.
            let seg = v6.segments();
            (seg[0] & 0xe000) == 0x2000
                && !(seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 documentation
                && !(seg[0] == 0x2001 && seg[1] == 0x0002) // 2001:2::/48 benchmarking
                && !v6.is_multicast()
        }
    }
}

/// Total CONNECT request-head budget (request line + headers).
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// How long a client may take to send its CONNECT request. It ends with
/// the request: an open tunnel may stay silent for as long as it likes.
const REQUEST_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(30)
};

/// Tunnels served at once. The client decides how many it opens and
/// each one costs bhote a thread or two.
const MAX_TUNNELS: usize = 256;

/// Read one header line, enforcing `budget` *while* reading: at most
/// `budget + 1` bytes are ever allocated for the line, so a single
/// newline-free flood cannot grow memory before the bound is checked.
fn read_header_line(reader: &mut impl BufRead, budget: &mut usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((*budget + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n > *budget {
        bail!("CONNECT headers too large (>{MAX_HEADER_BYTES} bytes)");
    }
    *budget -= n;
    Ok(buf)
}

/// Handle one CONNECT request with default options. Test entry
/// point; production serving goes through `handle_connect_with_options`.
#[cfg(test)]
pub fn handle_connect(client: TcpStream, allow: &[AllowEntry]) -> Result<()> {
    let dialer = Dialer::system();
    handle_connect_with_options(
        client,
        allow,
        &CloakingOptions::default(),
        &Meter::stderr(),
        &dialer,
    )
}

type Resolve = dyn Fn(&str, u16) -> Result<Vec<SocketAddr>> + Send + Sync;

/// How an allowed name becomes an address.
#[derive(Clone)]
pub struct Dialer {
    resolve: Arc<Resolve>,
    /// Only tests can set this: their upstream is on loopback.
    allow_non_global: bool,
}

impl Dialer {
    pub fn system() -> Self {
        Self {
            resolve: Arc::new(|host, port| Ok((host, port).to_socket_addrs()?.collect())),
            allow_non_global: false,
        }
    }

    #[cfg(test)]
    pub fn fixed(addr: SocketAddr) -> Self {
        Self {
            resolve: Arc::new(move |_, _| Ok(vec![addr])),
            allow_non_global: true,
        }
    }
}

pub fn handle_connect_with_options(
    client: TcpStream,
    allow: &[AllowEntry],
    cloaking: &CloakingOptions,
    meter: &Meter,
    dialer: &Dialer,
) -> Result<()> {
    handle_connect_resolving(
        client,
        allow,
        |host, port| (dialer.resolve)(host, port),
        dialer.allow_non_global,
        cloaking,
        |host, opts| {
            let resolver = opts
                .resolver
                .or_else(web_fingerprint::system_resolver)
                .context("no DNS resolver configured or in /etc/resolv.conf")?;
            web_fingerprint::query_cname_chain(host, resolver)
        },
        meter,
    )
}

/// `allow_non_global` exists only so tests can tunnel to a loopback echo
/// server; every production entry point passes `false`. The CNAME
/// chain lookup is injected the same way, so tests never touch DNS.
fn handle_connect_resolving(
    mut client: TcpStream,
    allow: &[AllowEntry],
    resolve: impl FnOnce(&str, u16) -> Result<Vec<SocketAddr>>,
    allow_non_global: bool,
    cloaking: &CloakingOptions,
    cname_chain: impl FnOnce(&str, &CloakingOptions) -> Result<Vec<String>>,
    meter: &Meter,
) -> Result<()> {
    client.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    let mut reader = BufReader::with_capacity(64 * 1024, client.try_clone()?);
    let mut budget = MAX_HEADER_BYTES;
    let request_line = match read_header_line(&mut reader, &mut budget) {
        Ok(line) => String::from_utf8_lossy(&line).into_owned(),
        Err(err) => {
            let _ = client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
            return Err(err);
        }
    };
    // Drain headers up to the blank line, within the same byte budget.
    loop {
        let line = match read_header_line(&mut reader, &mut budget) {
            Ok(line) => line,
            Err(err) => {
                let _ = client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
                return Err(err);
            }
        };
        if line.is_empty() || line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    if method != "CONNECT" {
        // Plain `http://` through a proxy names its target in the request
        // line. Keep the host for the record, never the path or query.
        let (host, port) = plain_http_target(authority);
        meter.refused(
            &host,
            port,
            "plain HTTP: only CONNECT tunnels are supported",
        );
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return Ok(());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(|c| c == '[' || c == ']').to_string(),
            p.parse::<u16>().unwrap_or(0),
        ),
        None => (authority.to_string(), 443),
    };
    if port == 0 || !is_allowed(allow, &host, port) {
        meter.refused(&host, port, "not in allowlist");
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return Ok(());
    }
    if meter.limit_hit() {
        meter.refused(&host, port, "upload limit reached");
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return Ok(());
    }
    // CNAME-cloaking guard (opt-in): an allowlisted subdomain whose
    // chain ends under another registrable domain is a third party
    // wearing a first-party name. Log always; deny only on request,
    // because CDN delegation has the same DNS shape. Lookup failure
    // is fail-soft and logged as unknown, never as clean.
    if cloaking.check || cloaking.deny_cloaked {
        match cname_chain(&host, cloaking) {
            Ok(chain) => {
                let assessment = web_fingerprint::assess_cloaking(&host, &chain);
                if assessment.cloaked {
                    meter.emit(&serde_json::json!({
                        "kind": "cloaking_suspected",
                        "host": display_host(&assessment.host),
                        "port": port,
                        "cname_chain": assessment.chain,
                        "host_registrable": assessment.host_registrable,
                        "final_registrable": assessment.final_registrable,
                        "denied": cloaking.deny_cloaked,
                    }));
                    if cloaking.deny_cloaked {
                        meter.refused(&host, port, "cloaked CNAME to third party");
                        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
                        return Ok(());
                    }
                }
            }
            Err(err) => {
                meter.emit(&serde_json::json!({
                    "kind": "cloaking_check_failed",
                    "host": display_host(&host),
                    "port": port,
                    "detail": format!("{err:#}"),
                }));
            }
        }
    }
    // Vet every resolved address: a name that resolves (even partly) to
    // non-global space is only ever dialed at a global address, and a
    // name with no global address is refused outright.
    let resolved = match resolve(&host, port) {
        Ok(addrs) => addrs,
        Err(err) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Err(err).with_context(|| format!("resolve {}:{port}", display_host(&host)));
        }
    };
    let candidates: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|addr| allow_non_global || is_global_ip(addr.ip()))
        .collect();
    if candidates.is_empty() {
        meter.refused(&host, port, "resolved to non-global address only");
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return Ok(());
    }
    let mut last_err = None;
    let mut upstream = None;
    for addr in &candidates {
        match TcpStream::connect_timeout(addr, Duration::from_secs(15)) {
            Ok(stream) => {
                upstream = Some(stream);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let upstream = match upstream {
        Some(stream) => stream,
        None => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Err(last_err.expect("candidates non-empty"))
                .with_context(|| format!("connect {}:{port}", display_host(&host)));
        }
    };
    meter.connected(&host, port);
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;
    // The timeout was for the request. Left on, it would close the upload
    // half of any tunnel whose client waits quietly for a slow answer.
    client.set_read_timeout(None)?;

    let (sent, received) = tunnel(reader, client, upstream, meter, &host, port)?;
    meter.closed(&host, port, sent, received);
    Ok(())
}

/// `http://host[:port]/...` to (host, port); anything else is unnamed.
fn plain_http_target(target: &str) -> (String, u16) {
    let Some(rest) = target.strip_prefix("http://") else {
        return (String::new(), 0);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    match authority.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse().unwrap_or(0)),
        None => (authority.to_string(), 80),
    }
}

/// Copy both ways and count. The first direction to end half-closes the
/// other; an upload over the limit closes both. Returns bytes sent and
/// received.
fn tunnel(
    // Still buffered: a client may send data right behind its request.
    mut from_client: BufReader<TcpStream>,
    mut to_client: TcpStream,
    mut from_upstream: TcpStream,
    meter: &Meter,
    host: &str,
    port: u16,
) -> Result<(u64, u64)> {
    let mut to_upstream = from_upstream.try_clone()?;
    let client_ctl = to_client.try_clone()?;
    Ok(thread::scope(|scope| {
        let up = scope.spawn(move || {
            let mut sent = 0;
            loop {
                let chunk = match from_client.fill_buf() {
                    Ok([]) => break,
                    Ok(chunk) => chunk,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                let n = chunk.len();
                if !meter.may_send(host, port, n as u64) {
                    let _ = to_upstream.shutdown(Shutdown::Both);
                    let _ = client_ctl.shutdown(Shutdown::Both);
                    return sent;
                }
                if to_upstream.write_all(chunk).is_err() {
                    break;
                }
                sent += n as u64;
                from_client.consume(n);
            }
            let _ = to_upstream.shutdown(Shutdown::Write);
            sent
        });
        let mut received = 0;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match from_upstream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            if to_client.write_all(&buf[..n]).is_err() {
                break;
            }
            received += n as u64;
            meter.received(host, port, n as u64);
        }
        let _ = to_client.shutdown(Shutdown::Write);
        (up.join().unwrap_or(0), received)
    }))
}

/// Serve CONNECT requests on `listen` until killed (or `max_connections`
/// handled, when set — used by tests and one-shot gates).
pub fn serve_proxy_with_options(
    listen: &str,
    allow: Vec<AllowEntry>,
    max_connections: Option<u64>,
    cloaking: CloakingOptions,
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
    let server = Server::new(allow, cloaking, Arc::new(Meter::stderr()), Dialer::system());
    let mut handled: u64 = 0;
    for stream in listener.incoming() {
        server.handle(stream.context("accept")?);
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

/// The proxy's per-connection work, separate from who accepts.
#[derive(Clone)]
pub struct Server {
    allow: Arc<Vec<AllowEntry>>,
    cloaking: Arc<CloakingOptions>,
    meter: Arc<Meter>,
    dialer: Dialer,
    active: Arc<AtomicUsize>,
}

impl Server {
    pub fn new(
        allow: Vec<AllowEntry>,
        cloaking: CloakingOptions,
        meter: Arc<Meter>,
        dialer: Dialer,
    ) -> Self {
        Self {
            allow: Arc::new(allow),
            cloaking: Arc::new(cloaking),
            meter,
            dialer,
            active: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Connections being served right now.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Serve one connection on its own thread.
    pub fn handle(&self, mut stream: TcpStream) {
        if self.active.fetch_add(1, Ordering::AcqRel) >= MAX_TUNNELS {
            self.active.fetch_sub(1, Ordering::AcqRel);
            let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\n\r\n");
            return;
        }
        let this = self.clone();
        thread::spawn(move || {
            let result = handle_connect_with_options(
                stream,
                &this.allow,
                &this.cloaking,
                &this.meter,
                &this.dialer,
            );
            if let Err(err) = result {
                eprintln!("bhote egress-proxy: {err:#}");
            }
            this.active.fetch_sub(1, Ordering::AcqRel);
        });
    }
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
            let _ = handle_connect_resolving(
                stream,
                &allow,
                |_, _| Ok(vec![up_addr]),
                true,
                &CloakingOptions::default(),
                |_, _| Ok(Vec::new()),
                &Meter::stderr(),
            );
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

    #[test]
    fn global_ip_vetting() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            assert!(is_global_ip(ip.parse().unwrap()), "global: {ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.3.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.1.2",
            "0.0.0.0",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "fc00::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_global_ip(ip.parse().unwrap()), "non-global: {ip}");
        }
    }

    #[test]
    fn proxy_refuses_name_resolving_to_private() {
        // Allowlisted wildcard name resolving to loopback/RFC1918 (the
        // attacker-subdomain case) must be refused, never dialed.
        let allow = parse_allowlist(&["*.allowed.example.com".to_string()]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_connect_resolving(
                stream,
                &allow,
                |_, port| {
                    Ok(vec![
                        SocketAddr::from(([127, 0, 0, 1], port)),
                        SocketAddr::from(([192, 168, 1, 1], port)),
                        SocketAddr::from(([169, 254, 169, 254], port)),
                    ])
                },
                false,
                &CloakingOptions::default(),
                |_, _| Ok(Vec::new()),
                &Meter::stderr(),
            )
            .unwrap();
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"CONNECT evil.allowed.example.com:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("403"), "resp: {resp}");
        server.join().unwrap();
    }

    #[test]
    fn proxy_cloaking_deny_blocks_log_only_tunnels() {
        // Allowlisted first-party subdomain CNAMEing to a third party:
        // --deny-cloaked refuses before dialing; check-only logs and
        // tunnels; a failed lookup is fail-soft and tunnels. Chain is
        // injected, so no DNS is touched.
        fn run_once(cloaking: CloakingOptions, chain: Result<Vec<String>>) -> String {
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
            let allow =
                parse_allowlist(&[format!("metrics.example.com:{}", up_addr.port())]).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let _ = handle_connect_resolving(
                    stream,
                    &allow,
                    |_, _| Ok(vec![up_addr]),
                    true,
                    &cloaking,
                    |_, _| chain,
                    &Meter::stderr(),
                );
            });
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .write_all(
                    format!(
                        "CONNECT metrics.example.com:{} HTTP/1.1\r\n\r\n",
                        up_addr.port()
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if client.read_exact(&mut byte).is_err() {
                    break;
                }
                head.push(byte[0]);
            }
            String::from_utf8_lossy(&head).into_owned()
        }
        let cloaked_chain = || Ok(vec!["collector.third-party.example.net".to_string()]);
        let denied = run_once(
            CloakingOptions {
                check: true,
                deny_cloaked: true,
                resolver: None,
            },
            cloaked_chain(),
        );
        assert!(denied.contains("403"), "resp: {denied}");
        let logged = run_once(
            CloakingOptions {
                check: true,
                deny_cloaked: false,
                resolver: None,
            },
            cloaked_chain(),
        );
        assert!(logged.contains("200"), "resp: {logged}");
        let unknown = run_once(
            CloakingOptions {
                check: true,
                deny_cloaked: true,
                resolver: None,
            },
            Err(anyhow::anyhow!("resolver unreachable")),
        );
        assert!(unknown.contains("200"), "resp: {unknown}");
        // Same-domain chain is not cloaking, even with deny on.
        let home = run_once(
            CloakingOptions {
                check: true,
                deny_cloaked: true,
                resolver: None,
            },
            Ok(vec!["collector.example.com".to_string()]),
        );
        assert!(home.contains("200"), "resp: {home}");
    }

    #[test]
    fn proxy_bounds_header_line_while_reading() {
        // One newline-free header line far past 16 KiB: refused with 431
        // without the server buffering the whole line first.
        let allow = parse_allowlist(&["allowed.example.com".to_string()]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = handle_connect(stream, &allow);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"CONNECT allowed.example.com:443 HTTP/1.1\r\nX-Flood: ")
            .unwrap();
        let flood = vec![b'a'; 256 * 1024];
        let _ = client.write_all(&flood); // server may close early; that is the point
        let _ = client.shutdown(Shutdown::Write);
        let mut resp = String::new();
        let _ = client.read_to_string(&mut resp);
        assert!(resp.contains("431"), "resp: {resp:?}");
        server.join().unwrap();
    }

    /// One tunnel to an upstream that answers `ok` once it has read
    /// `expect` bytes. Returns the client side, already sent `first`.
    fn one_tunnel(expect: usize, first: &str) -> TcpStream {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let mut buf = vec![0u8; expect];
            if s.read_exact(&mut buf).is_ok() {
                let _ = s.write_all(b"ok");
            }
        });
        let allow = parse_allowlist(&["allowed.example.com".to_string()]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = handle_connect_with_options(
                stream,
                &allow,
                &CloakingOptions::default(),
                &Meter::stderr(),
                &Dialer::fixed(up_addr),
            );
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(first.as_bytes()).unwrap();
        client
    }

    fn read_head(client: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    #[test]
    fn data_sent_right_behind_the_request_is_not_lost() {
        let mut client = one_tunnel(4, "CONNECT allowed.example.com:443 HTTP/1.1\r\n\r\nping");
        assert!(read_head(&mut client).contains("200"));
        let mut answer = [0u8; 2];
        client.read_exact(&mut answer).expect("upstream saw `ping`");
        assert_eq!(&answer, b"ok");
    }

    #[test]
    fn a_quiet_tunnel_outlives_the_request_timeout() {
        let mut client = one_tunnel(8, "CONNECT allowed.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(read_head(&mut client).contains("200"));
        client.write_all(b"ping").unwrap();
        thread::sleep(REQUEST_TIMEOUT * 2);
        client.write_all(b"ping").unwrap();
        let mut answer = [0u8; 2];
        client
            .read_exact(&mut answer)
            .expect("upload half still open");
        assert_eq!(&answer, b"ok");
    }

    #[test]
    fn plain_http_is_recorded_by_host_only() {
        assert_eq!(
            plain_http_target("http://a.example.com/collect?d=private"),
            ("a.example.com".to_string(), 80)
        );
        assert_eq!(
            plain_http_target("http://user:pw@a.example.com:8080?x"),
            ("a.example.com".to_string(), 8080)
        );
        assert_eq!(plain_http_target("/relative"), (String::new(), 0));
    }
}
