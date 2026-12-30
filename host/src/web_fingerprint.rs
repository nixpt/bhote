//! Web fingerprint egress shapes (Wave 7): beacon-URL analysis and
//! CNAME-cloaking detection. General behavior only — no company or
//! product targeting; see `docs/WEB-FINGERPRINT.md`.
//!
//! Two pure, unit-tested cores plus one thin network edge:
//!
//! - [`analyze_beacon_url`] scores a URL's shape: a pixel/beacon-like
//!   path carrying many query parameters, or long encoded parameter
//!   values, is the classic 1x1-pixel / `sendBeacon` exfiltration
//!   shape. It never fetches anything.
//! - [`assess_cloaking`] takes a hostname and its resolved CNAME
//!   chain and flags a first-party-looking subdomain (a subdomain of
//!   the registrable domain) whose chain ends under a *different*
//!   registrable domain — a third party wearing a first-party name,
//!   which defeats domain-based blocking and cookie scoping alike.
//! - [`query_cname_chain`] is the only network code: a minimal
//!   std-only DNS query (UDP) for CNAME records, since std exposes
//!   address resolution but not CNAME chains. Callers treat every
//!   failure as "unknown", never as "clean" or "cloaked".
//!
//! Honest limits: registrable-domain computation uses a small
//! built-in multi-part suffix list, not the full public suffix list,
//! so exotic suffixes can mis-split. Cloaking also flags legitimate
//! CDN delegation (`www.example.com` CNAME to a provider domain) —
//! the shapes are identical from DNS alone, so the egress proxy logs
//! by default and only denies when the operator opts in.

use anyhow::{Context, Result, bail};
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Beacon URL analysis
// ---------------------------------------------------------------------------

/// Shape assessment of one URL. `beacon_like` is the headline;
/// the counts and reasons let callers (classify feeds, reports)
/// explain it without re-parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconAnalysis {
    pub beacon_like: bool,
    /// Path names a pixel/beacon/track/collect-style endpoint or a
    /// 1x1 image.
    pub pixel_like_path: bool,
    pub param_count: usize,
    /// Parameters whose value looks machine-encoded (long base64 /
    /// hex / percent-encoded blob) rather than human-chosen.
    pub encoded_params: usize,
    pub longest_value_len: usize,
    pub reasons: Vec<&'static str>,
}

/// Path substrings that name a beacon-style endpoint. Deliberately
/// generic words, matched against the lowercased path only.
const BEACON_PATH_MARKERS: &[&str] = &[
    "pixel",
    "beacon",
    "1x1",
    "track",
    "collect",
    "telemetry",
    "ping",
];

/// A value this long that is almost entirely base64/hex alphabet is
/// a payload, not a setting.
const ENCODED_MIN_LEN: usize = 32;

fn looks_encoded(value: &str) -> bool {
    if value.len() < ENCODED_MIN_LEN {
        return false;
    }
    // Percent-encoding density: %XX triplets throughout.
    let bytes = value.as_bytes();
    let pct = bytes.iter().filter(|b| **b == b'%').count();
    if pct * 4 >= value.len() {
        return true;
    }
    let encoded_chars = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_' | '.'))
        .count();
    // >= 95% encoded alphabet, and no spaces or prose punctuation.
    encoded_chars * 20 >= value.len() * 19
}

/// Analyze a URL (absolute or path-only) for beacon shape. Pure
/// string work: no fetching, no decoding of parameter values beyond
/// shape. Query parameters are counted raw (`a=1&b=2` is 2); a
/// fragment is not parameters.
pub fn analyze_beacon_url(url: &str) -> BeaconAnalysis {
    let without_fragment = url.split('#').next().unwrap_or_default();
    let (before_query, query) = match without_fragment.split_once('?') {
        Some((head, q)) => (head, q),
        None => (without_fragment, ""),
    };
    // Path is what follows scheme://authority, or the whole head for
    // path-only input.
    let path = match before_query.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        },
        None => before_query,
    };
    let lower_path = path.to_ascii_lowercase();
    let pixel_like_path = BEACON_PATH_MARKERS.iter().any(|m| lower_path.contains(m))
        || lower_path.ends_with(".gif") && lower_path.contains("1x1");

    let mut param_count = 0usize;
    let mut encoded_params = 0usize;
    let mut longest_value_len = 0usize;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        param_count += 1;
        let value = pair.split_once('=').map(|(_, v)| v).unwrap_or_default();
        longest_value_len = longest_value_len.max(value.len());
        if looks_encoded(value) {
            encoded_params += 1;
        }
    }

    let mut reasons = Vec::new();
    if pixel_like_path {
        reasons.push("beacon-style path");
    }
    if param_count >= 4 {
        reasons.push("many query parameters");
    }
    if encoded_params > 0 {
        reasons.push("long encoded parameter value");
    }
    // Beacon-like needs the combination, not one trait: a pixel path
    // carrying data, or a parameter spray carrying an encoded blob.
    // A bare image, a bare search URL, and a lone opaque token on an
    // ordinary path all stay unflagged.
    let beacon_like = (pixel_like_path && param_count >= 3)
        || (pixel_like_path && encoded_params >= 1)
        || (param_count >= 8 && encoded_params >= 1);
    BeaconAnalysis {
        beacon_like,
        pixel_like_path,
        param_count,
        encoded_params,
        longest_value_len,
        reasons,
    }
}

// ---------------------------------------------------------------------------
// CNAME cloaking
// ---------------------------------------------------------------------------

/// Common multi-part public suffixes, so `shop.example.co.uk` splits
/// as registrable `example.co.uk`, not `co.uk`. Not the full public
/// suffix list — see the module docs for the limit this implies.
const MULTI_PART_SUFFIXES: &[&str] = &[
    "ac.uk", "co.uk", "gov.uk", "org.uk", "com.au", "net.au", "org.au", "co.nz", "org.nz",
    "com.br", "com.cn", "com.tw", "co.jp", "co.kr", "co.in", "co.za", "com.mx", "com.ar", "com.sg",
    "com.hk",
];

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Registrable domain ("eTLD+1") of `host` under the built-in suffix
/// list. `None` for IP literals, single labels, and bare suffixes.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = normalize_host(host);
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let take = if MULTI_PART_SUFFIXES.contains(&last_two.as_str()) {
        3
    } else {
        2
    };
    if labels.len() < take {
        return None;
    }
    Some(labels[labels.len() - take..].join("."))
}

/// Cloaking assessment for one hostname and its CNAME chain
/// (immediate target first, final target last; empty = no CNAME).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloakingAssessment {
    pub cloaked: bool,
    pub host: String,
    pub host_registrable: Option<String>,
    pub final_target: Option<String>,
    pub final_registrable: Option<String>,
    pub chain: Vec<String>,
    pub reason: &'static str,
}

/// Flag a first-party-looking subdomain whose CNAME chain ends under
/// a different registrable domain. The apex itself delegating
/// elsewhere, a chain staying inside the same registrable domain,
/// and an empty chain are all unflagged. Pure: the caller supplies
/// the chain (tests never touch DNS).
pub fn assess_cloaking(host: &str, chain: &[String]) -> CloakingAssessment {
    let host = normalize_host(host);
    let chain: Vec<String> = chain.iter().map(|h| normalize_host(h)).collect();
    let host_registrable = registrable_domain(&host);
    let final_target = chain.last().cloned();
    let final_registrable = final_target.as_deref().and_then(registrable_domain);
    let (cloaked, reason) = match (&host_registrable, &final_target, &final_registrable) {
        (_, None, _) => (false, "no CNAME chain"),
        (None, _, _) => (false, "host has no registrable domain"),
        (Some(reg), _, _) if &host == reg => {
            (false, "apex delegation is not a first-party subdomain")
        }
        (_, _, None) => (false, "CNAME target has no registrable domain"),
        (Some(reg), _, Some(final_reg)) if reg == final_reg => {
            (false, "CNAME chain stays in the same registrable domain")
        }
        (Some(_), _, Some(_)) => (
            true,
            "first-party subdomain CNAMEs to a different registrable domain",
        ),
    };
    CloakingAssessment {
        cloaked,
        host,
        host_registrable,
        final_target,
        final_registrable,
        chain,
        reason,
    }
}

// ---------------------------------------------------------------------------
// Minimal DNS CNAME client (std UDP only)
// ---------------------------------------------------------------------------

const DNS_TYPE_CNAME: u16 = 5;
const DNS_CLASS_IN: u16 = 1;
/// Chain hops followed before giving up (loops included).
const MAX_CNAME_HOPS: usize = 8;

/// Build one DNS query packet (RD set, single IN question).
pub fn build_dns_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let host = normalize_host(host);
    if host.is_empty() || host.len() > 253 {
        bail!("invalid DNS name `{host}`");
    }
    let mut packet = Vec::with_capacity(host.len() + 18);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR counts
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in `{host}`");
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(packet)
}

/// Read a possibly-compressed DNS name at `offset`; returns the name
/// and the offset just past it in the original stream (past the
/// pointer, when compressed). Bounded: pointer loops and runaway
/// names are errors, not hangs.
fn read_dns_name(packet: &[u8], mut offset: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut next_offset = None;
    let mut jumps = 0usize;
    loop {
        let len = *packet
            .get(offset)
            .with_context(|| "truncated DNS name".to_string())? as usize;
        if len == 0 {
            return Ok((labels.join("."), next_offset.unwrap_or(offset + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let second = *packet
                .get(offset + 1)
                .with_context(|| "truncated DNS compression pointer".to_string())?;
            let pointer = ((len & 0x3F) << 8) | second as usize;
            if next_offset.is_none() {
                next_offset = Some(offset + 2);
            }
            jumps += 1;
            if jumps > 16 {
                bail!("DNS compression pointer loop");
            }
            offset = pointer;
            continue;
        }
        if len & 0xC0 != 0 {
            bail!("invalid DNS label type {len:#x}");
        }
        let start = offset + 1;
        let end = start + len;
        let label = packet
            .get(start..end)
            .with_context(|| "truncated DNS label".to_string())?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        if labels.join(".").len() > 253 {
            bail!("DNS name too long");
        }
        offset = end;
    }
}

/// Extract CNAME targets from a DNS response packet, in answer
/// order. Non-CNAME answers are skipped; malformed packets error.
pub fn parse_cname_answers(packet: &[u8]) -> Result<Vec<String>> {
    if packet.len() < 12 {
        bail!("truncated DNS response");
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(packet, offset)?;
        offset = next + 4; // QTYPE + QCLASS
        if offset > packet.len() {
            bail!("truncated DNS question");
        }
    }
    let mut targets = Vec::new();
    for _ in 0..ancount {
        let (_, next) = read_dns_name(packet, offset)?;
        offset = next;
        let header = packet
            .get(offset..offset + 10)
            .with_context(|| "truncated DNS answer header".to_string())?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rdlength = u16::from_be_bytes([header[8], header[9]]) as usize;
        let rdata = offset + 10;
        if rdata + rdlength > packet.len() {
            bail!("truncated DNS answer data");
        }
        if rtype == DNS_TYPE_CNAME {
            let (target, _) = read_dns_name(packet, rdata)?;
            targets.push(normalize_host(&target));
        }
        offset = rdata + rdlength;
    }
    Ok(targets)
}

/// First `nameserver` in resolv.conf text, as a socket address on
/// port 53. Pure over the text so it is testable without the file.
pub fn resolver_from_resolv_conf(text: &str) -> Option<SocketAddr> {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let addr = rest.split_whitespace().next()?;
            if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
                return Some(SocketAddr::new(ip, 53));
            }
        }
    }
    None
}

/// System resolver from `/etc/resolv.conf`, if readable.
pub fn system_resolver() -> Option<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    resolver_from_resolv_conf(&text)
}

/// Resolve the CNAME chain for `host` by asking `resolver` directly
/// (UDP, one query per hop, short timeout). An empty vec means the
/// name has no CNAME. Any network or parse failure is an `Err` the
/// caller must treat as "unknown" — fail-soft, never fail-closed or
/// fail-open by accident. Note the inherent race: the chain checked
/// here is not pinned to the addresses dialed afterwards.
pub fn query_cname_chain(host: &str, resolver: SocketAddr) -> Result<Vec<String>> {
    let socket = UdpSocket::bind(if resolver.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .context("bind DNS socket")?;
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .context("set DNS timeout")?;
    socket.connect(resolver).context("connect DNS resolver")?;
    let mut chain = Vec::new();
    let mut current = normalize_host(host);
    for hop in 0..MAX_CNAME_HOPS {
        // Query id mixes pid + hop + name length; it only has to
        // match our own outstanding query on this socket.
        let id = (std::process::id() as u16) ^ ((hop as u16) << 8) ^ (current.len() as u16);
        let query = build_dns_query(id, &current, DNS_TYPE_CNAME)?;
        socket.send(&query).context("send DNS query")?;
        let mut buf = [0u8; 2048];
        let n = socket.recv(&mut buf).context("receive DNS response")?;
        let packet = &buf[..n];
        if packet.len() < 2 || u16::from_be_bytes([packet[0], packet[1]]) != id {
            bail!("DNS response id mismatch");
        }
        let targets = parse_cname_answers(packet)?;
        match targets.into_iter().next() {
            Some(target) if target != current && !chain.contains(&target) => {
                chain.push(target.clone());
                current = target;
            }
            _ => break,
        }
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_pixel_with_params_flagged_plain_urls_not() {
        let hit = analyze_beacon_url("https://metrics.example.com/pixel.gif?a=1&b=2&c=3&d=4");
        assert!(hit.beacon_like, "{hit:?}");
        assert!(hit.pixel_like_path);
        assert_eq!(hit.param_count, 4);
        // Plain image, plain search, bare pixel: no combination, no flag.
        assert!(!analyze_beacon_url("https://example.com/logo.png").beacon_like);
        assert!(
            !analyze_beacon_url("https://example.com/search?q=dogs&page=2&sort=new").beacon_like
        );
        assert!(!analyze_beacon_url("https://example.com/pixel.gif").beacon_like);
        assert!(!analyze_beacon_url("/collect").beacon_like);
        // Fragment is not parameters.
        let frag = analyze_beacon_url("https://example.com/pixel.gif#a=1&b=2&c=3");
        assert_eq!(frag.param_count, 0);
        assert!(!frag.beacon_like);
    }

    #[test]
    fn beacon_encoded_blob_and_param_spray() {
        let blob = "aGVsbG8td29ybGQtdGhpcy1pcy1hLWxvbmc=ZW5jb2RlZC1ibG9iLXZhbHVl";
        // Pixel path + one encoded blob is enough.
        let hit = analyze_beacon_url(&format!("https://example.com/1x1.gif?d={blob}"));
        assert!(hit.beacon_like, "{hit:?}");
        assert_eq!(hit.encoded_params, 1);
        // Ordinary path needs the spray + blob combination.
        let spray = analyze_beacon_url(&format!(
            "https://example.com/img?d={blob}&a=1&b=2&c=3&e=4&f=5&g=6&h=7"
        ));
        assert!(spray.beacon_like, "{spray:?}");
        assert_eq!(spray.param_count, 8);
        // A lone opaque token (session-style) on an ordinary path is not.
        let token = analyze_beacon_url(&format!("https://example.com/callback?t={blob}"));
        assert!(!token.beacon_like, "{token:?}");
        // Percent-encoded payload counts as encoded.
        let pct = analyze_beacon_url(
            "https://example.com/beacon?d=%7B%22a%22%3A%22b%22%2C%22c%22%3A%22d%22%7D",
        );
        assert!(pct.beacon_like, "{pct:?}");
        assert_eq!(pct.encoded_params, 1);
    }

    #[test]
    fn registrable_domain_splits() {
        assert_eq!(
            registrable_domain("metrics.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("Example.COM.").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("shop.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("203.0.113.7"), None);
        assert_eq!(registrable_domain(""), None);
    }

    #[test]
    fn cloaking_flags_first_party_subdomain_only() {
        // The cloaked shape: first-party subdomain, third-party target.
        let hit = assess_cloaking(
            "metrics.example.com",
            &["collector.third-party.example.net".to_string()],
        );
        assert!(hit.cloaked, "{hit:?}");
        assert_eq!(hit.host_registrable.as_deref(), Some("example.com"));
        assert_eq!(hit.final_registrable.as_deref(), Some("example.net"));
        // Multi-hop chain ending elsewhere still flags; ending home does not.
        assert!(
            assess_cloaking(
                "metrics.example.com",
                &[
                    "hop.example.com".to_string(),
                    "collector.other.example.org".to_string()
                ]
            )
            .cloaked
        );
        assert!(
            !assess_cloaking(
                "metrics.example.com",
                &["collector.example.com".to_string()]
            )
            .cloaked
        );
        // No chain, apex delegation, and IP hosts are unflagged.
        assert!(!assess_cloaking("metrics.example.com", &[]).cloaked);
        assert!(
            !assess_cloaking("example.com", &["hosting.other.example.net".to_string()]).cloaked
        );
        assert!(!assess_cloaking("203.0.113.7", &["x.other.example.net".to_string()]).cloaked);
        // Multi-part suffix: same registrable domain under co.uk.
        assert!(
            !assess_cloaking(
                "metrics.example.co.uk",
                &["collector.example.co.uk".to_string()]
            )
            .cloaked
        );
        assert!(
            assess_cloaking(
                "metrics.example.co.uk",
                &["collector.other.co.uk".to_string()]
            )
            .cloaked
        );
    }

    #[test]
    fn dns_query_and_response_roundtrip_shapes() {
        let query = build_dns_query(0x1234, "Metrics.Example.com.", DNS_TYPE_CNAME).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert!(query.windows(7).any(|w| w == b"metrics"));
        assert!(build_dns_query(1, "", DNS_TYPE_CNAME).is_err());
        assert!(build_dns_query(1, "a..b", DNS_TYPE_CNAME).is_err());

        // Hand-built response: question metrics.example.com, one CNAME
        // answer (name compressed to the question) pointing at
        // collector.example.net, plus one A answer that is skipped.
        let mut packet = Vec::new();
        packet.extend_from_slice(&0x1234u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes()); // QD
        packet.extend_from_slice(&2u16.to_be_bytes()); // AN
        packet.extend_from_slice(&[0, 0, 0, 0]);
        for label in ["metrics", "example", "com"] {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        // Answer 1: CNAME via compression pointer to offset 12.
        packet.extend_from_slice(&[0xC0, 0x0C]);
        packet.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        for label in ["collector", "example", "net"] {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);
        // Answer 2: A record, skipped.
        packet.extend_from_slice(&[0xC0, 0x0C]);
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&300u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&[203, 0, 113, 7]);

        assert_eq!(
            parse_cname_answers(&packet).unwrap(),
            vec!["collector.example.net".to_string()]
        );
        // Truncation and pointer loops error, never hang or panic.
        assert!(parse_cname_answers(&packet[..20]).is_err());
        let mut loopy = packet.clone();
        let answer_at = 12 + 21 + 4; // header + question name + qtype/qclass
        loopy[answer_at] = 0xC0;
        loopy[answer_at + 1] = answer_at as u8;
        assert!(parse_cname_answers(&loopy).is_err());
    }

    #[test]
    fn resolv_conf_first_nameserver() {
        let text = "# comment\nsearch example.com\nnameserver 192.0.2.53 # primary\nnameserver 198.51.100.53\n";
        assert_eq!(
            resolver_from_resolv_conf(text).map(|a| a.to_string()),
            Some("192.0.2.53:53".to_string())
        );
        assert_eq!(resolver_from_resolv_conf("search example.com\n"), None);
        assert_eq!(
            resolver_from_resolv_conf("nameserver 2001:db8::53\n").map(|a| a.to_string()),
            Some("[2001:db8::53]:53".to_string())
        );
    }
}
