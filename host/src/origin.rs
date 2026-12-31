//! Who is asking: a site's canonical web origin and its key lineage. Both
//! go into the per-audience key (`attest::MasterKey::identity_for`).
//!
//! The parser refuses anything that is not already canonical and never
//! repairs it. Repairing would need every implementation to repair the same
//! way: one that missed a case would give a person a second ID for one site.
//! Refusing also leaves room to accept more later without changing an ID.

use anyhow::{Context, Result, bail};
use std::fmt;

/// `https://<host>[:<port>]` in its one accepted spelling, at most 267
/// bytes: 8 for the scheme, 253 for the host, 6 for the port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin(String);

impl Origin {
    /// `dev_localhost` additionally accepts plain-http `localhost` and
    /// `127.0.0.1`, for a developer testing a site on their own machine.
    pub fn parse(s: &str, dev_localhost: bool) -> Result<Self> {
        Self::check(s, dev_localhost).with_context(|| {
            format!(
                "audience {s:?} is not a web origin in canonical form \
                 (https://host or https://host:port)"
            )
        })?;
        Ok(Origin(s.to_string()))
    }

    fn check(s: &str, dev_localhost: bool) -> Result<()> {
        if let Some(rest) = s.strip_prefix("http://") {
            let (host, port) = split_port(rest);
            if !matches!(host, "localhost" | "127.0.0.1") {
                bail!("the scheme must be https");
            }
            if !dev_localhost {
                bail!("http://{host} is accepted only with --dev-localhost");
            }
            return check_port(port, "80");
        }
        let Some(rest) = s.strip_prefix("https://") else {
            bail!("it must start with https://");
        };
        let (host, port) = split_port(rest);
        check_host(host)?;
        check_port(port, "443")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn split_port(rest: &str) -> (&str, Option<&str>) {
    match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    }
}

fn check_port(port: Option<&str>, default: &str) -> Result<()> {
    let Some(port) = port else { return Ok(()) };
    if port == default {
        bail!("port {default} is the default and must be left out");
    }
    // `u16::from_str` also takes `+80` and `080`.
    if port.starts_with('0')
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().is_err()
    {
        bail!("the port must be 1-65535 without leading zeros, and nothing may follow it");
    }
    Ok(())
}

fn check_host(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        bail!("the host must be 1-253 characters");
    }
    // First, so that a path, a query, a user name, an IPv6 address, capitals
    // and Unicode all get this answer, not a puzzling one about labels.
    if !host
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        bail!(
            "the host may hold only a-z, 0-9, `-` and `.`: use lowercase, write an \
             international name in its xn-- form, and leave out any path, query or user name"
        );
    }
    for label in host.split('.') {
        if label.is_empty() {
            bail!("the host has an empty label (a leading, trailing or double dot)");
        }
        if label.len() > 63 {
            bail!("a host label is longer than 63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("a host label starts or ends with `-`");
        }
        if let Some(encoded) = label.strip_prefix("xn--")
            && !is_punycode(encoded)
        {
            bail!("host label `{label}` is not valid punycode");
        }
    }
    // A bare name means a different machine on every network. `localhost`
    // is one too, and everything under it is this machine.
    let Some((_, top)) = host.rsplit_once('.') else {
        bail!("the host must be a full domain name, with at least one dot");
    };
    if top == "localhost" {
        bail!("names under localhost are not web sites");
    }
    // Browsers read a host whose last label is a number, in decimal, octal
    // or hex, as an IPv4 address. No top-level domain starts with a digit.
    if !top.starts_with(|c: char| c.is_ascii_lowercase()) {
        bail!("the host must be a domain name, not an IP address");
    }
    Ok(())
}

/// Whether `encoded` (lowercase, without `xn--`) decodes under RFC 3492 to a
/// label with at least one non-ASCII character. This is not full IDNA
/// validation, which needs Unicode tables: a decodable label that IDNA
/// forbids passes. That cannot mix up two sites, because the derivation uses
/// these ASCII bytes and different bytes are different names in DNS.
fn is_punycode(encoded: &str) -> bool {
    const BASE: u32 = 36;
    let (ascii, deltas) = match encoded.rsplit_once('-') {
        // A second spelling of the same label without the delimiter.
        Some(("", _)) => return false,
        Some(parts) => parts,
        None => ("", encoded),
    };
    if deltas.is_empty() {
        return false;
    }
    let mut digits = deltas.bytes().map(|b| match b {
        b'a'..=b'z' => u32::from(b - b'a'),
        _ => u32::from(b - b'0') + 26,
    });
    let mut decode = || -> Option<()> {
        let mut len = ascii.len() as u32;
        let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
        while digits.len() > 0 {
            let start = i;
            let (mut weight, mut k) = (1u32, BASE);
            loop {
                let digit = digits.next()?;
                i = i.checked_add(digit.checked_mul(weight)?)?;
                let threshold = k.saturating_sub(bias).clamp(1, 26);
                if digit < threshold {
                    break;
                }
                weight = weight.checked_mul(BASE - threshold)?;
                k += BASE;
            }
            len += 1;
            // Bias adaptation, RFC 3492 section 6.1.
            let mut delta = (i - start) / if start == 0 { 700 } else { 2 };
            delta += delta / len;
            bias = 0;
            while delta > 455 {
                delta /= BASE - 1;
                bias += BASE;
            }
            bias += BASE * delta / (delta + 38);
            n = n.checked_add(i / len)?;
            char::from_u32(n)?;
            i = i % len + 1;
        }
        Some(())
    };
    decode().is_some()
}

/// A site's key history, as the SHA-256 of the first key confirmed for its
/// origin. A key change that chains to the earlier key keeps the lineage; one
/// that does not starts a new lineage, so whoever takes over a domain without
/// its keys gets a different ID for the same person.
///
/// Nothing here fetches or checks a site's keys: the caller vouches for the
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage([u8; 32]);

/// SHA-256 of no bytes: what `missing-command | sha256sum` prints.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

impl Lineage {
    /// `sha256:` and 64 lowercase hex digits. Refuses the hash of nothing: it
    /// means that hashing the key failed, and would give every site the same
    /// lineage.
    pub fn parse(s: &str) -> Result<Self> {
        let hex = s
            .strip_prefix("sha256:")
            .filter(|h| h.len() == 64)
            .filter(|h| h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .with_context(|| {
                format!("lineage {s:?} must be `sha256:` and 64 lowercase hex digits")
            })?;
        if hex == EMPTY_SHA256 {
            bail!("lineage {s:?} is the hash of empty input, not of a key");
        }
        let mut bytes = [0u8; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
        }
        Ok(Lineage(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Lineage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(s: &str, why: &str) {
        for dev in [false, true] {
            let err = Origin::parse(s, dev).expect_err(s);
            assert!(format!("{err:#}").contains(why), "{s:?}: {err:#}");
        }
    }

    #[test]
    fn canonical_origins_are_kept_byte_for_byte() {
        let label = "a".repeat(63);
        // 253 characters, the longest name DNS allows.
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        for good in [
            "https://shop.example",
            "https://www.shop.example",
            "https://shop.example:8443",
            "https://shop.example:80",
            "https://shop.example:1",
            "https://shop.example:65535",
            "https://1.shop.example",
            "https://127.0.0.1.example",
            "https://a-b.c--d.example",
            // Hosting previews really use this shape; only xn-- is special.
            "https://pr--shop.example",
            "https://xn--bcher-kva.example",
            "https://shop.xn--p1ai",
            &format!("https://{longest}:65535"),
        ] {
            assert_eq!(Origin::parse(good, false).unwrap().as_str(), good);
        }
        assert_eq!(format!("https://{longest}:65535").len(), 267);
        refused(&format!("https://a{longest}"), "1-253");
    }

    #[test]
    fn other_spellings_of_an_origin_are_refused() {
        for (bad, why) in [
            // Scheme.
            ("", "https://"),
            ("example-service", "https://"),
            ("shop.example", "https://"),
            ("//shop.example", "https://"),
            ("HTTPS://shop.example", "https://"),
            (" https://shop.example", "https://"),
            ("wss://shop.example", "https://"),
            ("http://shop.example", "must be https"),
            // More than an origin.
            ("https://shop.example/", "only a-z"),
            ("https://shop.example/pay", "only a-z"),
            ("https://shop.example?x=1", "only a-z"),
            ("https://shop.example#x", "only a-z"),
            ("https://me@shop.example", "only a-z"),
            ("https://me:secret@shop.example", "port"),
            ("https://shop.example\n", "only a-z"),
            ("https://shop.example\0", "only a-z"),
            ("https://shop.example ", "only a-z"),
            ("https://shop.example\\@evil.example", "only a-z"),
            ("https://shop%2eexample", "only a-z"),
            // Host spelling.
            ("https://Shop.example", "only a-z"),
            ("https://shop.EXAMPLE", "only a-z"),
            ("https://my_shop.example", "only a-z"),
            ("https://*.example", "only a-z"),
            ("https://bücher.example", "only a-z"),
            ("https://shop。example", "only a-z"),
            ("https://ｓhop.example", "only a-z"),
            ("https://shop\u{ad}.example", "only a-z"),
            ("https://", "1-253"),
            ("https://:8443", "1-253"),
            ("https://shop.example.", "empty label"),
            ("https://.shop.example", "empty label"),
            ("https://shop..example", "empty label"),
            ("https://.", "empty label"),
            ("https://-shop.example", "starts or ends"),
            ("https://shop-.example", "starts or ends"),
            ("https://shop", "at least one dot"),
            // Port spelling.
            ("https://shop.example:443", "left out"),
            ("https://shop.example:", "port"),
            ("https://shop.example:0", "port"),
            ("https://shop.example:0443", "port"),
            ("https://shop.example:08443", "port"),
            ("https://shop.example:+8443", "port"),
            ("https://shop.example:-1", "port"),
            ("https://shop.example:65536", "port"),
            ("https://shop.example:4294967739", "port"),
            ("https://shop.example:8443/", "port"),
            ("https://shop.example:8443:1", "port"),
            ("https://shop.example:٨", "port"),
        ] {
            refused(bad, why);
        }
        refused(&format!("https://{}.example", "a".repeat(64)), "63");
    }

    #[test]
    fn ip_addresses_are_refused_in_every_form() {
        for v4 in [
            "127.0.0.1",
            "192.0.2.7",
            "127.1",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "127.0.0.0x1",
            "1.2.3.0x",
            "999.999.999.999",
            "shop.example.1",
        ] {
            refused(&format!("https://{v4}"), "not an IP address");
        }
        // The same address as one number.
        refused("https://2130706433", "at least one dot");
        refused("https://0x7f000001", "at least one dot");
        refused("https://127.0.0.1.", "empty label");
        for v6 in ["[::1]", "[2001:db8::1]", "[::ffff:127.0.0.1]"] {
            refused(&format!("https://{v6}"), "only a-z");
        }
        refused("https://::1", "1-253");
        refused("https://2001:db8::1", "at least one dot");
    }

    #[test]
    fn malformed_punycode_is_refused() {
        // Samples from RFC 3492 section 7.1, plus an emoji.
        for good in [
            "egbpdaj6bu4bxfgehfvwxn",
            "ihqwcrb4cv8a8dqg056pqjye",
            "b1abfaaepdrnnbgefbadotcwatmq2g4l",
            "3b-ww4c5e180e575a65lsy2b",
            "ls8h",
        ] {
            assert!(is_punycode(good), "{good}");
        }
        for bad in [
            "",          // nothing encoded
            "-",         // only a delimiter
            "shop-",     // plain ASCII in disguise
            "-kva",      // second spelling of `kva`
            "bcher-kv",  // ends inside a number
            "a9",        // likewise
            "9999999a",  // past the last Unicode character
            "99999999a", // overflows
            "ib9b",      // a surrogate
        ] {
            assert!(!is_punycode(bad), "{bad}");
        }
        refused("https://xn--.example", "starts or ends");
        refused("https://xn--shop-.example", "starts or ends");
        refused("https://xn--bcher-kv.example", "punycode");
        refused("https://shop.xn--99999999", "punycode");
    }

    #[test]
    fn localhost_needs_the_developer_flag() {
        for dev_only in [
            "http://localhost",
            "http://localhost:8080",
            "http://127.0.0.1",
            "http://127.0.0.1:3000",
        ] {
            let err = Origin::parse(dev_only, false).unwrap_err();
            assert!(format!("{err:#}").contains("--dev-localhost"), "{err:#}");
            assert_eq!(Origin::parse(dev_only, true).unwrap().as_str(), dev_only);
        }
        let err = Origin::parse("http://localhost:80", true).unwrap_err();
        assert!(format!("{err:#}").contains("left out"), "{err:#}");
        // The flag opens those two hosts and loosens nothing else.
        for (bad, why) in [
            ("http://localhost/", "must be https"),
            ("http://localhost.", "must be https"),
            ("http://LOCALHOST", "must be https"),
            ("http://127.1", "must be https"),
            ("http://127.0.0.2", "must be https"),
            ("http://[::1]", "must be https"),
            ("http://localhost.evil.example", "must be https"),
            ("https://localhost", "at least one dot"),
            ("https://shop.localhost", "under localhost"),
            ("https://127.0.0.1", "not an IP address"),
        ] {
            refused(bad, why);
        }
    }

    #[test]
    fn lineage_has_one_spelling() {
        let good = format!("sha256:{}", "0f".repeat(32));
        let parsed = Lineage::parse(&good).unwrap();
        assert_eq!(parsed.as_bytes(), &[0x0f; 32]);
        assert_eq!(parsed.to_string(), good);
        for bad in [
            String::new(),
            "sha256:".to_string(),
            "0f".repeat(32),
            good.to_uppercase(),
            format!("sha256:{EMPTY_SHA256}"),
            format!("sha256:{}", "0F".repeat(32)),
            format!("sha256:{}", "0f".repeat(31)),
            format!("{good}00"),
            format!("{good}\n"),
            format!("sha256:{}", "+f".repeat(32)),
            format!("sha256:{}", "é".repeat(32)),
        ] {
            assert!(Lineage::parse(&bad).is_err(), "{bad:?}");
        }
    }
}
