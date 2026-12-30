//! OBS: reverse-DNS (PTR) resolution seam for the Network drill's "Remote Host" level.
//!
//! The drill shows one connection as *remote host → protocol → state*, and the host is the
//! only new capability: a PTR lookup on the remote address. Everything here is fail-soft and
//! honest: a lookup that fails, times out, or has not happened yet renders `unresolved` —
//! never a fabricated hostname, and never a block on the TUI poll loop.
//!
//! The seam mirrors the [`SocketSource`](crate::SocketSource) pattern: callers talk to a
//! [`HostResolver`], not to libc directly. [`NullHostResolver`] is the honest default (no
//! resolution available → everything `unresolved`); [`SystemHostResolver`] is the live libc
//! `getnameinfo` impl; [`AsyncHostResolver`] runs it on a worker thread behind a bounded TTL
//! cache so `reverse_lookup` never blocks the caller; [`FixtureHostResolver`] maps known
//! addresses for tests.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// OBS: reverse-DNS (PTR) resolver seam. `None` means unresolved — a lookup that failed,
/// timed out, or was never attempted; never a fabricated hostname.
pub trait HostResolver {
    fn reverse_lookup(&mut self, ip: IpAddr) -> Option<String>;
}

/// The honest default resolver: every lookup is `None`. Used when no live resolution is
/// available (the drill then renders the raw address with the `unresolved` marker).
#[derive(Debug, Default, Clone, Copy)]
pub struct NullHostResolver;

impl HostResolver for NullHostResolver {
    fn reverse_lookup(&mut self, _ip: IpAddr) -> Option<String> {
        None
    }
}

/// Live PTR resolver backed by `libc::getnameinfo` with `NI_NAMEREQD` (only a real PTR answer
/// returns; an IP-shaped fallback is treated as unresolved). Blocking — run it behind
/// [`AsyncHostResolver`] in a poll loop.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemHostResolver;

impl HostResolver for SystemHostResolver {
    fn reverse_lookup(&mut self, ip: IpAddr) -> Option<String> {
        let (sa, salen) = sockaddr_of(ip);
        let mut host = [0i8; 1025]; // NI_MAXHOST
        let rc = unsafe {
            libc::getnameinfo(
                &sa as *const _ as *const libc::sockaddr,
                salen,
                host.as_mut_ptr(),
                host.len() as libc::socklen_t,
                std::ptr::null_mut(),
                0,
                libc::NI_NAMEREQD,
            )
        };
        if rc != 0 {
            return None; // EAI_NONAME / EAI_AGAIN / … — unresolved, not an error to us
        }
        let name = unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }
}

/// Convert an [`IpAddr`] to a zeroed `sockaddr_storage` with the address family + address
/// filled in (port left 0 — PTR lookup needs only the address).
fn sockaddr_of(ip: IpAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            let sin: *mut libc::sockaddr_in = &mut storage as *mut _ as *mut libc::sockaddr_in;
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = 0;
                // s_addr is a network-order field; from_ne_bytes keeps the memory layout
                // equal to the octets on any host endianness.
                (*sin).sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        IpAddr::V6(v6) => {
            let sin6: *mut libc::sockaddr_in6 = &mut storage as *mut _ as *mut libc::sockaddr_in6;
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_port = 0;
                (*sin6).sin6_addr = libc::in6_addr {
                    s6_addr: v6.octets(),
                };
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

/// Static address→hostname map for tests: known addresses resolve, everything else is
/// `None` (unresolved) — deterministic, no network, no clock.
#[derive(Debug, Clone, Default)]
pub struct FixtureHostResolver {
    names: HashMap<IpAddr, String>,
}

impl FixtureHostResolver {
    pub fn new(names: impl IntoIterator<Item = (IpAddr, &'static str)>) -> Self {
        Self {
            names: names
                .into_iter()
                .map(|(ip, name)| (ip, name.to_string()))
                .collect(),
        }
    }
}

impl HostResolver for FixtureHostResolver {
    fn reverse_lookup(&mut self, ip: IpAddr) -> Option<String> {
        self.names.get(&ip).cloned()
    }
}

/// Shared cache + in-flight set between the caller and the worker thread.
struct Shared {
    cache: HashMap<IpAddr, (Option<String>, Instant)>,
    pending: HashSet<IpAddr>,
}

/// An [`HostResolver`] that never blocks the caller: lookups are served from a bounded,
/// TTL'd cache; a miss returns `None` (the honest `unresolved`) and queues a background
/// `getnameinfo` on a worker thread that warms the cache for the next poll. The cache holds
/// at most `max_entries` (oldest evicted) and entries expire after `ttl` — so a slow or
/// failing resolver can neither stall the poll loop nor grow memory without bound.
pub struct AsyncHostResolver<R> {
    tx: mpsc::Sender<IpAddr>,
    shared: Arc<Mutex<Shared>>,
    ttl: Duration,
    _inner: std::marker::PhantomData<R>,
}

impl<R: HostResolver + Send + 'static> AsyncHostResolver<R> {
    pub fn new(inner: R, ttl: Duration, max_entries: usize) -> Self {
        let (tx, rx) = mpsc::channel();
        let shared = Arc::new(Mutex::new(Shared {
            cache: HashMap::new(),
            pending: HashSet::new(),
        }));
        let worker_shared = Arc::clone(&shared);
        thread::spawn(move || {
            let mut inner = inner;
            while let Ok(ip) = rx.recv() {
                let name = inner.reverse_lookup(ip);
                let mut state = worker_shared.lock().expect("resolver state poisoned");
                state.cache.insert(ip, (name, Instant::now()));
                state.pending.remove(&ip);
                // Bound the cache: evict the oldest entry when over capacity.
                while state.cache.len() > max_entries {
                    let oldest = state
                        .cache
                        .iter()
                        .min_by_key(|(_, (_, at))| *at)
                        .map(|(ip, _)| *ip);
                    match oldest {
                        Some(ip) => {
                            state.cache.remove(&ip);
                        }
                        None => break,
                    }
                }
            }
        });
        Self {
            tx,
            shared,
            ttl,
            _inner: std::marker::PhantomData,
        }
    }
}

impl<R> HostResolver for AsyncHostResolver<R> {
    fn reverse_lookup(&mut self, ip: IpAddr) -> Option<String> {
        let mut state = self.shared.lock().expect("resolver state poisoned");
        // Drop expired entries so a stale hostname is never served as fresh.
        let cutoff = Instant::now().checked_sub(self.ttl);
        state.cache.retain(|_, (_, at)| match cutoff {
            Some(cutoff) => *at > cutoff,
            None => true,
        });
        if let Some((name, _)) = state.cache.get(&ip) {
            return name.clone();
        }
        // Miss: queue one lookup (deduped via `pending`), answer unresolved for now.
        if state.pending.insert(ip) {
            let _ = self.tx.send(ip);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn null_resolver_never_fabricates_a_hostname() {
        let mut resolver = NullHostResolver;
        assert_eq!(resolver.reverse_lookup(ip(1, 2, 3, 4)), None);
    }

    #[test]
    fn fixture_resolver_maps_known_addresses_and_unresolved_the_rest() {
        let mut resolver = FixtureHostResolver::new([(ip(93, 184, 216, 34), "example.com")]);
        assert_eq!(
            resolver.reverse_lookup(ip(93, 184, 216, 34)),
            Some("example.com".to_string())
        );
        assert_eq!(resolver.reverse_lookup(ip(10, 0, 0, 5)), None);
    }

    #[test]
    fn async_resolver_warms_the_cache_from_the_worker_and_expires_entries() {
        let mut resolver = AsyncHostResolver::new(
            FixtureHostResolver::new([(ip(93, 184, 216, 34), "example.com")]),
            Duration::from_millis(50),
            16,
        );
        // First lookup: miss → unresolved (the worker is still warming the cache).
        assert_eq!(resolver.reverse_lookup(ip(93, 184, 216, 34)), None);
        // The worker fills the cache asynchronously; poll briefly for the answer.
        let mut resolved = None;
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(5));
            if let Some(name) = resolver.reverse_lookup(ip(93, 184, 216, 34)) {
                resolved = Some(name);
                break;
            }
        }
        assert_eq!(resolved, Some("example.com".to_string()));
        // After the TTL passes the entry expires — the honest unresolved returns, never a
        // stale hostname served forever.
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(resolver.reverse_lookup(ip(93, 184, 216, 34)), None);
    }

    #[test]
    fn async_resolver_bounds_the_cache_size() {
        let mut resolver = AsyncHostResolver::new(NullHostResolver, Duration::from_secs(60), 4);
        // Unknown addresses are queued then cached as unresolved; the cache must never grow
        // past max_entries. All four slots fill, then a fifth evicts the oldest.
        for i in 1..=5u8 {
            let _ = resolver.reverse_lookup(ip(i, 0, 0, 0));
        }
        std::thread::sleep(Duration::from_millis(20));
        let state = resolver.shared.lock().unwrap();
        assert!(
            state.cache.len() <= 4,
            "cache must stay bounded: {:?}",
            state.cache.len()
        );
    }
}
