//! Per-source DoS controls for the worker's accept path: a hard cap on concurrent
//! connections, a handshake rate, and an exponential backoff applied before each
//! auth attempt after recent failures. In-memory, swept lazily. A source is an
//! IPv4 address or an IPv6 /64, which one host can usually address freely.
//!
//! This is complementary to — not a replacement for — the auth registry's
//! constant-time failure floor: the floor hides *which* credential failed; the
//! backoff slows *repeated* guessing from one source.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long an idle source's auth failures are remembered.
const FAILURE_TTL: Duration = Duration::from_secs(600);

/// Claimed names whose failures one source's login can clear. Enough to cover
/// the failures that lead to the longest backoff.
const TRACKED_NAMES: usize = 16;
/// Longer names are counted but not tracked.
const TRACKED_NAME_LEN: usize = 256;

/// Handshakes one source may start at once, and the time to regain one. Well
/// below the monitor's global signing budget, so no single source can spend it.
const HANDSHAKE_BURST: u32 = 32;
const HANDSHAKE_REFILL: Duration = Duration::from_millis(500);

/// Whole-token bucket. Fractional refill progress is carried over.
pub(crate) struct TokenBucket {
    capacity: u32,
    refill: Duration,
    tokens: u32,
    last: Instant,
}

impl TokenBucket {
    pub(crate) fn new(capacity: u32, refill: Duration) -> Self {
        Self {
            capacity,
            refill,
            tokens: capacity,
            last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        let gained = u32::try_from(elapsed.as_nanos() / self.refill.as_nanos()).unwrap_or(u32::MAX);
        if gained > 0 {
            self.tokens = self.tokens.saturating_add(gained).min(self.capacity);
            let step = self.refill.checked_mul(gained).unwrap_or(elapsed);
            self.last = self.last.checked_add(step).unwrap_or(now);
        }
    }

    /// Spend one token if any is left.
    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        self.refill(now);
        let allowed = self.tokens > 0;
        self.tokens -= u32::from(allowed);
        allowed
    }

    fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens == self.capacity
    }
}

/// The unit that limits apply to.
fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        ip => ip,
    }
}

/// Connections without a login across all sources, like OpenSSH's MaxStartups
/// 128:30:512. From `STARTUPS_BEGIN`, refuse at random with a probability that
/// climbs from `STARTUPS_RATE` percent to certainty at `STARTUPS_FULL`. A plain
/// cap would let a flood hold every slot, shutting out each real user until one
/// happened to free up.
const STARTUPS_BEGIN: usize = 128;
const STARTUPS_RATE: usize = 30;
const STARTUPS_FULL: usize = 512;

#[derive(Default)]
pub(crate) struct Startups(AtomicUsize);

/// Counts one connection until it logs in or ends.
pub(crate) struct Startup(Arc<Startups>);

impl Drop for Startup {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Startups {
    /// Percentage of new connections to refuse with `count` already waiting.
    fn refusal(count: usize) -> usize {
        match count {
            ..STARTUPS_BEGIN => 0,
            STARTUPS_FULL.. => 100,
            _ => {
                STARTUPS_RATE
                    + (100 - STARTUPS_RATE) * (count - STARTUPS_BEGIN)
                        / (STARTUPS_FULL - STARTUPS_BEGIN)
            }
        }
    }

    /// `roll` is uniform in `0..100`. Only the accept loop calls this, so the
    /// count cannot grow between the check and the increment.
    fn admit(self: &Arc<Self>, roll: usize) -> Option<Startup> {
        let count = self.0.load(Ordering::Relaxed);
        if roll < Self::refusal(count) {
            return None;
        }
        self.0.fetch_add(1, Ordering::Relaxed);
        if count + 1 == STARTUPS_BEGIN {
            tracing::warn!(
                count = STARTUPS_BEGIN,
                "many connections without a login; refusing some new ones at random"
            );
        }
        Some(Startup(self.clone()))
    }

    pub(crate) fn try_admit(self: &Arc<Self>) -> Option<Startup> {
        let mut bytes = [0; 4];
        // Without randomness, refuse as soon as any refusal is due.
        let roll = match quish_tls::PROVIDER.secure_random.fill(&mut bytes) {
            Ok(()) => u32::from_ne_bytes(bytes) as usize % 100,
            Err(_) => 0,
        };
        self.admit(roll)
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// Tunables (constructed once at worker start).
pub struct RateLimiter {
    inner: Mutex<HashMap<IpAddr, Entry>>,
    max_conns_per_ip: usize,
    base_backoff: Duration,
    max_backoff: Duration,
}

struct Entry {
    conns: usize,
    fails: u32,
    last_failure: Instant,
    /// Part of `fails`, by claimed name.
    by_name: HashMap<String, u32>,
    handshakes: TokenBucket,
}

impl Entry {
    fn new() -> Self {
        Self {
            conns: 0,
            fails: 0,
            last_failure: Instant::now(),
            by_name: HashMap::new(),
            handshakes: TokenBucket::new(HANDSHAKE_BURST, HANDSHAKE_REFILL),
        }
    }

    fn recent_fails(&self, now: Instant) -> u32 {
        if now.duration_since(self.last_failure) < FAILURE_TTL {
            self.fails
        } else {
            0
        }
    }

    /// Whether dropping the entry would lift any limit still in force.
    fn in_use(&mut self, now: Instant) -> bool {
        self.conns > 0 || self.recent_fails(now) > 0 || !self.handshakes.is_full(now)
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(32, Duration::from_millis(200), Duration::from_secs(30))
    }
}

impl RateLimiter {
    pub fn new(max_conns_per_ip: usize, base_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_conns_per_ip,
            base_backoff,
            max_backoff,
        }
    }

    /// Admit a new connection from `ip`, or `None` if it is over the connection
    /// cap or handshake rate. The returned guard releases the slot on drop.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut map = self.inner.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, e| e.in_use(now));

        let ip = source(ip);
        let entry = map.entry(ip).or_insert_with(Entry::new);
        if entry.conns >= self.max_conns_per_ip || !entry.handshakes.allow(now) {
            return None;
        }
        entry.conns += 1;
        Some(ConnGuard {
            limiter: self.clone(),
            ip,
        })
    }

    /// Backoff to wait before an auth attempt from `ip` (0 if no recent fails):
    /// `base * 2^(fails-1)`, capped at `max_backoff`.
    pub fn backoff(&self, ip: IpAddr) -> Duration {
        let map = self.inner.lock().unwrap();
        let fails = map
            .get(&source(ip))
            .map_or(0, |e| e.recent_fails(Instant::now()));
        if fails == 0 {
            return Duration::ZERO;
        }
        let shift = (fails - 1).min(16);
        self.base_backoff
            .saturating_mul(1u32 << shift)
            .min(self.max_backoff)
    }

    /// Count a failed login as `user`, the unverified name it claimed.
    pub fn record_failure(&self, ip: IpAddr, user: Option<&str>) {
        let mut map = self.inner.lock().unwrap();
        let entry = map.entry(source(ip)).or_insert_with(Entry::new);
        let now = Instant::now();
        if entry.recent_fails(now) == 0 {
            entry.fails = 0;
            entry.by_name.clear();
        }
        entry.fails = entry.fails.saturating_add(1);
        entry.last_failure = now;
        if let Some(user) = user.filter(|user| user.len() <= TRACKED_NAME_LEN) {
            if let Some(count) = entry.by_name.get_mut(user) {
                *count = count.saturating_add(1);
            } else if entry.by_name.len() < TRACKED_NAMES {
                entry.by_name.insert(user.to_owned(), 1);
            }
        }
    }

    /// Forgive the failures for this name only. Otherwise anyone with an account
    /// could guess at others without ever slowing down.
    pub fn record_success(&self, ip: IpAddr, user: Option<&str>) {
        let mut map = self.inner.lock().unwrap();
        if let Some(entry) = map.get_mut(&source(ip))
            && let Some(count) = user.and_then(|user| entry.by_name.remove(user))
        {
            entry.fails = entry.fails.saturating_sub(count);
        }
    }
}

/// Releases an IP's connection slot when dropped.
pub struct ConnGuard {
    limiter: Arc<RateLimiter>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut map = self.limiter.inner.lock().unwrap();
        if let Some(entry) = map.get_mut(&self.ip) {
            entry.conns = entry.conns.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashSet;

    use proptest::prelude::*;

    fn ip() -> IpAddr {
        "10.0.0.1".parse().unwrap()
    }

    #[test]
    fn caps_concurrent_connections() {
        let rl = Arc::new(RateLimiter::new(
            2,
            Duration::from_millis(10),
            Duration::from_secs(1),
        ));
        let g1 = rl.admit(ip());
        let g2 = rl.admit(ip());
        assert!(g1.is_some() && g2.is_some());
        assert!(rl.admit(ip()).is_none(), "third over cap");
        drop(g1);
        assert!(rl.admit(ip()).is_some(), "slot freed on drop");
        drop(g2);
    }

    #[test]
    fn handshake_rate_survives_disconnects_and_is_per_source() {
        let rl = Arc::new(RateLimiter::default());
        for _ in 0..HANDSHAKE_BURST {
            assert!(rl.admit(ip()).is_some());
        }
        assert!(rl.admit(ip()).is_none(), "reconnecting must not reset it");
        assert!(rl.admit("10.0.0.2".parse().unwrap()).is_some());
    }

    #[test]
    fn ipv6_sources_are_grouped_by_prefix_and_mapped_ipv4_is_ipv4() {
        let rl = RateLimiter::default();
        let fails = |ip: &str| !rl.backoff(ip.parse().unwrap()).is_zero();
        rl.record_failure("2001:db8:0:1::1".parse().unwrap(), Some("alice"));
        assert!(fails("2001:db8:0:1:ffff::2"));
        assert!(!fails("2001:db8:0:2::1"));
        rl.record_failure("::ffff:10.0.0.1".parse().unwrap(), None);
        assert!(fails("10.0.0.1"));
        assert!(!fails("10.0.0.2"));
        rl.record_success("2001:db8:0:1::3".parse().unwrap(), Some("alice"));
        assert!(!fails("2001:db8:0:1::1"));
    }

    #[test]
    fn entries_last_only_while_a_limit_applies() {
        let refilled = Instant::now() + HANDSHAKE_REFILL * (HANDSHAKE_BURST + 1);
        let mut entry = Entry::new();
        assert!(!entry.in_use(Instant::now()));
        assert!(entry.handshakes.allow(Instant::now()));
        assert!(entry.in_use(Instant::now()));
        assert!(!entry.in_use(refilled));
        entry.fails = 1;
        entry.last_failure = Instant::now();
        assert!(entry.in_use(refilled));
        assert!(!entry.in_use(refilled + FAILURE_TTL));
        entry.conns = 1;
        assert!(entry.in_use(refilled + FAILURE_TTL));
    }

    #[test]
    fn startups_are_refused_at_random_then_entirely_and_released_on_drop() {
        assert_eq!(Startups::refusal(STARTUPS_BEGIN - 1), 0);
        assert_eq!(Startups::refusal(STARTUPS_BEGIN), 30);
        assert_eq!(Startups::refusal((STARTUPS_BEGIN + STARTUPS_FULL) / 2), 65);
        assert_eq!(Startups::refusal(STARTUPS_FULL), 100);

        let startups = Arc::<Startups>::default();
        let mut held: Vec<_> = (0..STARTUPS_BEGIN)
            .map(|_| startups.admit(0).unwrap())
            .collect();
        assert!(startups.admit(29).is_none());
        while held.len() < STARTUPS_FULL {
            held.push(startups.admit(99).unwrap());
        }
        assert!(startups.admit(99).is_none());
        held.truncate(STARTUPS_BEGIN - 1);
        assert!(startups.admit(0).is_some());
    }

    #[test]
    fn bucket_allows_burst_then_refills_one_token_per_interval() {
        let refill = Duration::from_millis(10);
        let mut bucket = TokenBucket::new(3, refill);
        let now = bucket.last;
        for _ in 0..3 {
            assert!(bucket.allow(now));
        }
        assert!(!bucket.allow(now));
        // One and a half intervals yield one token and keep the remainder.
        let later = now + refill * 3 / 2;
        assert!(bucket.allow(later));
        assert!(!bucket.allow(later));
        assert!(bucket.allow(now + refill * 2));
    }

    proptest! {
        #[test]
        fn bucket_gains_a_token_each_interval_up_to_its_capacity(
            capacity in 1..8u32,
            refill in (1..1000u64).prop_map(Duration::from_millis),
            // Thousandths of a refill interval between requests.
            gaps in prop::collection::vec(prop_oneof![4 => 0..1500u32, 1 => 0..20_000u32], 0..100),
        ) {
            let mut bucket = TokenBucket::new(capacity, refill);
            let start = bucket.last;
            let mut elapsed = Duration::ZERO;
            let mut intervals = 0;
            let mut tokens = u128::from(capacity);
            for gap in gaps {
                elapsed += refill * gap / 1000;
                // Counted from the start, so no partial interval is ever lost.
                let total = elapsed.as_nanos() / refill.as_nanos();
                tokens = (tokens + total - intervals).min(capacity.into());
                intervals = total;
                prop_assert_eq!(bucket.allow(start + elapsed), tokens > 0);
                tokens = tokens.saturating_sub(1);
            }
        }
    }

    #[derive(Clone, Debug)]
    enum Attempt {
        Failure { ip: usize, name: Option<usize> },
        Success { ip: usize, name: Option<usize> },
    }

    /// More names than one source can have tracked.
    const NAMES: usize = TRACKED_NAMES + 4;

    fn attempt() -> impl Strategy<Value = Attempt> {
        // The name after the last short one is too long to track.
        let name = || prop::option::weighted(0.9, 0..=NAMES);
        prop_oneof![
            3 => (0..2usize, name()).prop_map(|(ip, name)| Attempt::Failure { ip, name }),
            1 => (0..2usize, name()).prop_map(|(ip, name)| Attempt::Success { ip, name }),
        ]
    }

    proptest! {
        #[test]
        fn success_forgives_only_failures_of_its_own_name_and_source(
            attempts in prop::collection::vec(attempt(), 0..100),
        ) {
            let ips: [IpAddr; 2] = [ip(), "10.0.0.2".parse().unwrap()];
            let mut names: Vec<_> = (0..NAMES).map(|n| format!("user{n}")).collect();
            names.push("x".repeat(TRACKED_NAME_LEN + 1));
            let name_of = |name: Option<usize>| name.map(|n| names[n].as_str());

            let rl = RateLimiter::default();
            // Failures not yet forgiven, and every short name that failed.
            let mut failures = [const { Vec::new() }; 2];
            let mut failed_names = [HashSet::new(), HashSet::new()];
            for attempt in attempts {
                match attempt {
                    Attempt::Failure { ip, name } => {
                        rl.record_failure(ips[ip], name_of(name));
                        failures[ip].push(name);
                        failed_names[ip].extend(name.filter(|&n| n < NAMES));
                    }
                    Attempt::Success { ip, name } => {
                        rl.record_success(ips[ip], name_of(name));
                        if name.is_some_and(|n| n < NAMES) {
                            failures[ip].retain(|&failed| failed != name);
                        }
                    }
                }
                for ip in 0..2 {
                    let fails = rl
                        .inner
                        .lock()
                        .unwrap()
                        .get(&ips[ip])
                        .map_or(0, |entry| entry.fails as usize);
                    prop_assert!(fails >= failures[ip].len(), "forgave another's failures");
                    if failed_names[ip].len() <= TRACKED_NAMES {
                        prop_assert_eq!(fails, failures[ip].len());
                    }
                    prop_assert_eq!(rl.backoff(ips[ip]).is_zero(), fails == 0);
                }
            }
        }
    }

    #[test]
    fn backoff_grows_then_resets() {
        let rl = Arc::new(RateLimiter::new(
            4,
            Duration::from_millis(100),
            Duration::from_secs(5),
        ));
        assert_eq!(rl.backoff(ip()), Duration::ZERO);
        rl.record_failure(ip(), Some("alice"));
        assert_eq!(rl.backoff(ip()), Duration::from_millis(100));
        rl.record_failure(ip(), Some("alice"));
        assert_eq!(rl.backoff(ip()), Duration::from_millis(200));
        rl.record_failure(ip(), Some("alice"));
        assert_eq!(rl.backoff(ip()), Duration::from_millis(400));
        // Neither another account's login nor a token without a name helps.
        rl.record_success(ip(), Some("mallory"));
        rl.record_success(ip(), None);
        assert_eq!(rl.backoff(ip()), Duration::from_millis(400));
        rl.record_success(ip(), Some("alice"));
        assert_eq!(rl.backoff(ip()), Duration::ZERO);
    }

    #[test]
    fn backoff_capped() {
        let rl = Arc::new(RateLimiter::new(
            4,
            Duration::from_secs(1),
            Duration::from_secs(4),
        ));
        for _ in 0..10 {
            rl.record_failure(ip(), Some("alice"));
        }
        assert_eq!(rl.backoff(ip()), Duration::from_secs(4));
    }
}
