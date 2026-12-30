//! DoS controls for the worker's accept path: caps on connections without a login,
//! a handshake rate, and an exponential backoff applied before each auth attempt
//! after recent failures. In-memory, swept lazily. A source is an IPv4 address or
//! an IPv6 /64, which one host can usually address freely. A site is an IPv6 /48,
//! which one customer usually gets.
//!
//! This is complementary to — not a replacement for — the auth registry's
//! constant-time failure floor: the floor hides *which* credential failed; the
//! backoff slows *repeated* guessing from one source.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long an idle source's auth failures are remembered.
const FAILURE_TTL: Duration = Duration::from_secs(600);

/// Claimed names whose failures one source's login can clear. Enough to cover
/// the failures that lead to the longest backoff.
const TRACKED_NAMES: usize = 16;
/// Longer names are counted but not tracked.
const TRACKED_NAME_LEN: usize = 256;

/// Handshakes one source may start at once, and the time to regain one. A site
/// gets twice as many. Well below the monitor's global signing budget, so no
/// single source or site can spend it.
const HANDSHAKE_BURST: u32 = 32;
const HANDSHAKE_REFILL: Duration = Duration::from_millis(500);

/// Delay before a login after one recent failure. It doubles with each further one.
pub(crate) const BASE_BACKOFF: Duration = Duration::from_millis(200);
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(30);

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

    fn has_token(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens > 0
    }

    /// Spend one token if any is left.
    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        let allowed = self.has_token(now);
        self.tokens -= u32::from(allowed);
        allowed
    }

    fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens == self.capacity
    }
}

fn prefix(ip: Ipv6Addr, len: u32) -> Ipv6Addr {
    Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << (128 - len)))
}

fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => prefix(ip, 64).into(),
        ip => ip,
    }
}

fn site(source: IpAddr) -> Option<Ipv6Addr> {
    match source {
        IpAddr::V6(ip) => Some(prefix(ip, 48)),
        IpAddr::V4(_) => None,
    }
}

/// Percentage of new connections refused at random once a quarter of the places
/// for connections without a login is taken. It climbs to certainty when all are.
/// A plain cap would let a flood hold every place, shutting out each real user
/// until one happened to free up. By default, this is OpenSSH's MaxStartups
/// 128:30:512.
const REFUSAL_RATE: u32 = 30;

/// Limits on connections without a login. None may be zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingLimits {
    pub per_source: u32,
    pub per_site: u32,
    pub total: u32,
}

impl Default for PendingLimits {
    fn default() -> Self {
        Self {
            per_source: 32,
            // Below the start of random refusal, so that no site alone can cause it.
            per_site: 64,
            total: 512,
        }
    }
}

impl PendingLimits {
    /// Rounded up: an idle server refuses nobody, however low the limit.
    fn refusal_start(self) -> u32 {
        self.total.div_ceil(4)
    }

    /// Percentage of new connections to refuse with `pending` already waiting.
    fn refusal(self, pending: u32) -> u32 {
        let start = self.refusal_start();
        if pending < start {
            0
        } else if pending >= self.total {
            100
        } else {
            REFUSAL_RATE + (100 - REFUSAL_RATE) * (pending - start) / (self.total - start)
        }
    }
}

/// Tunables (constructed once at worker start).
pub struct RateLimiter {
    inner: Mutex<Counts>,
    limits: PendingLimits,
    base_backoff: Duration,
    max_backoff: Duration,
}

#[derive(Default)]
struct Counts {
    /// Connections without a login across all sources.
    pending: u32,
    sources: HashMap<IpAddr, Source>,
    sites: HashMap<Ipv6Addr, Load>,
}

/// What a source or site currently asks of the server.
struct Load {
    /// Connections without a login.
    pending: u32,
    handshakes: TokenBucket,
}

impl Load {
    /// `share` multiplies the handshake rate of one source.
    fn new(share: u32) -> Self {
        Self {
            pending: 0,
            handshakes: TokenBucket::new(HANDSHAKE_BURST * share, HANDSHAKE_REFILL / share),
        }
    }

    fn has_room(&mut self, limit: u32, now: Instant) -> bool {
        self.pending < limit && self.handshakes.has_token(now)
    }

    fn add(&mut self, now: Instant) {
        self.pending += 1;
        self.handshakes.allow(now);
    }

    /// Whether dropping the entry would lift any limit still in force.
    fn in_use(&mut self, now: Instant) -> bool {
        self.pending > 0 || !self.handshakes.is_full(now)
    }
}

struct Source {
    load: Load,
    fails: u32,
    last_failure: Instant,
    /// Part of `fails`, by claimed name.
    by_name: HashMap<String, u32>,
}

impl Source {
    fn new() -> Self {
        Self {
            load: Load::new(1),
            fails: 0,
            last_failure: Instant::now(),
            by_name: HashMap::new(),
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
        self.recent_fails(now) > 0 || self.load.in_use(now)
    }
}

impl RateLimiter {
    pub fn new(limits: PendingLimits, base_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            inner: Mutex::default(),
            limits,
            base_backoff,
            max_backoff,
        }
    }

    /// Admit a new connection from `ip`, or `None` if it is over a connection
    /// limit or handshake rate. Drop the guard once it logs in or ends.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<PendingGuard> {
        let mut bytes = [0; 4];
        // Without randomness, refuse as soon as any refusal is due.
        let roll = match quish_tls::PROVIDER.secure_random.fill(&mut bytes) {
            Ok(()) => u32::from_ne_bytes(bytes) % 100,
            Err(_) => 0,
        };
        self.admit_at(ip, roll, Instant::now())
    }

    /// `roll` is uniform in `0..100`.
    fn admit_at(self: &Arc<Self>, ip: IpAddr, roll: u32, now: Instant) -> Option<PendingGuard> {
        let mut counts = self.inner.lock().unwrap();
        let Counts {
            pending,
            sources,
            sites,
        } = &mut *counts;
        if roll < self.limits.refusal(*pending) {
            return None;
        }
        sources.retain(|_, source| source.in_use(now));
        sites.retain(|_, site| site.in_use(now));

        let ip = source(ip);
        let source = &mut sources.entry(ip).or_insert_with(Source::new).load;
        let mut site = site(ip).map(|ip| sites.entry(ip).or_insert_with(|| Load::new(2)));
        // Check both before counting: a refusal must not cost the other anything.
        if !source.has_room(self.limits.per_source, now)
            || site
                .as_mut()
                .is_some_and(|site| !site.has_room(self.limits.per_site, now))
        {
            return None;
        }
        source.add(now);
        if let Some(site) = site {
            site.add(now);
        }
        *pending += 1;
        if *pending == self.limits.refusal_start() {
            tracing::warn!(
                count = *pending,
                "many connections without a login; refusing some new ones at random"
            );
        }
        Some(PendingGuard {
            limiter: self.clone(),
            source: ip,
        })
    }

    #[cfg(test)]
    pub(crate) fn pending(&self) -> u32 {
        self.inner.lock().unwrap().pending
    }

    /// Backoff to wait before an auth attempt from `ip` (0 if no recent fails):
    /// `base * 2^(fails-1)`, capped at `max_backoff`.
    pub fn backoff(&self, ip: IpAddr) -> Duration {
        let counts = self.inner.lock().unwrap();
        let fails = counts
            .sources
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
        let mut counts = self.inner.lock().unwrap();
        let entry = counts.sources.entry(source(ip)).or_insert_with(Source::new);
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
        let mut counts = self.inner.lock().unwrap();
        if let Some(entry) = counts.sources.get_mut(&source(ip))
            && let Some(count) = user.and_then(|user| entry.by_name.remove(user))
        {
            entry.fails = entry.fails.saturating_sub(count);
        }
    }
}

/// Counts one connection against its source, its site and the total until dropped.
pub struct PendingGuard {
    limiter: Arc<RateLimiter>,
    source: IpAddr,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut counts = self.limiter.inner.lock().unwrap();
        counts.pending -= 1;
        // Entries with pending connections are never swept.
        if let Some(source) = counts.sources.get_mut(&self.source) {
            source.load.pending -= 1;
        }
        if let Some(site) = site(self.source).and_then(|ip| counts.sites.get_mut(&ip)) {
            site.pending -= 1;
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

    fn limiter(limits: PendingLimits) -> Arc<RateLimiter> {
        Arc::new(RateLimiter::new(limits, BASE_BACKOFF, MAX_BACKOFF))
    }

    /// The `net`th /64 of site 2001:db8:`site`::/48.
    fn v6(site: u16, net: u16) -> IpAddr {
        Ipv6Addr::new(0x2001, 0xdb8, site, net, 0, 0, 0, 1).into()
    }

    /// Later than `now` by enough to start any allowed number of handshakes again.
    fn refilled(now: Instant) -> Instant {
        now + HANDSHAKE_REFILL * (HANDSHAKE_BURST + 1)
    }

    #[test]
    fn a_source_gets_a_place_back_when_a_connection_logs_in_or_leaves() {
        let rl = limiter(PendingLimits::default());
        let now = Instant::now();
        let mut held: Vec<_> = (0..32).map(|_| rl.admit_at(ip(), 99, now)).collect();
        assert!(held.iter().all(Option::is_some));
        // The rate alone would allow another one again.
        let later = refilled(now);
        assert!(rl.admit_at(ip(), 99, later).is_none());
        // The same address, written as IPv6.
        let mapped = "::ffff:10.0.0.1".parse().unwrap();
        assert!(rl.admit_at(mapped, 99, later).is_none());
        assert!(
            rl.admit_at("10.0.0.2".parse().unwrap(), 99, later)
                .is_some()
        );
        held.pop();
        assert!(rl.admit_at(mapped, 99, later).is_some());
    }

    #[test]
    fn a_site_shares_one_limit_across_its_networks() {
        let rl = limiter(PendingLimits::default());
        let now = Instant::now();
        let mut held: Vec<_> = (0..64).map(|n| rl.admit_at(v6(1, n), 0, now)).collect();
        assert!(held.iter().all(Option::is_some), "one site met a refusal");
        let later = refilled(now);
        assert!(rl.admit_at(v6(1, 64), 0, later).is_none());
        assert!(rl.admit_at(v6(2, 0), 0, later).is_some());
        held.pop();
        assert!(rl.admit_at(v6(1, 64), 0, later).is_some());
    }

    #[test]
    fn handshake_rate_survives_disconnects_and_is_per_source_and_site() {
        let rl = limiter(PendingLimits::default());
        let now = Instant::now();
        let burst = |ip| {
            (0..100)
                .filter(|_| rl.admit_at(ip, 0, now).is_some())
                .count()
        };
        assert_eq!(burst(ip()), 32, "reconnecting must not reset it");
        assert_eq!(burst("10.0.0.2".parse().unwrap()), 32);
        // Refused connections do not use up what the site has left.
        assert_eq!(burst(v6(1, 0)), 32);
        assert_eq!(burst(v6(1, 1)), 32);
        assert_eq!(burst(v6(1, 2)), 0);
        assert_eq!(burst(v6(2, 0)), 32);
        // A site regains places twice as fast as a source.
        let later = Instant::now() + HANDSHAKE_REFILL;
        assert!(rl.admit_at(v6(1, 2), 0, later).is_some());
        assert!(rl.admit_at(v6(1, 3), 0, later).is_some());
        assert!(rl.admit_at(v6(1, 4), 0, later).is_none());
    }

    #[test]
    fn many_addresses_of_one_site_leave_little_behind() {
        let rl = limiter(PendingLimits::default());
        let now = Instant::now();
        let held: Vec<_> = (0..10_000)
            .filter_map(|n| rl.admit_at(v6(1, n), 0, now))
            .collect();
        assert_eq!(held.len(), 64);
        let sizes = || {
            let counts = rl.inner.lock().unwrap();
            (counts.sources.len(), counts.sites.len())
        };
        // The last refused address stays until the next connection.
        assert_eq!(sizes(), (65, 1));
        drop(held);
        drop(rl.admit_at(ip(), 0, refilled(now)));
        assert_eq!(sizes(), (1, 0));
    }

    #[test]
    fn ipv6_sources_are_grouped_by_prefix_and_mapped_ipv4_is_ipv4() {
        let rl = limiter(PendingLimits::default());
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
        let refilled = refilled(Instant::now());
        let mut entry = Source::new();
        assert!(!entry.in_use(Instant::now()));
        assert!(entry.load.handshakes.allow(Instant::now()));
        assert!(entry.in_use(Instant::now()));
        assert!(!entry.in_use(refilled));
        entry.fails = 1;
        entry.last_failure = Instant::now();
        assert!(entry.in_use(refilled));
        assert!(!entry.in_use(refilled + FAILURE_TTL));
        entry.load.pending = 1;
        assert!(entry.in_use(refilled + FAILURE_TTL));
    }

    #[test]
    fn total_is_refused_at_random_then_entirely_and_released_on_drop() {
        let limits = PendingLimits::default();
        assert_eq!(limits.refusal(127), 0);
        assert_eq!(limits.refusal(128), 30);
        assert_eq!(limits.refusal(320), 65);
        assert_eq!(limits.refusal(512), 100);

        let rl = limiter(limits);
        let now = Instant::now();
        let mut addresses = (0..).map(|n| IpAddr::from(std::net::Ipv4Addr::from_bits(n)));
        let mut admit = |roll| rl.admit_at(addresses.next().unwrap(), roll, now);
        let mut held: Vec<_> = (0..128).map(|_| admit(0).unwrap()).collect();
        assert!(admit(29).is_none());
        while held.len() < 512 {
            held.push(admit(99).unwrap());
        }
        assert!(admit(99).is_none());
        held.truncate(127);
        assert!(admit(0).is_some());
    }

    #[test]
    fn a_server_without_connections_refuses_nobody_at_any_limit() {
        for total in 1..10 {
            let limits = PendingLimits {
                total,
                ..Default::default()
            };
            assert_eq!(limits.refusal(0), 0);
            assert_eq!(limits.refusal(total), 100);
        }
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
        Failure {
            ip: usize,
            name: Option<usize>,
        },
        Success {
            ip: usize,
            name: Option<usize>,
        },
        Connect {
            ip: usize,
        },
        /// One of the pending connections logs in or leaves.
        Settle {
            held: prop::sample::Index,
        },
    }

    /// Two IPv4 addresses, three networks of one site, and one of another.
    fn sources() -> [IpAddr; 6] {
        let other = "10.0.0.2".parse().unwrap();
        [ip(), v6(1, 0), v6(1, 1), v6(1, 2), v6(2, 0), other]
    }

    /// More names than one source can have tracked.
    const NAMES: usize = TRACKED_NAMES + 4;

    fn attempt() -> impl Strategy<Value = Attempt> {
        // The name after the last short one is too long to track.
        let name = || prop::option::weighted(0.9, 0..=NAMES);
        prop_oneof![
            3 => (0..2usize, name()).prop_map(|(ip, name)| Attempt::Failure { ip, name }),
            1 => (0..2usize, name()).prop_map(|(ip, name)| Attempt::Success { ip, name }),
            3 => (0..6usize).prop_map(|ip| Attempt::Connect { ip }),
            2 => any::<prop::sample::Index>().prop_map(|held| Attempt::Settle { held }),
        ]
    }

    proptest! {
        #[test]
        fn counts_match_the_pending_connections_and_unforgiven_failures(
            attempts in prop::collection::vec(attempt(), 0..200),
        ) {
            let ips = sources();
            let mut names: Vec<_> = (0..NAMES).map(|n| format!("user{n}")).collect();
            names.push("x".repeat(TRACKED_NAME_LEN + 1));
            let name_of = |name: Option<usize>| name.map(|n| names[n].as_str());

            let limits = PendingLimits { per_source: 2, per_site: 3, total: 6 };
            let rl = limiter(limits);
            let mut now = Instant::now();
            // Pending connections, by the index of their source.
            let mut held = Vec::<(usize, PendingGuard)>::new();
            // Failures not yet forgiven, and every short name that failed.
            let mut failures = [const { Vec::new() }; 2];
            let mut failed_names = [HashSet::new(), HashSet::new()];
            for attempt in attempts {
                // Enough for the handshake rate never to refuse a connection.
                now += HANDSHAKE_REFILL;
                match attempt {
                    Attempt::Connect { ip } => {
                        let count = |same: &dyn Fn(IpAddr) -> bool| {
                            held.iter().filter(|(ip, _)| same(ips[*ip])).count()
                        };
                        let room = held.len() < 6
                            && count(&|other| other == ips[ip]) < 2
                            && (ips[ip].is_ipv4()
                                || count(&|other| site(other) == site(ips[ip])) < 3);
                        let guard = rl.admit_at(ips[ip], 99, now);
                        prop_assert_eq!(guard.is_some(), room);
                        held.extend(guard.map(|guard| (ip, guard)));
                    }
                    Attempt::Settle { held: _ } if held.is_empty() => {}
                    Attempt::Settle { held: index } => {
                        held.swap_remove(index.index(held.len()));
                    }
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
                        .sources
                        .get(&source(ips[ip]))
                        .map_or(0, |entry| entry.fails as usize);
                    prop_assert!(fails >= failures[ip].len(), "forgave another's failures");
                    if failed_names[ip].len() <= TRACKED_NAMES {
                        prop_assert_eq!(fails, failures[ip].len());
                    }
                    prop_assert_eq!(rl.backoff(ips[ip]).is_zero(), fails == 0);
                }
                let counts = rl.inner.lock().unwrap();
                prop_assert_eq!(counts.pending as usize, held.len());
                for ip in ips {
                    let pending = counts.sources.get(&source(ip)).map_or(0, |entry| entry.load.pending);
                    let expected = held.iter().filter(|(held, _)| ips[*held] == ip).count();
                    prop_assert_eq!(pending as usize, expected);
                }
                for ip in [ips[1], ips[4]].map(|ip| site(ip).unwrap()) {
                    let pending = counts.sites.get(&ip).map_or(0, |site| site.pending);
                    let of_site = |(held, _): &&(usize, _)| site(ips[*held]) == Some(ip);
                    let expected = held.iter().filter(of_site).count();
                    prop_assert_eq!(pending as usize, expected);
                }
            }
            held.clear();
            prop_assert_eq!(rl.pending(), 0);
            drop(rl.admit_at(IpAddr::from([192, 0, 2, 1]), 0, now + FAILURE_TTL * 2));
            let counts = rl.inner.lock().unwrap();
            prop_assert_eq!((counts.sources.len(), counts.sites.len()), (1, 0));
        }
    }

    #[test]
    fn backoff_grows_then_resets() {
        let rl = Arc::new(RateLimiter::new(
            PendingLimits::default(),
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
            PendingLimits::default(),
            Duration::from_secs(1),
            Duration::from_secs(4),
        ));
        for _ in 0..10 {
            rl.record_failure(ip(), Some("alice"));
        }
        assert_eq!(rl.backoff(ip()), Duration::from_secs(4));
    }
}
