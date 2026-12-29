//! quish-native TOTP (RFC 6238) second factor — the first challenge / multi-round
//! auth slice.
//!
//! [`TotpBackend`] wraps a password, public-key or OIDC backend.
//! Round one runs the wrapped backend and then ALWAYS returns
//! [`Verdict::Challenge`] — with identical wording, and floored to a uniform time
//! by the registry — so it never reveals whether the first factor was accepted.
//! Round two verifies the one-time code carried in [`ConnInfo::challenge`] and
//! returns the terminal `Allow`/`Deny`. A code is accepted only when the first
//! factor also validated (carried in [`ChallengeState::pending_user`], parked
//! server-side), so a bogus user is challenged and then denied exactly like a
//! real user who fluffs the code.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use quish_proto::Prompt;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

use crate::{AuthBackend, ChallengeResponse, ChallengeState, ConnInfo, Credentials, Verdict};

/// TOTP time step in seconds (RFC 6238 / authenticator-app default).
pub const STEP_SECS: u64 = 30;
/// Number of digits in a code (authenticator-app default).
pub const DIGITS: u32 = 6;
/// Steps of clock skew tolerated on each side of "now" (±30 s).
const SKEW_STEPS: u64 = 1;

/// Wrong codes accepted without a pause, for typos and clock trouble.
const FREE_FAILURES: u32 = 4;
/// Pause after the next wrong code. Doubles with each further one, up to the cap.
/// Three valid codes in a million at four guesses an hour take years to hit.
const FIRST_PAUSE: Duration = Duration::from_secs(30);
const MAX_PAUSE: Duration = Duration::from_secs(15 * 60);
/// Forget failures after this long without another.
const FAILURE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// HMAC digest selected at enrollment, never by the login request.
#[derive(Clone, Copy, Debug)]
pub enum Algorithm {
    Sha1,
    Sha256,
}

impl Algorithm {
    /// Prefix for the server's `algorithm:BASE32` record.
    pub fn tag(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }
}

impl std::str::FromStr for Algorithm {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        [Self::Sha1, Self::Sha256]
            .into_iter()
            .find(|algorithm| s.eq_ignore_ascii_case(algorithm.tag()))
            .ok_or("expected sha1 or sha256")
    }
}

/// A TOTP enrollment. Never infer the digest from the key length.
#[derive(Clone)]
pub struct Secret {
    algorithm: Algorithm,
    key: zeroize::Zeroizing<Vec<u8>>,
}

impl Secret {
    /// Read a server record. Untagged base32 is always legacy HMAC-SHA1.
    pub fn parse(record: &str) -> Option<Self> {
        let record = record.trim();
        let (algorithm, encoded) = match record.split_once(':') {
            Some((tag, encoded)) => (tag.parse().ok()?, encoded),
            None => (Algorithm::Sha1, record),
        };
        let key = decode_base32_secret(encoded)?;
        if key.is_empty() {
            return None;
        }
        Some(Self {
            algorithm,
            key: key.into(),
        })
    }

    /// Wrap a previously decoded legacy key.
    pub fn sha1(key: Vec<u8>) -> Self {
        Self {
            algorithm: Algorithm::Sha1,
            key: key.into(),
        }
    }

    /// Generate a fresh OS-random key as long as the digest (RFC 6238 §5.1).
    pub fn generate(algorithm: Algorithm) -> Result<Self, getrandom::Error> {
        let len = match algorithm {
            Algorithm::Sha1 => 20,
            Algorithm::Sha256 => 32,
        };
        let mut key = vec![0; len];
        getrandom::fill(&mut key)?;
        Ok(Self {
            algorithm,
            key: key.into(),
        })
    }

    /// The untagged key for the `secret` parameter of an authenticator URI.
    pub fn base32(&self) -> String {
        encode_base32_secret(&self.key)
    }

    fn code(&self, step: u64, digits: u32) -> u32 {
        match self.algorithm {
            Algorithm::Sha1 => hotp::<Hmac<Sha1>>(&self.key, step, digits),
            Algorithm::Sha256 => hotp::<Hmac<Sha256>>(&self.key, step, digits),
        }
    }

    /// Current six-digit code for cross-checking an enrollment.
    pub fn current_code(&self) -> u32 {
        self.code(now_unix() / STEP_SECS, DIGITS)
    }

    /// Return the matching counter, not the server's counter, for replay checks.
    /// Prefer the newest match if two codes coincide within the skew window.
    pub fn matching_step(&self, code: u32, unix_secs: u64) -> Option<u64> {
        let step = unix_secs / STEP_SECS;
        (step.saturating_sub(SKEW_STEPS)..=step + SKEW_STEPS)
            .rev()
            .find(|&counter| self.code(counter, DIGITS) == code)
    }
}

const BASE32: base32::Encoding = base32::RFC4648_NOPAD.with_ignore_case();

/// Decode a base32 (RFC 4648, no padding, case-insensitive) shared secret as
/// enrolled in an authenticator app. `None` if it is not valid base32, which
/// includes impossible lengths and nonzero trailing bits.
pub fn decode_base32_secret(secret: &str) -> Option<Vec<u8>> {
    BASE32.decode(secret.trim()).ok()
}

/// Base32-encode a raw secret (RFC 4648, no padding) — the enrollment form an
/// authenticator app expects and [`decode_base32_secret`] reads back.
pub fn encode_base32_secret(secret: &[u8]) -> String {
    BASE32.encode(secret)
}

/// One HOTP value (RFC 4226) for `counter` over `secret`.
fn hotp<M: Mac + KeyInit>(secret: &[u8], counter: u64, digits: u32) -> u32 {
    // HMAC keys are variable-length, so `new_from_slice` never rejects.
    let mut mac = M::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let hs = mac.finalize().into_bytes();
    let offset = (hs[hs.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(hs[offset]) & 0x7f) << 24)
        | (u32::from(hs[offset + 1]) << 16)
        | (u32::from(hs[offset + 2]) << 8)
        | u32::from(hs[offset + 3]);
    bin % 10u32.pow(digits)
}

/// The current code for a raw legacy HMAC-SHA1 key.
pub fn current_code(secret: &[u8]) -> u32 {
    hotp::<Hmac<Sha1>>(secret, now_unix() / STEP_SECS, DIGITS)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A 128-bit opaque challenge token, hex-encoded. Sourced from the OS CSPRNG.
/// The token is a secondary check only — the primary binding is the server's
/// per-connection state map keyed by the server-assigned `conn_id` — but it is
/// unguessable so a stale/foreign token never matches.
fn new_token() -> Option<String> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).ok()?;
    Some(format!("{:032x}", u128::from_be_bytes(buf)))
}

type SecretResolver = dyn Fn(&str) -> Option<Secret> + Send + Sync;

/// What one enrolled secret has been used for. Every login name that reaches the
/// secret shares this, so an alias gets neither a second use nor more guesses.
#[derive(Default)]
struct Usage {
    last_step: Option<u64>,
    /// Wrong codes since the last login, and when the latest one was.
    failures: Option<(u32, Instant)>,
}

impl Usage {
    fn pause(failures: u32) -> Duration {
        match failures.checked_sub(FREE_FAILURES + 1) {
            None => Duration::ZERO,
            Some(doublings) => (FIRST_PAUSE * (1 << doublings.min(16))).min(MAX_PAUSE),
        }
    }

    fn paused(&self, now: Instant) -> bool {
        self.failures
            .is_some_and(|(count, last)| now.duration_since(last) < Self::pause(count))
    }

    /// Only a correct first factor gets here, so strangers cannot cause a pause.
    fn record_failure(&mut self, user: &str, now: Instant) {
        let count = self
            .failures
            .map_or(0, |(count, _)| count)
            .saturating_add(1);
        self.failures = Some((count, now));
        let pause = Self::pause(count);
        if !pause.is_zero() {
            tracing::warn!(
                %user,
                failures = count,
                pause_secs = pause.as_secs(),
                "repeated wrong one-time codes after a correct password or key"
            );
        }
    }
}

/// Reuse and guessing limits, one per monitor and shared across login methods.
pub struct Verifier {
    secret_for: Box<SecretResolver>,
    /// Keyed by a digest of the enrolled secret.
    usage: std::sync::Mutex<std::collections::HashMap<[u8; 32], Usage>>,
}

impl Verifier {
    pub fn new(
        resolve: impl Fn(&str) -> Option<Secret> + Send + Sync + 'static,
    ) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            secret_for: Box::new(resolve),
            usage: Default::default(),
        })
    }

    fn complete(&self, resp: &ChallengeResponse) -> Verdict {
        self.complete_at(resp, now_unix(), Instant::now())
    }

    fn complete_at(&self, resp: &ChallengeResponse, unix: u64, now: Instant) -> Verdict {
        let (Some(user), [answer]) = (&resp.state.pending_user, resp.responses.as_slice()) else {
            return Verdict::Deny;
        };
        if answer.len() != DIGITS as usize || !answer.bytes().all(|b| b.is_ascii_digit()) {
            return Verdict::Deny;
        }
        let Some(secret) = (self.secret_for)(user) else {
            return Verdict::Deny;
        };
        let step = answer
            .parse()
            .ok()
            .and_then(|code| secret.matching_step(code, unix));

        // Check and count under one lock, or parallel guesses would all be free.
        let mut usage = self.usage.lock().expect("TOTP cache poisoned");
        let oldest = (unix / STEP_SECS).saturating_sub(SKEW_STEPS);
        usage.retain(|_, used| {
            used.last_step.is_some_and(|last| last >= oldest)
                || used
                    .failures
                    .is_some_and(|(_, last)| now.duration_since(last) < FAILURE_TTL)
        });
        let used = usage
            .entry(Sha256::digest(&*secret.key).into())
            .or_default();
        // Even a correct code waits. Not counting it keeps the pause from growing.
        if used.paused(now) {
            return Verdict::Deny;
        }
        let Some(step) = step else {
            used.record_failure(user, now);
            return Verdict::Deny;
        };
        // Do not consume a valid code for an expired first factor.
        let expires_at = resp.state.expires_at;
        if expires_at.is_some_and(|expiry| expiry <= SystemTime::now()) {
            return Verdict::Deny;
        }
        if used.last_step.is_some_and(|last| last >= step) {
            return Verdict::Deny;
        }
        *used = Usage {
            last_step: Some(step),
            failures: None,
        };
        drop(usage);
        tracing::debug!(totp_digest = secret.algorithm.tag(), "TOTP factor verified");
        Verdict::Allow {
            user: user.clone(),
            expires_at,
        }
    }
}

/// A challenge-capable second-factor backend. See the module docs.
pub struct TotpBackend {
    inner: Box<dyn AuthBackend>,
    verifier: std::sync::Arc<Verifier>,
}

impl TotpBackend {
    pub fn new(inner: Box<dyn AuthBackend>, verifier: std::sync::Arc<Verifier>) -> Self {
        Self { inner, verifier }
    }

    fn open_challenge(first: Verdict, factor: crate::FirstFactor) -> Verdict {
        let (pending_user, expires_at) = match first {
            Verdict::Allow { user, expires_at } => (Some(user), expires_at),
            _ => (None, None),
        };
        let Some(token) = new_token() else {
            return Verdict::Deny;
        };
        Verdict::Challenge {
            state: ChallengeState {
                token,
                pending_user,
                expires_at,
                factor,
            },
            prompts: vec![Prompt {
                message: "TOTP code: ".into(),
                echo: false,
            }],
        }
    }
}

#[async_trait::async_trait]
impl AuthBackend for TotpBackend {
    fn name(&self) -> &'static str {
        "totp"
    }

    fn supports(&self, creds: &Credentials) -> bool {
        self.inner.supports(creds)
    }

    async fn authenticate(&self, conn: &ConnInfo, creds: &Credentials) -> Verdict {
        // Round two: a parked challenge is being answered.
        if let Some(resp) = &conn.challenge {
            let verifier = self.verifier.clone();
            let reply = resp.clone();
            return tokio::task::spawn_blocking(move || verifier.complete(&reply))
                .await
                .unwrap_or(Verdict::Deny);
        }
        // Round one: run the first factor, then ALWAYS challenge. The outcome of
        // the first factor is hidden in the (server-side) `pending_user`; the
        // client sees an identical challenge either way.
        Self::open_challenge(self.inner.authenticate(conn, creds).await, creds.factor())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DevInsecureBackend;
    use proptest::prelude::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use zeroize::Zeroizing;

    fn conn() -> ConnInfo {
        ConnInfo {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            channel_binding: [0u8; 32],
            challenge: None,
        }
    }

    fn creds(user: &str) -> Credentials {
        Credentials::Password {
            username: user.to_string(),
            password: Zeroizing::new("pw".to_string()),
        }
    }

    /// Fixed 20-byte secret ("12345678901234567890"), the RFC 6238 test key.
    fn secret() -> Vec<u8> {
        b"12345678901234567890".to_vec()
    }

    fn backend() -> TotpBackend {
        TotpBackend::new(
            Box::new(DevInsecureBackend::new("alice".into())),
            Verifier::new(|_| Some(Secret::sha1(secret()))),
        )
    }

    fn answer(state: ChallengeState, code: &str) -> ConnInfo {
        ConnInfo {
            challenge: Some(ChallengeResponse {
                state,
                responses: vec![Zeroizing::new(code.to_string())],
            }),
            ..conn()
        }
    }

    #[test]
    fn hotp_matches_rfc4226_vectors() {
        // RFC 4226 Appendix D test values for the shared "12345678901234567890".
        let s = Secret::sha1(secret());
        assert_eq!(s.code(0, DIGITS), 755224);
        assert_eq!(s.code(1, DIGITS), 287082);
        assert_eq!(s.code(9, DIGITS), 520489);
    }

    #[test]
    fn totp_matches_rfc6238_appendix_b() {
        // ASCII "1234567890..." extended to the respective digest lengths.
        let sha1 = Secret::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n").unwrap();
        let sha256 =
            Secret::parse("sha256:GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA").unwrap();
        for (secs, expected_sha1, expected_sha256) in [
            (59, 94_287_082, 46_119_246),
            (1_111_111_109, 7_081_804, 68_084_774),
            (1_111_111_111, 14_050_471, 67_062_674),
            (1_234_567_890, 89_005_924, 91_819_424),
            (2_000_000_000, 69_279_037, 90_698_825),
            (20_000_000_000, 65_353_130, 77_737_706),
        ] {
            let step = secs / STEP_SECS;
            assert_eq!(sha1.code(step, 8), expected_sha1);
            assert_eq!(sha256.code(step, 8), expected_sha256);
            assert_eq!(
                sha256.matching_step(expected_sha256 % 1_000_000, secs),
                Some(step)
            );
        }
    }

    #[test]
    fn only_a_sha256_tag_selects_sha256_even_for_a_32_byte_key() {
        let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let legacy = Secret::parse(key).unwrap();
        let sha1 = Secret::parse(&format!("sha1:{key}")).unwrap();
        let sha256 = Secret::parse(&format!("sha256:{key}")).unwrap();
        assert_eq!(legacy.code(1, DIGITS), sha1.code(1, DIGITS));
        assert_eq!(legacy.matching_step(119246, 59), None);
        assert_eq!(sha256.matching_step(legacy.code(1, DIGITS), 59), None);
    }

    #[test]
    fn malformed_records_are_not_legacy_enrollments() {
        for record in [
            "",
            "sha1:",
            "sha256:",
            "sha512:MY",
            "sha256:sha1:MY",
            ":MY",
            "sha256:!",
            "MZ",
            "MZXW6Y",
        ] {
            assert!(Secret::parse(record).is_none());
        }
    }

    #[test]
    fn skew_returns_the_original_step_and_expires_after_one_step() {
        let s = Secret::parse("sha1:gezdgnbvgy3tqojqgezdgnbvgy3tqojq").unwrap();
        assert_eq!(s.matching_step(287082, 0), Some(1));
        assert_eq!(s.matching_step(287082, 89), Some(1));
        assert_eq!(s.matching_step(287082, 90), None);
    }

    #[tokio::test]
    async fn round_one_always_challenges_valid_user() {
        let v = backend().authenticate(&conn(), &creds("alice")).await;
        match v {
            Verdict::Challenge { state, prompts } => {
                assert_eq!(state.pending_user.as_deref(), Some("alice"));
                assert_eq!(prompts.len(), 1);
                assert!(!prompts[0].echo, "code prompt must be echo-off");
            }
            other => panic!("expected challenge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn round_one_challenges_bogus_user_identically() {
        // A user the first factor rejects still gets a challenge; the ONLY
        // difference is server-side pending_user (never sent to the client).
        let v = backend().authenticate(&conn(), &creds("mallory")).await;
        match v {
            Verdict::Challenge { state, prompts } => {
                assert_eq!(state.pending_user, None);
                assert_eq!(prompts.len(), 1);
                assert!(!prompts[0].echo);
            }
            other => panic!("expected challenge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn correct_code_for_valid_user_allows() {
        let code = format!("{:06}", current_code(&secret()));
        let state = ChallengeState {
            token: "t".into(),
            factor: crate::FirstFactor::Password,
            expires_at: None,
            pending_user: Some("alice".into()),
        };
        let v = backend()
            .authenticate(&answer(state, &code), &creds("alice"))
            .await;
        assert_eq!(
            v,
            Verdict::Allow {
                user: "alice".into(),
                expires_at: None,
            }
        );
    }

    #[tokio::test]
    async fn wrong_code_for_valid_user_denies() {
        let state = ChallengeState {
            token: "t".into(),
            factor: crate::FirstFactor::Password,
            expires_at: None,
            pending_user: Some("alice".into()),
        };
        let v = backend()
            .authenticate(&answer(state, "1000000"), &creds("alice"))
            .await;
        assert_eq!(v, Verdict::Deny);
    }

    #[tokio::test]
    async fn correct_code_but_bogus_user_denies() {
        // Anti-enumeration: even a correct code cannot log in a user whose first
        // factor failed (pending_user == None).
        let code = format!("{:06}", current_code(&secret()));
        let state = ChallengeState {
            token: "t".into(),
            factor: crate::FirstFactor::Password,
            expires_at: None,
            pending_user: None,
        };
        let v = backend()
            .authenticate(&answer(state, &code), &creds("mallory"))
            .await;
        assert_eq!(v, Verdict::Deny);
    }

    const UNIX: u64 = 1_111_111_109;

    fn reply(user: &str, code: u32) -> ChallengeResponse {
        ChallengeResponse {
            state: ChallengeState {
                token: "t".into(),
                factor: crate::FirstFactor::Password,
                expires_at: None,
                pending_user: (!user.is_empty()).then(|| user.into()),
            },
            responses: vec![Zeroizing::new(format!("{code:06}"))],
        }
    }

    fn allowed(verdict: Verdict) -> bool {
        matches!(verdict, Verdict::Allow { .. })
    }

    #[test]
    fn wrong_codes_pause_an_account_for_growing_but_bounded_time() {
        let verifier = Verifier::new(|_| Some(Secret::sha1(secret())));
        let good = Secret::sha1(secret()).code(UNIX / STEP_SECS, DIGITS);
        let wrong = (good + 1) % 1_000_000;
        let start = Instant::now();
        let guess = |user, code, at| allowed(verifier.complete_at(&reply(user, code), UNIX, at));

        // A failed first factor never counts, whatever code follows it.
        for _ in 0..100 {
            assert!(!guess("", wrong, start));
        }
        let mut now = start;
        for _ in 0..FREE_FAILURES {
            assert!(!guess("alice", wrong, now));
        }
        for pause in [30, 60, 120, 240, 480, 900, 900] {
            assert!(!guess("alice", wrong, now));
            let end = now + Duration::from_secs(pause);
            // Neither a correct code nor another name gets through, and trying
            // does not extend the pause.
            for user in ["alice", "ALICE"] {
                assert!(!guess(user, good, end - Duration::from_millis(1)));
            }
            now = end;
        }
        // After the pause the right code works and clears the history.
        assert!(guess("alice", good, now));
        for _ in 0..FREE_FAILURES {
            assert!(!guess("alice", wrong, now));
        }
        let usage = verifier.usage.lock().unwrap();
        assert!(!usage.values().next().unwrap().paused(now));
    }

    #[test]
    fn a_code_is_single_use_across_names_and_replays_are_not_guesses() {
        let verifier = Verifier::new(|_| Some(Secret::sha1(secret())));
        let good = Secret::sha1(secret()).code(UNIX / STEP_SECS, DIGITS);
        let now = Instant::now();
        assert!(allowed(verifier.complete_at(
            &reply("alice", good),
            UNIX,
            now
        )));
        for _ in 0..=FREE_FAILURES {
            for user in ["alice", "alias"] {
                assert!(!allowed(verifier.complete_at(
                    &reply(user, good),
                    UNIX,
                    now
                )));
            }
        }
        let next = UNIX + STEP_SECS;
        let code = Secret::sha1(secret()).code(next / STEP_SECS, DIGITS);
        assert!(allowed(verifier.complete_at(
            &reply("alice", code),
            next,
            now
        )));
    }

    /// A guess after `wait` seconds.
    #[derive(Clone, Debug)]
    struct Guess {
        wait: u64,
        user: &'static str,
        /// The code from two steps ago up to two steps ahead, or a wrong one.
        step: Option<u64>,
    }

    fn guess() -> impl Strategy<Value = Guess> {
        let wait = prop_oneof![
            6 => Just(0),
            4 => 0..40u64,
            2 => 0..1000u64,
            1 => Just(FAILURE_TTL.as_secs()),
        ];
        let user = prop::sample::select(vec!["alice", "ALICE", "bobby"]);
        (wait, user, prop::option::of(0..=4u64)).prop_map(|(wait, user, step)| Guess {
            wait,
            user,
            step,
        })
    }

    /// What one secret has been used for, in seconds since the start.
    #[derive(Default)]
    struct Expected {
        last_step: Option<u64>,
        failures: u32,
        failed_at: u64,
    }

    proptest! {
        #[test]
        fn codes_work_once_and_failures_pause_only_their_own_secret(
            guesses in prop::collection::vec(guess(), 0..60),
        ) {
            // "alice" and "ALICE" share a secret.
            let secret = |user: &str| Secret::sha1(user.to_ascii_lowercase().repeat(4).into());
            let verifier = Verifier::new(move |user| Some(secret(user)));
            let start = Instant::now();
            let mut elapsed = 0;
            let mut expected = <[Expected; 2]>::default();
            for Guess { wait, user, step } in guesses {
                elapsed += wait;
                let current = (UNIX + elapsed) / STEP_SECS;
                let valid = [current + 1, current, current - 1]
                    .map(|step| (step, secret(user).code(step, DIGITS)));
                let code = match step {
                    Some(step) => secret(user).code(current - 2 + step, DIGITS),
                    None => (0..).find(|code| valid.iter().all(|(_, v)| v != code)).unwrap(),
                };
                let used = &mut expected[usize::from(user == "bobby")];
                if elapsed - used.failed_at >= FAILURE_TTL.as_secs() {
                    used.failures = 0;
                }
                // 30 s after the fifth failure, then double, up to 15 min.
                let paused = used.failures > 4
                    && elapsed - used.failed_at < (30 << (used.failures - 5).min(5)).min(900);
                let step = valid.iter().find(|(_, v)| *v == code).map(|(step, _)| *step);
                let verdict = verifier.complete_at(
                    &reply(user, code),
                    UNIX + elapsed,
                    start + Duration::from_secs(elapsed),
                );
                if !paused && step.is_some() && step > used.last_step {
                    let user = user.into();
                    prop_assert_eq!(verdict, Verdict::Allow { user, expires_at: None });
                    used.last_step = step;
                    used.failures = 0;
                } else {
                    prop_assert_eq!(verdict, Verdict::Deny);
                    // Neither a replay nor a code during a pause is a guess.
                    if !paused && step.is_none() {
                        used.failures += 1;
                        used.failed_at = elapsed;
                    }
                }
            }
        }
    }

    #[test]
    fn accounts_pause_independently_and_old_failures_are_forgotten() {
        let key = |user: &str| Secret::sha1(user.as_bytes().repeat(4));
        let verifier = Verifier::new(move |user| Some(key(user)));
        let now = Instant::now();
        let code = |user| key(user).code(UNIX / STEP_SECS, DIGITS);
        for _ in 0..=FREE_FAILURES {
            verifier.complete_at(&reply("alice", (code("alice") + 1) % 1_000_000), UNIX, now);
        }
        assert!(!allowed(verifier.complete_at(
            &reply("alice", code("alice")),
            UNIX,
            now
        )));
        assert!(allowed(verifier.complete_at(
            &reply("bobby", code("bobby")),
            UNIX,
            now
        )));
        let later = UNIX + FAILURE_TTL.as_secs();
        verifier.complete_at(&reply("bobby", 0), later, now + FAILURE_TTL);
        let usage = verifier.usage.lock().unwrap();
        let alice: [u8; 32] = Sha256::digest(&*key("alice").key).into();
        assert!(!usage.contains_key(&alice));
    }
}
