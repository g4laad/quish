//! quish authentication: the `AuthBackend` plugin trait, credential types, and
//! the registry that owns the anti-enumeration contract.
//!
//! Adding an auth method = a new module implementing [`AuthBackend`] + one line
//! wiring it into the server's registry. Backends never shape failures: the
//! [`Registry`] parses the `Authorization` header once, dispatches to the first
//! backend that `supports()` the credential, and forces every failure through an
//! identical, constant-time-floored `Deny` so nothing can be enumerated.

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::{Duration, SystemTime},
};

use anyhow::Context as _;
use base64::prelude::{BASE64_STANDARD, Engine};
use tokio::time::Instant;
use zeroize::Zeroizing;

pub mod oidc;
pub mod pubkey;
pub mod totp;

#[cfg(feature = "pam")]
pub mod pam;

/// Per-connection facts a backend may need. `channel_binding` is the 32-byte
/// TLS exporter output (see `quish_proto::CHANNEL_BINDING_LABEL`) that ties a
/// pubkey token to this exact TLS session.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    pub peer_addr: SocketAddr,
    pub channel_binding: [u8; 32],
    /// Set only on a challenge follow-up round: the server-held state parked at
    /// the end of the previous round plus the client's responses. `None` on a
    /// first (round-one) attempt. A challenge-capable backend inspects this to
    /// decide whether to open a fresh challenge or complete a parked one.
    pub challenge: Option<ChallengeResponse>,
}

/// A credential parsed from the `Authorization` header.
pub enum Credentials {
    /// HTTP Basic → PAM password.
    Password {
        username: String,
        password: Zeroizing<String>,
    },
    /// HTTP Bearer → signed, channel-bound pubkey token.
    SignedToken(pubkey::Token),
    /// Explicitly tagged, channel-bound user proof.
    Proof(std::sync::Arc<pubkey::proof::Proof>),
    /// HTTP Bearer carrying a compact JWT (contains `.`) — OIDC.
    Jwt(String),
}

/// First-factor assurance parked by the monitor, never taken from a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstFactor {
    Password,
    Ed25519,
    P384,
    Composite,
    Oidc,
}

impl FirstFactor {
    fn algorithm(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Ed25519 => "ssh-ed25519",
            Self::P384 => "ecdsa-sha2-nistp384",
            Self::Composite => "ssh-mldsa44-ed25519",
            Self::Oidc => "oidc-ed25519",
        }
    }
}

impl Credentials {
    fn factor(&self) -> FirstFactor {
        match self {
            Self::Password { .. } => FirstFactor::Password,
            Self::Proof(proof) if proof.is_composite() => FirstFactor::Composite,
            Self::Proof(_) => FirstFactor::P384,
            Self::SignedToken(_) => FirstFactor::Ed25519,
            Self::Jwt(_) => FirstFactor::Oidc,
        }
    }
}

/// The outcome of an authentication attempt. `Allow` carries the *authenticated*
/// identity — the server binds this to the connection, never a client-supplied
/// username.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<U = String> {
    Allow {
        user: U,
        /// Exclusive deadline for new channels from the verified credential.
        /// `None` leaves only the server's admission lifetime in effect.
        expires_at: Option<SystemTime>,
    },
    /// A further factor is required before a terminal verdict. `state` is parked
    /// server-side (keyed by connection) and `prompts` is sent to the client,
    /// which answers on a follow-up round. Emitted identically for valid and
    /// invalid first-factor input, so it leaks nothing about account existence;
    /// the registry still floors its outward timing (see [`Registry::authenticate`]).
    Challenge {
        state: ChallengeState,
        prompts: Vec<quish_proto::Prompt>,
    },
    Deny,
}

/// Challenge state parked between rounds. Held ONLY server-side (the registry's
/// owner keeps a per-connection map keyed by `conn_id`, bounded + TTL'd), so a
/// client can never resume another connection's challenge. The client sees only
/// the opaque [`token`](Self::token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeState {
    /// Opaque handle echoed to the client and back; the server matches it against
    /// the parked state for this connection before completing the round.
    pub token: String,
    /// The identity to bind on success, IF the first factor validated; `None`
    /// otherwise. Never sent to the client — this is what keeps a challenge for a
    /// bogus user indistinguishable from one for a real user.
    pub pending_user: Option<String>,
    /// Original verified expiry, never refreshed from a challenge response.
    pub expires_at: Option<SystemTime>,
    pub factor: FirstFactor,
}

/// A client's answer to a parked [`ChallengeState`], assembled server-side from
/// the follow-up request. `responses` line up with the round's prompts.
#[derive(Clone)]
pub struct ChallengeResponse {
    pub state: ChallengeState,
    pub responses: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for ChallengeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the secret responses (they are one-time codes / factors).
        f.debug_struct("ChallengeResponse")
            .field("state", &self.state)
            .field(
                "responses",
                &format_args!("<{} redacted>", self.responses.len()),
            )
            .finish()
    }
}

impl ChallengeResponse {
    /// Assemble from a wire answer: plain response strings are wrapped in
    /// `Zeroizing` so they are scrubbed on drop. Lets callers (the server) build
    /// a response without depending on `zeroize` themselves.
    pub fn new(state: ChallengeState, responses: Vec<String>) -> Self {
        Self {
            state,
            responses: responses.into_iter().map(Zeroizing::new).collect(),
        }
    }
}

/// An authentication method. Object-safe + async via `async_trait`.
#[async_trait::async_trait]
pub trait AuthBackend: Send + Sync {
    /// Stable identifier, for config + logging.
    fn name(&self) -> &'static str;
    /// Whether this backend handles the given credential kind.
    fn supports(&self, creds: &Credentials) -> bool;
    /// Verify the credential. Must not vary its timing or output by failure cause;
    /// the registry enforces the outward-facing floor regardless.
    async fn authenticate(&self, conn: &ConnInfo, creds: &Credentials) -> Verdict;
}

/// Operator policy applied to every successful authentication, centralized in
/// the registry so a policy denial is indistinguishable from any other failure
/// (identical verdict, same constant-time floor).
///
/// Semantics (sshd-like): `deny_users` always wins, and [`AccountRegistry`] extends
/// it to every name sharing a denied UID; a non-empty `allow_users`
/// is an exhaustive allowlist. Requiring a composite proof never grants access
/// to an otherwise excluded user.
#[derive(Debug, Clone, Default)]
pub struct UserPolicy {
    pub allow_users: Vec<String>,
    pub deny_users: Vec<String>,
    /// Reject every other credential for these authenticated accounts.
    pub require_composite_users: Vec<String>,
}
impl UserPolicy {
    fn permits(&self, user: &str, composite: bool) -> bool {
        !self.deny_users.iter().any(|u| u == user)
            && (self.allow_users.is_empty() || self.allow_users.iter().any(|u| u == user))
            && (composite || !self.require_composite_users.iter().any(|u| u == user))
    }
}

/// A local login name and the numeric identity checked by account policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
}

/// Resolves a login name to its UID, or to `None` if there is no such account.
pub type AccountLookup = fn(&str) -> anyhow::Result<Option<u32>>;

/// Whether to allow a login, once decided.
pub type Decision = Pin<Box<dyn Future<Output = bool> + Send>>;

/// Whether host policy lets an account log in from an address. The factor tells
/// which checks the credential already passed.
pub type AccountCheck = fn(String, IpAddr, FirstFactor) -> Decision;

/// A monitor must never commit a name-only verdict or resolve the name again
/// between checking UID-based policy and committing the login.
pub struct AccountRegistry {
    registry: Registry,
    lookup: AccountLookup,
    composite_uids: HashSet<u32>,
    account_check: Option<AccountCheck>,
}

impl AccountRegistry {
    /// Ask the host's account policy about every verified login.
    pub fn with_account_check(mut self, check: AccountCheck) -> Self {
        self.account_check = Some(check);
        self
    }

    /// Raw verdict for the privileged monitor. The worker applies the delay floor.
    pub async fn verdict(&self, authorization: Option<&str>, conn: &ConnInfo) -> Verdict<Account> {
        self.registry
            .evaluate(authorization, conn, async |name, factor| {
                // NSS may block. Unresolved users cannot own a login, even if
                // the proof is composite or there are no protected accounts.
                let lookup = self.lookup;
                let denied = self.registry.policy.deny_users.clone();
                let account = tokio::task::spawn_blocking(move || {
                    let uid = lookup(&name).ok()??;
                    // Another name for a denied account is still that account.
                    // Denied names need not exist, now or at startup, but a
                    // failed lookup cannot rule out that this is one of them.
                    for user in &denied {
                        match lookup(user) {
                            Ok(id) if id != Some(uid) => {}
                            Ok(_) => return None,
                            Err(error) => {
                                tracing::warn!(%user, %error, "cannot check deny_users; refusing a login");
                                return None;
                            }
                        }
                    }
                    Some(Account { name, uid })
                })
                .await
                .ok()??;
                if let Some(check) = self.account_check
                    && !check(account.name.clone(), conn.peer_addr.ip(), factor).await
                {
                    return None;
                }
                let composite = factor == FirstFactor::Composite;
                (composite || !self.composite_uids.contains(&account.uid)).then_some(account)
            })
            .await
    }
}

/// How long every refusal and challenge takes at least, so that its timing says
/// nothing about the cause. The client openly chooses how to log in, so this may
/// depend on that choice, but never on a result or an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailDelay {
    /// PAM modules delay only wrong passwords, which must not show.
    pub password: Duration,
    pub other: Duration,
}

impl FailDelay {
    pub fn of(self, authorization: Option<&str>) -> Duration {
        if is_password(authorization) {
            self.password
        } else {
            self.other
        }
    }
}

impl From<Duration> for FailDelay {
    fn from(delay: Duration) -> Self {
        Self {
            password: delay,
            other: delay,
        }
    }
}

/// The compiled-in set of backends + the centralized failure contract.
pub struct Registry {
    backends: Vec<Box<dyn AuthBackend>>,
    fail_delay: FailDelay,
    policy: UserPolicy,
}

impl Registry {
    /// Build a registry. `fail_delay` is the constant-time floor every failure is
    /// padded to (mask backend timing differences, e.g. PAM vs a fast reject).
    /// `policy` filters otherwise-successful authentications by account name.
    /// Monitors running sessions as local users also need [`Self::with_account_ids`].
    pub fn new(
        backends: Vec<Box<dyn AuthBackend>>,
        fail_delay: impl Into<FailDelay>,
        policy: UserPolicy,
    ) -> Self {
        Self {
            backends,
            fail_delay: fail_delay.into(),
            policy,
        }
    }

    /// Bind each successful login to a UID and protect every alias of a
    /// composite-required account. Fail startup if a configured name is missing.
    pub fn with_account_ids(self, lookup: AccountLookup) -> anyhow::Result<AccountRegistry> {
        let composite_uids = self
            .policy
            .require_composite_users
            .iter()
            .map(|user| lookup(user)?.with_context(|| format!("no such user: {user}")))
            .collect::<anyhow::Result<_>>()?;
        Ok(AccountRegistry {
            registry: self,
            lookup,
            composite_uids,
            account_check: None,
        })
    }

    /// Parse the `Authorization` header, dispatch, and enforce anti-enumeration:
    /// every non-success (missing/garbled header, unsupported scheme, backend
    /// deny, OR an intermediate challenge) blocks until `started + fail_delay`,
    /// so neither the terminal `Deny` nor a `Challenge` round leaks timing. Only
    /// a successful `Allow` returns without the floor.
    pub async fn authenticate(&self, authorization: Option<&str>, conn: &ConnInfo) -> Verdict {
        let started = Instant::now();
        let verdict = self.verdict(authorization, conn).await;
        if !matches!(verdict, Verdict::Allow { .. }) {
            // Pad every non-success (terminal `Deny` AND intermediate `Challenge`)
            // to the floor. Backends already returned; timing carries no signal —
            // and flooring the challenge too keeps a slow first factor (e.g. PAM)
            // from leaking account existence on the non-terminal round.
            tokio::time::sleep_until(started + self.fail_delay.of(authorization)).await;
        }
        verdict
    }

    /// Raw name-only verdict, without the timing floor. Use [`AccountRegistry`]
    /// instead when running sessions as local users.
    pub async fn verdict(&self, authorization: Option<&str>, conn: &ConnInfo) -> Verdict {
        self.evaluate(authorization, conn, async |name, _| Some(name))
            .await
    }

    async fn evaluate<U>(
        &self,
        authorization: Option<&str>,
        conn: &ConnInfo,
        resolve: impl AsyncFnOnce(String, FirstFactor) -> Option<U>,
    ) -> Verdict<U> {
        let Some(creds) = parse_authorization(authorization) else {
            return denied("malformed", None, None);
        };
        // A follow-up cannot change the algorithm credited to round one.
        let factor = creds.factor();
        if let Some(reply) = &conn.challenge
            && reply.state.factor != factor
        {
            return denied("challenge", Some(factor), None);
        }
        let Some(backend) = self.backends.iter().find(|b| b.supports(&creds)) else {
            return denied("unsupported", Some(factor), None);
        };
        let (user, expires_at) = match backend.authenticate(conn, &creds).await {
            Verdict::Allow { user, expires_at } => (user, expires_at),
            Verdict::Challenge { state, prompts } => return Verdict::Challenge { state, prompts },
            Verdict::Deny => return denied("verification", Some(factor), None),
        };
        let composite = factor == FirstFactor::Composite;
        if !self.policy.permits(&user, composite) {
            return denied("policy", Some(factor), Some(&user));
        }
        let name = user.clone();
        let Some(user) = resolve(user, factor).await else {
            return denied("policy", Some(factor), Some(&name));
        };
        // Account lookup may have blocked past the verified expiry.
        if expires_at.is_some_and(|expiry| expiry <= SystemTime::now()) {
            return denied("expired", Some(factor), Some(&name));
        }
        tracing::info!(
            user = name,
            auth_algorithm = factor.algorithm(),
            backend = backend.name(),
            mfa = conn.challenge.is_some(),
            "authentication accepted"
        );
        Verdict::Allow { user, expires_at }
    }

    /// The constant-time failure floor (for callers applying it themselves).
    pub fn fail_delay(&self) -> FailDelay {
        self.fail_delay
    }
}

/// Record a refusal for the operator only; the client's response never differs.
/// Pass `user` only after the credential was verified: people type passwords
/// into the name field.
fn denied<U>(
    failure_category: &'static str,
    factor: Option<FirstFactor>,
    user: Option<&str>,
) -> Verdict<U> {
    tracing::info!(
        failure_category,
        auth_algorithm = factor.map(FirstFactor::algorithm),
        user,
        "authentication denied"
    );
    Verdict::Deny
}

/// Parse an `Authorization` header value into structured [`Credentials`].
/// `None` for anything we don't understand — the registry treats it as failure.
fn parse_authorization(header: Option<&str>) -> Option<Credentials> {
    let header = header?;
    if let Some(rest) = header.strip_prefix(BASIC) {
        let decoded = Zeroizing::new(BASE64_STANDARD.decode(rest.trim()).ok()?);
        let s = std::str::from_utf8(&decoded).ok()?;
        let (user, pass) = s.split_once(':')?;
        Some(Credentials::Password {
            username: user.to_string(),
            password: Zeroizing::new(pass.to_string()),
        })
    } else if let Some(rest) = header.strip_prefix("Bearer ") {
        let rest = rest.trim();
        if let Some(encoded) = rest.strip_prefix(pubkey::proof::PREFIX) {
            Some(Credentials::Proof(std::sync::Arc::new(
                pubkey::proof::Proof::parse(encoded)?,
            )))
        } else if rest.contains('.') {
            Some(Credentials::Jwt(rest.to_string()))
        } else {
            Some(Credentials::SignedToken(pubkey::parse_token(rest)?))
        }
    } else {
        None
    }
}

/// Whether the client chose to log in with a password.
pub fn is_password(authorization: Option<&str>) -> bool {
    authorization.is_some_and(|header| header.starts_with(BASIC))
}

/// The local name that credentials claim, before anything is verified. `None`
/// for malformed credentials and for bearer tokens, whose name is a signed claim.
pub fn claimed_user(authorization: Option<&str>) -> Option<String> {
    match parse_authorization(authorization)? {
        Credentials::Password { username, .. } => Some(username),
        Credentials::SignedToken(token) => Some(token.username),
        Credentials::Proof(proof) => Some(proof.username.clone()),
        Credentials::Jwt(_) => None,
    }
}

/// How a header with a password starts.
const BASIC: &str = "Basic ";

/// Build an `Authorization: Basic ...` value (client side).
pub fn basic_header(username: &str, password: &str) -> String {
    // Size both buffers up front so growth cannot leave discarded secret copies.
    let mut plain = Zeroizing::new(String::with_capacity(username.len() + 1 + password.len()));
    plain.push_str(username);
    plain.push(':');
    plain.push_str(password);

    let mut header = String::with_capacity(BASIC.len() + plain.len().div_ceil(3) * 4);
    header.push_str(BASIC);
    BASE64_STANDARD.encode_string(plain.as_bytes(), &mut header);
    header
}

/// Build an `Authorization: Bearer ...` value from a token blob (client side).
pub fn bearer_header(token_b64: &str) -> String {
    format!("Bearer {token_b64}")
}

/// Dev-mode backend: accepts *any* password for one fixed username, so that local
/// tests need neither root nor PAM. Only `quishd --dev-insecure-user` uses it, and
/// that mode serves sessions as the current user.
#[derive(Debug)]
pub struct DevInsecureBackend {
    user: String,
}

impl DevInsecureBackend {
    pub fn new(user: String) -> Self {
        Self { user }
    }
}

#[async_trait::async_trait]
impl AuthBackend for DevInsecureBackend {
    fn name(&self) -> &'static str {
        "dev-insecure"
    }

    fn supports(&self, creds: &Credentials) -> bool {
        matches!(creds, Credentials::Password { .. })
    }

    async fn authenticate(&self, _conn: &ConnInfo, creds: &Credentials) -> Verdict {
        match creds {
            Credentials::Password { username, .. } if *username == self.user => Verdict::Allow {
                user: self.user.clone(),
                expires_at: None,
            },
            _ => Verdict::Deny,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn conn() -> ConnInfo {
        ConnInfo {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            channel_binding: [0u8; 32],
            challenge: None,
        }
    }

    #[test]
    fn basic_header_roundtrips_through_parser() {
        let header = basic_header("alice", "s3cret");
        let creds = parse_authorization(Some(&header)).unwrap();
        match creds {
            Credentials::Password { username, password } => {
                assert_eq!(username, "alice");
                assert_eq!(&*password, "s3cret");
            }
            _ => panic!("expected password"),
        }
    }

    #[test]
    fn garbage_header_is_none() {
        assert!(parse_authorization(Some("Bogus xyz")).is_none());
        assert!(parse_authorization(Some("Basic !!!notbase64")).is_none());
        assert!(parse_authorization(None).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn every_failure_pads_to_the_floor() {
        let reg = Registry::new(
            vec![Box::new(DevInsecureBackend::new("alice".into()))],
            Duration::from_millis(500),
            UserPolicy::default(),
        );
        // No header at all: still floored (paused clock makes this exact + instant).
        let start = Instant::now();
        assert_eq!(reg.authenticate(None, &conn()).await, Verdict::Deny);
        assert_eq!(start.elapsed(), Duration::from_millis(500));
    }

    #[tokio::test(start_paused = true)]
    async fn failure_delay_depends_only_on_the_kind_of_credential() {
        let delay = FailDelay {
            password: Duration::from_secs(4),
            other: Duration::from_secs(1),
        };
        let backend = || Box::new(DevInsecureBackend::new("alice".into()));
        let verifier = totp::Verifier::new(|_| None);
        let second_factor = Box::new(totp::TotpBackend::new(backend(), verifier));
        for backend in [backend() as Box<dyn AuthBackend>, second_factor] {
            let registry = Registry::new(vec![backend], delay, UserPolicy::default());
            for (header, seconds) in [
                (Some(basic_header("mallory", "x")), 4),
                (Some("Basic !!!".into()), 4),
                (Some(bearer_header("a.b.c")), 1),
                (Some(bearer_header("garbage")), 1),
                (None, 1),
            ] {
                let start = Instant::now();
                let verdict = registry.authenticate(header.as_deref(), &conn()).await;
                assert!(!matches!(verdict, Verdict::Allow { .. }));
                assert_eq!(start.elapsed(), Duration::from_secs(seconds), "{header:?}");
            }
        }
    }

    #[tokio::test]
    async fn dev_backend_allows_matching_user_any_password() {
        let reg = Registry::new(
            vec![Box::new(DevInsecureBackend::new("alice".into()))],
            Duration::from_millis(0),
            UserPolicy::default(),
        );
        let h = basic_header("alice", "whatever");
        assert_eq!(
            reg.authenticate(Some(&h), &conn()).await,
            Verdict::Allow {
                user: "alice".into(),
                expires_at: None,
            }
        );
        let wrong = basic_header("mallory", "whatever");
        assert_eq!(reg.authenticate(Some(&wrong), &conn()).await, Verdict::Deny);
    }
    #[test]
    fn policy_permits_semantics() {
        // (allow_users, deny_users, user, expected)
        let cases: &[(&[&str], &[&str], &str, bool)] = &[
            (&[], &[], "anyone", true),
            (&["alice"], &[], "alice", true),
            (&["alice"], &[], "bob", false),
            (&["alice"], &["alice"], "alice", false),
            (&[], &["bob"], "alice", true),
        ];
        for (allow, deny, user, expected) in cases {
            let policy = UserPolicy {
                allow_users: allow.iter().map(|s| s.to_string()).collect(),
                deny_users: deny.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            };
            assert_eq!(
                policy.permits(user, false),
                *expected,
                "allow={allow:?} deny={deny:?} user={user}"
            );
        }
    }

    #[tokio::test]
    async fn policy_denied_user_gets_plain_deny() {
        // A user the backend authenticates, but the allowlist excludes: the raw
        // `verdict()` must fold the `Allow` into an indistinguishable `Deny`.
        let reg = Registry::new(
            vec![Box::new(DevInsecureBackend::new("dave".into()))],
            Duration::from_millis(0),
            UserPolicy {
                allow_users: vec!["alice".into()],
                ..Default::default()
            },
        );
        let h = basic_header("dave", "whatever");
        assert_eq!(reg.verdict(Some(&h), &conn()).await, Verdict::Deny);
    }

    #[tokio::test(start_paused = true)]
    async fn policy_denial_is_floored() {
        // A policy denial must be padded to the same constant-time floor as any
        // other failure, so it is indistinguishable through `authenticate()`.
        let reg = Registry::new(
            vec![Box::new(DevInsecureBackend::new("dave".into()))],
            Duration::from_millis(500),
            UserPolicy {
                allow_users: vec!["alice".into()],
                ..Default::default()
            },
        );
        let h = basic_header("dave", "whatever");
        let start = Instant::now();
        assert_eq!(reg.authenticate(Some(&h), &conn()).await, Verdict::Deny);
        assert_eq!(start.elapsed(), Duration::from_millis(500));
    }

    fn composite_policy() -> UserPolicy {
        UserPolicy {
            require_composite_users: vec!["alice".into()],
            ..Default::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn composite_minimum_denies_password_at_the_failure_floor() {
        let reg = Registry::new(
            vec![Box::new(DevInsecureBackend::new("alice".into()))],
            Duration::from_millis(500),
            composite_policy(),
        );
        let h = basic_header("alice", "whatever");
        let start = Instant::now();
        assert_eq!(reg.authenticate(Some(&h), &conn()).await, Verdict::Deny);
        assert_eq!(start.elapsed(), Duration::from_millis(500));
    }

    #[tokio::test]
    async fn composite_minimum_covers_the_parked_user_after_valid_totp() {
        const SECRET: &[u8] = b"12345678901234567890";
        let reg = Registry::new(
            vec![Box::new(totp::TotpBackend::new(
                Box::new(DevInsecureBackend::new("alice".into())),
                totp::Verifier::new(|_| Some(totp::Secret::sha1(SECRET.to_vec()))),
            ))],
            Duration::ZERO,
            composite_policy(),
        );
        let mut conn = conn();
        let h = basic_header("alice", "whatever");
        let Verdict::Challenge { state, .. } = reg.verdict(Some(&h), &conn).await else {
            panic!("must issue the usual challenge");
        };
        let code = format!("{:06}", totp::current_code(SECRET));
        conn.challenge = Some(ChallengeResponse::new(state, vec![code]));
        let switched = basic_header("bob", "whatever");
        assert_eq!(reg.verdict(Some(&switched), &conn).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn composite_minimum_covers_uid_aliases_and_fails_closed_on_lookup_errors() {
        fn lookup(name: &str) -> anyhow::Result<Option<u32>> {
            match name {
                "alice" | "alias" => Ok(Some(1000)),
                "bob" => Ok(Some(1001)),
                _ => anyhow::bail!("unresolved account"),
            }
        }
        for (name, expected) in [
            ("alias", Verdict::Deny),
            ("unknown", Verdict::Deny),
            (
                "bob",
                Verdict::Allow {
                    user: Account {
                        name: "bob".into(),
                        uid: 1001,
                    },
                    expires_at: None,
                },
            ),
        ] {
            let reg = Registry::new(
                vec![Box::new(DevInsecureBackend::new(name.into()))],
                Duration::ZERO,
                composite_policy(),
            )
            .with_account_ids(lookup)
            .unwrap();
            let h = basic_header(name, "whatever");
            assert_eq!(reg.verdict(Some(&h), &conn()).await, expected, "{name}");
        }
    }

    #[tokio::test]
    async fn denied_account_is_denied_under_every_name() {
        fn lookup(name: &str) -> anyhow::Result<Option<u32>> {
            match name {
                "root" | "toor" => Ok(Some(0)),
                "alice" => Ok(Some(1000)),
                "ghost" => Ok(None),
                _ => anyhow::bail!("directory unavailable"),
            }
        }
        // A denied name without an account must not block anyone else.
        let policy = UserPolicy {
            deny_users: vec!["ghost".into(), "root".into()],
            ..Default::default()
        };
        for (name, allowed) in [("root", false), ("toor", false), ("alice", true)] {
            let registry = Registry::new(
                vec![Box::new(DevInsecureBackend::new(name.into()))],
                Duration::ZERO,
                policy.clone(),
            )
            .with_account_ids(lookup)
            .unwrap();
            let header = basic_header(name, "pw");
            let verdict = registry.verdict(Some(&header), &conn()).await;
            assert_eq!(matches!(verdict, Verdict::Allow { .. }), allowed, "{name}");
        }
        // This name may be another one for `alice`.
        let policy = UserPolicy {
            deny_users: vec!["unresolvable".into()],
            ..Default::default()
        };
        let registry = Registry::new(
            vec![Box::new(DevInsecureBackend::new("alice".into()))],
            Duration::ZERO,
            policy,
        )
        .with_account_ids(lookup)
        .unwrap();
        let header = basic_header("alice", "pw");
        assert_eq!(
            registry.verdict(Some(&header), &conn()).await,
            Verdict::Deny
        );
    }

    #[tokio::test]
    async fn local_login_requires_a_uid_even_without_composite_policy() {
        let registry = Registry::new(
            vec![Box::new(DevInsecureBackend::new("alice".into()))],
            Duration::ZERO,
            UserPolicy::default(),
        )
        .with_account_ids(|_| Ok(None))
        .unwrap();
        let header = basic_header("alice", "pw");
        assert_eq!(
            registry.verdict(Some(&header), &conn()).await,
            Verdict::Deny
        );
    }

    /// Accepts every credential as one user.
    struct Any(&'static str);
    #[async_trait::async_trait]
    impl AuthBackend for Any {
        fn name(&self) -> &'static str {
            "any"
        }
        fn supports(&self, _: &Credentials) -> bool {
            true
        }
        async fn authenticate(&self, _: &ConnInfo, _: &Credentials) -> Verdict {
            Verdict::Allow {
                user: self.0.into(),
                expires_at: None,
            }
        }
    }

    #[tokio::test]
    async fn account_policy_covers_every_login() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let key = bearer_header(&pubkey::sign_token(&key, "alice", &[0; 32], 42));
        let jwt = bearer_header("a.b.c");
        let password = basic_header("alice", "pw");
        // Refuse by origin, so the check must receive the real peer.
        let checks: [(AccountCheck, bool, bool); 3] = [
            (
                |user, peer, _| Box::pin(async move { user == "alice" && peer.is_loopback() }),
                true,
                true,
            ),
            (
                |_, peer, _| Box::pin(async move { !peer.is_loopback() }),
                false,
                false,
            ),
            (
                |_, _, factor| Box::pin(async move { factor == FirstFactor::Password }),
                false,
                true,
            ),
        ];
        for (check, others, by_password) in checks {
            let backend = Box::new(Any("alice"));
            let registry = Registry::new(vec![backend], Duration::ZERO, Default::default())
                .with_account_ids(|_| Ok(Some(1000)))
                .unwrap()
                .with_account_check(check);
            for (header, allowed) in [(&key, others), (&jwt, others), (&password, by_password)] {
                let verdict = registry.verdict(Some(header), &conn()).await;
                assert_eq!(matches!(verdict, Verdict::Allow { .. }), allowed);
            }
        }
    }

    #[test]
    fn bearer_with_dots_parses_as_jwt() {
        // A compact JWT is three base64url segments joined by two dots.
        let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2ln";
        let creds = parse_authorization(Some(&bearer_header(jwt))).unwrap();
        match creds {
            Credentials::Jwt(raw) => assert_eq!(raw, jwt),
            _ => panic!("expected Jwt"),
        }
    }

    #[test]
    fn dotless_bearer_parses_as_signed_token() {
        // A minted pubkey token is standard-base64 postcard — never contains a dot,
        // so it must still route to the SignedToken arm.
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let blob = pubkey::sign_token(&signing, "alice", &[0u8; 32], 42);
        assert!(!blob.contains('.'), "pubkey blob must be dotless: {blob}");
        let creds = parse_authorization(Some(&bearer_header(&blob))).unwrap();
        match creds {
            Credentials::SignedToken(tok) => assert_eq!(tok.username, "alice"),
            _ => panic!("expected SignedToken"),
        }
    }

    #[tokio::test]
    async fn jwt_without_oidc_backend_denies() {
        // No backend `supports` a Jwt credential, so dispatch falls through to Deny.
        let reg = Registry::new(
            vec![Box::new(DevInsecureBackend::new("alice".into()))],
            Duration::from_millis(0),
            UserPolicy::default(),
        );
        let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2ln";
        assert_eq!(
            reg.verdict(Some(&bearer_header(jwt)), &conn()).await,
            Verdict::Deny
        );
    }
}
