//! QUIC/HTTP-3 accept loop, shared by dev mode and the privsep worker. Auth and
//! session spawning are abstracted behind [`Backend`] so the same transport
//! drives an in-process registry (dev) or the monitor RPC client (privsep).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use bytes::Bytes;
use h3::ext::Protocol;
use http::{Method, Response, StatusCode};
use quinn::crypto::rustls::QuicServerConfig;
use quish_auth::{ChallengeResponse, ConnInfo, Registry, Verdict};
use quish_proto::single_header;
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{info, warn};

use crate::channel::{self, ForwardManager, FullStream as ReqStream};
use crate::ipc::Grant;
use crate::ratelimit::RateLimiter;
use crate::worker::MonitorClient;

#[cfg(test)]
pub(crate) mod tls_tests;

/// Outcome of one authentication attempt as the transport presents it.
pub(crate) enum AuthOutcome {
    Allow {
        grant: Grant,
        account_header: String,
        deadline: Deadline,
    },
    /// Terminal failure: an identical `401`, floored to the constant-time delay.
    Deny,
    /// A further factor is needed: reply `401` + challenge header and keep the
    /// connection up for the client's follow-up CONNECT.
    Challenge(quish_proto::Challenge),
}

/// How long a parked challenge stays resumable before it is dropped.
pub(crate) const CHALLENGE_TTL: Duration = Duration::from_secs(60);

/// Per-connection challenge state for the dev (in-process) path; the privsep
/// monitor keeps its own equivalent in `State`. Keyed by the server-assigned
/// `conn_id` and bounded to ONE pending challenge per connection, so a challenge
/// can never be resumed on another connection and the map cannot grow unbounded.
#[derive(Default)]
pub(crate) struct ChallengeStore {
    inner: Mutex<HashMap<u64, (quish_auth::ChallengeState, Instant)>>,
}

impl ChallengeStore {
    /// Park a fresh challenge for `conn_id`, replacing any prior pending one.
    pub(crate) fn insert(&self, conn_id: u64, state: quish_auth::ChallengeState) {
        self.inner
            .lock()
            .expect("challenge store poisoned")
            .insert(conn_id, (state, Instant::now()));
    }

    /// Remove and return the parked challenge IF it belongs to `conn_id`, matches
    /// `token`, and has not expired. Any mismatch consumes the entry and fails
    /// (a wrong/stale token cannot be retried against the same parked state).
    pub(crate) fn take(&self, conn_id: u64, token: &str) -> Option<quish_auth::ChallengeState> {
        let (state, created) = self
            .inner
            .lock()
            .expect("challenge store poisoned")
            .remove(&conn_id)?;
        if created.elapsed() >= CHALLENGE_TTL || state.token != token {
            return None;
        }
        Some(state)
    }

    /// Discard a pending round on disconnect or a missing answer.
    pub(crate) fn clear(&self, conn_id: u64) -> bool {
        self.inner
            .lock()
            .expect("challenge store poisoned")
            .remove(&conn_id)
            .is_some()
    }
}

/// QUIC idle timeout: reaps dead connections. Interactive shells survive it
/// because the client sends keep-alives well under this interval.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Max concurrent channels (bidi request streams) per connection.
const MAX_CHANNELS_PER_CONN: u32 = 16;
/// RFC 9114 field-section size: names + values + 32 bytes per field, including
/// pseudo-fields. A composite Authorization (<5600 bytes) leaves over 2 KiB
/// for the other CONNECT fields. Channel DATA frame limits do not apply here.
const MAX_FIELD_SECTION_SIZE: u64 = 8 * 1024;
/// A fresh connection must send its first request within this window.
const FIRST_REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// Hard ceiling on how long one auth attempt may take (guards a hung monitor).
const AUTH_DEADLINE: Duration = Duration::from_secs(30);
/// Failed auths tolerated on one connection before further attempts are cheap-
/// rejected (the connection stays up; anti-enumeration is preserved). Overridable
/// via config file / `--max-auth-fails`; this is the built-in fallback.
pub(crate) const DEFAULT_MAX_AUTH_FAILS: u32 = 6;

/// CLOCK_MONOTONIC pauses during suspend. Keep the verified absolute expiry
/// too, and check both clocks before admitting work.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Deadline {
    monotonic: Instant,
    expires_at: Option<SystemTime>,
}

impl Deadline {
    /// Anchor the shorter lifetime to monotonic time so that wall-clock
    /// rollback cannot extend a login.
    pub(crate) fn new(lifetime: Duration, expires_at: Option<SystemTime>) -> Option<Self> {
        let now = Instant::now();
        let remaining = match expires_at {
            Some(expiry) => lifetime.min(expiry.duration_since(SystemTime::now()).ok()?),
            None => lifetime,
        };
        (remaining >= Duration::from_millis(1)).then(|| Self {
            monotonic: now + remaining,
            expires_at,
        })
    }

    pub(crate) fn from_remaining(remaining: Duration, expires_at: Option<SystemTime>) -> Self {
        Self {
            monotonic: Instant::now() + remaining,
            expires_at,
        }
    }

    pub(crate) fn remaining(self) -> Duration {
        let remaining = self.monotonic.saturating_duration_since(Instant::now());
        match self.expires_at {
            Some(expiry) => {
                remaining.min(expiry.duration_since(SystemTime::now()).unwrap_or_default())
            }
            None => remaining,
        }
    }

    pub(crate) fn expired(self) -> bool {
        self.remaining().is_zero()
    }

    /// Recheck wall expiry even when idle. This only bounds drain latency;
    /// admission itself checks expiry synchronously.
    pub(crate) fn next_check(self) -> Duration {
        let remaining = self.remaining();
        if self.expires_at.is_some() {
            remaining.min(Duration::from_secs(1))
        } else {
            remaining
        }
    }

    pub(crate) async fn wait(self) {
        loop {
            let delay = self.next_check();
            if delay.is_zero() {
                return;
            }
            tokio::time::sleep(delay).await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    Allowed,
    Denied,
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Login {
    Pending { attempts: u32 },
    Verifying,
    Ready { grant: Grant, deadline: Deadline },
    Closed,
}

/// A stream accepted before commitment must not gain admission by stalling
/// its headers or waiting behind another RPC. Reserve a round without queuing.
fn begin_login(login: &watch::Sender<Login>, accepted: Login) -> Option<u32> {
    let Login::Pending { attempts } = accepted else {
        return None;
    };
    (attempts > 0
        && login.send_if_modified(|state| {
            if *state != accepted {
                return false;
            }
            *state = Login::Verifying;
            true
        }))
    .then_some(attempts)
}

/// Serialize the poll that emits FIN with the accept loop's login snapshot.
/// Pending writes release the lock without granting admission.
async fn publish_login(
    login: &watch::Sender<Login>,
    ready: Login,
    response: impl Future<Output = Result<()>>,
) -> Result<()> {
    use std::task::Poll;

    tokio::pin!(response);
    std::future::poll_fn(|cx| {
        let mut result = Poll::Pending;
        login.send_if_modified(|state| {
            result = response.as_mut().poll(cx);
            match &result {
                Poll::Pending => return false,
                Poll::Ready(Ok(())) => *state = ready,
                Poll::Ready(Err(_)) => *state = Login::Closed,
            }
            true
        });
        result
    })
    .await
}

fn h3_server() -> h3::server::Builder {
    let mut builder = h3::server::builder();
    builder
        .enable_extended_connect(true)
        .max_field_section_size(MAX_FIELD_SECTION_SIZE);
    builder
}

/// QUIC transport limits shared by dev and privsep endpoints.
pub fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("valid idle timeout")));
    t.max_concurrent_bidi_streams(MAX_CHANNELS_PER_CONN.into());
    Arc::new(t)
}

/// How auth + session spawning are satisfied.
pub enum Backend {
    /// Single-process dev mode: in-process registry, local session spawn.
    Dev {
        registry: Arc<Registry>,
        challenges: ChallengeStore,
        admission_lifetime: Duration,
    },
    /// Privsep worker: everything goes to the monitor over RPC.
    Privsep { client: Arc<MonitorClient> },
}

impl Backend {
    fn fail_delay(&self) -> Duration {
        match self {
            Self::Dev { registry, .. } => registry.fail_delay(),
            Self::Privsep { client } => client.fail_delay,
        }
    }

    async fn admit(&self, grant: Grant, deadline: Deadline) -> Result<Admission> {
        if deadline.expired() {
            return Ok(Admission::Expired);
        }
        match self {
            Self::Dev { .. } => Ok(Admission::Allowed),
            Self::Privsep { client } => client.admit(grant).await,
        }
    }

    async fn authenticate(
        &self,
        conn_id: u64,
        authorization: Option<&str>,
        answer: Option<&quish_proto::ChallengeAnswer>,
        conn: &ConnInfo,
    ) -> AuthOutcome {
        match self {
            Backend::Dev {
                registry,
                challenges,
                admission_lifetime,
            } => {
                let mut conn = conn.clone();
                // Resume a parked challenge if this request answers one.
                let authorization = if let Some(ans) = answer {
                    conn.challenge = challenges
                        .take(conn_id, &ans.token)
                        .map(|state| ChallengeResponse::new(state, ans.responses.clone()));
                    authorization.filter(|_| conn.challenge.is_some())
                } else if challenges.clear(conn_id) {
                    None
                } else {
                    authorization
                };
                match registry.authenticate(authorization, &conn).await {
                    Verdict::Allow { user, expires_at } => {
                        let Some(deadline) = Deadline::new(*admission_lifetime, expires_at) else {
                            return AuthOutcome::Deny;
                        };
                        let Some(grant) = Grant::issue(conn_id) else {
                            return AuthOutcome::Deny;
                        };
                        AuthOutcome::Allow {
                            grant,
                            account_header: quish_proto::account_header(&user),
                            deadline,
                        }
                    }
                    Verdict::Challenge { state, prompts } => {
                        let token = state.token.clone();
                        challenges.insert(conn_id, state);
                        AuthOutcome::Challenge(quish_proto::Challenge { token, prompts })
                    }
                    Verdict::Deny => AuthOutcome::Deny,
                }
            }
            Backend::Privsep { client } => client
                .authenticate(conn_id, authorization, answer, conn)
                .await
                .inspect_err(|_| {
                    tracing::debug!(failure_category = "monitor", "authentication denied")
                })
                .unwrap_or(AuthOutcome::Deny),
        }
    }

    async fn close(&self, conn_id: u64) {
        match self {
            Backend::Dev { challenges, .. } => {
                challenges.clear(conn_id);
            }
            Backend::Privsep { client } => client.close(conn_id).await,
        }
    }
}

/// Build a dev endpoint with a fresh self-signed cert; logs the fingerprint for
/// TOFU pinning. (Privsep builds its own endpoint via the signing proxy.)
pub fn dev_endpoint(listen: SocketAddr) -> Result<quinn::Endpoint> {
    let (cert_der, key) = crate::monitor::generate_identity()?;

    let fingerprint = quish_proto::cert_fingerprint(&cert_der);
    info!(%fingerprint, "server certificate SHA-256 (pin as: localhost:PORT <fingerprint>)");

    let identity =
        rustls::sign::CertifiedKey::from_der(vec![cert_der], key.into(), &quish_tls::PROVIDER)?;
    quinn::Endpoint::server(server_config(identity)?, listen).context("binding endpoint")
}

pub(crate) fn server_config(identity: rustls::sign::CertifiedKey) -> Result<quinn::ServerConfig> {
    let quic =
        QuicServerConfig::try_from(quish_tls::server(identity)?).context("quinn rustls config")?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic));
    sc.transport_config(transport_config());
    Ok(sc)
}

/// Serve until the endpoint is closed.
pub async fn run(
    endpoint: quinn::Endpoint,
    path: String,
    backend: Arc<Backend>,
    max_auth_fails: u32,
    forwards: ForwardManager,
) -> Result<()> {
    info!(addr = ?endpoint.local_addr().ok(), "quishd listening");

    let limiter = Arc::new(RateLimiter::default());
    let forwards = Arc::new(forwards);
    let next_conn = Arc::new(AtomicU64::new(1));
    while let Some(incoming) = endpoint.accept().await {
        // Per-IP connection cap: reject before the handshake if over the limit.
        let Some(guard) = limiter.admit(incoming.remote_address().ip()) else {
            incoming.refuse();
            continue;
        };
        let path = path.clone();
        let backend = backend.clone();
        let limiter = limiter.clone();
        let next_conn = next_conn.clone();
        let forwards = forwards.clone();
        tokio::spawn(async move {
            let _guard = guard; // released when the connection ends
            if let Err(e) = handle_connection(
                incoming,
                path,
                backend,
                limiter,
                next_conn,
                max_auth_fails,
                forwards,
            )
            .await
            {
                warn!(error = %e, "connection ended with error");
            }
        });
    }
    Ok(())
}

async fn handle_connection(
    incoming: quinn::Incoming,
    path: String,
    backend: Arc<Backend>,
    limiter: Arc<RateLimiter>,
    next_conn: Arc<AtomicU64>,
    max_auth_fails: u32,
    forwards: Arc<ForwardManager>,
) -> Result<()> {
    let conn = incoming
        .await
        .inspect_err(|_| tracing::debug!(failure_category = "transport", "QUIC handshake failed"))
        .context("QUIC handshake")?;
    let peer_addr = conn.remote_address();

    let mut channel_binding = [0u8; quish_proto::CHANNEL_BINDING_LEN];
    conn.export_keying_material(
        &mut channel_binding,
        quish_proto::CHANNEL_BINDING_LABEL,
        &[],
    )
    .map_err(|e| anyhow::anyhow!("exporting channel binding: {e:?}"))?;
    let conn_info = ConnInfo {
        peer_addr,
        channel_binding,
        challenge: None,
    };

    let mut h3conn = h3_server()
        .build::<h3_quinn::Connection, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await
        .context("h3 handshake")?;

    let conn_id = next_conn.fetch_add(1, Ordering::Relaxed);
    info!(%conn_id, peer = %peer_addr, "connection established");
    tracing::debug!(%conn_id, required_kx = ?quish_tls::PROVIDER.kx_groups[0].name(), "TLS policy satisfied");
    let (login, mut changes) = watch::channel(Login::Pending {
        attempts: max_auth_fails,
    });
    let context = Arc::new(Connection {
        path,
        backend,
        limiter,
        conn_info,
        conn_id: AtomicU64::new(conn_id),
        next_conn,
        login,
        forwards,
    });
    // Only admitted channels hold subscriptions after this observer goes away.
    // Malformed or incomplete requests cannot keep a drained login alive.
    let drained = async {
        let state = *changes
            .wait_for(|s| matches!(s, Login::Ready { .. } | Login::Closed))
            .await
            .expect("connection owns the sender");
        drop(changes);
        if let Login::Ready { deadline, .. } = state {
            deadline.wait().await;
            context.login.closed().await;
        }
    };
    tokio::pin!(drained);
    let mut first = true;
    let mut requests = tokio::task::JoinSet::new();
    let result = loop {
        let accepted = tokio::select! {
            biased;
            () = &mut drained => {
                // Give the final channel's DATA and FIN a chance to arrive
                // before dropping H3 (which closes QUIC immediately).
                let grace = conn.rtt() * 3 + Duration::from_millis(50);
                let _ = timeout(grace, async {
                    let _ = h3conn.shutdown(0).await;
                    conn.closed().await
                }).await;
                break Ok(());
            }
            result = h3conn.accept() => result,
            () = tokio::time::sleep(FIRST_REQUEST_DEADLINE), if first => break Ok(()),
        };
        first = false;
        match accepted {
            Ok(Some(resolver)) => {
                let accepted = *context.login.borrow();
                while requests.try_join_next().is_some() {}
                if requests.len() >= MAX_CHANNELS_PER_CONN as usize {
                    break Err(anyhow::anyhow!("too many outstanding requests"));
                }
                let context = context.clone();
                requests.spawn(async move {
                    if let Err(e) = context.handle_request(resolver, accepted).await {
                        warn!(error = %e, "request ended with error");
                    }
                });
            }
            Ok(None) => break Ok(()),
            Err(e) if e.is_h3_no_error() => break Ok(()),
            Err(e) => break Err(anyhow::anyhow!("h3 accept: {e}")),
        }
    };
    // No late task may enqueue Authenticate after Close or re-park a challenge.
    requests.shutdown().await;
    context
        .backend
        .close(context.conn_id.load(Ordering::Relaxed))
        .await;
    result
}

struct Connection {
    path: String,
    backend: Arc<Backend>,
    limiter: Arc<RateLimiter>,
    conn_info: ConnInfo,
    conn_id: AtomicU64,
    next_conn: Arc<AtomicU64>,
    login: watch::Sender<Login>,
    forwards: Arc<ForwardManager>,
}

impl Connection {
    async fn handle_request(
        &self,
        resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
        accepted: Login,
    ) -> Result<()> {
        let (req, stream) = timeout(FIRST_REQUEST_DEADLINE, resolver.resolve_request())
            .await
            .context("request headers timed out")?
            .context("resolving request")?;
        if req.method() != Method::CONNECT
            || req.extensions().get::<Protocol>() != Some(&Protocol::WEB_TRANSPORT)
            || req.uri().path() != self.path
        {
            return reject(stream, StatusCode::NOT_FOUND).await;
        }
        let headers = req.headers();
        if !quish_proto::version_supported(single_header(headers, quish_proto::HEADER_VERSION)) {
            return reject(stream, StatusCode::UPGRADE_REQUIRED).await;
        }
        match single_header(headers, quish_proto::HEADER_PURPOSE) {
            Some(quish_proto::PURPOSE_LOGIN) => {
                self.login(stream, headers, accepted, AUTH_DEADLINE).await
            }
            Some(quish_proto::PURPOSE_CHANNEL) => {
                if [
                    quish_proto::HEADER_AUTHORIZATION,
                    quish_proto::HEADER_CHALLENGE,
                    quish_proto::HEADER_CHALLENGE_RESPONSE,
                ]
                .iter()
                .any(|name| headers.contains_key(*name))
                {
                    return reject(stream, StatusCode::BAD_REQUEST).await;
                }
                let caps = quish_proto::Capabilities::parse(
                    headers
                        .get_all(quish_proto::HEADER_CAPABILITIES)
                        .iter()
                        .filter_map(|v| v.to_str().ok()),
                );
                self.channel(stream, accepted, caps).await
            }
            _ => reject(stream, StatusCode::BAD_REQUEST).await,
        }
    }

    async fn deny(&self, stream: ReqStream) -> Result<()> {
        tokio::time::sleep(self.backend.fail_delay()).await;
        reject(stream, StatusCode::UNAUTHORIZED).await
    }

    async fn login(
        &self,
        mut stream: ReqStream,
        headers: &http::HeaderMap,
        accepted: Login,
        auth_timeout: Duration,
    ) -> Result<()> {
        let Some(attempts) = begin_login(&self.login, accepted) else {
            return self.deny(stream).await;
        };
        // A login has no body. Require FIN before starting a potentially
        // expensive verification, and never let this stream become a channel.
        let fin = timeout(FIRST_REQUEST_DEADLINE, async {
            // recv_data also returns None on HEADERS; trailers are not FIN.
            matches!(stream.recv_data().await, Ok(None))
                && matches!(stream.recv_trailers().await, Ok(None))
        })
        .await;
        if !matches!(fin, Ok(true)) {
            self.login.send_replace(accepted);
            return reject(stream, StatusCode::BAD_REQUEST).await;
        }
        let ip = self.conn_info.peer_addr.ip();
        tokio::time::sleep(self.limiter.backoff(ip)).await;
        let started = Instant::now();
        let answer = single_header(headers, quish_proto::HEADER_CHALLENGE_RESPONSE)
            .and_then(quish_proto::decode_challenge_answer);
        let authorization = single_header(headers, quish_proto::HEADER_AUTHORIZATION)
            .filter(|_| !headers.contains_key(quish_proto::HEADER_CHALLENGE))
            .filter(|_| {
                !headers.contains_key(quish_proto::HEADER_CHALLENGE_RESPONSE) || answer.is_some()
            });
        let conn_id = self.conn_id.load(Ordering::Relaxed);
        let outcome = timeout(
            auth_timeout,
            self.backend
                .authenticate(conn_id, authorization, answer.as_ref(), &self.conn_info),
        )
        .await;
        if let Ok(AuthOutcome::Challenge(challenge)) = outcome {
            sleep_until(started + self.backend.fail_delay()).await;
            self.login.send_replace(accepted);
            respond_challenge(&mut stream, &challenge).await?;
            return stream.finish().await.map_err(Into::into);
        }
        let retire = !matches!(outcome, Ok(AuthOutcome::Deny));
        if let Ok(AuthOutcome::Allow {
            grant,
            account_header,
            deadline,
        }) = outcome
            && let Some(remaining) = std::num::NonZeroU128::new(deadline.remaining().as_millis())
        {
            publish_login(&self.login, Login::Ready { grant, deadline }, async {
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .header(quish_proto::HEADER_ACCOUNT, account_header)
                    .header(quish_proto::HEADER_LIFETIME_MS, remaining.to_string())
                    .body(())?;
                stream.send_response(response).await?;
                stream.finish().await?;
                Ok(())
            })
            .await?;
            self.limiter.record_success(ip);
            info!(%conn_id, "quish session authenticated");
            return Ok(());
        }

        sleep_until(started + self.backend.fail_delay()).await;
        self.limiter.record_failure(ip);
        let reset = async {
            if retire {
                // Timeout or expiry in transit: a verdict may already have
                // committed. Retire that monitor identity before permitting
                // any retry, never reset or replace a committed principal.
                self.backend.close(conn_id).await;
                let fresh = self.next_conn.fetch_add(1, Ordering::Relaxed);
                self.conn_id.store(fresh, Ordering::Relaxed);
            }
            self.login.send_replace(Login::Pending {
                attempts: attempts - 1,
            });
        };
        // A stalled monitor cannot hold the client's failure response hostage.
        let ((), result) = tokio::join!(biased; reset, reject(stream, StatusCode::UNAUTHORIZED));
        result
    }

    async fn channel(
        &self,
        mut stream: ReqStream,
        accepted: Login,
        caps: quish_proto::Capabilities,
    ) -> Result<()> {
        let Login::Ready { grant, deadline } = accepted else {
            return self.deny(stream).await;
        };
        match self.backend.admit(grant, deadline).await? {
            Admission::Denied => return self.deny(stream).await,
            Admission::Expired => return reject(stream, StatusCode::GONE).await,
            Admission::Allowed => {}
        }
        let _active = self.login.subscribe();
        if deadline.expired() {
            return reject(stream, StatusCode::GONE).await;
        }
        let mut response = Response::builder().status(StatusCode::OK);
        if let Some(value) = caps.header() {
            response = response.header(quish_proto::HEADER_CAPABILITIES, value);
        }
        stream
            .send_response(response.body(())?)
            .await
            .context("send response")?;
        channel::serve(stream, &self.backend, grant, &self.forwards, caps, deadline).await
    }
}

async fn reject(mut stream: ReqStream, status: StatusCode) -> Result<()> {
    respond(&mut stream, status).await?;
    stream.finish().await.map_err(Into::into)
}

async fn respond(stream: &mut ReqStream, status: StatusCode) -> Result<()> {
    let resp = Response::builder()
        .status(status)
        .body(())
        .expect("valid response");
    stream.send_response(resp).await.context("send response")
}

/// Reply `401` with the challenge header (base64 postcard) so the client knows to
/// run a challenge round rather than treat the `401` as a terminal failure.
async fn respond_challenge(
    stream: &mut ReqStream,
    challenge: &quish_proto::Challenge,
) -> Result<()> {
    let resp = Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            quish_proto::HEADER_CHALLENGE,
            quish_proto::encode_challenge(challenge),
        )
        .body(())
        .expect("valid response");
    stream.send_response(resp).await.context("send challenge")
}
