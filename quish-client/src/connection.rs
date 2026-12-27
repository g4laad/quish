//! One QUIC connection and its HTTP/3 driver. Only login handles credentials.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use h3::ext::Protocol;
use http::{HeaderValue, Request, StatusCode};
use quish_proto::{Capabilities, ChannelOpen, single_header};
use tokio::{task::JoinSet, time::Instant};
use tracing::info;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Target, connect,
    known_hosts::Host,
    mux::{self, Kind},
    prompt,
};
use quish_client::{Admission, Channel, ChannelReader, ChannelWriter, Connection};

type Requests = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct Transport {
    endpoint: quinn::Endpoint,
    transport: quinn::Connection,
}

/// The sole owner. Operations borrow `channels`, never the shutdown handle.
pub(crate) struct Driver {
    channels: Direct,
    task: JoinSet<h3::error::ConnectionError>,
}

pub(crate) struct Direct {
    socket: Transport,
    requests: Requests,
    request: Request<()>,
    admission: Admission,
}

/// Waiting for a sent close takes three probe timeouts, normally far less.
const CLOSE_GRACE: Duration = Duration::from_secs(1);

impl Driver {
    pub(crate) async fn connect(
        target: &Target,
        credentials: mux::Credentials<'_>,
    ) -> Result<(Self, Arc<Host>)> {
        let shared = matches!(credentials, mux::Credentials::Bootstrap(_));
        let host_key = socket_target(&target.host, target.port);
        let addrs: Vec<_> = tokio::net::lookup_host(&host_key)
            .await
            .context("resolving host")?
            .collect();
        ensure!(!addrs.is_empty(), "no address for {host_key}");
        let uri = format!("https://{host_key}{}", target.path);
        let host = || Host::for_target(&host_key);
        let approve = async |host: &str, fp: &str| {
            if shared {
                // A detached master asks on the initiating terminal.
                mux::approve(host, fp)
            } else {
                prompt::accept_host(host, fp).await
            }
        };
        let name = target.host.as_str();
        let (endpoint, addr, first) = reach(&addrs, name, host, connect::HANDSHAKE_TIMEOUT).await?;
        let (transport, host) = establish(&endpoint, addr, name, first, approve).await?;
        info!(%addr, "connected");

        let request = build_connect_request(uri)?;
        let connected = Instant::now();
        // Typing a password takes any time, and the server does not wait for it.
        let (kind, secret) = credentials.read(&target.user).await?;
        let (transport, host) =
            if connected.elapsed() < connect::LOGIN_WINDOW && transport.close_reason().is_none() {
                (transport, host)
            } else {
                reconnect(&endpoint, addr, name, transport, &host).await?
            };
        let authorization = build_authorization(&target.user, kind, &secret, &transport)?;
        let driver = Self::authenticate(
            Transport {
                endpoint,
                transport,
            },
            &host,
            request,
            authorization,
            shared.then_some(target.user.as_str()),
        )
        .await?;
        Ok((driver, host))
    }

    async fn authenticate(
        socket: Transport,
        host: &Host,
        request: Request<()>,
        authorization: HeaderValue,
        shared_user: Option<&str>,
    ) -> Result<Self> {
        let (mut driver, mut requests) = h3::client::builder()
            .enable_extended_connect(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(socket.transport.clone()))
            .await
            .context("h3 handshake")?;
        // JoinSet aborts the driver if the owner is cancelled, including mid-login.
        let mut task = JoinSet::new();
        let stopped = tokio::sync::watch::Sender::new(false);
        let mut goaway = Some(stopped.clone());
        task.spawn(async move {
            use h3::ConnectionState;
            // GOAWAY forbids new requests, not delivery of outstanding responses.
            std::future::poll_fn(|cx| {
                let result = driver.poll_close(cx);
                if driver.is_closing()
                    && let Some(stop) = goaway.take()
                {
                    stop.send_replace(true);
                }
                result
            })
            .await
        });
        let (earliest, deadline) =
            match login(&mut requests, host, &request, authorization, shared_user).await {
                Ok(bounds) => bounds,
                Err(error) => {
                    drop(requests);
                    let _ = task.join_next().await;
                    return Err(error);
                }
            };
        Ok(Self {
            channels: Direct {
                socket,
                requests,
                request,
                admission: Admission::with_stop(earliest, deadline, stopped),
            },
            task,
        })
    }

    pub(crate) fn channels(&self) -> &Direct {
        &self.channels
    }

    pub(crate) async fn run(
        self,
        operation: impl AsyncFnOnce(&Direct) -> Result<i32>,
    ) -> Result<i32> {
        let result = operation(self.channels()).await;
        let endpoint = self.channels.socket.endpoint.clone();
        let closed = self.shutdown().await;
        if result.is_err() {
            // The remote command only ends early if the server hears from us.
            // Quinn sends the close in the background, and we may exit first.
            let _ = tokio::time::timeout(CLOSE_GRACE, endpoint.wait_idle()).await;
        }
        let status = result?;
        if status == 0 {
            closed?;
        }
        Ok(status)
    }

    pub(crate) async fn shutdown(self) -> Result<()> {
        let Self { channels, mut task } = self;
        // The last SendRequest wakes wait_idle. Keep the endpoint through the join.
        drop(channels.requests);
        let closed = task
            .join_next()
            .await
            .context("missing connection driver")??;
        if !closed.is_h3_no_error() {
            return Err(closed).context("connection driver failed");
        }
        Ok(())
    }
}

/// A finished handshake and the trust it was checked against.
type Handshake = (Result<quinn::Connection>, Arc<Host>);

/// How long one of several addresses may take, so that a dead one does not use
/// up the time of the others.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(10);

/// Try each address until a server answers. Whatever it answers is the result:
/// moving on after a wrong certificate would let the network pick the server.
async fn reach(
    addrs: &[SocketAddr],
    name: &str,
    host: impl Fn() -> Result<Host>,
    limit: Duration,
) -> Result<(quinn::Endpoint, SocketAddr, Handshake)> {
    let end = Instant::now() + limit;
    let mut failure = anyhow::anyhow!("no address");
    for (index, &addr) in addrs.iter().enumerate() {
        let left = end.saturating_duration_since(Instant::now());
        let others = (addrs.len() - index - 1) as u32;
        let share = if others == 0 {
            left
        } else {
            (left / (others + 1)).min(ADDRESS_TIMEOUT)
        };
        let endpoint = match connect::endpoint(addr) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                failure = error;
                continue;
            }
        };
        let host = Arc::new(host()?);
        let result = handshake(&endpoint, addr, name, &host, share).await;
        match result {
            Err(error) if !host.presented() => {
                info!("{error:#}");
                failure = error;
            }
            result => return Ok((endpoint, addr, (result, host))),
        }
    }
    if addrs.len() > 1 {
        failure = failure.context(format!("none of {} addresses answered", addrs.len()));
    }
    Err(failure)
}

/// Let the user approve an unknown certificate. That may take any time, so ask
/// between two handshakes, never during one.
async fn establish(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    name: &str,
    (first, host): Handshake,
    approve: impl AsyncFnOnce(&str, &str) -> bool,
) -> Result<(quinn::Connection, Arc<Host>)> {
    let error = match first {
        Ok(transport) => return Ok((transport, host)),
        Err(error) => error,
    };
    let Some((key, fp)) = host.unknown() else {
        return Err(error);
    };
    ensure!(approve(key, fp).await, "host key not accepted for {key}");
    let host = Arc::new(host.enroll()?);
    let transport = handshake(endpoint, addr, name, &host, connect::HANDSHAKE_TIMEOUT).await?;
    Ok((transport, host))
}

/// Replace a connection that may be too old for a login. Nothing was sent on it
/// yet, so this cannot repeat a login.
async fn reconnect(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    name: &str,
    old: quinn::Connection,
    host: &Host,
) -> Result<(quinn::Connection, Arc<Host>)> {
    let code = h3::error::Code::H3_NO_ERROR.value();
    old.close(quinn::VarInt::from_u64(code)?, b"");
    let host = Arc::new(host.reconnect()?);
    let transport = handshake(endpoint, addr, name, &host, connect::HANDSHAKE_TIMEOUT)
        .await
        .context("reconnecting after the prompt")?;
    Ok((transport, host))
}

async fn handshake(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    name: &str,
    host: &Arc<Host>,
    limit: Duration,
) -> Result<quinn::Connection> {
    let started = std::time::Instant::now();
    let connecting = endpoint
        .connect_with(connect::config(host.clone())?, addr, name)
        .context("starting connection")?;
    let transport = tokio::time::timeout(limit, connecting)
        .await
        .unwrap_or(Err(quinn::ConnectionError::TimedOut))
        .inspect_err(|_| tracing::debug!(failure_category = "transport", "QUIC handshake failed"))
        .with_context(|| format!("transport connection to {addr} failed"))?;
    if tracing::enabled!(tracing::Level::DEBUG) {
        // Snapshot Quinn before H3 starts. These are UDP payload counters,
        // including retransmissions, not a count of TLS message bytes.
        let elapsed = started.elapsed();
        let stats = transport.stats();
        tracing::debug!(
            required_kx = ?quish_tls::PROVIDER.kx_groups[0].name(),
            handshake_us = elapsed.as_micros(),
            udp_tx_bytes = stats.udp_tx.bytes,
            udp_rx_bytes = stats.udp_rx.bytes,
            "TLS policy satisfied"
        );
    }
    Ok(transport)
}

/// The server measured the remaining lifetime sometime between sending the
/// final login request and receiving its reply. Stop opening at the upper
/// bound; use the lower bound only to explain a racing transport shutdown.
async fn login(
    requests: &mut Requests,
    host: &Host,
    base: &Request<()>,
    authorization: HeaderValue,
    shared_user: Option<&str>,
) -> Result<(Instant, Instant)> {
    let mut answer = None;
    for round in 0..=MAX_CHALLENGE_ROUNDS {
        let req = login_request(base, &authorization, answer.take());
        // A password or challenge prompt may outlast the rotation window.
        let pending = host.before_login()?;
        let sent = Instant::now();
        let mut stream = requests
            .send_request(req)
            .await
            .context("transport interrupted while sending login CONNECT")?;
        stream.finish().await.context("finishing login request")?;
        let resp = stream
            .recv_response()
            .await
            .context("transport interrupted awaiting login response")?;
        let received = Instant::now();
        if matches!(resp.status(), StatusCode::OK | StatusCode::UNAUTHORIZED) {
            ensure!(
                stream.recv_data().await?.is_none(),
                "unexpected login response body"
            );
            ensure!(
                stream.recv_trailers().await?.is_none(),
                "unexpected login trailers"
            );
        }
        match resp.status() {
            StatusCode::OK => {
                if let Some(user) = shared_user {
                    ensure!(
                        single_header(resp.headers(), quish_proto::HEADER_ACCOUNT)
                            == Some(quish_proto::account_header(user).as_str()),
                        "authenticated account does not match shared login"
                    );
                }
                let lifetime = login_lifetime(resp.headers())?;
                let deadline = received
                    .checked_add(lifetime)
                    .context("login lifetime overflow")?;
                if let Some(login) = pending {
                    login.confirm()?;
                }
                info!(challenge_rounds = round, "session authenticated");
                return Ok((sent + lifetime, deadline));
            }
            StatusCode::UNAUTHORIZED if round < MAX_CHALLENGE_ROUNDS => {
                let challenge = single_header(resp.headers(), quish_proto::HEADER_CHALLENGE)
                    .and_then(quish_proto::decode_challenge)
                    .ok_or_else(authentication_failed)?;
                let read = async |prompt: &quish_proto::Prompt| {
                    if shared_user.is_some() {
                        mux::challenge(prompt)
                    } else {
                        read_prompt(prompt).await
                    }
                };
                answer = Some(build_challenge_answer(challenge, read).await?);
                // Another connection would need a new challenge and a new code.
                ensure!(
                    received.elapsed() < CHALLENGE_TTL,
                    "the answer came too late: a server's question expires after {} seconds; \
                     log in again",
                    CHALLENGE_TTL.as_secs()
                );
            }
            StatusCode::UNAUTHORIZED => return Err(authentication_failed()),
            StatusCode::UPGRADE_REQUIRED => bail!(
                "server rejected our protocol version (quish-version {}); client/server mismatch",
                quish_proto::PROTOCOL_VERSION
            ),
            StatusCode::GONE => bail!("login expired"),
            s => bail!("server rejected login: HTTP {s}"),
        }
    }
    Err(authentication_failed())
}

fn login_lifetime(headers: &http::HeaderMap) -> Result<Duration> {
    single_header(headers, quish_proto::HEADER_LIFETIME_MS)
        .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .map(Duration::from_millis)
        .context("missing or invalid login lifetime")
}

/// Only a failure while sending the opening frame can leave a remote
/// operation running. CONNECT and negotiation failures precede that frame.
#[derive(Debug)]
pub(crate) struct OpenOutcomeUnknown;

impl std::fmt::Display for OpenOutcomeUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sending ChannelOpen; outcome unknown")
    }
}

impl Connection for Direct {
    async fn closed(&self) {
        let reason = self.socket.transport.closed().await;
        // A graceful close can follow GOAWAY before a slow local reader
        // consumes buffered QUIC data. Let each stream report its own FIN
        // or truncation; only unexpected connection loss aborts every pump.
        if matches!(&reason, quinn::ConnectionError::ApplicationClosed(app)
            if app.error_code.into_inner() == h3::error::Code::H3_NO_ERROR.value())
            && self.admission.is_expired()
        {
            std::future::pending::<()>().await;
        }
    }

    fn admission(&self) -> &Admission {
        &self.admission
    }

    /// Negotiate before sending the opening frame. In particular, a peer
    /// without transactional uploads could truncate on seeing WriteFile.
    async fn open_channel(&self, open: &ChannelOpen) -> Result<Channel> {
        let requested = Capabilities {
            upload_end: matches!(open, ChannelOpen::WriteFile { .. }),
            exec_stdin_eof: matches!(open, ChannelOpen::Exec { .. }),
        };
        ensure!(!self.admission.is_expired(), "login expired");
        let req = channel_request(&self.request, requested);
        let connect = async {
            let mut stream = self
                .requests
                .clone()
                .send_request(req)
                .await
                .with_context(|| {
                    self.admission
                        .error("transport interrupted while sending channel CONNECT")
                })?;
            let resp = stream.recv_response().await.with_context(|| {
                self.admission
                    .error("transport interrupted awaiting channel response")
            })?;
            Ok::<_, anyhow::Error>((stream, resp))
        };
        let (stream, resp) = tokio::select! {
            biased;
            _ = self.admission.expired() => bail!("login expired"),
            result = connect => result?,
        };
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::GONE => {
                self.admission.expire();
                bail!("login expired");
            }
            s => bail!("server rejected channel: HTTP {s}"),
        }
        let caps = negotiate(requested, resp.headers())?;
        let (send, recv) = stream.split();
        let mut writer = ChannelWriter::direct(send);
        ensure!(!self.admission.is_expired(), "login expired");
        writer.send(open).await.context(OpenOutcomeUnknown)?;
        Ok((
            writer,
            ChannelReader::direct(recv, self.admission.clone()),
            caps,
        ))
    }
}

fn authentication_failed() -> anyhow::Error {
    tracing::debug!(failure_category = "authentication", "session rejected");
    anyhow::anyhow!("authentication failed")
}

/// The resolver, TOFU pin key and CONNECT authority must agree on IPv6 brackets.
fn socket_target(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn build_authorization(
    user: &str,
    kind: Kind,
    secret: &[u8],
    transport: &quinn::Connection,
) -> Result<HeaderValue> {
    match kind {
        Kind::Oidc => sensitive(quish_auth::bearer_header(std::str::from_utf8(secret)?)),
        Kind::Key => {
            let mut binding = Zeroizing::new([0u8; quish_proto::CHANNEL_BINDING_LEN]);
            transport
                .export_keying_material(&mut binding[..], quish_proto::CHANNEL_BINDING_LABEL, &[])
                .map_err(|e| anyhow::anyhow!("exporting channel binding: {e:?}"))?;
            let token = Zeroizing::new(quish_auth::pubkey::build_token(secret, user, &binding)?);
            sensitive(quish_auth::bearer_header(&token))
        }
        Kind::Password => sensitive(quish_auth::basic_header(user, std::str::from_utf8(secret)?)),
    }
}

fn sensitive(value: String) -> Result<HeaderValue> {
    // Challenge rounds share this allocation; wipe it with the last header.
    let bytes = Bytes::from_owner(Zeroizing::new(value.into_bytes()));
    let mut header = HeaderValue::from_maybe_shared(bytes).context("invalid credential header")?;
    header.set_sensitive(true);
    Ok(header)
}

/// h3's Protocol enum is closed. The secret path and version header identify
/// quish within Extended CONNECT using WEB_TRANSPORT.
fn build_connect_request(uri: String) -> Result<Request<()>> {
    Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri)
        .header(quish_proto::HEADER_VERSION, quish_proto::PROTOCOL_VERSION)
        .extension(Protocol::WEB_TRANSPORT)
        .body(())
        .context("building CONNECT request")
}

fn login_request(
    base: &Request<()>,
    authorization: &HeaderValue,
    answer: Option<HeaderValue>,
) -> Request<()> {
    let mut req = base.clone();
    req.headers_mut().insert(
        quish_proto::HEADER_PURPOSE,
        HeaderValue::from_static(quish_proto::PURPOSE_LOGIN),
    );
    req.headers_mut()
        .insert(quish_proto::HEADER_AUTHORIZATION, authorization.clone());
    if let Some(answer) = answer {
        req.headers_mut()
            .insert(quish_proto::HEADER_CHALLENGE_RESPONSE, answer);
    }
    req
}

fn channel_request(base: &Request<()>, requested: Capabilities) -> Request<()> {
    let mut req = base.clone();
    req.headers_mut().insert(
        quish_proto::HEADER_PURPOSE,
        HeaderValue::from_static(quish_proto::PURPOSE_CHANNEL),
    );
    if let Some(value) = requested.header() {
        req.headers_mut().insert(
            quish_proto::HEADER_CAPABILITIES,
            HeaderValue::from_static(value),
        );
    }
    req
}

fn negotiate(requested: Capabilities, headers: &http::HeaderMap) -> Result<Capabilities> {
    let echoed = Capabilities::parse(
        headers
            .get_all(quish_proto::HEADER_CAPABILITIES)
            .iter()
            .filter_map(|value| value.to_str().ok()),
    );
    if requested.upload_end && !echoed.upload_end {
        bail!(
            "protocol mismatch: server does not support transactional uploads (missing upload-end capability)"
        );
    }
    Ok(Capabilities {
        exec_stdin_eof: requested.exec_stdin_eof && echoed.exec_stdin_eof,
        ..requested
    })
}

/// How long the server accepts an answer to its challenge.
const CHALLENGE_TTL: Duration = Duration::from_secs(60);
/// Bound follow-up prompts even if a hostile server keeps asking for codes.
const MAX_CHALLENGE_ROUNDS: usize = 3;

async fn build_challenge_answer(
    challenge: quish_proto::Challenge,
    mut read: impl AsyncFnMut(&quish_proto::Prompt) -> Result<String>,
) -> Result<HeaderValue> {
    let mut answer = quish_proto::ChallengeAnswer {
        token: challenge.token,
        responses: Vec::with_capacity(challenge.prompts.len()),
    };
    let asked: Result<()> = async {
        for prompt in &challenge.prompts {
            answer.responses.push(read(prompt).await?);
        }
        Ok(())
    }
    .await;
    let encoded = asked.map(|()| quish_proto::encode_challenge_answer(&answer));
    answer.token.zeroize();
    answer.responses.zeroize();
    sensitive(encoded?)
}

pub(crate) async fn read_prompt(prompt: &quish_proto::Prompt) -> Result<String> {
    if let Ok(v) = std::env::var("QUISH_TOTP") {
        return Ok(v);
    }
    let mut answer = prompt::ask(&prompt.message, prompt.echo)
        .await
        .context("reading challenge response")?;
    Ok(std::mem::take(&mut answer))
}

#[cfg(test)]
mod tests;
