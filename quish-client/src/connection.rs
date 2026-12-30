//! One QUIC connection and its WebTransport session. Only login handles credentials.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use quish_proto::{Capabilities, ChannelOpen, single_header};
use quish_webtransport::{Answer, ConnectRequest, Session, Url, code::H3_NO_ERROR};
use tokio::time::Instant;
use tracing::info;
use zeroize::{Zeroize, Zeroizing};

use crate::{Target, connect, jump::Tunnel, known_hosts::Host, mux, prompt};
use quish_client::{Admission, Channel, ChannelReader, ChannelWriter, Connection};

struct Transport {
    endpoint: quinn::Endpoint,
    transport: quinn::Connection,
}

/// The sole owner. Operations borrow `channels`, never the shutdown handle.
pub(crate) struct Driver {
    channels: Direct,
}

pub(crate) struct Direct {
    socket: Transport,
    session: Session,
    /// Closes the QUIC connection when dropped, so it comes after the session.
    connection: quish_webtransport::Connection,
    admission: Admission,
    capabilities: Capabilities,
}

/// Waiting for a sent close takes three probe timeouts, normally far less.
const CLOSE_GRACE: Duration = Duration::from_secs(1);

/// Tell the server that the connection is over, or it would only notice at its
/// idle timeout.
async fn finish(connection: quish_webtransport::Connection, endpoint: &quinn::Endpoint) {
    let sent = async {
        tokio::select! {
            () = connection.finish() => {}
            // It may not notice that the close went out. Once the connection has
            // drained, there is no point in waiting.
            () = endpoint.wait_idle() => {}
        }
    };
    let _ = tokio::time::timeout(CLOSE_GRACE, sent).await;
}

impl Driver {
    /// Log in to `target`, through `tunnel` if there is one.
    pub(crate) async fn connect(
        target: &Target,
        credentials: mux::Credentials<'_>,
        tunnel: Option<&Tunnel>,
    ) -> Result<(Self, Arc<Host>)> {
        let shared = matches!(credentials, mux::Credentials::Bootstrap(_));
        let host_key = socket_target(&target.host, target.port);
        let addrs = match tunnel {
            Some(tunnel) => tunnel.addresses().collect(),
            None => {
                let lookup = tokio::net::lookup_host(&host_key).await;
                Vec::from_iter(lookup.context("resolving host")?)
            }
        };
        ensure!(!addrs.is_empty(), "no address for {host_key}");
        let endpoint = |addr| match tunnel {
            Some(tunnel) => Ok(tunnel.endpoint()),
            None => connect::endpoint(addr),
        };
        let url = session_url(&host_key, &target.path)?;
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
        let limit = connect::HANDSHAKE_TIMEOUT;
        let (endpoint, addr, first) = reach(&addrs, name, endpoint, host, limit).await?;
        let (mut transport, mut host) = establish(&endpoint, addr, name, first, approve).await?;
        info!(%addr, "connected");

        let mut connected = Instant::now();
        let mut replaced = false;
        let secret = credentials.read(&target.user).await?;
        let authorization = loop {
            let binding = channel_binding(&transport)?;
            let mut header = secret.authorization(&target.user, &binding).await?;
            // A person may take any time to answer, and the server does not wait
            // for it. But one that closes every connection must not keep us here.
            let closed = !replaced && transport.close_reason().is_some();
            if connected.elapsed() < connect::LOGIN_WINDOW && !closed {
                break sensitive(std::mem::take(&mut *header))?;
            }
            (transport, host) = reconnect(&endpoint, addr, name, transport, &host).await?;
            connected = Instant::now();
            replaced = true;
        };
        let driver = Self::authenticate(
            Transport {
                endpoint,
                transport,
            },
            &host,
            url,
            authorization,
            shared.then_some(target.user.as_str()),
            credentials.asker(),
        )
        .await?;
        Ok((driver, host))
    }

    async fn authenticate(
        socket: Transport,
        host: &Host,
        url: Url,
        authorization: HeaderValue,
        shared_user: Option<&str>,
        asker: &prompt::Asker,
    ) -> Result<Self> {
        let connection = quish_webtransport::Connection::new(socket.transport.clone())
            .await
            .context("HTTP/3 handshake")?;
        let (session, earliest, deadline, capabilities) =
            match login(&connection, host, &url, authorization, shared_user, asker).await {
                Ok(login) => login,
                Err(error) => {
                    finish(connection, &socket.endpoint).await;
                    return Err(error);
                }
            };
        // A draining server forbids new channels, not delivery on existing ones.
        let admission = Admission::with_stop(earliest, deadline, connection.draining());
        Ok(Self {
            channels: Direct {
                socket,
                session,
                connection,
                admission,
                capabilities,
            },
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
        let Direct {
            connection, socket, ..
        } = self.channels;
        // Anything but a clean end before ours may have cost us data.
        if let Some(reason) = connection.close_reason()
            && !reason.is_clean()
        {
            return Err(reason).context("connection driver failed");
        }
        finish(connection, &socket.endpoint).await;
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
    endpoint: impl Fn(SocketAddr) -> Result<quinn::Endpoint>,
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
        let endpoint = match endpoint(addr) {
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
    old.close(quinn::VarInt::from_u64(H3_NO_ERROR)?, b"");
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
        .with_context(|| {
            if crate::jump::is_stand_in(addr) {
                format!("transport connection to {name} through the jump host failed")
            } else {
                format!("transport connection to {addr} failed")
            }
        })?;
    if tracing::enabled!(tracing::Level::DEBUG) {
        // Snapshot Quinn before HTTP/3 starts. These are UDP payload counters,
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
    connection: &quish_webtransport::Connection,
    host: &Host,
    url: &Url,
    authorization: HeaderValue,
    shared_user: Option<&str>,
    asker: &prompt::Asker,
) -> Result<(Session, Instant, Instant, Capabilities)> {
    let mut answer = None;
    for round in 0..=MAX_CHALLENGE_ROUNDS {
        let req = login_request(url, &authorization, answer.take());
        // A password or challenge prompt may outlast the rotation window.
        let pending = host.before_login()?;
        let sent = Instant::now();
        let answered = match connection.connect(req).await {
            Err(quish_webtransport::Error::Unsupported) => bail!(
                "the server does not support WebTransport; it may run an older quish version, \
                 so upgrade client and server together"
            ),
            answered => answered.context("transport interrupted awaiting login response")?,
        };
        let received = Instant::now();
        let resp = match answered {
            Answer::Accepted(resp, session) => {
                if let Some(user) = shared_user {
                    ensure!(
                        single_header(&resp.headers, quish_proto::HEADER_ACCOUNT)
                            == Some(quish_proto::account_header(user).as_str()),
                        "authenticated account does not match shared login"
                    );
                }
                let lifetime = login_lifetime(&resp.headers)?;
                let deadline = received
                    .checked_add(lifetime)
                    .context("login lifetime overflow")?;
                let capabilities = Capabilities::from_headers(&resp.headers)
                    .context("invalid server capabilities")?;
                if let Some(login) = pending {
                    login.confirm()?;
                }
                info!(challenge_rounds = round, "session authenticated");
                return Ok((session, sent + lifetime, deadline, capabilities));
            }
            Answer::Refused(resp) => resp,
        };
        match resp.status {
            StatusCode::UNAUTHORIZED if round < MAX_CHALLENGE_ROUNDS => {
                let challenge = single_header(&resp.headers, quish_proto::HEADER_CHALLENGE)
                    .and_then(quish_proto::decode_challenge)
                    .ok_or_else(authentication_failed)?;
                let read = async |prompt: &quish_proto::Prompt| {
                    if shared_user.is_some() {
                        mux::challenge(prompt)
                    } else {
                        read_prompt(prompt, asker).await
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
                "server rejected our protocol version ({}); client/server mismatch",
                quish_proto::PROTOCOL
            ),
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
/// operation running. Failing to open the stream precedes that frame.
#[derive(Debug)]
pub(crate) struct OpenOutcomeUnknown;

impl std::fmt::Display for OpenOutcomeUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sending ChannelOpen; outcome unknown")
    }
}

impl Connection for Direct {
    async fn closed(&self) {
        self.socket.transport.closed().await;
        // A graceful end can follow a drain before a slow local reader
        // consumes buffered QUIC data. Let each stream report its own FIN
        // or truncation; only unexpected connection loss aborts every pump.
        let reason = self.connection.close_reason();
        if reason.is_some_and(|reason| reason.is_clean()) && self.admission.is_expired() {
            std::future::pending::<()>().await;
        }
    }

    fn admission(&self) -> &Admission {
        &self.admission
    }

    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// The server only answers with the channel's own frames. If it does not admit
    /// the channel, reading from it reports why.
    async fn open_channel(&self, open: &ChannelOpen) -> Result<Channel> {
        ensure!(!self.admission.is_expired(), "login expired");
        // All streams may be in use.
        let (send, recv) = tokio::select! {
            biased;
            _ = self.admission.expired() => bail!("login expired"),
            opened = self.session.open() => opened.with_context(|| {
                self.admission
                    .error("transport interrupted while opening a channel")
            })?,
        };
        let mut writer = ChannelWriter::direct(send);
        if matches!(open, ChannelOpen::Jump { .. }) {
            writer.keep_queue_short();
        }
        writer.send(open).await.context(OpenOutcomeUnknown)?;
        Ok((writer, ChannelReader::direct(recv, self.admission.clone())))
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

fn channel_binding(transport: &quinn::Connection) -> Result<Zeroizing<mux::Binding>> {
    let mut binding = Zeroizing::new(mux::Binding::default());
    transport
        .export_keying_material(&mut binding[..], quish_proto::CHANNEL_BINDING_LABEL, &[])
        .map_err(|e| anyhow::anyhow!("exporting channel binding: {e:?}"))?;
    Ok(binding)
}

fn sensitive(value: String) -> Result<HeaderValue> {
    // Challenge rounds share this allocation; wipe it with the last header.
    let bytes = Bytes::from_owner(Zeroizing::new(value.into_bytes()));
    let mut header = HeaderValue::from_maybe_shared(bytes).context("invalid credential header")?;
    header.set_sensitive(true);
    Ok(header)
}

/// The server compares the path literally, so do not let `Url` rewrite it.
fn session_url(host_key: &str, path: &str) -> Result<Url> {
    let url = Url::parse(&format!("https://{host_key}{path}"))
        .with_context(|| format!("invalid server address {host_key}{path}"))?;
    ensure!(url.path() == path, "invalid server path {path:?}");
    Ok(url)
}

fn login_request(
    url: &Url,
    authorization: &HeaderValue,
    answer: Option<HeaderValue>,
) -> ConnectRequest {
    let mut request = ConnectRequest::new(url.clone())
        .with_protocol(quish_proto::PROTOCOL)
        .with_header(http::header::AUTHORIZATION, authorization.clone());
    if let Some(answer) = answer {
        let name = HeaderName::from_static(quish_proto::HEADER_CHALLENGE_RESPONSE);
        request = request.with_header(name, answer);
    }
    request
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

pub(crate) async fn read_prompt(
    prompt: &quish_proto::Prompt,
    asker: &prompt::Asker,
) -> Result<String> {
    if let Some(code) = asker.variable("QUISH_TOTP") {
        return Ok(code);
    }
    let question = asker.name(&prompt.message);
    let mut answer = prompt::ask(&question, prompt.echo)
        .await
        .context("reading challenge response")?;
    Ok(std::mem::take(&mut answer))
}

#[cfg(test)]
mod tests;
