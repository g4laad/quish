//! One QUIC connection and its HTTP/3 driver. Only login handles credentials.

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use h3::ext::Protocol;
use http::{HeaderValue, Request, StatusCode};
use quish_proto::{Capabilities, ChannelOpen};
use tokio::{sync::watch, time::Instant};
use tracing::info;
use zeroize::{Zeroize, Zeroizing};

use crate::{ChannelWriter, RecvHalf, Target, connect, known_hosts::Host};

type Requests = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// Only constructed after login. The template contains no credentials.
pub(crate) struct Connection {
    transport: quinn::Connection,
    requests: Requests,
    request: Request<()>,
    // A 410 can arrive before our local timer. Wake all forward listeners
    // without cancelling the bridges they have already opened.
    deadline: watch::Sender<Instant>,
    earliest_expiry: Instant,
}

/// Resolve and connect once, then run all channels within the driver's lifetime.
pub(crate) async fn run(
    target: &Target,
    identity: Option<&Path>,
    operation: impl AsyncFnOnce(&Connection) -> Result<i32>,
) -> Result<i32> {
    let host_key = socket_target(&target.host, target.port);
    let addr = tokio::net::lookup_host(&host_key)
        .await
        .context("resolving host")?
        .next()
        .with_context(|| format!("no address for {host_key}"))?;
    let uri = format!("https://{host_key}{}", target.path);
    let host = Arc::new(Host::for_target(&host_key)?);
    let endpoint = connect::endpoint(host.clone())?;
    let started = std::time::Instant::now();
    let transport = endpoint
        .connect(addr, &target.host)
        .context("starting connection")?
        .await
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
    info!(%addr, "connected");

    let request = build_connect_request(uri)?;
    let authorization = build_authorization(&target.user, identity, &transport)?;
    run_h3(transport, host, request, authorization, operation).await
}

async fn run_h3(
    transport: quinn::Connection,
    host: Arc<Host>,
    request: Request<()>,
    authorization: HeaderValue,
    operation: impl AsyncFnOnce(&Connection) -> Result<i32>,
) -> Result<i32> {
    let (mut driver, mut requests) = h3::client::builder()
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(transport.clone()))
        .await
        .context("h3 handshake")?;
    // Dropping the last SendRequest wakes wait_idle with H3_NO_ERROR. Move the
    // owner into the operation branch so even an early `?` releases it before
    // the join. Cancelling the scope drops both futures; no task can detach.
    let (closed, result) = tokio::join!(
        biased;
        driver.wait_idle(),
        async move {
            let (earliest_expiry, deadline) = login(&mut requests, &host, &request, authorization).await?;
            let connection = Connection {
                transport,
                requests,
                request,
                deadline: watch::Sender::new(deadline),
                earliest_expiry,
            };
            operation(&connection).await
        },
    );
    let status = result?;
    if status == 0 && !closed.is_h3_no_error() {
        return Err(closed).context("connection driver failed");
    }
    Ok(status)
}

/// The server measured the remaining lifetime sometime between sending the
/// final login request and receiving its reply. Stop opening at the upper
/// bound; use the lower bound only to explain a racing transport shutdown.
async fn login(
    requests: &mut Requests,
    host: &Host,
    base: &Request<()>,
    authorization: HeaderValue,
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
                answer = Some(build_challenge_answer(challenge, read_prompt)?);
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

fn single_header<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn login_lifetime(headers: &http::HeaderMap) -> Result<Duration> {
    single_header(headers, quish_proto::HEADER_LIFETIME_MS)
        .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .map(Duration::from_millis)
        .context("missing or invalid login lifetime")
}

impl Connection {
    /// Idle local listeners have no stream on which to observe disconnection.
    pub(crate) async fn closed(&self) {
        self.transport.closed().await;
    }

    pub(crate) fn is_expired(&self) -> bool {
        Instant::now() >= *self.deadline.borrow()
    }

    /// Stop accepting new forwards on expiry, not the existing data pumps.
    pub(crate) async fn expired(&self) {
        let mut changes = self.deadline.subscribe();
        let deadline = *changes.borrow_and_update();
        if Instant::now() < deadline {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {},
                _ = changes.changed() => {},
            }
        }
    }

    pub(crate) fn admission_error(&self, interrupted: &'static str) -> &'static str {
        let now = Instant::now();
        if now >= self.earliest_expiry || now >= *self.deadline.borrow() {
            "login expired"
        } else {
            interrupted
        }
    }

    /// Negotiate before sending the opening frame. In particular, a peer
    /// without transactional uploads could truncate on seeing WriteFile.
    pub(crate) async fn open_channel(
        &self,
        open: &ChannelOpen,
    ) -> Result<(ChannelWriter, RecvHalf, Capabilities)> {
        let requested = Capabilities {
            upload_end: matches!(open, ChannelOpen::WriteFile { .. }),
            exec_stdin_eof: matches!(open, ChannelOpen::Exec { .. }),
        };
        ensure!(!self.is_expired(), "login expired");
        let req = channel_request(&self.request, requested);
        let mut stream = self
            .requests
            .clone()
            .send_request(req)
            .await
            .with_context(|| {
                self.admission_error("transport interrupted while sending channel CONNECT")
            })?;
        let resp = stream.recv_response().await.with_context(|| {
            self.admission_error("transport interrupted awaiting channel response")
        })?;
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::GONE => {
                self.deadline.send_replace(Instant::now());
                bail!("login expired");
            }
            s => bail!("server rejected channel: HTTP {s}"),
        }
        let caps = negotiate(requested, resp.headers())?;
        let (send, recv) = stream.split();
        let mut writer = ChannelWriter::new(send);
        writer.send(open).await.context("sending ChannelOpen")?;
        Ok((writer, recv, caps))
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
    identity: Option<&Path>,
    transport: &quinn::Connection,
) -> Result<HeaderValue> {
    // An OIDC bearer token takes precedence over pubkey and password auth.
    if let Ok(token) = std::env::var("QUISH_OIDC_TOKEN")
        && !token.is_empty()
    {
        return sensitive(quish_auth::bearer_header(&Zeroizing::new(token)));
    }
    match identity {
        Some(path) => {
            let mut binding = Zeroizing::new([0u8; quish_proto::CHANNEL_BINDING_LEN]);
            transport
                .export_keying_material(&mut binding[..], quish_proto::CHANNEL_BINDING_LABEL, &[])
                .map_err(|e| anyhow::anyhow!("exporting channel binding: {e:?}"))?;
            let key = Zeroizing::new(
                std::fs::read(path)
                    .with_context(|| format!("reading identity {}", path.display()))?,
            );
            let token = Zeroizing::new(quish_auth::pubkey::build_token(&key, user, &binding)?);
            sensitive(quish_auth::bearer_header(&token))
        }
        None => {
            let password = match std::env::var("QUISH_PASSWORD") {
                Ok(p) => p,
                Err(_) => rpassword::prompt_password(format!("{user}'s password: "))
                    .context("reading password")?,
            };
            sensitive(quish_auth::basic_header(user, &Zeroizing::new(password)))
        }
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

/// Bound follow-up prompts even if a hostile server keeps asking for codes.
const MAX_CHALLENGE_ROUNDS: usize = 3;

fn build_challenge_answer(
    challenge: quish_proto::Challenge,
    mut read: impl FnMut(&quish_proto::Prompt) -> Result<String>,
) -> Result<HeaderValue> {
    let mut answer = quish_proto::ChallengeAnswer {
        token: challenge.token,
        responses: Vec::with_capacity(challenge.prompts.len()),
    };
    let encoded = challenge
        .prompts
        .iter()
        .try_for_each(|prompt| read(prompt).map(|response| answer.responses.push(response)))
        .map(|()| quish_proto::encode_challenge_answer(&answer));
    answer.token.zeroize();
    answer.responses.zeroize();
    sensitive(encoded?)
}

fn read_prompt(prompt: &quish_proto::Prompt) -> Result<String> {
    if let Ok(v) = std::env::var("QUISH_TOTP") {
        return Ok(v);
    }
    if prompt.echo {
        use std::io::Write;
        eprint!("{}", prompt.message);
        std::io::stderr()
            .flush()
            .context("flushing challenge prompt")?;
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("reading challenge response")?;
        line.truncate(line.trim_end_matches(['\r', '\n']).len());
        Ok(line)
    } else {
        rpassword::prompt_password(&prompt.message).context("reading challenge response")
    }
}

#[cfg(test)]
mod tests;
