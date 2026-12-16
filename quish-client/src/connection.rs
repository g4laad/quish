//! One QUIC connection, its HTTP/3 driver and the credentials bound to it.

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use h3::ext::Protocol;
use http::{HeaderValue, Request, StatusCode};
use quish_proto::{Capabilities, ChannelOpen};
use tracing::info;

use crate::{ChannelWriter, RecvHalf, Target, connect, known_hosts::Host};

/// Borrowed by each operation. Only an in-flight CONNECT needs a request clone.
pub(crate) struct Connection {
    transport: quinn::Connection,
    host: Arc<Host>,
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    request: Request<()>,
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

    let mut binding = [0u8; quish_proto::CHANNEL_BINDING_LEN];
    transport
        .export_keying_material(&mut binding, quish_proto::CHANNEL_BINDING_LABEL, &[])
        .map_err(|e| anyhow::anyhow!("exporting channel binding: {e:?}"))?;
    let authorization = build_authorization(&target.user, identity, &binding)?;
    let request = build_connect_request(uri, authorization)?;
    run_h3(transport, host, request, operation).await
}

async fn run_h3(
    transport: quinn::Connection,
    host: Arc<Host>,
    request: Request<()>,
    operation: impl AsyncFnOnce(&Connection) -> Result<i32>,
) -> Result<i32> {
    let (mut driver, requests) = h3::client::builder()
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(transport.clone()))
        .await
        .context("h3 handshake")?;
    let connection = Connection {
        transport,
        host,
        requests,
        request,
    };
    // Dropping the last SendRequest wakes wait_idle with H3_NO_ERROR. Move the
    // owner into the operation branch so even an early `?` releases it before
    // the join. Cancelling the scope drops both futures; no task can detach.
    let (closed, result) = tokio::join!(
        biased;
        driver.wait_idle(),
        async move { operation(&connection).await },
    );
    let status = result?;
    if status == 0 && !closed.is_h3_no_error() {
        return Err(closed).context("connection driver failed");
    }
    Ok(status)
}

impl Connection {
    /// Idle local listeners have no stream on which to observe disconnection.
    pub(crate) async fn closed(&self) {
        self.transport.closed().await;
    }

    /// Authenticate and negotiate before sending the opening frame. In
    /// particular, older peers may truncate a file as soon as they see WriteFile.
    pub(crate) async fn open_channel(
        &self,
        open: &ChannelOpen,
    ) -> Result<(ChannelWriter, RecvHalf, Capabilities)> {
        let requested = Capabilities {
            upload_end: matches!(open, ChannelOpen::WriteFile { .. }),
            exec_stdin_eof: matches!(open, ChannelOpen::Exec { .. }),
        };
        let mut requests = self.requests.clone();
        let mut answer = None;
        for round in 0..=MAX_CHALLENGE_ROUNDS {
            let req = channel_request(&self.request, answer.take(), requested);
            // A password or challenge prompt may outlast the rotation window.
            let pending = self.host.before_login()?;
            let mut stream = requests
                .send_request(req)
                .await
                .context("transport interrupted while sending CONNECT")?;
            let resp = stream
                .recv_response()
                .await
                .context("transport interrupted awaiting CONNECT response")?;
            match resp.status() {
                StatusCode::OK => {
                    let caps = negotiate(requested, resp.headers())?;
                    if let Some(login) = pending {
                        login.confirm()?;
                    }
                    info!(challenge_rounds = round, "session authenticated");
                    let (send, recv) = stream.split();
                    let mut writer = ChannelWriter::new(send);
                    writer.send(open).await.context("sending ChannelOpen")?;
                    return Ok((writer, recv, caps));
                }
                StatusCode::UNAUTHORIZED if round < MAX_CHALLENGE_ROUNDS => {
                    let challenge = resp
                        .headers()
                        .get(quish_proto::HEADER_CHALLENGE)
                        .and_then(|v| v.to_str().ok())
                        .and_then(quish_proto::decode_challenge)
                        .ok_or_else(authentication_failed)?;
                    let response = build_challenge_answer(challenge, read_prompt)?;
                    answer = Some(sensitive(quish_proto::encode_challenge_answer(&response))?);
                }
                StatusCode::UNAUTHORIZED => return Err(authentication_failed()),
                StatusCode::UPGRADE_REQUIRED => bail!(
                    "server rejected our protocol version (quish-version {}); client/server mismatch",
                    quish_proto::PROTOCOL_VERSION
                ),
                s => bail!("server rejected session: HTTP {s}"),
            }
        }
        Err(authentication_failed())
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

fn build_authorization(user: &str, identity: Option<&Path>, binding: &[u8; 32]) -> Result<String> {
    // An OIDC bearer token takes precedence over pubkey and password auth.
    if let Ok(token) = std::env::var("QUISH_OIDC_TOKEN")
        && !token.is_empty()
    {
        return Ok(quish_auth::bearer_header(&token));
    }
    match identity {
        Some(path) => {
            let key = std::fs::read(path)
                .with_context(|| format!("reading identity {}", path.display()))?;
            let token = quish_auth::pubkey::build_token(&key, user, binding)?;
            Ok(quish_auth::bearer_header(&token))
        }
        None => {
            let password = match std::env::var("QUISH_PASSWORD") {
                Ok(p) => p,
                Err(_) => rpassword::prompt_password(format!("{user}'s password: "))
                    .context("reading password")?,
            };
            Ok(quish_auth::basic_header(user, &password))
        }
    }
}

fn sensitive(value: String) -> Result<HeaderValue> {
    let mut header = HeaderValue::try_from(value).context("invalid credential header")?;
    header.set_sensitive(true);
    Ok(header)
}

/// h3's Protocol enum is closed. The secret path and version header identify
/// quish within Extended CONNECT using WEB_TRANSPORT.
fn build_connect_request(uri: String, authorization: String) -> Result<Request<()>> {
    Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri)
        .header(
            quish_proto::HEADER_VERSION,
            quish_proto::PROTOCOL_VERSION.to_string(),
        )
        .header(quish_proto::HEADER_AUTHORIZATION, sensitive(authorization)?)
        .extension(Protocol::WEB_TRANSPORT)
        .body(())
        .context("building CONNECT request")
}

/// Repeat requested capabilities on every CONNECT, including challenge answers.
fn channel_request(
    base: &Request<()>,
    answer: Option<HeaderValue>,
    requested: Capabilities,
) -> Request<()> {
    let mut req = base.clone();
    if let Some(answer) = answer {
        req.headers_mut()
            .insert(quish_proto::HEADER_CHALLENGE_RESPONSE, answer);
    }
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
    read: impl FnMut(&quish_proto::Prompt) -> Result<String>,
) -> Result<quish_proto::ChallengeAnswer> {
    let responses = challenge
        .prompts
        .iter()
        .map(read)
        .collect::<Result<Vec<_>>>()?;
    Ok(quish_proto::ChallengeAnswer {
        token: challenge.token,
        responses,
    })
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
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    } else {
        rpassword::prompt_password(&prompt.message).context("reading challenge response")
    }
}

#[cfg(test)]
mod tests;
