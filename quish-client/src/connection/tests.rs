use bytes::Bytes;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use tokio::time::timeout;

use super::*;
use crate::{forward, known_hosts::Action};
use quish_proto::{ChannelMessage, ResetCode};
use quish_webtransport::{ConnectResponse, Incoming, Request, Stream, StreamError};

fn url() -> Url {
    session_url("localhost", "/quish").unwrap()
}

fn authorization() -> HeaderValue {
    sensitive("Bearer private-token".into()).unwrap()
}

#[test]
fn credentials_are_redacted_even_on_a_challenge_retry() {
    let answer = sensitive("private-answer".into()).unwrap();
    let req = login_request(&url(), &authorization(), Some(answer));
    let debug = format!("{req:?}");
    assert!(!debug.contains("private-token"));
    assert!(!debug.contains("private-answer"));
    let err = sensitive("private-token\n".into()).unwrap_err();
    assert!(!format!("{err:#}").contains("private-token"));
}

#[tokio::test]
async fn challenge_answer_echoes_token_and_orders_responses() {
    let challenge = quish_proto::Challenge {
        token: "srv-token-xyz".into(),
        prompts: vec![
            quish_proto::Prompt {
                message: "TOTP code: ".into(),
                echo: false,
            },
            quish_proto::Prompt {
                message: "PIN: ".into(),
                echo: true,
            },
        ],
    };
    let answer = build_challenge_answer(challenge, async |p| {
        Ok(if p.echo {
            "pin-2".into()
        } else {
            "code-1".into()
        })
    })
    .await
    .unwrap();
    assert!(answer.is_sensitive());
    let decoded = quish_proto::decode_challenge_answer(answer.to_str().unwrap()).unwrap();
    assert_eq!(decoded.token, "srv-token-xyz");
    assert_eq!(
        decoded.responses,
        vec!["code-1".to_string(), "pin-2".into()]
    );
}

#[tokio::test]
async fn challenge_answer_propagates_a_read_error() {
    let challenge = quish_proto::Challenge {
        token: "t".into(),
        prompts: vec![quish_proto::Prompt {
            message: "x".into(),
            echo: false,
        }],
    };
    let err = build_challenge_answer(challenge, async |_p| bail!("no tty"))
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "no tty");
}

#[test]
fn socket_target_brackets_ipv6_only() {
    assert_eq!(socket_target("::1", 4433), "[::1]:4433");
    assert_eq!(socket_target("example.com", 22), "example.com:22");
    assert_eq!(socket_target("10.0.0.1", 22), "10.0.0.1:22");
}

#[test]
fn session_url_keeps_the_authority_and_the_literal_path() {
    let url = session_url(&socket_target("::1", 4433), "/quish").unwrap();
    assert_eq!(url.as_str(), "https://[::1]:4433/quish");
    let request = login_request(&url, &authorization(), None);
    assert_eq!(request.protocols, [quish_proto::PROTOCOL]);
    for path in ["quish", "/a/../quish", "/a b", "/a?b", "/a#b"] {
        assert!(session_url("host:1", path).is_err(), "{path}");
    }
}

#[test]
fn login_requires_one_unsigned_decimal_lifetime() {
    let mut headers = http::HeaderMap::new();
    assert!(login_lifetime(&headers).is_err());
    for bad in ["", "+1", "-1", "1.5", "1, 2", "18446744073709551616"] {
        headers.insert(
            quish_proto::HEADER_LIFETIME_MS,
            HeaderValue::from_static(bad),
        );
        assert!(login_lifetime(&headers).is_err(), "{bad:?}");
    }
    headers.insert(
        quish_proto::HEADER_LIFETIME_MS,
        HeaderValue::from_static("50"),
    );
    assert_eq!(login_lifetime(&headers).unwrap(), Duration::from_millis(50));
    headers.append(
        quish_proto::HEADER_LIFETIME_MS,
        HeaderValue::from_static("50"),
    );
    assert!(login_lifetime(&headers).is_err());
}

const DEADLINE: Duration = Duration::from_secs(5);

struct Peer {
    transport: quinn::Connection,
    /// The client only starts HTTP/3 when it logs in.
    http: Option<quish_webtransport::Connection>,
    session: Option<Session>,
    home: tempfile::TempDir,
    fingerprint: String,
}

/// A channel whose opening frame has arrived.
struct Remote {
    open: ChannelOpen,
    send: quish_webtransport::SendStream,
    recv: quish_webtransport::RecvStream,
    decoder: quish_proto::FrameDecoder,
}

impl Remote {
    async fn new(stream: Stream) -> Self {
        let mut channel = Self {
            open: ChannelOpen::RemoteForwardData { conn_ref: 0 },
            send: stream.send,
            recv: stream.recv,
            decoder: Default::default(),
        };
        let open = channel.frame().await.unwrap().unwrap();
        channel.open = quish_proto::decode(&open).unwrap();
        channel
    }

    async fn frame(&mut self) -> Result<Option<Bytes>, StreamError> {
        loop {
            if let Some(frame) = self.decoder.next_frame().unwrap() {
                return Ok(Some(frame));
            }
            match self.recv.recv().await? {
                Some(chunk) => self.decoder.feed(chunk),
                None => {
                    self.decoder.finish().unwrap();
                    return Ok(None);
                }
            }
        }
    }

    async fn reply(&mut self, message: &impl serde::Serialize) {
        let frame = quish_proto::encode(message).unwrap();
        self.send.send(frame.into()).await.unwrap();
    }
}

fn unauthorized(challenge: Option<&quish_proto::Challenge>) -> ConnectResponse {
    let mut response = ConnectResponse::new(StatusCode::UNAUTHORIZED);
    if let Some(challenge) = challenge {
        response = response.with_header(
            HeaderName::from_static(quish_proto::HEADER_CHALLENGE),
            quish_proto::encode_challenge(challenge).try_into().unwrap(),
        );
    }
    response
}

/// What a server of version 0.4 answers.
fn login_response(lifetime_ms: &'static str) -> ConnectResponse {
    ConnectResponse::default()
        .with_protocol(quish_proto::PROTOCOL)
        .with_header(
            HeaderName::from_static(quish_proto::HEADER_LIFETIME_MS),
            HeaderValue::from_static(lifetime_ms),
        )
}

impl Peer {
    fn retire(&self) -> Result<()> {
        Action::Retire {
            host: "localhost:4433".into(),
            old_sha256: quish_proto::cert_fingerprint(b"previous"),
            new_sha256: self.fingerprint.clone(),
        }
        .apply(&self.home.path().join("known_hosts"))
    }

    async fn accept(&mut self) -> Incoming {
        if self.http.is_none() {
            let http = quish_webtransport::Connection::new(self.transport.clone()).await;
            self.http = Some(http.unwrap());
        }
        let pending = self.http.as_ref().unwrap().accept().await.unwrap();
        pending.resolve().await.unwrap().expect("not for us")
    }

    async fn accept_login(&mut self, token: Option<&str>) -> Request {
        let Incoming::Request(request) = self.accept().await else {
            panic!("channel before login")
        };
        assert_eq!(request.connect.url.path(), "/quish");
        assert_eq!(request.connect.protocols, [quish_proto::PROTOCOL]);
        let headers = &request.connect.headers;
        assert_eq!(
            headers[quish_proto::HEADER_AUTHORIZATION],
            "Bearer private-token"
        );
        let answer = single_header(headers, quish_proto::HEADER_CHALLENGE_RESPONSE)
            .map(|value| quish_proto::decode_challenge_answer(value).unwrap());
        assert_eq!(answer.as_ref().map(|a| a.token.as_str()), token);
        request
    }

    async fn login(&mut self, token: Option<&str>) {
        self.login_for(token, "60000").await;
    }

    async fn login_for(&mut self, token: Option<&str>, lifetime_ms: &'static str) {
        let request = self.accept_login(token).await;
        let response = login_response(lifetime_ms);
        self.session = Some(request.accept(response).await.unwrap());
    }

    async fn drain(&mut self) {
        self.session.as_mut().unwrap().drain().await.unwrap();
    }

    async fn channel(&mut self) -> Remote {
        let Incoming::Stream(stream) = self.accept().await else {
            panic!("a channel must not log in again")
        };
        assert_eq!(Some(stream.session), self.session.as_ref().map(Session::id));
        Remote::new(stream).await
    }

    async fn expect_clean_close(&self) {
        let close = self.transport.closed().await;
        assert!(
            matches!(&close, quinn::ConnectionError::ApplicationClosed(app)
            if app.error_code.into_inner() == H3_NO_ERROR),
            "{close:?}"
        );
    }
}

async fn run_session(
    transport: Transport,
    host: Arc<Host>,
    url: Url,
    authorization: HeaderValue,
    operation: impl AsyncFnOnce(&Direct) -> Result<i32>,
) -> Result<i32> {
    let driver = Driver::authenticate(
        transport,
        &host,
        url,
        authorization,
        None,
        &Default::default(),
    )
    .await?;
    driver.run(operation).await
}

/// Private loopback CA and ephemeral endpoints; no process-wide TOFU or auth state.
async fn pair() -> (Transport, Arc<Host>, Peer) {
    pair_with_rotation(false).await
}

async fn pair_with_rotation(rotate: bool) -> (Transport, Arc<Host>, Peer) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = home.path().join("known_hosts");
    let fingerprint = quish_proto::cert_fingerprint(&der);
    let name = "localhost:4433";
    if rotate {
        let old = quish_proto::cert_fingerprint(b"previous");
        Action::Add {
            host: name.into(),
            sha256: old.clone(),
            minimum: Default::default(),
        }
        .apply(&path)
        .unwrap();
        Action::Rotate {
            host: name.into(),
            old_sha256: old,
            new_sha256: fingerprint.clone(),
            window_secs: 300,
            minimum: None,
        }
        .apply(&path)
        .unwrap();
    }
    let host = Arc::new(Host::new(path, name).unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let identity =
        rustls::sign::CertifiedKey::from_der(vec![der], key.into(), &quish_tls::PROVIDER).unwrap();
    let server_tls = quish_tls::server(identity).unwrap();
    let client_tls = connect::client_tls(host.clone(), roots).unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
    let mut limits = quinn::TransportConfig::default();
    quish_webtransport::configure(&mut limits);
    config.transport_config(Arc::new(limits));
    client.set_default_client_config(config);
    let connect = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (connection, transport) = tokio::join!(connect, async {
        server.accept().await.unwrap().await.unwrap()
    });
    (
        Transport {
            endpoint: client,
            transport: connection.unwrap(),
        },
        host,
        Peer {
            transport,
            http: None,
            session: None,
            home,
            fingerprint,
        },
    )
}

/// A server with a certificate that no root vouches for, and its fingerprint.
fn self_signed() -> (quinn::ServerConfig, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let fingerprint = quish_proto::cert_fingerprint(&der);
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let identity =
        rustls::sign::CertifiedKey::from_der(vec![der], key.into(), &quish_tls::PROVIDER).unwrap();
    let tls = QuicServerConfig::try_from(quish_tls::server(identity).unwrap()).unwrap();
    (quinn::ServerConfig::with_crypto(Arc::new(tls)), fingerprint)
}

fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

/// The server's certificate may only change if the client never saw the old one,
/// even if the user trusts both.
#[tokio::test]
async fn reconnecting_accepts_only_the_same_certificate_and_only_while_trusted() {
    let (first, old) = self_signed();
    let (second, new) = self_signed();
    let server = quinn::Endpoint::server(first.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    let client = connect::endpoint(addr).unwrap();
    let acceptor = server.clone();
    let _acceptor = tokio::spawn(async move {
        while let Some(incoming) = acceptor.accept().await {
            let _ = incoming.await;
        }
    });
    let name = "localhost:4433";
    for (swapped, removed) in [(false, false), (true, false), (false, true)] {
        let home = private_dir();
        let path = home.path().join("known_hosts");
        let pin = |action: Action| action.apply(&path).unwrap();
        pin(Action::Add {
            host: name.into(),
            sha256: old.clone(),
            minimum: Default::default(),
        });
        server.set_server_config(Some(first.clone()));
        let host = Arc::new(Host::new(path.clone(), name).unwrap());
        let transport = handshake(&client, addr, "localhost", &host, DEADLINE)
            .await
            .unwrap();
        if swapped {
            pin(Action::Rotate {
                host: name.into(),
                old_sha256: old.clone(),
                new_sha256: new.clone(),
                window_secs: 300,
                minimum: None,
            });
            server.set_server_config(Some(second.clone()));
        }
        if removed {
            pin(Action::Remove { host: name.into() });
        }
        let result = timeout(
            DEADLINE,
            reconnect(&client, addr, "localhost", transport, &host),
        )
        .await
        .unwrap();
        assert_eq!(result.is_ok(), !swapped && !removed, "{:?}", result.err());
    }
}

#[tokio::test]
async fn other_addresses_are_tried_only_until_a_server_shows_a_certificate() {
    let (config, trusted) = self_signed();
    let (other, _) = self_signed();
    let serve = |config: quinn::ServerConfig| {
        let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = reached.clone();
        tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                seen.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = incoming.await;
            }
        });
        (addr, reached)
    };
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent = (silent.local_addr().unwrap(), silent);
    let home = private_dir();
    let path = home.path().join("known_hosts");
    Action::Add {
        host: "localhost:4433".into(),
        sha256: trusted,
        minimum: Default::default(),
    }
    .apply(&path)
    .unwrap();
    let host = || Host::new(path.clone(), "localhost:4433");
    let limit = Duration::from_secs(1);

    let (good, _) = serve(config.clone());
    let (_, addr, (result, _)) = reach(
        &[silent.0, good],
        "localhost",
        connect::endpoint,
        host,
        limit,
    )
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(addr, good);

    let (good, reached) = serve(config);
    let (bad, _) = serve(other);
    let (_, addr, (result, host_seen)) =
        reach(&[bad, good], "localhost", connect::endpoint, host, limit)
            .await
            .unwrap();
    assert!(format!("{:#}", result.unwrap_err()).contains("host key mismatch"));
    assert!(addr == bad && host_seen.unknown().is_none());
    assert!(!reached.load(std::sync::atomic::Ordering::Relaxed));

    let started = Instant::now();
    let error = reach(
        &[silent.0, silent.0],
        "localhost",
        connect::endpoint,
        host,
        limit,
    )
    .await
    .err()
    .unwrap();
    assert!(
        error.to_string().contains("none of 2 addresses"),
        "{error:#}"
    );
    assert!(started.elapsed() < 2 * limit);
}

#[tokio::test]
async fn unknown_host_is_approved_between_handshakes_and_only_for_that_certificate() {
    let (first, approved) = self_signed();
    let (second, _) = self_signed();
    let server = quinn::Endpoint::server(first.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    let (ended, mut handshakes) = tokio::sync::mpsc::channel(4);
    let acceptor = server.clone();
    let _acceptor = tokio::spawn(async move {
        while let Some(incoming) = acceptor.accept().await {
            ended.send(incoming.await).await.unwrap();
        }
    });

    // What happens while the user decides, and whether the login may go on.
    for (accepted, swapped) in [(false, false), (true, true), (true, false)] {
        let home = private_dir();
        let path = home.path().join("known_hosts");
        let host = || Host::new(path.clone(), "localhost:4433");
        server.set_server_config(Some(first.clone()));
        let approve = async |key: &str, fp: &str| {
            assert_eq!((key, fp), ("localhost:4433", approved.as_str()));
            // The first connection is over, so no handshake timer is running.
            assert!(handshakes.recv().await.unwrap().is_err());
            assert!(!path.exists());
            if swapped {
                server.set_server_config(Some(second.clone()));
            }
            accepted
        };
        let connect = async {
            let (client, addr, first) =
                reach(&[addr], "localhost", connect::endpoint, host, DEADLINE).await?;
            establish(&client, addr, "localhost", first, approve).await
        };
        let result = timeout(DEADLINE, connect).await.unwrap();
        assert_eq!(result.is_ok(), accepted && !swapped, "{:?}", result.err());
        if accepted {
            let second = timeout(DEADLINE, handshakes.recv()).await.unwrap();
            assert_eq!(second.unwrap().is_ok(), !swapped);
        }
        let pins = std::fs::read_to_string(&path).unwrap_or_default();
        let expected = format!("localhost:4433 {approved}\n");
        assert_eq!(pins, if accepted { expected.as_str() } else { "" });
    }
}

#[tokio::test]
async fn changed_pin_after_tls_blocks_connect_before_credentials() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        Action::Add {
            host: "localhost:4433".into(),
            sha256: quish_proto::cert_fingerprint(b"approved instead"),
            minimum: Default::default(),
        }
        .apply(&peer.home.path().join("known_hosts"))
        .unwrap();
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 1 })
                .await?;
            Ok(0)
        });
        let server = async {
            let http = quish_webtransport::Connection::new(peer.transport.clone());
            // The client may already be gone.
            peer.http = http.await.ok();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("host key mismatch")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_login_still_closes_cleanly() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair_with_rotation(true).await;
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 1 })
                .await?;
            Ok(0)
        });
        let server = async {
            let request = peer.accept_login(None).await;
            request.refuse(unauthorized(None)).await.unwrap();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap_err().to_string(), "authentication failed");
        assert!(peer.retire().unwrap_err().to_string().contains("login"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn login_without_our_protocol_cannot_confirm_a_rotated_pin() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair_with_rotation(true).await;
        let client = run_session(transport, host, url(), authorization(), async |_| {
            panic!("operation started on some other WebTransport service")
        });
        let server = async {
            let request = peer.accept_login(None).await;
            let _session = request.accept(ConnectResponse::default()).await.unwrap();
            peer.transport.closed().await
        };
        let (result, close) = tokio::join!(client, server);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("application protocol"), "{error}");
        assert!(
            matches!(&close, quinn::ConnectionError::ApplicationClosed(app)
            if app.error_code.into_inner() == quish_webtransport::code::WT_ALPN_ERROR)
        );
        assert!(peer.retire().unwrap_err().to_string().contains("login"));
    })
    .await
    .unwrap();
}

/// Every server before 0.5.0 sends none. Whatever a server sends must be valid.
#[tokio::test]
async fn login_reads_the_capabilities_or_their_absence() {
    let name = HeaderName::from_static(quish_proto::HEADER_CAPABILITIES);
    for (value, supported) in [
        (None, Some(false)),
        (Some("new-feature,exec-terminal"), Some(true)),
        (Some("Exec-Terminal"), None),
    ] {
        let (transport, host, mut peer) = pair().await;
        let client = async {
            Driver::authenticate(
                transport,
                &host,
                url(),
                authorization(),
                None,
                &Default::default(),
            )
            .await
        };
        let server = async {
            let mut response = login_response("60000");
            if let Some(value) = value {
                response = response.with_header(name.clone(), HeaderValue::from_static(value));
            }
            let request = peer.accept_login(None).await;
            peer.session = Some(request.accept(response).await.unwrap());
        };
        let (driver, ()) = timeout(DEADLINE, async { tokio::join!(client, server) })
            .await
            .unwrap();
        match supported {
            Some(supported) => {
                let capabilities = driver.unwrap().channels().capabilities();
                assert_eq!(capabilities.exec_terminal, supported, "{value:?}");
            }
            None => {
                let error = driver.err().expect("malformed list accepted");
                assert!(error.to_string().contains("capabilities"), "{error:#}");
            }
        }
    }
}

#[tokio::test]
async fn servers_of_other_versions_are_named_as_such() {
    timeout(DEADLINE, async {
        for older in [true, false] {
            let (transport, host, mut peer) = pair().await;
            let client = run_session(transport, host, url(), authorization(), async |_| {
                panic!("operation started without a login")
            });
            let server = async {
                if older {
                    // Protocol v3: extended CONNECT, but no WebTransport.
                    let mut control = peer.transport.open_uni().await.unwrap();
                    control.write_all(&[0, 4, 2, 8, 1]).await.unwrap();
                    peer.transport.closed().await;
                } else {
                    let request = peer.accept_login(None).await;
                    let status = StatusCode::UPGRADE_REQUIRED;
                    request.refuse(status).await.unwrap();
                }
            };
            let (result, ()) = tokio::join!(client, server);
            let error = result.unwrap_err().to_string();
            let expected = if older {
                "older quish version"
            } else {
                "protocol version (quish/4)"
            };
            assert!(error.contains(expected), "{error}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drain_wakes_idle_owner_before_quic_close() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            conn.admission().expired().await;
            assert!(conn.socket.transport.close_reason().is_none());
            Ok(0)
        });
        let server = async {
            peer.login(None).await;
            peer.drain().await;
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn transport_failure_still_interrupts_a_draining_lease() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let server = peer.transport.clone();
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            mux::with_lease(conn, async |shared| {
                shared.admission().expired().await;
                server.close(0x102u32.into(), b"server failure");
                std::future::pending().await
            })
            .await?;
            Ok(0)
        });
        let server = async {
            peer.login(None).await;
            peer.drain().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap_err().to_string(), "transport lost");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drain_stops_shared_opens_but_not_a_stalled_unix_reader() {
    // The server may end the session or the whole connection.
    timeout(DEADLINE, async {
        for end_session in [false, true] {
            let (transport, host, mut peer) = pair().await;
            let (ending, ended) = tokio::sync::oneshot::channel();
            let payload = ChannelMessage::Data(vec![42; 32 * 1024]);
            let status = ChannelMessage::ExitStatus(37);
            let server = peer.transport.clone();
            let client = run_session(transport, host, url(), authorization(), async |conn| {
                mux::with_lease(conn, async |shared| {
                    let open = ChannelOpen::Exec {
                        command: "large-output".into(),
                    };
                    let (mut input, mut output) = shared.open_channel(&open).await?;
                    input.finish().await?;
                    // Do not drain even the first frame until the owner has
                    // received the drain and notified this lease.
                    shared.admission().expired().await;
                    assert!(shared.open_channel(&open).await.is_err());
                    if end_session {
                        ending.send(()).unwrap();
                    } else {
                        server.close(quinn::VarInt::from_u64(H3_NO_ERROR)?, b"");
                    }
                    conn.socket.transport.closed().await;
                    assert!(conn.connection.close_reason().unwrap().is_clean());
                    for _ in 0..16 {
                        assert_eq!(output.next().await?.as_ref(), Some(&payload));
                    }
                    assert_eq!(output.next().await?.as_ref(), Some(&status));
                    assert_eq!(output.next().await?, None);
                    Ok(())
                })
                .await?;
                Ok(0)
            });
            let server = async {
                peer.login(None).await;
                let mut stream = peer.channel().await;
                assert!(stream.frame().await.unwrap().is_none());
                for _ in 0..16 {
                    stream.reply(&payload).await;
                }
                stream.reply(&status).await;
                stream.send.finish().unwrap();
                // Require acknowledgement of the queued response before sending
                // the drain so the test closes over buffered, not in-flight, data.
                peer.transport.set_send_window(1);
                peer.drain().await;
                if end_session {
                    ended.await.unwrap();
                    peer.session = None;
                }
            };
            let (result, ()) = tokio::join!(client, server);
            assert_eq!(result.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn advertised_expiry_blocks_opens_even_if_transport_stays_up() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::Exec {
                command: "id".into(),
            })
            .await?;
            Ok(0)
        });
        let server = async {
            peer.login_for(None, "0").await;
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap_err().to_string(), "login expired");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_denied_channel_reports_the_refusal_without_another_login() {
    timeout(DEADLINE, async {
        for relayed in [false, true] {
            let (transport, host, mut peer) = pair().await;
            async fn operation(conn: &impl Connection) -> Result<()> {
                let open = ChannelOpen::Exec {
                    command: "id".into(),
                };
                let (_writer, mut reader) = conn.open_channel(&open).await?;
                let error = reader.next().await.unwrap_err();
                assert!(!error.is::<quish_client::LoginExpired>(), "{error:#}");
                assert!(!conn.admission().is_expired());
                Err(error)
            }
            let client = run_session(transport, host, url(), authorization(), async |conn| {
                if relayed {
                    mux::with_lease(conn, async |shared| operation(shared).await).await?;
                } else {
                    operation(conn).await?;
                }
                Ok(0)
            });
            let server = async {
                peer.login(None).await;
                let mut channel = peer.channel().await;
                channel.send.reset(ResetCode::Denied.into());
                peer.expect_clean_close().await;
            };
            let (result, ()) = tokio::join!(client, server);
            let error = result.unwrap_err().to_string();
            let expected = if relayed {
                "reset"
            } else {
                "refused the channel"
            };
            assert!(error.contains(expected), "{error}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_while_waiting_for_connect_releases_the_transport() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 2 })
                .await?;
            Ok(0)
        });
        let _pending = tokio::select! {
            result = client => panic!("login completed without a response: {result:?}"),
            stream = peer.accept_login(None) => stream,
        };
        assert!(matches!(
            peer.transport.closed().await,
            quinn::ConnectionError::ApplicationClosed(_)
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_channels_share_one_driver_and_close_after_both_finish() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair_with_rotation(true).await;
        assert!(peer.retire().unwrap_err().to_string().contains("login"));
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            let channel = async |conn_ref| {
                let (mut writer, mut recv) = conn
                    .open_channel(&ChannelOpen::RemoteForwardData { conn_ref })
                    .await?;
                writer.finish().await?;
                assert!(recv.next().await?.is_none());
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(channel(11), channel(22))?;
            Ok(0)
        });
        let server = async {
            let challenge = quish_proto::Challenge {
                token: "one-round".into(),
                prompts: vec![],
            };
            let initial = peer.accept_login(None).await;
            let response = unauthorized(Some(&challenge));
            initial.refuse(response).await.unwrap();
            peer.login(Some(&challenge.token)).await;

            // Neither channel gets a reply until both are in flight.
            let streams = [peer.channel().await, peer.channel().await];
            let mut refs = vec![];
            for mut stream in streams {
                assert!(stream.frame().await.unwrap().is_none());
                let ChannelOpen::RemoteForwardData { conn_ref } = stream.open else {
                    panic!("wrong channel")
                };
                refs.push(conn_ref);
                stream.send.finish().unwrap();
            }
            refs.sort_unstable();
            assert_eq!(refs, [11, 22]);
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap(), 0);
        peer.retire().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expiry_is_a_refusal_not_an_ambiguous_reset() {
    async fn operation(conn: &impl Connection) -> Result<()> {
        let open = ChannelOpen::Exec {
            command: "true".into(),
        };
        let (_writer, mut reader) = conn.open_channel(&open).await?;
        let err = reader.next().await.unwrap_err();
        assert!(err.is::<quish_client::LoginExpired>(), "{err:#}");
        Ok(())
    }

    timeout(DEADLINE, async {
        for relayed in [false, true] {
            let (socket, host, mut peer) = pair().await;
            let client = run_session(socket, host, url(), authorization(), async |conn| {
                if relayed {
                    mux::with_lease(conn, async |shared| operation(shared).await).await?;
                } else {
                    operation(conn).await?;
                }
                assert!(conn.admission().is_expired());
                Ok(0)
            });
            let server = async {
                peer.login(None).await;
                let mut stream = peer.channel().await;
                stream.send.reset(ResetCode::Expired.into());
                peer.expect_clean_close().await;
            };
            let (result, ()) = tokio::join!(client, server);
            assert_eq!(result.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

async fn upload(conn: &Direct, relayed: bool) -> Result<i32> {
    if !relayed {
        return crate::cp::upload_large(conn).await;
    }
    let mut result = None;
    mux::with_lease(conn, async |shared| {
        result = Some(crate::cp::upload_large(shared).await);
        Ok(())
    })
    .await?;
    result.unwrap()
}

/// The remote side can give up before it has read the whole file. It may stop
/// reading before, or never say why. Unsent data must not hold back our close.
#[tokio::test]
async fn an_early_failure_is_the_result_of_an_upload_but_early_success_is_not() {
    timeout(DEADLINE, async {
        for status in [Some(7), Some(0), None] {
            for (relayed, stopped) in [(false, false), (false, true), (true, false), (true, true)] {
                let (socket, host, mut peer) = pair().await;
                let client = run_session(socket, host, url(), authorization(), async |conn| {
                    let result = upload(conn, relayed).await;
                    match status {
                        // Reported, not passed on.
                        Some(7) => assert_eq!(result.unwrap(), 1),
                        Some(_) => drop(result.unwrap_err()),
                        None => {
                            let error = result.unwrap_err().to_string();
                            assert!(error.contains("without a result"), "{error}");
                        }
                    }
                    Ok(0)
                });
                let server = async {
                    peer.login(None).await;
                    let Remote { mut send, recv, .. } = peer.channel().await;
                    let _input = (!stopped).then_some(recv);
                    while stopped && peer.transport.stats().frame_rx.reset_stream == 0 {
                        tokio::task::yield_now().await;
                    }
                    if let Some(code) = status {
                        let frame = quish_proto::encode(&ChannelMessage::ExitStatus(code));
                        send.send(frame.unwrap().into()).await.unwrap();
                    }
                    send.finish().unwrap();
                    peer.expect_clean_close().await;
                };
                let (result, ()) = tokio::join!(client, server);
                assert_eq!(result.unwrap(), 0);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stopped_upload_waits_for_a_delayed_refusal() {
    timeout(DEADLINE, async {
        for relayed in [false, true] {
            let (socket, host, mut peer) = pair().await;
            let client = run_session(socket, host, url(), authorization(), async |conn| {
                let error = upload(conn, relayed).await.unwrap_err();
                assert!(error.is::<quish_client::LoginExpired>(), "{error:#}");
                assert!(conn.admission().is_expired());
                Ok(0)
            });
            let server = async {
                peer.login(None).await;
                // Dropping the receive half sends STOP_SENDING.
                let Remote { mut send, recv, .. } = peer.channel().await;
                drop(recv);
                // Don't release the refusal until the failed writer has reset its
                // half. The refusal cannot win the initial race.
                while peer.transport.stats().frame_rx.reset_stream == 0 {
                    tokio::task::yield_now().await;
                }
                send.reset(ResetCode::Expired.into());
                peer.expect_clean_close().await;
            };
            let (result, ()) = tokio::join!(client, server);
            assert_eq!(result.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_one_operation_leaves_sibling_and_next_open_usable() {
    timeout(DEADLINE, async {
        for relayed in [false, true] {
            let (socket, host, mut peer) = pair().await;
            async fn operations(conn: &impl Connection) -> Result<()> {
                let open = ChannelOpen::Exec {
                    command: "cat".into(),
                };
                let (mut abandoned, first) = conn.open_channel(&open).await?;
                let (mut sibling, mut output) = conn.open_channel(&open).await?;
                sibling.send(&ChannelMessage::StdinEof).await?;
                assert_eq!(output.next().await?, Some(ChannelMessage::Data(vec![42])));
                abandoned.cancel();
                drop(first);
                sibling
                    .send(&ChannelMessage::Signal(quish_proto::Signal::Int))
                    .await?;
                sibling.finish().await?;
                assert_eq!(output.next().await?, Some(ChannelMessage::ExitStatus(37)));
                assert!(output.next().await?.is_none());
                let (mut last, mut response) = conn.open_channel(&open).await?;
                last.finish().await?;
                assert!(response.next().await?.is_none());
                Ok(())
            }
            let client = async {
                let driver = Driver::authenticate(
                    socket,
                    &host,
                    url(),
                    authorization(),
                    None,
                    &Default::default(),
                )
                .await
                .unwrap();
                let direct = driver.channels();
                if relayed {
                    mux::with_lease(direct, async |shared| operations(shared).await)
                        .await
                        .unwrap();
                } else {
                    operations(direct).await.unwrap();
                }
                driver.shutdown().await.unwrap();
            };
            let server = async {
                peer.login(None).await;
                let mut first = peer.channel().await;
                let mut sibling = peer.channel().await;
                for msg in [
                    ChannelMessage::StdinEof,
                    ChannelMessage::Signal(quish_proto::Signal::Int),
                ] {
                    let body = sibling.frame().await.unwrap().unwrap();
                    assert_eq!(quish_proto::decode::<ChannelMessage>(&body).unwrap(), msg);
                    if matches!(msg, ChannelMessage::StdinEof) {
                        sibling.reply(&ChannelMessage::Data(vec![42])).await;
                        let cancelled = ResetCode::Cancelled as u32;
                        assert!(
                            matches!(first.frame().await, Err(StreamError::Reset(Some(c)))
                                if c == cancelled),
                            "cancellation must reset, not FIN"
                        );
                    }
                }
                assert!(sibling.frame().await.unwrap().is_none());
                sibling.reply(&ChannelMessage::ExitStatus(37)).await;
                sibling.send.finish().unwrap();
                let mut last = peer.channel().await;
                assert!(last.frame().await.unwrap().is_none());
                last.send.finish().unwrap();
                peer.expect_clean_close().await;
            };
            tokio::join!(client, server);
        }
    })
    .await
    .unwrap();
}

fn remote_forwards<const N: usize>(
    ports: [u16; N],
    target: &tokio::net::TcpListener,
) -> forward::Forwards {
    let target = target.local_addr().unwrap();
    let remote = ports.map(|listen| forward::Spec {
        bind: "127.0.0.1".parse().unwrap(),
        listen,
        host: target.ip().to_string(),
        port: target.port(),
    });
    forward::Forwards {
        remote: remote.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn failed_remote_listener_cancels_pending_data_channel() {
    use tokio::{io::AsyncReadExt, net::TcpListener};

    timeout(DEADLINE, async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forwards = remote_forwards([8000], &target);
        let (transport, host, mut peer) = pair().await;
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            forward::run(conn, forwards).await
        });
        let server = async {
            peer.login(None).await;
            let mut control = peer.channel().await;
            let accepted = quish_proto::AcceptedSignal { conn_ref: 3 };
            control.reply(&accepted).await;
            let (mut tcp, _) = target.accept().await.unwrap();
            // The data channel is unanswered. A detached bridge would hold
            // this TCP socket while waiting indefinitely.
            let _pending = peer.channel().await;
            control.send.finish().unwrap();
            assert_eq!(tcp.read(&mut [0]).await.unwrap(), 0);
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(
            result.unwrap_err().to_string(),
            "remote-forward control channel closed"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn saturated_forward_releases_listener_before_bridges_drain() {
    use tokio::net::{TcpListener, TcpStream};

    timeout(DEADLINE, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let spec = forward::Spec::local(&format!("{}:localhost:80", addr.port())).unwrap();
        let (transport, host, mut peer) = pair().await;
        let (full, saturated) = tokio::sync::oneshot::channel();
        let (released, drain) = tokio::sync::oneshot::channel();
        let (finished, drained) = tokio::sync::oneshot::channel();
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            let serving = forward::accept_loop(conn, listener, spec);
            tokio::pin!(serving);
            tokio::select! {
                result = &mut serving => panic!("early exit: {result:?}"),
                result = saturated => result?,
            }
            conn.admission().expire();
            assert!(futures_util::poll!(&mut serving).is_pending());
            let _replacement = TcpListener::bind(addr).await?;
            released.send(()).unwrap();
            serving.await?;
            drained.await?;
            Ok(0)
        });
        let server = async {
            peer.login(None).await;
            let mut active = Vec::new();
            for _ in 0..16 {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let stream = peer.channel().await;
                active.push((tcp, stream));
            }
            full.send(()).unwrap();
            drain.await.unwrap();
            for (tcp, mut stream) in active {
                drop(tcp);
                stream.send.finish().unwrap();
                while stream.frame().await.unwrap().is_some() {}
            }
            finished.send(()).unwrap();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_forward_admission_drains_an_already_open_bridge() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    timeout(DEADLINE, async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forwards = remote_forwards([8000], &target);
        let (transport, host, mut peer) = pair().await;
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            forward::run(conn, forwards).await
        });
        let server = async {
            peer.login(None).await;
            let mut control = peer.channel().await;
            let accepted = |conn_ref| quish_proto::AcceptedSignal { conn_ref };
            control.reply(&accepted(1)).await;
            let (mut active, _) = target.accept().await.unwrap();
            let mut data = peer.channel().await;

            control.reply(&accepted(2)).await;
            let (mut rejected, _) = target.accept().await.unwrap();
            let mut denied = peer.channel().await;
            denied.send.reset(ResetCode::Expired.into());
            assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);

            // The first stream can still deliver data and finish normally.
            let payload = quish_proto::ChannelMessage::Data(b"tail".to_vec());
            data.reply(&payload).await;
            data.send.finish().unwrap();
            let mut received = Vec::new();
            active.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"tail");
            active.shutdown().await.unwrap();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap_err().to_string(), "login expired");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_listener_drains_a_sibling_bridge() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    timeout(DEADLINE, async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forwards = remote_forwards([8000, 8001], &target);
        let (transport, host, mut peer) = pair().await;
        let client = run_session(transport, host, url(), authorization(), async |conn| {
            forward::run(conn, forwards).await
        });
        let server = async {
            peer.login(None).await;
            let mut control = peer.channel().await;
            let mut denied = peer.channel().await;
            let accepted = quish_proto::AcceptedSignal { conn_ref: 1 };
            control.reply(&accepted).await;
            let (mut active, _) = target.accept().await.unwrap();
            let mut data = peer.channel().await;

            denied.send.reset(ResetCode::Expired.into());
            // Wait for the first listener to release its port before sending the tail.
            assert!(control.frame().await.is_err());
            let payload = quish_proto::ChannelMessage::Data(b"tail".to_vec());
            data.reply(&payload).await;
            data.send.finish().unwrap();
            let mut received = Vec::new();
            active.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"tail");
            active.shutdown().await.unwrap();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap_err().to_string(), "login expired");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn operation_error_takes_precedence_over_a_failing_driver() {
    timeout(DEADLINE, async {
        for fail_operation in [false, true] {
            let (transport, host, mut peer) = pair().await;
            let server = peer.transport.clone();
            let client = run_session(transport, host, url(), authorization(), async |conn| {
                server.close(0x102u32.into(), b"server failure");
                conn.closed().await;
                if fail_operation {
                    bail!("local write failed");
                }
                Ok(0)
            });
            let (result, ()) = tokio::join!(client, peer.login(None));
            let expected = if fail_operation {
                "local write failed"
            } else {
                "connection driver failed"
            };
            assert_eq!(result.unwrap_err().to_string(), expected);
        }
    })
    .await
    .unwrap();
}
