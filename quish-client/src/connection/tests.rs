use http::Response;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use tokio::time::timeout;

use super::*;
use crate::{forward, known_hosts::Action};
use quish_proto::ChannelMessage;

fn request() -> Request<()> {
    build_connect_request("https://localhost/quish".into()).unwrap()
}

fn authorization() -> HeaderValue {
    sensitive("Bearer private-token".into()).unwrap()
}

#[test]
fn credentials_are_redacted_even_on_a_challenge_retry() {
    let answer = sensitive("private-answer".into()).unwrap();
    let req = login_request(&request(), &authorization(), Some(answer));
    let debug = format!("{req:?}");
    assert!(!debug.contains("private-token"));
    assert!(!debug.contains("private-answer"));
    let err = sensitive("private-token\n".into()).unwrap_err();
    assert!(!format!("{err:#}").contains("private-token"));
}

#[test]
fn upload_refuses_a_successful_connect_without_server_agreement() {
    let response = Response::new(());
    let upload = Capabilities {
        upload_end: true,
        ..Default::default()
    };
    let err = negotiate(upload, response.headers()).unwrap_err();
    assert!(err.to_string().contains("upload-end"));
}

#[test]
fn capabilities_require_agreement_on_each_channel() {
    let base = request();
    let exec = Capabilities {
        exec_stdin_eof: true,
        ..Default::default()
    };
    let upload = Capabilities {
        upload_end: true,
        ..Default::default()
    };
    let legacy = Capabilities::default();
    for caps in [upload, exec, legacy] {
        let req = channel_request(&base, caps);
        assert_eq!(negotiate(caps, req.headers()).unwrap(), caps);
        assert_eq!(negotiate(legacy, req.headers()).unwrap(), legacy);
    }
    let mut headers = http::HeaderMap::new();
    assert_eq!(negotiate(exec, &headers).unwrap(), legacy);
    headers.insert(
        quish_proto::HEADER_CAPABILITIES,
        "not-exec-stdin-eof, upload-end".parse().unwrap(),
    );
    assert_eq!(negotiate(exec, &headers).unwrap(), legacy);
    headers.append(
        quish_proto::HEADER_CAPABILITIES,
        "other, exec-stdin-eof".parse().unwrap(),
    );
    assert_eq!(negotiate(exec, &headers).unwrap(), exec);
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
fn connect_uri_authority_is_bracketed_for_ipv6() {
    let req =
        build_connect_request(format!("https://{}/quish", socket_target("::1", 4433))).unwrap();
    assert_eq!(req.uri().host(), Some("[::1]"));
    assert_eq!(req.uri().port_u16(), Some(4433));
    assert_eq!(req.uri().path(), "/quish");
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
type RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

struct Peer {
    transport: quinn::Connection,
    requests: h3::server::Connection<h3_quinn::Connection, Bytes>,
    home: tempfile::TempDir,
    fingerprint: String,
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

    async fn accept(&mut self, purpose: &str) -> (Request<()>, RequestStream) {
        let resolver = self.requests.accept().await.unwrap().unwrap();
        let (req, stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(
            single_header(req.headers(), quish_proto::HEADER_PURPOSE),
            Some(purpose)
        );
        assert!(quish_proto::version_supported(single_header(
            req.headers(),
            quish_proto::HEADER_VERSION
        )));
        (req, stream)
    }

    async fn accept_login(&mut self, token: Option<&str>) -> RequestStream {
        let (req, mut stream) = self.accept(quish_proto::PURPOSE_LOGIN).await;
        assert_eq!(
            req.headers()[quish_proto::HEADER_AUTHORIZATION],
            "Bearer private-token"
        );
        assert!(!req.headers().contains_key(quish_proto::HEADER_CAPABILITIES));
        let answer = single_header(req.headers(), quish_proto::HEADER_CHALLENGE_RESPONSE)
            .map(|value| quish_proto::decode_challenge_answer(value).unwrap());
        assert_eq!(answer.as_ref().map(|a| a.token.as_str()), token);
        // Wait for FIN before replying: login is never a channel.
        assert!(stream.recv_data().await.unwrap().is_none());
        assert!(stream.recv_trailers().await.unwrap().is_none());
        stream
    }

    async fn login(&mut self, token: Option<&str>) {
        let mut stream = self.accept_login(token).await;
        stream
            .send_response(
                Response::builder()
                    .header(quish_proto::HEADER_LIFETIME_MS, "60000")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream.finish().await.unwrap();
    }

    async fn channel(&mut self) -> RequestStream {
        let (req, stream) = self.accept(quish_proto::PURPOSE_CHANNEL).await;
        for forbidden in [
            quish_proto::HEADER_AUTHORIZATION,
            quish_proto::HEADER_CHALLENGE,
            quish_proto::HEADER_CHALLENGE_RESPONSE,
        ] {
            assert!(!req.headers().contains_key(forbidden));
        }
        stream
    }

    async fn expect_clean_close(&self) {
        let close = self.transport.closed().await;
        assert!(
            matches!(&close, quinn::ConnectionError::ApplicationClosed(app)
            if app.error_code.into_inner() == h3::error::Code::H3_NO_ERROR.value()),
            "{close:?}"
        );
    }
}

async fn run_h3(
    transport: Transport,
    host: Arc<Host>,
    request: Request<()>,
    authorization: HeaderValue,
    operation: impl AsyncFnOnce(&Direct) -> Result<i32>,
) -> Result<i32> {
    let driver = Driver::authenticate(transport, &host, request, authorization, None).await?;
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
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls).unwrap(),
    )));
    let connect = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (connection, transport) = tokio::join!(connect, async {
        server.accept().await.unwrap().await.unwrap()
    });
    let requests = h3::server::builder()
        .enable_extended_connect(true)
        .build(h3_quinn::Connection::new(transport.clone()))
        .await
        .unwrap();
    (
        Transport {
            endpoint: client,
            transport: connection.unwrap(),
        },
        host,
        Peer {
            transport,
            requests,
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
    let (_, addr, (result, _)) = reach(&[silent.0, good], "localhost", host, limit)
        .await
        .unwrap();
    result.unwrap();
    assert_eq!(addr, good);

    let (good, reached) = serve(config);
    let (bad, _) = serve(other);
    let (_, addr, (result, host_seen)) =
        reach(&[bad, good], "localhost", host, limit).await.unwrap();
    assert!(format!("{:#}", result.unwrap_err()).contains("host key mismatch"));
    assert!(addr == bad && host_seen.unknown().is_none());
    assert!(!reached.load(std::sync::atomic::Ordering::Relaxed));

    let started = Instant::now();
    let error = reach(&[silent.0, silent.0], "localhost", host, limit)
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
            let (client, addr, first) = reach(&[addr], "localhost", host, DEADLINE).await?;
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
        let (transport, host, peer) = pair().await;
        Action::Add {
            host: "localhost:4433".into(),
            sha256: quish_proto::cert_fingerprint(b"approved instead"),
            minimum: Default::default(),
        }
        .apply(&peer.home.path().join("known_hosts"))
        .unwrap();
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 1 })
                .await?;
            Ok(0)
        });
        let (result, ()) = tokio::join!(client, peer.expect_clean_close());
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
async fn rejected_login_still_joins_the_driver() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair_with_rotation(true).await;
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 1 })
                .await?;
            Ok(0)
        });
        let server = async {
            let mut stream = peer.accept_login(None).await;
            stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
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
async fn login_with_channel_data_cannot_confirm_a_rotated_pin() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair_with_rotation(true).await;
        let client = run_h3(transport, host, request(), authorization(), async |_| {
            panic!("operation started without a clean login FIN")
        });
        let server = async {
            let mut login = peer.accept_login(None).await;
            login
                .send_response(
                    Response::builder()
                        .header(quish_proto::HEADER_LIFETIME_MS, "60000")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            login
                .send_data(Bytes::from_static(b"not a login"))
                .await
                .unwrap();
            login.finish().await.unwrap();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("login response body")
        );
        assert!(peer.retire().unwrap_err().to_string().contains("login"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn goaway_wakes_idle_owner_before_quic_close() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            conn.admission().expired().await;
            assert!(conn.socket.transport.close_reason().is_none());
            Ok(0)
        });
        let server = async {
            peer.login(None).await;
            peer.requests.shutdown(0).await.unwrap();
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
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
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
            peer.requests.shutdown(0).await.unwrap();
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap_err().to_string(), "transport lost");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn goaway_stops_shared_opens_but_drains_a_stalled_unix_reader() {
    use quish_proto::ChannelMessage;

    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let payload = ChannelMessage::Data(vec![42; 32 * 1024]);
        let status = ChannelMessage::ExitStatus(37);
        let server = peer.transport.clone();
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            mux::with_lease(conn, async |shared| {
                let open = ChannelOpen::Exec {
                    command: "large-output".into(),
                };
                let (mut input, mut output, _) = shared.open_channel(&open).await?;
                input.finish().await?;
                // Do not drain even the first frame until the owner has
                // received GOAWAY and notified this lease.
                shared.admission().expired().await;
                assert!(shared.open_channel(&open).await.is_err());
                let code = h3::error::Code::H3_NO_ERROR.value();
                server.close(quinn::VarInt::from_u64(code)?, b"");
                assert!(matches!(
                    conn.socket.transport.closed().await,
                    quinn::ConnectionError::ApplicationClosed(app)
                        if app.error_code.into_inner() == code
                ));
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
            stream.send_response(Response::new(())).await.unwrap();
            assert!(stream.recv_data().await.unwrap().is_some());
            assert!(stream.recv_data().await.unwrap().is_none());
            let frame = Bytes::from(quish_proto::encode(&payload).unwrap());
            for _ in 0..16 {
                stream.send_data(frame.clone()).await.unwrap();
            }
            stream
                .send_data(Bytes::from(quish_proto::encode(&status).unwrap()))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            // Require acknowledgement of the queued response before sending
            // GOAWAY so the test closes over buffered, not in-flight, data.
            peer.transport.set_send_window(1);
            peer.requests.shutdown(0).await.unwrap();
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn advertised_expiry_blocks_opens_even_if_transport_stays_up() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::Exec {
                command: "id".into(),
            })
            .await?;
            Ok(0)
        });
        let server = async {
            let mut login = peer.accept_login(None).await;
            login
                .send_response(
                    Response::builder()
                        .header(quish_proto::HEADER_LIFETIME_MS, "0")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            login.finish().await.unwrap();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert_eq!(result.unwrap_err().to_string(), "login expired");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_channel_challenge_cannot_trigger_another_login() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::Exec {
                command: "id".into(),
            })
            .await?;
            Ok(0)
        });
        let server = async {
            peer.login(None).await;
            let challenge = quish_proto::Challenge {
                token: "unexpected".into(),
                prompts: vec![],
            };
            let mut channel = peer.channel().await;
            channel
                .send_response(
                    Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(
                            quish_proto::HEADER_CHALLENGE,
                            quish_proto::encode_challenge(&challenge),
                        )
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            channel.finish().await.unwrap();
            peer.expect_clean_close().await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert!(result.unwrap_err().to_string().contains("HTTP 401"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_while_waiting_for_connect_releases_the_transport() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 2 })
                .await?;
            Ok(0)
        });
        let _pending = tokio::select! {
            result = client => panic!("CONNECT completed without a response: {result:?}"),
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
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            let channel = async |conn_ref| {
                let (mut writer, mut recv, _) = conn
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
            let mut initial = peer.accept_login(None).await;
            initial
                .send_response(
                    Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(
                            quish_proto::HEADER_CHALLENGE,
                            quish_proto::encode_challenge(&challenge),
                        )
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            initial.finish().await.unwrap();
            peer.login(Some(&challenge.token)).await;

            // Neither channel CONNECT gets a reply until both are in flight.
            let streams = [peer.channel().await, peer.channel().await];
            let mut refs = vec![];
            for mut stream in streams {
                stream.send_response(Response::new(())).await.unwrap();
                let mut decoder = quish_proto::FrameDecoder::default();
                while let Some(data) = stream.recv_data().await.unwrap() {
                    decoder.feed(data);
                }
                let body = decoder.next_frame().unwrap().unwrap();
                let ChannelOpen::RemoteForwardData { conn_ref } =
                    quish_proto::decode(&body).unwrap()
                else {
                    panic!("wrong channel")
                };
                refs.push(conn_ref);
                stream.finish().await.unwrap();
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

async fn refuse_after_connect(stream: &mut RequestStream) {
    stream.send_response(Response::new(())).await.unwrap();
    assert!(stream.recv_data().await.unwrap().is_some());
    send_expiry(stream).await;
}

async fn send_expiry(
    stream: &mut h3::server::RequestStream<impl h3::quic::SendStream<Bytes>, Bytes>,
) {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        quish_proto::HEADER_ADMISSION,
        HeaderValue::from_static(quish_proto::ADMISSION_EXPIRED),
    );
    stream.send_trailers(trailers).await.unwrap();
    stream.finish().await.unwrap();
}

#[tokio::test]
async fn admission_trailer_is_a_refusal_not_an_ambiguous_reset() {
    async fn operation(conn: &impl Connection) -> Result<()> {
        let open = ChannelOpen::Exec {
            command: "true".into(),
        };
        let (_writer, mut reader, _) = conn.open_channel(&open).await?;
        let err = reader.next().await.unwrap_err();
        assert!(err.is::<quish_client::LoginExpired>(), "{err:#}");
        Ok(())
    }

    timeout(DEADLINE, async {
        for relayed in [false, true] {
            let (socket, host, mut peer) = pair().await;
            let client = run_h3(socket, host, request(), authorization(), async |conn| {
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
                refuse_after_connect(&mut stream).await;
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
/// reading before, or never say why.
#[tokio::test]
async fn an_early_failure_is_the_result_of_an_upload_but_early_success_is_not() {
    timeout(DEADLINE, async {
        for status in [Some(7), Some(0), None] {
            for (relayed, stopped) in [(false, false), (false, true), (true, false), (true, true)] {
                let (socket, host, mut peer) = pair().await;
                let client = run_h3(socket, host, request(), authorization(), async |conn| {
                    let result = upload(conn, relayed).await;
                    match status {
                        Some(7) => assert_eq!(result.unwrap(), 7),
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
                    let mut stream = peer.channel().await;
                    stream
                        .send_response(
                            Response::builder()
                                .header(quish_proto::HEADER_CAPABILITIES, "upload-end")
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert!(stream.recv_data().await.unwrap().is_some());
                    let (mut stream, input) = stream.split();
                    let _input = (!stopped).then_some(input);
                    while stopped && peer.transport.stats().frame_rx.reset_stream == 0 {
                        tokio::task::yield_now().await;
                    }
                    if let Some(code) = status {
                        let frame = quish_proto::encode(&ChannelMessage::ExitStatus(code));
                        stream.send_data(frame.unwrap().into()).await.unwrap();
                    }
                    stream.finish().await.unwrap();
                    // The burst of data can overflow the socket buffer, which
                    // may also lose the client's close. Do not wait for it.
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    result = client => assert_eq!(result.unwrap(), 0),
                    () = server => {}
                }
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stopped_upload_waits_for_a_delayed_admission_trailer() {
    timeout(DEADLINE, async {
        for relayed in [false, true] {
            let (socket, host, mut peer) = pair().await;
            let client = run_h3(socket, host, request(), authorization(), async |conn| {
                let error = upload(conn, relayed).await.unwrap_err();
                assert!(error.is::<quish_client::LoginExpired>(), "{error:#}");
                assert!(conn.admission().is_expired());
                Ok(0)
            });
            let server = async {
                peer.login(None).await;
                let mut stream = peer.channel().await;
                stream
                    .send_response(
                        Response::builder()
                            .header(quish_proto::HEADER_CAPABILITIES, "upload-end")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert!(stream.recv_data().await.unwrap().is_some());
                // Drop the receive half to send STOP_SENDING even if h3-quinn
                // has moved the underlying stream into a pending read.
                let (mut stream, input) = stream.split();
                drop(input);
                // Don't release the refusal until the failed request writer has
                // reset its half. The response cannot win the initial race.
                while peer.transport.stats().frame_rx.reset_stream == 0 {
                    tokio::task::yield_now().await;
                }
                send_expiry(&mut stream).await;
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
    use quish_proto::ChannelMessage;

    timeout(DEADLINE, async {
        for relayed in [false, true] {
            let (socket, host, mut peer) = pair().await;
            async fn operations(conn: &impl Connection) -> Result<()> {
                let open = ChannelOpen::Exec {
                    command: "cat".into(),
                };
                let (mut abandoned, first, _) = conn.open_channel(&open).await?;
                let (mut sibling, mut output, caps) = conn.open_channel(&open).await?;
                assert!(caps.exec_stdin_eof);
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
                let (mut last, mut response, _) = conn.open_channel(&open).await?;
                last.finish().await?;
                assert!(response.next().await?.is_none());
                Ok(())
            }
            let client = async {
                let driver = Driver::authenticate(socket, &host, request(), authorization(), None)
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
                let accept = async |peer: &mut Peer| {
                    let mut stream = peer.channel().await;
                    stream
                        .send_response(
                            Response::builder()
                                .header(quish_proto::HEADER_CAPABILITIES, "exec-stdin-eof")
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert!(stream.recv_data().await.unwrap().is_some());
                    stream
                };
                let mut first = accept(&mut peer).await;
                let mut sibling = accept(&mut peer).await;
                let frame = |msg| Bytes::from(quish_proto::encode(&msg).unwrap());
                let mut decoder = quish_proto::FrameDecoder::default();
                for msg in [
                    ChannelMessage::StdinEof,
                    ChannelMessage::Signal(quish_proto::Signal::Int),
                ] {
                    let body = loop {
                        if let Some(body) = decoder.next_frame().unwrap() {
                            break body;
                        }
                        decoder.feed(sibling.recv_data().await.unwrap().unwrap());
                    };
                    assert_eq!(quish_proto::decode::<ChannelMessage>(&body).unwrap(), msg);
                    if matches!(msg, ChannelMessage::StdinEof) {
                        sibling
                            .send_data(frame(ChannelMessage::Data(vec![42])))
                            .await
                            .unwrap();
                        assert!(
                            first.recv_data().await.is_err(),
                            "cancellation must reset, not FIN"
                        );
                    }
                }
                assert!(sibling.recv_data().await.unwrap().is_none());
                sibling
                    .send_data(frame(ChannelMessage::ExitStatus(37)))
                    .await
                    .unwrap();
                sibling.finish().await.unwrap();
                let mut last = accept(&mut peer).await;
                assert!(last.recv_data().await.unwrap().is_none());
                last.finish().await.unwrap();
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
async fn failed_remote_listener_cancels_pending_data_connect_before_join() {
    use tokio::{io::AsyncReadExt, net::TcpListener};

    timeout(DEADLINE, async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forwards = remote_forwards([8000], &target);
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            forward::run(conn, forwards).await
        });
        let server = async {
            peer.login(None).await;
            let mut control = peer.channel().await;
            control.send_response(Response::new(())).await.unwrap();
            let accepted = quish_proto::AcceptedSignal { conn_ref: 3 };
            control
                .send_data(Bytes::from(quish_proto::encode(&accepted).unwrap()))
                .await
                .unwrap();
            let (mut tcp, _) = target.accept().await.unwrap();
            // The data CONNECT is unanswered. A detached bridge would hold a
            // request clone and this TCP socket while waiting indefinitely.
            let _pending = peer.channel().await;
            control.finish().await.unwrap();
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
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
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
                let mut stream = peer.channel().await;
                stream.send_response(Response::new(())).await.unwrap();
                assert!(stream.recv_data().await.unwrap().is_some());
                active.push((tcp, stream));
            }
            full.send(()).unwrap();
            drain.await.unwrap();
            for (tcp, mut stream) in active {
                drop(tcp);
                stream.finish().await.unwrap();
                while stream.recv_data().await.unwrap().is_some() {}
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
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            forward::run(conn, forwards).await
        });
        let server = async {
            peer.login(None).await;
            let mut control = peer.channel().await;
            control.send_response(Response::new(())).await.unwrap();
            let accepted = |conn_ref| {
                Bytes::from(quish_proto::encode(&quish_proto::AcceptedSignal { conn_ref }).unwrap())
            };
            control.send_data(accepted(1)).await.unwrap();
            let (mut active, _) = target.accept().await.unwrap();
            let mut data = peer.channel().await;
            data.send_response(Response::new(())).await.unwrap();
            assert!(data.recv_data().await.unwrap().is_some());

            control.send_data(accepted(2)).await.unwrap();
            let (mut rejected, _) = target.accept().await.unwrap();
            let mut denied = peer.channel().await;
            denied
                .send_response(
                    Response::builder()
                        .status(StatusCode::GONE)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            denied.finish().await.unwrap();
            assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);

            // The first stream can still deliver data and finish normally.
            let payload = quish_proto::ChannelMessage::Data(b"tail".to_vec());
            data.send_data(Bytes::from(quish_proto::encode(&payload).unwrap()))
                .await
                .unwrap();
            data.finish().await.unwrap();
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
async fn expired_listener_trailer_drains_a_sibling_bridge() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    timeout(DEADLINE, async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forwards = remote_forwards([8000, 8001], &target);
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), authorization(), async |conn| {
            forward::run(conn, forwards).await
        });
        let server = async {
            peer.login(None).await;
            let mut control = peer.channel().await;
            let mut denied = peer.channel().await;
            control.send_response(Response::new(())).await.unwrap();
            assert!(control.recv_data().await.unwrap().is_some());
            let accepted = quish_proto::AcceptedSignal { conn_ref: 1 };
            control
                .send_data(Bytes::from(quish_proto::encode(&accepted).unwrap()))
                .await
                .unwrap();
            let (mut active, _) = target.accept().await.unwrap();
            let mut data = peer.channel().await;
            data.send_response(Response::new(())).await.unwrap();
            assert!(data.recv_data().await.unwrap().is_some());

            refuse_after_connect(&mut denied).await;
            // Wait for the first listener to release its port before sending the tail.
            assert!(control.recv_data().await.is_err());
            let payload = quish_proto::ChannelMessage::Data(b"tail".to_vec());
            data.send_data(Bytes::from(quish_proto::encode(&payload).unwrap()))
                .await
                .unwrap();
            data.finish().await.unwrap();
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
            let client = run_h3(transport, host, request(), authorization(), async |conn| {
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
