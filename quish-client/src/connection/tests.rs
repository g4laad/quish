use std::time::Duration;

use http::Response;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use tokio::time::timeout;

use super::*;
use crate::known_hosts::Action;

fn request() -> Request<()> {
    build_connect_request(
        "https://localhost/quish".into(),
        "Bearer private-token".into(),
    )
    .unwrap()
}

#[test]
fn credentials_are_redacted_even_on_a_challenge_retry() {
    let answer = sensitive("private-answer".into()).unwrap();
    let req = channel_request(&request(), Some(answer), Capabilities::default());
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
fn capabilities_require_agreement_even_on_challenge_retry() {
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
    for answer in [None, Some(sensitive("answer".into()).unwrap())] {
        for caps in [upload, exec, legacy] {
            let req = channel_request(&base, answer.clone(), caps);
            assert_eq!(negotiate(caps, req.headers()).unwrap(), caps);
            assert_eq!(negotiate(legacy, req.headers()).unwrap(), legacy);
        }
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

#[test]
fn challenge_answer_echoes_token_and_orders_responses() {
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
    let answer = build_challenge_answer(challenge, |p| {
        Ok(if p.echo {
            "pin-2".into()
        } else {
            "code-1".into()
        })
    })
    .unwrap();
    assert_eq!(answer.token, "srv-token-xyz");
    assert_eq!(answer.responses, vec!["code-1".to_string(), "pin-2".into()]);
    let encoded = quish_proto::encode_challenge_answer(&answer);
    assert_eq!(quish_proto::decode_challenge_answer(&encoded), Some(answer));
}

#[test]
fn challenge_answer_propagates_a_read_error() {
    let challenge = quish_proto::Challenge {
        token: "t".into(),
        prompts: vec![quish_proto::Prompt {
            message: "x".into(),
            echo: false,
        }],
    };
    let err = build_challenge_answer(challenge, |_p| bail!("no tty")).unwrap_err();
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
    let req = build_connect_request(
        format!("https://{}/quish", socket_target("::1", 4433)),
        "Basic x".into(),
    )
    .unwrap();
    assert_eq!(req.uri().host(), Some("[::1]"));
    assert_eq!(req.uri().port_u16(), Some(4433));
    assert_eq!(req.uri().path(), "/quish");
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

    async fn accept(&mut self) -> RequestStream {
        let resolver = self.requests.accept().await.unwrap().unwrap();
        let (req, stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(
            req.headers()[quish_proto::HEADER_AUTHORIZATION],
            "Bearer private-token"
        );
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

/// Private loopback CA and ephemeral endpoints; no process-wide TOFU or auth state.
async fn pair() -> (quinn::Connection, Arc<Host>, Peer) {
    pair_with_rotation(false).await
}

async fn pair_with_rotation(rotate: bool) -> (quinn::Connection, Arc<Host>, Peer) {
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
    let (client, transport) = tokio::join!(connect, async {
        server.accept().await.unwrap().await.unwrap()
    });
    let requests = h3::server::builder()
        .enable_extended_connect(true)
        .build(h3_quinn::Connection::new(transport.clone()))
        .await
        .unwrap();
    (
        client.unwrap(),
        host,
        Peer {
            transport,
            requests,
            home,
            fingerprint,
        },
    )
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
        let client = run_h3(transport, host, request(), async |conn| {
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
async fn rejected_open_still_joins_the_driver() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair_with_rotation(true).await;
        let client = run_h3(transport, host, request(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 1 })
                .await?;
            Ok(0)
        });
        let server = async {
            let mut stream = peer.accept().await;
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
async fn cancellation_while_waiting_for_connect_releases_the_transport() {
    timeout(DEADLINE, async {
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), async |conn| {
            conn.open_channel(&ChannelOpen::RemoteForwardData { conn_ref: 2 })
                .await?;
            Ok(0)
        });
        let _pending = tokio::select! {
            result = client => panic!("CONNECT completed without a response: {result:?}"),
            stream = peer.accept() => stream,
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
        let client = run_h3(transport, host, request(), async |conn| {
            let channel = async |conn_ref| {
                let (mut writer, mut recv, _) = conn
                    .open_channel(&ChannelOpen::RemoteForwardData { conn_ref })
                    .await?;
                writer.finish().await?;
                assert!(recv.recv_data().await?.is_none());
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(channel(11), channel(22))?;
            Ok(0)
        });
        let server = async {
            // Neither CONNECT gets a reply until both are in flight.
            let streams = [peer.accept().await, peer.accept().await];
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

#[tokio::test]
async fn failed_remote_listener_cancels_pending_data_connect_before_join() {
    use tokio::{io::AsyncReadExt, net::TcpListener};

    timeout(DEADLINE, async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spec = crate::RemoteForwardSpec {
            bind: "127.0.0.1".parse().unwrap(),
            rport: 8000,
            lhost: "127.0.0.1".into(),
            lport: target.local_addr().unwrap().port(),
        };
        let (transport, host, mut peer) = pair().await;
        let client = run_h3(transport, host, request(), async |conn| {
            crate::run_forwarding(conn, vec![], vec![spec]).await
        });
        let server = async {
            let mut control = peer.accept().await;
            control.send_response(Response::new(())).await.unwrap();
            let accepted = quish_proto::AcceptedSignal { conn_ref: 3 };
            control
                .send_data(Bytes::from(quish_proto::encode(&accepted).unwrap()))
                .await
                .unwrap();
            let (mut tcp, _) = target.accept().await.unwrap();
            // The data CONNECT is unanswered. A detached bridge would hold a
            // request clone and this TCP socket while waiting indefinitely.
            let _pending = peer.accept().await;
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
async fn operation_error_takes_precedence_over_a_failing_driver() {
    timeout(DEADLINE, async {
        for fail_operation in [false, true] {
            let (transport, host, peer) = pair().await;
            let result = run_h3(transport, host, request(), async |conn| {
                peer.transport.close(0x102u32.into(), b"server failure");
                conn.closed().await;
                if fail_operation {
                    bail!("local write failed");
                }
                Ok(0)
            })
            .await;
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
