//! Sessions over real QUIC. Where the wire format matters, the peer is plain
//! Quinn with bytes taken from the draft, not our own encoder.

use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quish_webtransport::{
    Answer, ConnectRequest, ConnectResponse, Connection, Error, Incoming, Request, Session, Stream,
    StreamError, Url, code, configure,
};

const PROTOCOL: &str = "test/1";

async fn bounded(test: impl Future<Output = ()>) {
    let limit = Duration::from_secs(10);
    tokio::time::timeout(limit, test).await.expect("stalled");
}

/// The endpoints must outlive their connections.
struct Pair {
    client: quinn::Connection,
    server: quinn::Connection,
    _endpoints: [quinn::Endpoint; 2],
}

async fn pair() -> Pair {
    pair_with(configure).await
}

async fn pair_with(server: impl Fn(&mut quinn::TransportConfig)) -> Pair {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = QuicServerConfig::try_from(tls).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    let mut transport = quinn::TransportConfig::default();
    server(&mut transport);
    config.transport_config(Arc::new(transport));
    let addr = "127.0.0.1:0".parse().unwrap();
    let server = quinn::Endpoint::server(config, addr).unwrap();

    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(tls));
    let mut transport = quinn::TransportConfig::default();
    configure(&mut transport);
    config.transport_config(Arc::new(transport));
    let mut client = quinn::Endpoint::client(addr).unwrap();
    client.set_default_client_config(config);

    let connecting = client.connect(server.local_addr().unwrap(), "localhost");
    let (outgoing, incoming) = tokio::join!(connecting.unwrap(), async {
        server.accept().await.unwrap().await
    });
    Pair {
        client: outgoing.unwrap(),
        server: incoming.unwrap(),
        _endpoints: [client, server],
    }
}

fn request() -> ConnectRequest {
    ConnectRequest::new(Url::parse("https://localhost/quish").unwrap()).with_protocol(PROTOCOL)
}

async fn next(server: &Connection) -> Incoming {
    let pending = server.accept().await.unwrap();
    pending.resolve().await.unwrap().expect("refused")
}

async fn next_request(server: &Connection) -> Request {
    match next(server).await {
        Incoming::Request(request) => request,
        Incoming::Stream(_) => panic!("unexpected stream"),
    }
}

async fn next_stream(server: &Connection) -> Stream {
    match next(server).await {
        Incoming::Stream(stream) => stream,
        Incoming::Request(_) => panic!("unexpected request"),
    }
}

async fn connections(pair: &Pair) -> (Connection, Connection) {
    let (client, server) = tokio::join!(
        Connection::new(pair.client.clone()),
        Connection::new(pair.server.clone())
    );
    (client.unwrap(), server.unwrap())
}

async fn session(client: &Connection, server: &Connection) -> (Session, Session) {
    let (answer, accepted) = tokio::join!(client.connect(request()), async {
        let response = ConnectResponse::default().with_protocol(PROTOCOL);
        next_request(server).await.accept(response).await.unwrap()
    });
    let Ok(Answer::Accepted(_, session)) = answer else {
        panic!("refused")
    };
    (session, accepted)
}

fn closed_with(reason: quinn::ConnectionError) -> u64 {
    match reason {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        reason => panic!("{reason:?}"),
    }
}

/// A plain Quinn server that announces WebTransport with literal bytes.
async fn raw_control(quic: &quinn::Connection) -> quinn::SendStream {
    let mut control = quic.open_uni().await.unwrap();
    // SETTINGS: extended CONNECT, datagrams, WT_ENABLED of draft 17.
    let settings = [0, 4, 9, 8, 1, 0x33, 1, 0xa0, 0xb8, 0x93, 0x3b, 1];
    control.write_all(&settings).await.unwrap();
    control
}

#[tokio::test]
async fn refused_requests_leave_room_for_a_session_whose_streams_work_both_ways() {
    bounded(async {
        let pair = pair().await;
        let (client, server) = connections(&pair).await;
        for _ in 0..3 {
            let (answer, ()) = tokio::join!(client.connect(request()), async {
                let request = next_request(&server).await;
                let status = http::StatusCode::UNAUTHORIZED;
                request.refuse(status).await.unwrap();
            });
            assert!(matches!(answer, Ok(Answer::Refused(response)) if response.status == 401));
        }
        let (session, accepted) = session(&client, &server).await;
        // The ID of the fourth client-initiated bidirectional stream.
        assert_eq!((session.id(), accepted.id()), (12, 12));

        let (mut send, mut recv) = session.open().await.unwrap();
        send.send("ping".into()).await.unwrap();
        send.finish().unwrap();
        let mut stream = next_stream(&server).await;
        assert_eq!(stream.session, 12);
        assert_eq!(stream.recv.recv().await.unwrap().unwrap(), "ping");
        assert!(stream.recv.recv().await.unwrap().is_none());
        stream.send.send("pong".into()).await.unwrap();
        stream.send.finish().unwrap();
        assert_eq!(recv.recv().await.unwrap().unwrap(), "pong");
        assert!(recv.recv().await.unwrap().is_none());
    })
    .await;
}

#[tokio::test]
async fn application_codes_reach_the_other_side() {
    bounded(async {
        let pair = pair().await;
        let (client, server) = connections(&pair).await;
        let (session, _accepted) = session(&client, &server).await;
        let (mut send, mut recv) = session.open().await.unwrap();
        send.send("x".into()).await.unwrap();
        let mut stream = next_stream(&server).await;
        stream.recv.recv().await.unwrap();
        for code in [0, 29, 30, u32::MAX] {
            let (mut send, mut recv) = session.open().await.unwrap();
            let mut stream = next_stream(&server).await;
            stream.send.reset(code);
            let error = recv.recv().await.unwrap_err();
            assert!(matches!(error, StreamError::Reset(Some(c)) if c == code));
            stream.recv.stop(code);
            let error = loop {
                if let Err(error) = send.send("x".into()).await {
                    break error;
                }
                tokio::task::yield_now().await;
            };
            assert!(matches!(error, StreamError::Stopped(Some(c)) if c == code));
        }
        // The first stream did not notice.
        stream.send.send("y".into()).await.unwrap();
        assert_eq!(recv.recv().await.unwrap().unwrap(), "y");
    })
    .await;
}

#[tokio::test]
async fn client_streams_start_as_the_draft_says() {
    bounded(async {
        let pair = pair().await;
        let quic = &pair.server;
        let (client, _control) =
            tokio::join!(Connection::new(pair.client.clone()), raw_control(quic));
        let client = client.unwrap();
        let server = async {
            let (mut send, recv) = quic.accept_bi().await.unwrap();
            // HEADERS: `:status` 200 from the static table, `wt-protocol`.
            let mut headers = vec![0, 0, 0xc0 | 25, 0x27, 4];
            headers.extend(b"wt-protocol\x08\"test/1\"");
            send.write_all(&[1, headers.len() as u8]).await.unwrap();
            send.write_all(&headers).await.unwrap();
            (send, recv)
        };
        let (answer, _connect) = tokio::join!(client.connect(request()), server);
        let Ok(Answer::Accepted(_, session)) = answer else {
            panic!("refused")
        };
        let (mut send, _recv) = session.open().await.unwrap();
        send.send("body".into()).await.unwrap();
        send.finish().unwrap();
        let (_send, mut recv) = quic.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(64).await.unwrap(), b"\x40\x41\x00body");
    })
    .await;
}

async fn drained(client: &Connection) {
    let mut draining = client.draining().subscribe();
    draining.wait_for(|draining| *draining).await.unwrap();
    assert!(client.close_reason().is_none());
}

#[tokio::test]
async fn drain_reaches_the_client_without_disturbing_streams() {
    bounded(async {
        let pair = pair().await;
        let (client, server) = connections(&pair).await;
        let (session, mut accepted) = session(&client, &server).await;
        let (mut send, _recv) = session.open().await.unwrap();
        accepted.drain().await.unwrap();
        drained(&client).await;
        send.send("still open".into()).await.unwrap();
        let mut stream = next_stream(&server).await;
        assert_eq!(stream.recv.recv().await.unwrap().unwrap(), "still open");
    })
    .await;
}

#[tokio::test]
async fn goaway_also_drains() {
    bounded(async {
        let pair = pair().await;
        let (client, mut control) = tokio::join!(
            Connection::new(pair.client.clone()),
            raw_control(&pair.server)
        );
        control.write_all(&[7, 1, 0]).await.unwrap();
        drained(&client.unwrap()).await;
    })
    .await;
}

#[tokio::test]
async fn ending_the_session_ends_the_connection() {
    bounded(async {
        let pair = pair().await;
        let (client, server) = connections(&pair).await;
        let (session, _accepted) = session(&client, &server).await;
        drop(session);
        let error = server.accept().await.err().unwrap();
        assert!(
            matches!(error, Error::SessionClosed(0)) && error.is_clean(),
            "{error:?}"
        );
        assert_eq!(closed_with(pair.client.closed().await), code::H3_NO_ERROR);
    })
    .await;
}

#[tokio::test]
async fn unusable_servers_are_refused_with_the_standard_code() {
    bounded(async {
        // A protocol v3 server: HTTP/3 with extended CONNECT, but no WebTransport.
        let pair = pair().await;
        let mut control = pair.server.open_uni().await.unwrap();
        control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await.unwrap();
        let client = Connection::new(pair.client.clone()).await.unwrap();
        let error = client.connect(request()).await.err().unwrap();
        assert!(matches!(error, Error::Unsupported), "{error:?}");
        let reason = pair.server.closed().await;
        assert_eq!(closed_with(reason), code::WT_REQUIREMENTS_NOT_MET);

        // Without QUIC datagrams, the announced settings do not help.
        let pair = pair_with(|t| {
            t.datagram_receive_buffer_size(None);
        })
        .await;
        let (client, _server) = connections(&pair).await;
        assert!(!client.peer_supports_webtransport());

        // The server accepts, but not the application protocol.
        let pair = self::pair().await;
        let (client, server) = connections(&pair).await;
        let (answer, _accepted) = tokio::join!(client.connect(request()), async {
            let request = next_request(&server).await;
            request.accept(ConnectResponse::default()).await.unwrap()
        });
        assert!(matches!(answer, Err(Error::Protocol)));
        assert_eq!(closed_with(pair.server.closed().await), code::WT_ALPN_ERROR);
    })
    .await;
}

#[tokio::test]
async fn broken_rules_close_the_connection_with_the_standard_code() {
    bounded(async {
        let uni: [(&[&[u8]], u64); 5] = [
            (&[&[0]], code::H3_STREAM_CREATION_ERROR),
            (&[&[2, 0], &[2, 0]], code::H3_STREAM_CREATION_ERROR),
            (&[&[1]], code::H3_STREAM_CREATION_ERROR),
            (&[&[3]], code::H3_CLOSED_CRITICAL_STREAM),
            (&[&[0x40, 0x54, 0x02]], code::H3_ID_ERROR),
        ];
        for (streams, expected) in uni {
            let pair = pair().await;
            let _control = raw_control(&pair.client).await;
            let server = Connection::new(pair.server.clone()).await.unwrap();
            let mut held = Vec::new();
            for bytes in streams {
                let mut send = pair.client.open_uni().await.unwrap();
                send.write_all(bytes).await.unwrap();
                if streams.len() == 1 {
                    send.finish().unwrap();
                }
                held.push(send);
            }
            let code = closed_with(pair.client.closed().await);
            assert_eq!(code, expected, "{streams:x?}");
            assert!(matches!(server.close_reason(), Some(Error::Violation(_))));
        }
        // SETTINGS never completed, then a request stream that starts with DATA.
        let pair = pair().await;
        let mut control = pair.client.open_uni().await.unwrap();
        control.write_all(&[0, 4]).await.unwrap();
        control.finish().unwrap();
        assert!(matches!(
            Connection::new(pair.server.clone()).await,
            Err(Error::Violation(v)) if v.code == code::H3_CLOSED_CRITICAL_STREAM
        ));

        let pair = self::pair().await;
        let _control = raw_control(&pair.client).await;
        let server = Connection::new(pair.server.clone()).await.unwrap();
        let (mut send, _recv) = pair.client.open_bi().await.unwrap();
        send.write_all(&[0, 1, 0]).await.unwrap();
        assert!(server.accept().await.unwrap().resolve().await.is_err());
        let code = closed_with(pair.client.closed().await);
        assert_eq!(code, code::H3_FRAME_UNEXPECTED);
    })
    .await;
}

#[tokio::test]
async fn unwanted_streams_are_refused_one_by_one() {
    bounded(async {
        let pair = pair().await;
        let _control = raw_control(&pair.client).await;
        let server = Connection::new(pair.server.clone()).await.unwrap();
        for (bytes, expected) in [
            (&[0x40, 0x54, 0x00][..], code::WT_BUFFERED_STREAM_REJECTED),
            (&[0x21], code::H3_STREAM_CREATION_ERROR),
        ] {
            let mut send = pair.client.open_uni().await.unwrap();
            send.write_all(bytes).await.unwrap();
            let code = send.stopped().await.unwrap().unwrap();
            assert_eq!(code.into_inner(), expected);
        }
        // A stream may arrive before its session exists (section 4.6).
        let (mut send, mut recv) = pair.client.open_bi().await.unwrap();
        send.write_all(&[0x40, 0x41, 0x00]).await.unwrap();
        next_stream(&server).await.reject();
        let rejected = quinn::VarInt::from_u32(code::WT_BUFFERED_STREAM_REJECTED as u32);
        assert_eq!(
            recv.read(&mut [0]).await,
            Err(quinn::ReadError::Reset(rejected))
        );

        // A request for something else gets an answer, not a reset.
        let (mut send, mut recv) = pair.client.open_bi().await.unwrap();
        // GET https://localhost/ from the static table.
        let mut get = vec![1, 15, 0, 0, 0xd1, 0xd7, 0x50, 9];
        get.extend(b"localhost");
        get[1] = (get.len() + 1 - 2) as u8;
        get.push(0xc1);
        send.write_all(&get).await.unwrap();
        assert!(
            server
                .accept()
                .await
                .unwrap()
                .resolve()
                .await
                .unwrap()
                .is_none()
        );
        let answer = recv.read_to_end(256).await.unwrap();
        // HEADERS, no dynamic table, `:status` 404 at static index 27.
        assert_eq!((answer[0], &answer[2..5]), (1, &[0, 0, 0xc0 | 27][..]));
        assert!(pair.client.close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn second_session_is_rejected_and_the_first_stays() {
    bounded(async {
        let pair = pair().await;
        let (client, server) = connections(&pair).await;
        let (session, _accepted) = session(&client, &server).await;
        let (answer, ()) = tokio::join!(client.connect(request()), async {
            next_request(&server).await.reject_second_session();
        });
        assert!(answer.is_err());
        let _open = session.open().await.unwrap();
        assert_eq!(next_stream(&server).await.session, session.id());
        assert!(client.close_reason().is_none());
    })
    .await;
}
