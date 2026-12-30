use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ConnectionError, Endpoint};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, HandshakeKind, NamedGroup, ServerConfig};

use super::StatusCode;
use quish_webtransport::{Answer, ConnectRequest, Incoming};

fn identity() -> (CertifiedKey, Arc<WebPkiServerVerifier>) {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = pair.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), quish_tls::PROVIDER.clone())
            .build()
            .unwrap();
    (
        CertifiedKey::from_der(vec![der], key.into(), &quish_tls::PROVIDER).unwrap(),
        verifier,
    )
}

// Quinn's public HandshakeData omits the group. Drive the same configs through
// rustls directly, including post-handshake tickets, and inspect both transcripts.
pub(crate) fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> HandshakeKind {
    let mut client =
        rustls::ClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
    let mut server = rustls::ServerConnection::new(server).unwrap();
    let mut flight = Vec::new();
    while client.wants_write() || server.wants_write() {
        if client.wants_write() {
            flight.clear();
            client.write_tls(&mut flight).unwrap();
            server.read_tls(&mut flight.as_slice()).unwrap();
            server.process_new_packets().unwrap();
        }
        if server.wants_write() {
            flight.clear();
            server.write_tls(&mut flight).unwrap();
            client.read_tls(&mut flight.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    for peer in [&**client, &**server] {
        assert!(!peer.is_handshaking());
        assert_eq!(peer.alpn_protocol(), Some(quish_proto::ALPN));
        assert_eq!(
            peer.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
    }
    assert_eq!(client.handshake_kind(), server.handshake_kind());
    client.handshake_kind().unwrap()
}

#[test]
fn either_strict_endpoint_prevents_resumption() {
    let (key, verifier) = identity();
    for (cache, tickets) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut client = quish_tls::client(verifier.clone()).unwrap();
        let mut server = quish_tls::server(key.clone()).unwrap();
        if cache {
            client.resumption = rustls::client::Resumption::in_memory_sessions(8);
        }
        if tickets {
            server.session_storage = rustls::server::ServerSessionMemoryCache::new(8);
            server.send_tls13_tickets = 1;
        }
        let (client, server) = (Arc::new(client), Arc::new(server));
        assert_eq!(
            handshake(client.clone(), server.clone()),
            HandshakeKind::Full
        );
        // Positive control: the same harness really resumes when both opt in.
        let expected = if cache && tickets {
            HandshakeKind::Resumed
        } else {
            HandshakeKind::Full
        };
        assert_eq!(handshake(client, server), expected);
    }
}

pub(crate) async fn connect(
    client: &Endpoint,
    server: &Endpoint,
) -> (
    Result<quinn::Connection, ConnectionError>,
    Result<quinn::Connection, ConnectionError>,
) {
    let connecting = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let Err(connecting) = connecting.into_0rtt() else {
        panic!("unexpected early data")
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(connecting, async { server.accept().await.unwrap().await })
    })
    .await
    .unwrap()
}

pub(crate) fn endpoints(client: ClientConfig, server: ServerConfig) -> (Endpoint, Endpoint) {
    let addr = "127.0.0.1:0".parse().unwrap();
    let mut endpoint = Endpoint::client(addr).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client).unwrap(),
    )));
    let mut server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1200).mtu_discovery_config(None);
    server.transport_config(Arc::new(transport));
    (endpoint, Endpoint::server(server, addr).unwrap())
}

fn composite_header() -> String {
    let key = include_bytes!("../../../quish-auth/tests/fixtures/mldsa44-ed25519");
    let key = quish_auth::pubkey::Identity::from_openssh(key).unwrap();
    let token = key.prove(&"a".repeat(255), &[42; 32]).unwrap();
    quish_auth::bearer_header(&token)
}

/// The largest login that a client can send, in one CONNECT request.
#[tokio::test]
async fn the_largest_login_fits_the_request_limit() {
    let mut headers = login_request("/quish", "u").headers;
    headers.insert(
        quish_proto::HEADER_AUTHORIZATION,
        composite_header().parse().unwrap(),
    );
    let answer = quish_proto::ChallengeAnswer {
        token: "t".repeat(64),
        responses: vec!["123456".into()],
    };
    headers.insert(
        quish_proto::HEADER_CHALLENGE_RESPONSE,
        quish_proto::encode_challenge_answer(&answer)
            .parse()
            .unwrap(),
    );
    let mut bytes = Vec::new();
    login_request("/quish", "u")
        .with_headers(headers.clone())
        .encode(&mut bytes)
        .unwrap();
    let head = quish_webtransport::wire::read_head(&mut bytes.as_slice()).await;
    let Ok(quish_webtransport::wire::Head::Connect(request)) = head else {
        panic!("{head:?}")
    };
    assert_eq!(request.headers, headers);
}

#[test]
fn expired_or_incorrect_challenge_tokens_consume_the_round() {
    use super::{CHALLENGE_TTL, ChallengeStore, Instant};
    let store = ChallengeStore::default();
    let state = quish_auth::ChallengeState {
        token: "fresh".into(),
        pending_user: Some("alice".into()),
        expires_at: None,
        factor: quish_auth::FirstFactor::P384,
    };
    store.insert(1, state.clone());
    assert!(store.take(1, "wrong").is_none());
    assert!(store.take(1, "fresh").is_none());
    store
        .inner
        .lock()
        .unwrap()
        .insert(1, (state, Instant::now() - CHALLENGE_TTL));
    assert!(store.take(1, "fresh").is_none());
    assert!(store.inner.lock().unwrap().is_empty());
}

#[tokio::test]
async fn login_admission_tracks_completion_of_the_response() {
    use super::{Deadline, Grant, Login, publish_login};
    for success in [true, false] {
        let login = tokio::sync::watch::Sender::new(Login::Verifying);
        let ready = Login::Ready {
            grant: Grant::issue(1).unwrap(),
            deadline: Deadline::new(Duration::from_secs(60), None).unwrap(),
            session: 0,
        };
        let (finish, fin) = tokio::sync::oneshot::channel();
        let response = publish_login(&login, ready, async {
            fin.await?;
            anyhow::ensure!(success, "response reset");
            Ok(())
        });
        tokio::pin!(response);
        tokio::select! {
            biased;
            _ = &mut response => panic!("finished before FIN"),
            () = std::future::ready(()) => {}
        }
        let racing = *login.borrow();
        finish.send(()).unwrap();
        assert_eq!(response.await.is_ok(), success);
        assert!(matches!(racing, Login::Verifying));
        assert!(*login.borrow() == if success { ready } else { Login::Closed });
    }
}

#[tokio::test]
async fn concurrent_failures_cannot_spend_the_same_attempt() {
    use super::{Login, MAX_CHANNELS_PER_CONN, begin_login};
    let pending = Login::Pending { attempts: 1 };
    let (login, _) = tokio::sync::watch::channel(pending);
    let mut attempts = tokio::task::JoinSet::new();
    for _ in 0..MAX_CHANNELS_PER_CONN {
        let login = login.clone();
        attempts.spawn(async move { begin_login(&login, pending) });
    }
    let mut granted = 0;
    while let Some(attempt) = attempts.join_next().await {
        if let Some(remaining) = attempt.unwrap() {
            granted += 1;
            login.send_replace(Login::Pending {
                attempts: remaining - 1,
            });
        }
    }
    assert_eq!(granted, 1);
    let exhausted = *login.borrow();
    assert_eq!(begin_login(&login, exhausted), None);
}

fn login_request(path: &str, user: &str) -> ConnectRequest {
    let url = quish_webtransport::Url::parse(&format!("https://localhost{path}")).unwrap();
    ConnectRequest::new(url)
        .with_protocol(quish_proto::PROTOCOL)
        .with_header(
            http::header::AUTHORIZATION,
            quish_auth::basic_header(user, "pw").parse().unwrap(),
        )
}

async fn exchange(http: &quish_webtransport::Connection, request: ConnectRequest) -> Answer {
    http.connect(request).await.unwrap()
}

fn refused(answer: Answer) -> StatusCode {
    match answer {
        Answer::Refused(response) => response.status,
        Answer::Accepted(..) => panic!("unexpected login"),
    }
}

fn shared(
    backend: super::Backend,
    limiter: super::RateLimiter,
    login_deadline: Duration,
) -> Arc<super::Server> {
    Arc::new(super::Server {
        path: "/quish".into(),
        backend: Arc::new(backend),
        limiter: Arc::new(limiter),
        next_conn: std::sync::atomic::AtomicU64::new(2),
        max_auth_fails: 2,
        login_deadline,
        forwards: super::ForwardManager::new(false, false),
    })
}

fn one_per_source() -> super::PendingLimits {
    super::PendingLimits {
        per_source: 1,
        ..Default::default()
    }
}

/// The production accept loop and limits, with one connection slot per source.
fn serve_dev(login_deadline: Duration) -> (Endpoint, std::net::SocketAddr, Arc<super::Server>) {
    serve_with(one_per_source(), login_deadline)
}

fn serve_with(
    limits: super::PendingLimits,
    login_deadline: Duration,
) -> (Endpoint, std::net::SocketAddr, Arc<super::Server>) {
    let (key, verifier) = identity();
    let (client, _) = endpoints(
        quish_tls::client(verifier).unwrap(),
        quish_tls::server(key.clone()).unwrap(),
    );
    let config = super::server_config(key).unwrap();
    let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let registry = quish_auth::Registry::new(
        vec![Box::new(quish_auth::DevInsecureBackend::new("u".into()))],
        Duration::ZERO,
        Default::default(),
    );
    let backend = super::Backend::Dev {
        registry: Arc::new(registry),
        challenges: Default::default(),
        admission_lifetime: Duration::from_secs(60),
        jump_targets: Default::default(),
    };
    let limiter = super::RateLimiter::new(limits, Duration::ZERO, Duration::ZERO);
    let server = shared(backend, limiter, login_deadline);
    tokio::spawn(super::serve(endpoint, server.clone()));
    (client, addr, server)
}

#[tokio::test]
async fn unvalidated_address_gets_a_retry_and_takes_no_connection_slot() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, addr, server) = serve_dev(super::LOGIN_DEADLINE);
        // Replay a real Initial from a socket that never answers the reply.
        let forged = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _pending = client
            .connect(forged.local_addr().unwrap(), "localhost")
            .unwrap();
        let mut buf = [0; 2048];
        let sent = forged.recv(&mut buf).await.unwrap();
        forged.send_to(&buf[..sent], addr).await.unwrap();
        let reply = loop {
            let (len, from) = forged.recv_from(&mut buf).await.unwrap();
            if from == addr {
                break &buf[..len];
            }
        };
        assert_eq!(reply[0] & 0xf0, 0xf0, "not a QUIC v1 Retry");
        assert!(reply.len() < sent);
        assert_eq!(server.limiter.pending(), 0);
        // The source's only slot is still free.
        client.connect(addr, "localhost").unwrap().await.unwrap();
    })
    .await
    .expect("address validation stalled");
}

#[tokio::test]
async fn anonymous_connection_is_bounded_and_closed_at_the_login_deadline() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, addr, server) = serve_dev(Duration::from_millis(500));
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        let http = quish_webtransport::Connection::new(conn.clone())
            .await
            .unwrap();
        // Any request disarms the first-request timer.
        let answer = exchange(&http, login_request("/other", "u")).await;
        assert_eq!(refused(answer), StatusCode::NOT_FOUND);

        let mut held = Vec::new();
        let filled = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                held.push(conn.open_bi().await.unwrap());
            }
        });
        assert!(filled.await.is_err());
        assert!(held.len() <= super::PRELOGIN_REQUESTS as usize);
        assert!(conn.close_reason().is_none());
        assert_eq!(server.limiter.pending(), 1);
        conn.closed().await;
    })
    .await
    .expect("anonymous connection outlived its deadline");
}

#[tokio::test]
async fn login_raises_limits_and_disarms_the_login_deadline() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let login_deadline = Duration::from_millis(500);
        let (client, addr, server) = serve_dev(login_deadline);
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        let http = quish_webtransport::Connection::new(conn.clone())
            .await
            .unwrap();
        let answer = exchange(&http, login_request("/quish", "u")).await;
        let Answer::Accepted(_, _session) = answer else {
            panic!("login refused")
        };

        let mut held = Vec::new();
        // The open CONNECT stream does not take one of the channels.
        while held.len() < super::MAX_CHANNELS_PER_CONN as usize {
            held.push(conn.open_bi().await.unwrap());
        }
        tokio::time::sleep(login_deadline).await;
        assert!(conn.close_reason().is_none());
        assert_eq!(
            server.limiter.pending(),
            0,
            "a login still counts as anonymous"
        );
    })
    .await
    .expect("login did not raise the limits");
}

/// Connect as soon as the server admits it. The caller bounds the wait.
async fn connect_when_admitted(
    client: &Endpoint,
    addr: std::net::SocketAddr,
) -> quish_webtransport::Connection {
    loop {
        match client.connect(addr, "localhost").unwrap().await {
            Ok(conn) => return quish_webtransport::Connection::new(conn).await.unwrap(),
            Err(ConnectionError::ConnectionClosed(_)) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[tokio::test]
async fn logged_in_connections_do_not_shut_out_their_address() {
    // The handshake rate alone takes about five seconds.
    tokio::time::timeout(Duration::from_secs(20), async {
        let (client, addr, server) = serve_with(Default::default(), super::LOGIN_DEADLINE);
        let mut held = Vec::new();
        for _ in 0..41 {
            let http = connect_when_admitted(&client, addr).await;
            let answer = exchange(&http, login_request("/quish", "u")).await;
            assert!(matches!(answer, Answer::Accepted(..)));
            held.push((http, answer));
        }
        assert_eq!(server.limiter.pending(), 0);
    })
    .await
    .expect("a login from a busy address was refused");
}

#[tokio::test]
async fn pending_connection_frees_its_place_by_logging_in() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, addr, _server) = serve_dev(super::LOGIN_DEADLINE);
        let first = connect_when_admitted(&client, addr).await;
        let refused = client.connect(addr, "localhost").unwrap().await;
        assert!(matches!(refused, Err(ConnectionError::ConnectionClosed(_))));
        let answer = exchange(&first, login_request("/quish", "u")).await;
        assert!(matches!(answer, Answer::Accepted(..)));
        connect_when_admitted(&client, addr).await;
    })
    .await
    .expect("the login did not free its place");
}

#[tokio::test]
async fn web_pages_cannot_log_in_or_spend_login_attempts() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, addr, server) = serve_dev(super::LOGIN_DEADLINE);
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        let http = quish_webtransport::Connection::new(conn).await.unwrap();
        let from_page = |path, origin: &'static str| {
            login_request(path, "u")
                .with_header(http::header::ORIGIN, http::HeaderValue::from_static(origin))
        };
        // The secret path stays secret.
        let answer = exchange(&http, from_page("/other", "https://localhost")).await;
        assert_eq!(refused(answer), StatusCode::NOT_FOUND);
        // The credentials are valid, and there are more tries than login attempts.
        // Sandboxed pages have the origin `null`.
        let origins = ["https://localhost", "https://evil.example", "null", ""];
        assert!(origins.len() > server.max_auth_fails as usize);
        for origin in origins {
            let answer = exchange(&http, from_page("/quish", origin)).await;
            assert_eq!(refused(answer), StatusCode::FORBIDDEN, "{origin:?}");
        }
        let answer = exchange(&http, login_request("/quish", "u")).await;
        assert!(matches!(answer, Answer::Accepted(..)));
    })
    .await
    .expect("login stalled");
}

/// Drive both logins on one connection against the real worker and
/// monitor pair in the control-loop tests.
pub(crate) async fn timeout_then_retry(
    monitor: Arc<crate::worker::MonitorClient>,
) -> crate::ipc::Grant {
    use super::{Backend, Connection, Login, RateLimiter};
    use std::sync::atomic::AtomicU64;

    let (key, verifier) = identity();
    let (client, server) = endpoints(
        quish_tls::client(verifier).unwrap(),
        quish_tls::server(key).unwrap(),
    );
    let (outgoing, incoming) = connect(&client, &server).await;
    let incoming = incoming.unwrap();
    let quic = incoming.clone();
    let peer = incoming.remote_address();
    let (http, server) = tokio::join!(
        quish_webtransport::Connection::new(outgoing.unwrap()),
        quish_webtransport::Connection::new(incoming)
    );
    let (http, server) = (http.unwrap(), server.unwrap());
    let delay = Duration::from_millis(1);
    let context = Connection {
        server: shared(
            Backend::Privsep { client: monitor },
            RateLimiter::new(one_per_source(), delay, delay),
            super::LOGIN_DEADLINE,
        ),
        quic,
        conn_info: quish_auth::ConnInfo {
            peer_addr: peer,
            channel_binding: [0; 32],
            challenge: None,
        },
        conn_id: AtomicU64::new(1),
        login: tokio::sync::watch::Sender::new(Login::Pending { attempts: 2 }),
        webtransport: true,
        session: Default::default(),
    };
    for (user, timeout, status) in [
        ("u", Duration::from_millis(50), StatusCode::UNAUTHORIZED),
        ("retry", Duration::from_secs(2), StatusCode::OK),
    ] {
        let serve = async {
            let pending = server.accept().await.unwrap();
            let Some(Incoming::Request(request)) = pending.resolve().await.unwrap() else {
                panic!("not a login")
            };
            let accepted = *context.login.borrow();
            context.login(request, accepted, timeout).await.unwrap();
        };
        let (answer, ()) = tokio::join!(exchange(&http, login_request("/quish", user)), serve);
        let response = match answer {
            Answer::Accepted(response, _) | Answer::Refused(response) => response,
        };
        assert_eq!(response.status, status);
        // A refusal says nothing about the server.
        let capabilities = response.headers.get(quish_proto::HEADER_CAPABILITIES);
        assert_eq!(capabilities.is_some(), status == StatusCode::OK);
        if status == StatusCode::UNAUTHORIZED {
            assert!(!response.headers.contains_key(quish_proto::HEADER_CHALLENGE));
            assert_eq!(context.server.limiter.backoff(peer.ip()), delay);
            assert!(matches!(
                *context.login.borrow(),
                Login::Pending { attempts: 1 }
            ));
        } else {
            assert_eq!(
                response.headers[quish_proto::HEADER_ACCOUNT],
                quish_proto::account_header(user).as_str()
            );
            // The failure belongs to another account.
            assert_eq!(context.server.limiter.backoff(peer.ip()), delay);
        }
    }
    let Login::Ready { grant, .. } = *context.login.borrow() else {
        panic!("retry did not commit");
    };
    grant
}

#[tokio::test]
async fn dev_admission_rejects_wall_expiry_even_with_a_live_monotonic_timer() {
    use super::{Admission, Backend, ChallengeStore, Deadline, Grant, SystemTime};
    let backend = Backend::Dev {
        registry: Arc::new(quish_auth::Registry::new(
            Vec::new(),
            Duration::ZERO,
            Default::default(),
        )),
        challenges: ChallengeStore::default(),
        admission_lifetime: Duration::from_secs(60),
        jump_targets: Default::default(),
    };
    let deadline = Deadline::from_remaining(Duration::from_secs(60), Some(SystemTime::UNIX_EPOCH));
    let grant = Grant::issue(1).unwrap();
    assert_eq!(
        backend.admit(grant, deadline).await.unwrap(),
        Admission::Expired
    );
    assert!(deadline.next_check().is_zero());
}

#[test]
fn verified_expiry_only_shortens_the_admission_window() {
    use super::{Deadline, Instant, SystemTime};
    let lifetime = Duration::from_secs(3600);
    assert!(Deadline::new(lifetime, Some(SystemTime::UNIX_EPOCH)).is_none());
    let short = Duration::from_secs(60);
    let before = Instant::now();
    let expiry = SystemTime::now() + short;
    let deadline = Deadline::new(lifetime, Some(expiry)).unwrap();
    assert_eq!(deadline.expires_at, Some(expiry));
    assert!(deadline.monotonic > before && deadline.monotonic <= Instant::now() + short);
    let deadline = Deadline::new(short, Some(SystemTime::now() + lifetime)).unwrap();
    assert!(deadline.monotonic >= before + short && deadline.monotonic <= Instant::now() + short);
}

#[tokio::test]
async fn classical_only_peers_fail_at_tls_before_any_channel() {
    let (key, verifier) = identity();
    let legacy = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    });
    let mut old_client = ClientConfig::builder_with_provider(legacy.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let mut old_server = ServerConfig::builder_with_provider(legacy)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key.clone())));
    old_client.alpn_protocols = vec![quish_proto::ALPN.to_vec()];
    old_server.alpn_protocols = old_client.alpn_protocols.clone();
    for (client, server) in [
        (old_client, quish_tls::server(key).unwrap()),
        (quish_tls::client(verifier).unwrap(), old_server),
    ] {
        let (client, server) = endpoints(client, server);
        let (outgoing, incoming) = connect(&client, &server).await;
        let Err(ConnectionError::ConnectionClosed(close)) = outgoing else {
            panic!("{outgoing:?}")
        };
        assert_eq!(
            close.error_code,
            quinn::TransportErrorCode::crypto(rustls::AlertDescription::HandshakeFailure.into())
        );
        assert!(
            matches!(incoming, Err(ConnectionError::TransportError(_))),
            "{incoming:?}"
        );
    }
}

pub(crate) fn sandbox_child() -> bool {
    // TSYNC affects every thread, so never install it in the parent test runner.
    const CHILD: &str = "QUISH_TEST_SECCOMP_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                std::thread::current().name().unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "sandboxed handshake: {status}");
        return false;
    }
    true
}

#[tokio::test]
async fn hybrid_quinn_reconnect_under_worker_filter() {
    if !sandbox_child() {
        return;
    }
    nix::sys::prctl::set_no_new_privs().unwrap();
    crate::privdrop::install_seccomp(true).unwrap();
    let (key, verifier) = identity();
    let (client, server) = endpoints(
        quish_tls::client(verifier).unwrap(),
        quish_tls::server(key).unwrap(),
    );
    let mut previous = None;
    for _ in 0..2 {
        let (outgoing, incoming) = connect(&client, &server).await;
        let mut binding = [0; quish_proto::CHANNEL_BINDING_LEN];
        let mut peer = binding;
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
        outgoing
            .export_keying_material(&mut binding, quish_proto::CHANNEL_BINDING_LABEL, &[])
            .unwrap();
        incoming
            .export_keying_material(&mut peer, quish_proto::CHANNEL_BINDING_LABEL, &[])
            .unwrap();
        assert!(binding == peer && previous != Some(binding));
        previous = Some(binding);
        outgoing.close(0u32.into(), b"");
    }
}
