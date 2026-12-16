use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ConnectionError, Endpoint};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, HandshakeKind, NamedGroup, ServerConfig};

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
    let token = quish_auth::pubkey::build_token(key, &"a".repeat(255), &[42; 32]).unwrap();
    quish_auth::bearer_header(&token)
}

#[tokio::test]
async fn connect_field_budget_counts_pseudo_fields_and_rejects_truncation() {
    use bytes::Bytes;
    use quish_proto::{HEADER_AUTHORIZATION, HEADER_VERSION, PROTOCOL_VERSION};

    tokio::time::timeout(Duration::from_secs(5), async {
        let (key, verifier) = identity();
        let (client, server) = endpoints(
            quish_tls::client(verifier).unwrap(),
            quish_tls::server(key).unwrap(),
        );
        let (outgoing, incoming) = connect(&client, &server).await;
        let conn = outgoing.unwrap();
        // Leave the client driver unpolled so peer SETTINGS can't suppress
        // the oversized request before the server sees it.
        let (_driver, mut requests) = h3::client::builder()
            .enable_extended_connect(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let mut server = super::h3_server()
            .build::<_, Bytes>(h3_quinn::Connection::new(incoming.unwrap()))
            .await
            .unwrap();

        let auth = composite_header();
        let version = PROTOCOL_VERSION.to_string();
        let fixed: usize = [
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/quish"),
            (":protocol", "webtransport"),
            (HEADER_VERSION, &version),
            (HEADER_AUTHORIZATION, &auth),
            ("x-padding", ""),
        ]
        .iter()
        .map(|(name, value)| 32 + name.len() + value.len())
        .sum();
        let cap = super::MAX_FIELD_SECTION_SIZE;
        for extra in [0, 1] {
            let req = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri("https://localhost/quish")
                .extension(h3::ext::Protocol::WEB_TRANSPORT)
                .header(HEADER_VERSION, version.as_str())
                .header(HEADER_AUTHORIZATION, auth.as_str())
                .header("x-padding", "p".repeat(cap as usize - fixed + extra))
                .body(())
                .unwrap();
            let _stream = requests.send_request(req).await.unwrap();
            let resolver = server.accept().await.unwrap().unwrap();
            let result = resolver.resolve_request().await;
            if extra == 0 {
                let (req, _) = result.unwrap();
                assert_eq!(req.headers()[HEADER_AUTHORIZATION], auth.as_str());
            } else {
                assert!(matches!(
                    result,
                    Err(h3::error::StreamError::HeaderTooBig { actual_size, max_size, .. })
                        if actual_size == cap + 1 && max_size == cap
                ));
            }
        }

        // HEADERS declares three payload bytes, then FIN after two.
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&[1, 3, 0, 0]).await.unwrap();
        send.finish().unwrap();
        let resolver = server.accept().await.unwrap().unwrap();
        assert!(resolver.resolve_request().await.is_err());
    })
    .await
    .expect("header resolution stalled");
}

#[test]
fn expired_or_incorrect_challenge_tokens_consume_the_round() {
    use super::{CHALLENGE_TTL, ChallengeStore, Instant};
    let store = ChallengeStore::default();
    let state = quish_auth::ChallengeState {
        token: "fresh".into(),
        pending_user: Some("alice".into()),
        factor: quish_auth::FirstFactor::PublicKey,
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
async fn concurrent_failures_cannot_spend_the_same_attempt() {
    use super::{AuthBudget, AuthOutcome, Backend, MAX_CHANNELS_PER_CONN};
    use quish_auth::{ConnInfo, Registry, pubkey::PubkeyBackend};

    let keys = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../quish-auth/tests/fixtures/mldsa44-ed25519.pub");
    let backend = Arc::new(Backend::Dev {
        registry: Arc::new(Registry::new(
            vec![Box::new(PubkeyBackend::new(keys))],
            Duration::ZERO,
            Default::default(),
        )),
        challenges: Default::default(),
    });
    let auth = Arc::new(composite_header());
    let mut conn = ConnInfo {
        peer_addr: "127.0.0.1:1234".parse().unwrap(),
        channel_binding: [42; 32],
        challenge: None,
    };
    assert!(matches!(
        backend.authenticate(1, Some(&auth), None, &conn).await,
        AuthOutcome::Allow
    ));
    conn.channel_binding[0] ^= 1;
    tokio::time::timeout(Duration::from_secs(5), async {
        for limit in [
            0,
            1,
            super::DEFAULT_MAX_AUTH_FAILS,
            MAX_CHANNELS_PER_CONN + 1,
        ] {
            let budget = Arc::new(AuthBudget::new(limit));
            let mut attempts = tokio::task::JoinSet::new();
            for _ in 0..MAX_CHANNELS_PER_CONN * 2 {
                let budget = budget.clone();
                let backend = backend.clone();
                let auth = auth.clone();
                let conn = conn.clone();
                attempts.spawn(async move {
                    budget
                        .attempt(backend.authenticate(2, Some(&auth), None, &conn))
                        .await
                });
            }
            let mut checked = 0;
            while let Some(outcome) = attempts.join_next().await {
                if let Some(AuthOutcome::Deny) = outcome.unwrap() {
                    checked += 1;
                }
            }
            assert_eq!(checked, limit);
        }
        let budget = AuthBudget::new(1);
        let (first, next) = tokio::join!(
            budget.attempt(async {
                tokio::task::yield_now().await;
                AuthOutcome::Allow
            }),
            budget.attempt(async { AuthOutcome::Deny })
        );
        assert!(matches!(first, Some(AuthOutcome::Allow)));
        assert!(matches!(next, Some(AuthOutcome::Deny)));
    })
    .await
    .expect("attempts did not unblock after the last verdict");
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
