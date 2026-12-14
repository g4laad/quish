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

async fn connect(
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

fn endpoints(client: ClientConfig, server: ServerConfig) -> (Endpoint, Endpoint) {
    let addr = "127.0.0.1:0".parse().unwrap();
    let mut endpoint = Endpoint::client(addr).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client).unwrap(),
    )));
    let server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server).unwrap()));
    (endpoint, Endpoint::server(server, addr).unwrap())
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

#[tokio::test]
async fn hybrid_quinn_reconnect_under_worker_filter() {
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
