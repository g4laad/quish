//! A scripted server, and a private place for the real client to run in.

#![allow(dead_code, reason = "each test file uses its own part")]

use std::{
    io::Write,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
};

use anyhow::Result;

pub type Stream = h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;
pub type Requests = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;

pub struct Server {
    _runtime: tokio::runtime::Runtime,
    pub addr: SocketAddr,
    fingerprint: String,
}

impl Server {
    pub fn pin(&self, home: &Path) {
        let dir = home.join(".config/quish");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let line = format!("{} {}\n", self.addr, self.fingerprint);
        std::fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("known_hosts"))
            .and_then(|mut file| file.write_all(line.as_bytes()))
            .unwrap();
    }
}

/// Run `script` for every connection, numbered from zero.
pub fn serve<F: Future<Output = Result<()>> + Send>(
    script: impl Fn(usize, quinn::Incoming) -> F + Send + Sync + 'static,
) -> Server {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let context = runtime.enter();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let fingerprint = quish_proto::cert_fingerprint(cert.cert.der());
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let identity = rustls::sign::CertifiedKey::from_der(
        vec![cert.cert.der().clone()],
        key.into(),
        &quish_tls::PROVIDER,
    )
    .unwrap();
    let tls =
        quinn::crypto::rustls::QuicServerConfig::try_from(quish_tls::server(identity).unwrap())
            .unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(tls)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let script = Arc::new(script);
    runtime.spawn(async move {
        let mut number = 0;
        while let Some(incoming) = endpoint.accept().await {
            let script = script.clone();
            tokio::spawn(async move {
                // The client may give up at any point.
                let _ = script(number, incoming).await;
            });
            number += 1;
        }
    });
    drop(context);
    Server {
        _runtime: runtime,
        addr,
        fingerprint,
    }
}

pub async fn requests(connection: quinn::Connection) -> Result<Requests> {
    Ok(h3::server::builder()
        .enable_extended_connect(true)
        .build(h3_quinn::Connection::new(connection))
        .await?)
}

async fn next(requests: &mut Requests) -> Result<(http::Request<()>, Stream)> {
    let Some(request) = requests.accept().await? else {
        anyhow::bail!("no request");
    };
    Ok(request.resolve_request().await?)
}

/// Let the next login in, whatever its password.
pub async fn accept_login(requests: &mut Requests) -> Result<()> {
    let (_, mut stream) = next(requests).await?;
    // Dropping an unread request would reset the client's side of it.
    while stream.recv_data().await?.is_some() {}
    let response = http::Response::builder()
        .header(quish_proto::HEADER_LIFETIME_MS, "60000")
        .header(
            quish_proto::HEADER_ACCOUNT,
            quish_proto::account_header("u"),
        )
        .body(())?;
    stream.send_response(response).await?;
    stream.finish().await?;
    Ok(())
}

/// Accept the next channel with every capability it asks for.
pub async fn channel(requests: &mut Requests) -> Result<Stream> {
    let (request, mut stream) = next(requests).await?;
    let mut response = http::Response::builder();
    if let Some(wanted) = request.headers().get(quish_proto::HEADER_CAPABILITIES) {
        response = response.header(quish_proto::HEADER_CAPABILITIES, wanted);
    }
    stream.send_response(response.body(())?).await?;
    Ok(stream)
}

/// The next login, answered with one question.
pub async fn challenge(requests: &mut Requests, question: &str) -> Result<()> {
    let (_, mut stream) = next(requests).await?;
    while stream.recv_data().await?.is_some() {}
    let challenge = quish_proto::Challenge {
        token: "token".into(),
        prompts: vec![quish_proto::Prompt {
            message: question.into(),
            echo: false,
        }],
    };
    let response = http::Response::builder()
        .status(http::StatusCode::UNAUTHORIZED)
        .header(
            quish_proto::HEADER_CHALLENGE,
            quish_proto::encode_challenge(&challenge),
        )
        .body(())?;
    stream.send_response(response).await?;
    stream.finish().await?;
    Ok(())
}

pub fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    home
}
