//! A scripted server, and a private place for the real client to run in.

#![allow(dead_code, reason = "each test file uses its own part")]

use std::{
    io::Write,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result};
use http::{HeaderName, HeaderValue};

use quish_webtransport::{ConnectResponse, Connection, Incoming, Request, Session, Stream};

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

async fn next(connection: &Connection) -> Result<Incoming> {
    let incoming = connection.accept().await?.resolve().await?;
    incoming.context("request for something else")
}

async fn login(connection: &Connection) -> Result<Request> {
    match next(connection).await? {
        Incoming::Request(request) => Ok(request),
        Incoming::Stream(_) => anyhow::bail!("channel before login"),
    }
}

/// Let the next login in, whatever its password. Keep the session open.
pub async fn accept_login(connection: &Connection) -> Result<Session> {
    let response = ConnectResponse::default()
        .with_protocol(quish_proto::PROTOCOL)
        .with_header(
            HeaderName::from_static(quish_proto::HEADER_LIFETIME_MS),
            HeaderValue::from_static("60000"),
        )
        .with_header(
            HeaderName::from_static(quish_proto::HEADER_ACCOUNT),
            quish_proto::account_header("u").try_into()?,
        );
    Ok(login(connection).await?.accept(response).await?)
}

pub async fn refuse_login(connection: &Connection) -> Result<()> {
    let status = http::StatusCode::UNAUTHORIZED;
    Ok(login(connection).await?.refuse(status).await?)
}

/// The next channel, whatever it asks for.
pub async fn channel(connection: &Connection) -> Result<Stream> {
    match next(connection).await? {
        Incoming::Stream(stream) => Ok(stream),
        Incoming::Request(_) => anyhow::bail!("second login"),
    }
}

/// The next login, answered with one question.
pub async fn challenge(connection: &Connection, question: &str) -> Result<()> {
    let challenge = quish_proto::Challenge {
        token: "token".into(),
        prompts: vec![quish_proto::Prompt {
            message: question.into(),
            echo: false,
        }],
    };
    let response = ConnectResponse::new(http::StatusCode::UNAUTHORIZED).with_header(
        HeaderName::from_static(quish_proto::HEADER_CHALLENGE),
        quish_proto::encode_challenge(&challenge).try_into()?,
    );
    Ok(login(connection).await?.refuse(response).await?)
}

pub fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    home
}
