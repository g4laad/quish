//! Client QUIC endpoint + server-identity verification.
//!
//! An explicit certificate pin takes precedence over Web PKI. Only a host
//! without a pin can use Web PKI or interactive trust on first use. An unknown
//! certificate fails the handshake: a question inside it would stall Quinn.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::WebPkiServerVerifier,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};

use crate::known_hosts::Host;

/// How long a session outlives a lost network. The shorter side wins, so this
/// matches the server.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// How long an unreachable server may take to answer. Quinn itself would only
/// give up after `IDLE_TIMEOUT`.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// The server closes a connection without a login request after 30 seconds.
/// Leave time for the request itself to arrive.
pub(crate) const LOGIN_WINDOW: Duration = Duration::from_secs(20);

pub(crate) fn client_tls(
    host: Arc<Host>,
    roots: rustls::RootCertStore,
) -> Result<rustls::ClientConfig> {
    let webpki =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), quish_tls::PROVIDER.clone())
            .build()
            .context("building web PKI verifier")?;

    Ok(quish_tls::client(Arc::new(Verifier { webpki, host }))?)
}

/// A socket of the server's address family. An IPv6 socket could reach both, but
/// not on a machine without IPv6.
pub(crate) fn endpoint(server: SocketAddr) -> Result<quinn::Endpoint> {
    let local: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    quinn::Endpoint::client((local, 0).into()).context("binding client endpoint")
}

pub(crate) fn config(host: Arc<Host>) -> Result<quinn::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = client_tls(host, roots)?;

    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .context("quinn rustls client config")?;

    // Keep-alive under the idle timeout so an idle interactive shell (no
    // keystrokes) isn't reaped as a dead connection.
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(IDLE_TIMEOUT.try_into()?));
    quish_webtransport::configure(&mut transport);
    // The server never opens a channel.
    transport.max_concurrent_bidi_streams(0u32.into());
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic));
    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

#[derive(Debug)]
struct Verifier {
    webpki: Arc<WebPkiServerVerifier>,
    host: Arc<Host>,
}

/// Keep the exact TLS inputs only for connections accepted through Web PKI.
#[derive(Debug)]
pub(crate) struct WebPki {
    verifier: Arc<WebPkiServerVerifier>,
    leaf: CertificateDer<'static>,
    intermediates: Vec<CertificateDer<'static>>,
    name: ServerName<'static>,
    ocsp: Vec<u8>,
}

impl WebPki {
    pub(crate) fn verify(
        verifier: &Arc<WebPkiServerVerifier>,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Option<Self> {
        verifier
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
            .ok()?;
        Some(Self {
            verifier: verifier.clone(),
            leaf: CertificateDer::from(leaf.as_ref().to_vec()),
            intermediates: intermediates
                .iter()
                .map(|cert| CertificateDer::from(cert.as_ref().to_vec()))
                .collect(),
            name: name.to_owned(),
            ocsp: ocsp.to_vec(),
        })
    }

    pub(crate) fn revalidate(&self, now: UnixTime) -> Result<()> {
        self.verifier
            .verify_server_cert(&self.leaf, &self.intermediates, &self.name, &self.ocsp, now)
            .context("revalidating server certificate and hostname")?;
        Ok(())
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.host
            .verify(end_entity, now.as_secs(), || {
                WebPki::verify(
                    &self.webpki,
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp,
                    now,
                )
            })
            .map_err(|e| rustls::Error::General(format!("{e:#}")))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let valid = self.webpki.verify_tls13_signature(message, cert, dss)?;
        self.host
            .verified_signature(dss.scheme)
            .map_err(|e| rustls::Error::General(format!("{e:#}")))?;
        tracing::debug!(host_signature = ?dss.scheme, "hybrid key exchange with classical host authentication");
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // The provider also supports draft TLS schemes. Do not offer those
        // merely because a dependency update made them available.
        vec![
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verifier(path: &std::path::Path, root: &CertificateDer<'static>) -> Verifier {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let webpki = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            quish_tls::PROVIDER.clone(),
        )
        .build()
        .unwrap();
        Verifier {
            webpki,
            host: Arc::new(Host::new(path.to_owned(), "localhost:4433").unwrap()),
        }
    }

    #[tokio::test]
    async fn an_ipv4_server_needs_no_ipv6_socket() {
        let endpoint = endpoint("192.0.2.1:4433".parse().unwrap()).unwrap();
        assert!(endpoint.local_addr().unwrap().is_ipv4());
    }

    #[test]
    fn valid_web_pki_certificate_cannot_override_a_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quish/known_hosts");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let verifier = verifier(&path, cert.cert.der());
        let name = ServerName::try_from("localhost").unwrap();
        let now = UnixTime::now();
        verifier
            .webpki
            .verify_server_cert(cert.cert.der(), &[], &name, &[], now)
            .unwrap();
        let previous = quish_proto::cert_fingerprint(b"previous certificate");
        crate::known_hosts::Action::Add {
            host: "localhost:4433".into(),
            sha256: previous,
            minimum: Default::default(),
        }
        .apply(&path)
        .unwrap();
        let error = verifier
            .verify_server_cert(cert.cert.der(), &[], &name, &[], now)
            .unwrap_err();
        assert!(error.to_string().contains("host key mismatch"));
    }

    #[test]
    fn warm_web_pki_rechecks_intermediate_expiry_even_with_a_new_matching_pin() {
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
        use rustls::CertificateError;

        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = CertifiedIssuer::self_signed(ca.clone(), KeyPair::generate().unwrap()).unwrap();
        ca.distinguished_name.push(DnType::CommonName, "issuer");
        ca.not_after = rcgen::date_time_ymd(2010, 1, 1);
        let issuer = CertifiedIssuer::signed_by(ca, KeyPair::generate().unwrap(), &root).unwrap();
        let leaf = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quish/known_hosts");
        let verifier = verifier(&path, root.der());
        let name = ServerName::try_from("localhost").unwrap();
        let then = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_000_000_000));
        verifier
            .verify_server_cert(
                leaf.der(),
                std::slice::from_ref(issuer.der()),
                &name,
                &[],
                then,
            )
            .unwrap();
        verifier
            .host
            .verified_signature(SignatureScheme::ECDSA_NISTP256_SHA256)
            .unwrap();
        crate::known_hosts::Action::Add {
            host: "localhost:4433".into(),
            sha256: quish_proto::cert_fingerprint(leaf.der()),
            minimum: Default::default(),
        }
        .apply(&path)
        .unwrap();
        let error = verifier.host.revalidate().unwrap_err();
        assert!(matches!(
            error.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. }
            ))
        ));
    }
}
