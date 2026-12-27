//! Client QUIC endpoint + server-identity verification.
//!
//! An explicit certificate pin takes precedence over Web PKI. Only a host
//! without a pin can use Web PKI or interactive trust on first use.

use std::{fs, io::Write, sync::Arc, time::Duration};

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

pub(crate) fn endpoint(host: Arc<Host>) -> Result<quinn::Endpoint> {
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
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic));
    client_config.transport_config(Arc::new(transport));

    let mut endpoint =
        quinn::Endpoint::client("[::]:0".parse().unwrap()).context("binding client endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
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
            .verify(
                end_entity,
                now.as_secs(),
                || {
                    WebPki::verify(
                        &self.webpki,
                        end_entity,
                        intermediates,
                        server_name,
                        ocsp,
                        now,
                    )
                },
                prompt_accept,
            )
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

/// Ask on the controlling terminal whether to trust an unknown host key
/// (ssh `StrictHostKeyChecking=ask`). Reads `/dev/tty` directly so piped stdin is
/// left intact, and refuses (never auto-accepts) when no terminal is available.
pub(crate) fn prompt_accept(host: &str, fp: &str) -> bool {
    let (Ok(w), Ok(r)) = (
        fs::OpenOptions::new().write(true).open("/dev/tty"),
        fs::File::open("/dev/tty"),
    ) else {
        eprintln!(
            "quish: host key for {host} is unknown and no terminal is available \
             to confirm it; refusing to connect"
        );
        return false;
    };
    decide(std::io::BufReader::new(r), w, host, fp)
}

/// Interactive accept / abort / show-fingerprint loop, split from the terminal
/// I/O so it can be driven by tests. `yes` accepts and pins, `no` aborts,
/// `fingerprint` prints the SHA-256 and re-asks; EOF or a read error aborts.
fn decide(mut reader: impl std::io::BufRead, mut w: impl Write, host: &str, fp: &str) -> bool {
    if writeln!(
        w,
        "The authenticity of host '{host}' can't be established.\n\
         Verify this certificate through an independent trusted channel:\n\
         SHA-256 fingerprint: {fp}"
    )
    .is_err()
    {
        return false;
    }
    let mut line = String::new();
    loop {
        if write!(w, "Accept host key (yes/no/fingerprint)? ").is_err() || w.flush().is_err() {
            return false;
        }
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => {
                let _ = writeln!(w, "\nHost key verification aborted.");
                return false;
            }
            Ok(_) => {}
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "yes" | "y" => return true,
            "no" | "n" => {
                let _ = writeln!(w, "Host key verification aborted.");
                return false;
            }
            "fingerprint" | "fp" | "f" => {
                let _ = writeln!(w, "SHA-256 fingerprint: {fp}");
            }
            _ => {
                let _ = writeln!(w, "Please type 'yes', 'no', or 'fingerprint'.");
            }
        }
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
        verifier.host.set_approval(|_, _| panic!("TOFU")).unwrap();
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

    // Drive `decide` with an in-memory reader/writer, returning its verdict and
    // everything it printed so tests can assert on both.
    fn run_decide(input: &[u8], fp: &str) -> (bool, String) {
        let mut out = Vec::new();
        let accepted = decide(
            std::io::Cursor::new(input.to_vec()),
            &mut out,
            "host:443",
            fp,
        );
        (accepted, String::from_utf8(out).unwrap())
    }

    #[test]
    fn accepts_on_yes_or_y() {
        assert!(run_decide(b"yes\n", "aa:bb:cc").0);
        assert!(run_decide(b"y\n", "aa:bb:cc").0);
    }

    #[test]
    fn aborts_on_no_or_n() {
        assert!(!run_decide(b"no\n", "aa:bb:cc").0);
        assert!(!run_decide(b"n\n", "aa:bb:cc").0);
    }

    #[test]
    fn accepts_after_trimming_and_lowercasing() {
        assert!(run_decide(b"  YES \n", "aa:bb:cc").0);
    }

    #[test]
    fn fingerprint_command_shows_fp_then_re_prompts_and_accepts() {
        let (accepted, out) = run_decide(b"fingerprint\nyes\n", "aa:bb:cc");
        assert!(accepted);
        assert!(out.contains("aa:bb:cc"), "fingerprint not displayed: {out}");
    }

    #[test]
    fn fingerprint_aliases_show_fp() {
        for alias in [&b"f\nno\n"[..], &b"fp\nno\n"[..]] {
            let (accepted, out) = run_decide(alias, "aa:bb:cc");
            assert!(!accepted);
            assert!(out.contains("aa:bb:cc"), "alias did not display fp: {out}");
        }
    }

    #[test]
    fn invalid_answer_re_prompts_without_accepting() {
        let (accepted, out) = run_decide(b"maybe\nno\n", "aa:bb:cc");
        assert!(!accepted);
        assert!(out.contains("Please type"), "no re-prompt hint: {out}");
    }

    #[test]
    fn eof_aborts_without_accepting() {
        assert!(!run_decide(b"", "aa:bb:cc").0);
    }
}
