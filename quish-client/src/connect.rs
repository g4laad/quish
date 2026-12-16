//! Client QUIC endpoint + server-identity verification.
//!
//! An explicit certificate pin takes precedence over Web PKI. Only a host
//! without a pin can use Web PKI or interactive trust on first use.

use std::{fs, io::Write, sync::Arc};

use anyhow::{Context, Result};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::WebPkiServerVerifier,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};

use crate::known_hosts::Host;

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

    // Keep-alive under the server's idle timeout so an idle interactive shell
    // (no keystrokes) isn't reaped as a dead connection.
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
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
                    self.webpki
                        .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                        .is_ok()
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
fn prompt_accept(host: &str, fp: &str) -> bool {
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

    #[test]
    fn valid_web_pki_certificate_cannot_override_a_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quish/known_hosts");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let webpki = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            quish_tls::PROVIDER.clone(),
        )
        .build()
        .unwrap();
        let verifier = Verifier {
            webpki,
            host: Arc::new(Host::new(path.clone(), "localhost:4433").unwrap()),
        };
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
