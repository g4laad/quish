//! Rate-limited host-key signing for the worker.

use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use rustls::sign::Signer;
use tracing::{info, warn};

use crate::ipc::{self, SignRequest, SignResponse};

/// Burst capacity of the host-key signing token bucket. One legitimate full TLS
/// handshake needs exactly one signature, so this is far above any real signing
/// rate for an interactive-shell server.
const SIGN_BURST: u32 = 32;
/// Time to regain one signing token (~2 signatures/sec sustained). A compromised
/// worker can use the monitor as a signing oracle (inherent to any signing proxy);
/// this bounds the abuse throughput. Sized well above legitimate handshake rates.
const SIGN_REFILL: Duration = Duration::from_millis(500);
/// Emit an audit line every this many signatures served (journal volume signal).
const SIGN_AUDIT_INTERVAL: u64 = 100;

/// Single-thread token bucket guarding host-key signatures. The signing loop is a
/// dedicated serial thread, so no locking is needed.
struct SignThrottle {
    tokens: u32,
    last: Instant,
}

impl SignThrottle {
    fn new() -> Self {
        Self {
            tokens: SIGN_BURST,
            last: Instant::now(),
        }
    }

    /// Refill by whole tokens for the time elapsed since `last`, then try to spend
    /// one. Returns `true` if a signature is permitted.
    fn allow(&mut self, now: Instant) -> bool {
        let refill_ns = SIGN_REFILL.as_nanos();
        let elapsed_ns = now.saturating_duration_since(self.last).as_nanos();
        let gained = u32::try_from(elapsed_ns / refill_ns).unwrap_or(u32::MAX);
        if gained > 0 {
            self.tokens = self.tokens.saturating_add(gained).min(SIGN_BURST);
            // Advance `last` by exactly the intervals consumed so fractional
            // progress isn't discarded.
            let step = SIGN_REFILL.checked_mul(gained).unwrap_or(SIGN_REFILL);
            self.last = self.last.checked_add(step).unwrap_or(now);
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

/// Reconnecting the worker must not reset the rate limit or change the signer.
pub(super) fn spawn_sign_thread(listener: UnixListener, signer: Box<dyn Signer>) {
    std::thread::spawn(move || {
        let mut service = SigningService::new(signer);
        for stream in listener.incoming().flatten() {
            if let Err(error) = service.serve(stream) {
                warn!(%error, "host-key signing connection failed");
            }
        }
    });
}

struct SigningService {
    signer: Box<dyn Signer>,
    throttle: SignThrottle,
    signed: u64,
}

impl SigningService {
    fn new(signer: Box<dyn Signer>) -> Self {
        Self {
            signer,
            throttle: SignThrottle::new(),
            signed: 0,
        }
    }

    fn serve(&mut self, mut stream: UnixStream) -> anyhow::Result<()> {
        ipc::sign_write(&mut stream, &u16::from(self.signer.scheme()))?;
        while let Some(req) = ipc::sign_read::<SignRequest>(&mut stream)? {
            ipc::sign_write(&mut stream, &self.sign(&req.message))?;
        }
        Ok(())
    }

    fn sign(&mut self, message: &[u8]) -> SignResponse {
        if !self.throttle.allow(Instant::now()) {
            warn!("host-key signing rate limit exceeded; refusing (possible worker compromise)");
            return SignResponse::Failed;
        }
        if !is_server_certificate_verify(message) {
            warn!("refusing invalid TLS server CertificateVerify input");
            return SignResponse::Failed;
        }
        let Ok(signature) = self.signer.sign(message) else {
            warn!("host-key signing failed");
            return SignResponse::Failed;
        };
        self.signed += 1;
        if self.signed.is_multiple_of(SIGN_AUDIT_INTERVAL) {
            info!(signed = self.signed, "host-key signatures served (audit)");
        }
        SignResponse::Signature(signature)
    }
}

/// RFC 8446 §4.4.3: restrict the worker to the TLS 1.3 server signing context.
/// The cipher suite, not the host key, selects the transcript hash (SHA-256/384).
fn is_server_certificate_verify(message: &[u8]) -> bool {
    message
        .strip_prefix(&[b' '; 64])
        .and_then(|rest| rest.strip_prefix(b"TLS 1.3, server CertificateVerify\0"))
        .is_some_and(|hash| matches!(hash.len(), 32 | 48))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signproxy::ProxySigningKey;
    use crate::transport::tls_tests::handshake;
    use rustls::SignatureScheme::{ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384};
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::sign::{CertifiedKey, SigningKey};
    use std::sync::Arc;

    #[test]
    fn proxy_completes_verified_tls_handshakes_on_both_curves() {
        for (algorithm, scheme, other) in [
            (
                &rcgen::PKCS_ECDSA_P256_SHA256,
                ECDSA_NISTP256_SHA256,
                ECDSA_NISTP384_SHA384,
            ),
            (
                &rcgen::PKCS_ECDSA_P384_SHA384,
                ECDSA_NISTP384_SHA384,
                ECDSA_NISTP256_SHA256,
            ),
        ] {
            let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
            let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
            let signer = quish_tls::PROVIDER
                .key_provider
                .load_private_key(key_der.into())
                .unwrap()
                .choose_scheme(&[scheme])
                .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let verifier = WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                quish_tls::PROVIDER.clone(),
            )
            .build()
            .unwrap();
            let client = quish_tls::client(verifier).unwrap();

            let (monitor, worker) = UnixStream::pair().unwrap();
            std::thread::scope(|scope| {
                scope.spawn(move || SigningService::new(signer).serve(monitor).unwrap());
                let proxy = ProxySigningKey::new(worker, scheme).unwrap();
                assert!(proxy.choose_scheme(&[other]).is_none());
                // A refusal must not poison the next legitimate handshake.
                let signer = proxy.choose_scheme(&[other, scheme]).unwrap();
                assert_eq!(signer.scheme(), scheme);
                assert!(signer.sign(b"not a TLS handshake").is_err());

                let identity = CertifiedKey::new(vec![cert.into()], Arc::new(proxy));
                let server = quish_tls::server(identity).unwrap();
                assert_eq!(
                    handshake(Arc::new(client), Arc::new(server)),
                    rustls::HandshakeKind::Full
                );
            });
        }
    }

    // Evaluation only: ML-DSA in TLS is still an Internet-Draft. Exercise
    // actual X.509 path validation, not just a self-signed leaf as its own root.
    #[tokio::test]
    async fn trial_mldsa65_chain_and_proxy_cross_quic_amplification_window() {
        use crate::transport::tls_tests::{connect, endpoints, sandbox_child};
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ML_DSA_65,
        };
        if !sandbox_child() {
            return;
        }
        let generate = || KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = CertifiedIssuer::self_signed(ca, generate()).unwrap();
        let key = generate();
        let leaf = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &root)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            quish_tls::PROVIDER.clone(),
        )
        .build()
        .unwrap();
        let identity = CertifiedKey::from_der(
            vec![leaf.into()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            &quish_tls::PROVIDER,
        )
        .unwrap();
        let signer = identity
            .key
            .choose_scheme(&[rustls::SignatureScheme::ML_DSA_65])
            .unwrap();
        let (monitor, worker) = UnixStream::pair().unwrap();
        std::thread::spawn(move || SigningService::new(signer).serve(monitor).unwrap());
        let proxy = ProxySigningKey::trial_mldsa65(worker).unwrap();
        let server = quish_tls::server(CertifiedKey::new(identity.cert, Arc::new(proxy))).unwrap();
        let client = quish_tls::client(verifier).unwrap();
        nix::sys::prctl::set_no_new_privs().unwrap();
        crate::privdrop::install_seccomp(true).unwrap();
        let (client, server) = endpoints(client, server);
        for _ in 0..2 {
            let (outgoing, incoming) = connect(&client, &server).await;
            let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
            // More than three times even a two-datagram Initial. Quinn must
            // make progress via address validation, not a raised datagram cap.
            let stats = incoming.stats();
            assert!(stats.udp_tx.bytes > 3 * 2 * 1200);
            assert_eq!(stats.path.current_mtu, 1200);
            outgoing.close(0u32.into(), b"");
        }
    }

    #[test]
    fn certificate_verify_requires_server_context_and_exact_transcript_hash() {
        let mut message = vec![b' '; 64];
        message.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        let prefix_len = message.len();
        for len in [0, 31, 32, 33, 47, 48, 49, 64] {
            message.resize(prefix_len + len, 0xab);
            assert_eq!(
                is_server_certificate_verify(&message),
                matches!(len, 32 | 48)
            );
        }
        message.truncate(prefix_len + 32);
        for index in 0..prefix_len {
            message[index] ^= 1;
            assert!(!is_server_certificate_verify(&message), "byte {index}");
            message[index] ^= 1;
        }
        message[73..79].copy_from_slice(b"client");
        assert!(!is_server_certificate_verify(&message));
    }

    #[test]
    fn sign_throttle_allows_burst_then_refuses() {
        let mut t = SignThrottle::new();
        let now = Instant::now();
        for i in 0..SIGN_BURST {
            assert!(t.allow(now), "burst token {i} should be allowed");
        }
        assert!(!t.allow(now), "over-burst request must be refused");
    }

    #[test]
    fn sign_throttle_refills_after_interval() {
        let mut t = SignThrottle::new();
        let now = Instant::now();
        for _ in 0..SIGN_BURST {
            assert!(t.allow(now));
        }
        assert!(!t.allow(now), "bucket is empty");
        // Exactly one refill interval later, exactly one token is back.
        let later = now + SIGN_REFILL;
        assert!(t.allow(later), "one token should have refilled");
        assert!(!t.allow(later), "only one token should have refilled");
    }
}
