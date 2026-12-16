//! Worker-side rustls signing proxy. The host private key lives only in the
//! monitor; the worker's cert resolver hands rustls a [`ProxySigningKey`] whose
//! `sign` forwards the message to the monitor over the (blocking) signing socket
//! and returns the signature. rustls's `Signer::sign` is synchronous, so a
//! dedicated thread owns the socket and a std channel bridges to it.

use std::fmt;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, ensure};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::ipc::{self, SignRequest, SignResponse};

/// Upper bound on one host-key signing round-trip to the monitor. The signing
/// proxy runs on the worker's single-threaded reactor; without a bound, a slow
/// or hung monitor would block the reactor (and every live session) forever.
/// The normal round-trip is sub-millisecond, so this only ever fires on a fault.
const SIGN_TIMEOUT: Duration = Duration::from_secs(10);

/// A signing job handed to the socket thread; the reply comes back via `reply`.
struct Job {
    message: Vec<u8>,
    reply: mpsc::Sender<Option<Vec<u8>>>,
}

/// rustls `SigningKey` that proxies to the monitor. Advertises a single scheme
/// (the host key's), decided by the monitor and passed to the worker.
pub struct ProxySigningKey {
    jobs: mpsc::Sender<Job>,
    scheme: SignatureScheme,
    timeout: Duration,
}

impl fmt::Debug for ProxySigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySigningKey")
            .field("scheme", &self.scheme)
            .finish()
    }
}

impl ProxySigningKey {
    /// Check the monitor's fixed scheme against the public handoff before
    /// advertising the certificate to any peer.
    pub fn new(stream: UnixStream, scheme: SignatureScheme) -> anyhow::Result<Self> {
        Self::with_timeout(stream, scheme, SIGN_TIMEOUT)
    }

    fn with_timeout(
        stream: UnixStream,
        scheme: SignatureScheme,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        ensure!(
            matches!(
                scheme,
                SignatureScheme::ECDSA_NISTP256_SHA256 | SignatureScheme::ECDSA_NISTP384_SHA384
            ),
            "unsupported host signature scheme {scheme:?}"
        );
        Self::start(stream, scheme, timeout)
    }

    // Exercise draft TLS signatures without adding them to the production allowlist.
    #[cfg(test)]
    pub(crate) fn trial_mldsa65(stream: UnixStream) -> anyhow::Result<Self> {
        Self::start(stream, SignatureScheme::ML_DSA_65, SIGN_TIMEOUT)
    }

    fn start(
        mut stream: UnixStream,
        scheme: SignatureScheme,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        // Bound both this initial read and subsequent signing round-trips.
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let announced = ipc::sign_read::<u16>(&mut stream)?.context("missing signing scheme")?;
        ensure!(
            SignatureScheme::from(announced) == scheme,
            "monitor signing scheme disagrees with worker handoff"
        );

        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                match sign_once(&mut stream, job.message) {
                    SignOutcome::Signed(sig) => {
                        let _ = job.reply.send(Some(sig));
                    }
                    SignOutcome::Refused => {
                        let _ = job.reply.send(None);
                    }
                    SignOutcome::Broken => {
                        // Stream may be desynced; stop. Future `sign()` calls get
                        // `jobs.send` errors -> a clean "signing thread gone".
                        let _ = job.reply.send(None);
                        return;
                    }
                }
            }
        });
        Ok(Self {
            jobs: tx,
            scheme,
            timeout,
        })
    }
}

/// Result of one signing attempt over the monitor socket.
enum SignOutcome {
    /// Monitor returned a signature.
    Signed(Vec<u8>),
    /// Monitor cleanly refused (`SignResponse::Failed`). The channel is still
    /// in sync; keep serving future jobs.
    Refused,
    /// I/O error, timeout, or unexpected EOF. The stream may be desynced, so the
    /// signing thread must stop rather than risk reading a stale reply for the
    /// next job.
    Broken,
}

fn sign_once(stream: &mut UnixStream, message: Vec<u8>) -> SignOutcome {
    if ipc::sign_write(stream, &SignRequest { message }).is_err() {
        return SignOutcome::Broken;
    }
    match ipc::sign_read::<SignResponse>(stream) {
        Ok(Some(SignResponse::Signature(sig))) => SignOutcome::Signed(sig),
        Ok(Some(SignResponse::Failed)) => SignOutcome::Refused,
        Ok(None) | Err(_) => SignOutcome::Broken,
    }
}

impl SigningKey for ProxySigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.scheme).then(|| {
            Box::new(ProxySigner {
                jobs: self.jobs.clone(),
                scheme: self.scheme,
                timeout: self.timeout,
            }) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        #[cfg(test)]
        if self.scheme == SignatureScheme::ML_DSA_65 {
            // Same representation as rustls's AWS-LC PqdsaSigningKey.
            return SignatureAlgorithm::Unknown(0);
        }
        SignatureAlgorithm::ECDSA
    }
}

struct ProxySigner {
    jobs: mpsc::Sender<Job>,
    scheme: SignatureScheme,
    timeout: Duration,
}

impl fmt::Debug for ProxySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySigner").finish()
    }
}

impl Signer for ProxySigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let (tx, rx) = mpsc::channel();
        self.jobs
            .send(Job {
                message: message.to_vec(),
                reply: tx,
            })
            .map_err(|_| rustls::Error::General("signing thread gone".into()))?;
        match rx.recv_timeout(self.timeout) {
            Ok(Some(sig)) => {
                tracing::debug!(host_signature = ?self.scheme, "signed TLS CertificateVerify");
                Ok(sig)
            }
            _ => Err(rustls::Error::General("monitor signing failed".into())),
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SignatureScheme::{ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384};
    use std::time::Instant;

    #[test]
    fn rejects_scheme_disagreement_before_signing() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        ipc::sign_write(&mut theirs, &u16::from(ECDSA_NISTP384_SHA384)).unwrap();
        let err = ProxySigningKey::new(ours, ECDSA_NISTP256_SHA256).unwrap_err();
        assert!(err.to_string().contains("disagrees"));
    }

    #[test]
    fn rejects_unsupported_scheme_even_when_both_sides_agree() {
        for scheme in [SignatureScheme::ED25519, SignatureScheme::ML_DSA_65] {
            let (ours, mut theirs) = UnixStream::pair().unwrap();
            ipc::sign_write(&mut theirs, &u16::from(scheme)).unwrap();
            let err = ProxySigningKey::new(ours, scheme).unwrap_err();
            assert!(err.to_string().contains("unsupported"));
        }
    }

    #[test]
    fn sign_times_out_when_monitor_never_replies() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        // Announce the scheme, then leave the signing request unanswered.
        ipc::sign_write(&mut theirs, &u16::from(ECDSA_NISTP384_SHA384)).unwrap();
        let key =
            ProxySigningKey::with_timeout(ours, ECDSA_NISTP384_SHA384, Duration::from_millis(150))
                .unwrap();
        let signer = key.choose_scheme(&[ECDSA_NISTP384_SHA384]).unwrap();
        let start = Instant::now();
        let err = signer.sign(b"hello").unwrap_err();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "sign should return promptly, not hang"
        );
        assert!(format!("{err}").contains("signing failed"));
    }
}
