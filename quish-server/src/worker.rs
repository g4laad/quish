//! The worker: unprivileged, chrooted child. Terminates QUIC/H3/TLS and does all
//! untrusted parsing. It never holds the host key (signs via the monitor proxy)
//! and never spawns sessions itself — it RPCs the monitor and pumps the returned
//! fds. Auth verdicts are the monitor's; the worker only sees allow/deny.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::prelude::{BASE64_STANDARD, Engine};
use quish_auth::ConnInfo;
use rustls::SignatureScheme;
use rustls::pki_types::CertificateDer;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_seqpacket::UnixSeqpacket;
use tracing::info;

use crate::channel::{ForwardManager, Session};
use crate::ipc::{self, Request, Response};
use crate::signproxy::ProxySigningKey;

/// `--internal-worker` entry. Connects to the monitor, drops privileges, then
/// serves QUIC/H3.
pub fn run() -> Result<()> {
    let ctrl_path = ipc::env(ipc::ENV_CTRL_PATH)?;
    let sign_path = ipc::env(ipc::ENV_SIGN_PATH)?;
    let listen: std::net::SocketAddr = ipc::env(ipc::ENV_LISTEN)?.parse().context("listen addr")?;
    let path = ipc::env(ipc::ENV_PATH)?;
    let chroot_dir = ipc::env(ipc::ENV_CHROOT)?;
    let worker_user = ipc::env(ipc::ENV_USER)?;
    let scheme = SignatureScheme::from(ipc::env(ipc::ENV_SIGN_SCHEME)?.parse::<u16>()?);
    let max_auth_fails = ipc::env(ipc::ENV_MAX_AUTH_FAILS)?
        .parse::<u32>()
        .context("max_auth_fails")?;
    let forwards = ForwardManager::new(
        ipc::env_bool(ipc::ENV_ALLOW_FORWARD),
        ipc::env_bool(ipc::ENV_ALLOW_REMOTE_FORWARD),
    );
    let cert_der = CertificateDer::from(
        BASE64_STANDARD
            .decode(ipc::env(ipc::ENV_CERT)?)
            .context("decode cert")?,
    );

    // Single-threaded runtime: privilege drop affects the whole process.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        // Connect to the monitor *before* chroot (socket paths live outside it).
        let ctrl = UnixSeqpacket::connect(&ctrl_path)
            .await
            .context("connect ctrl socket")?;
        let sign_stream = UnixStream::connect(&sign_path).context("connect sign socket")?;

        // Bind the UDP socket while still root so privileged ports (<1024) work;
        // quinn then adopts this already-bound socket after we drop privileges.
        let socket = std::net::UdpSocket::bind(listen).context("binding UDP socket")?;

        // Irrevocably drop privileges.
        crate::privdrop::drop_to_worker(&chroot_dir, &worker_user)?;
        info!(user = %worker_user, "worker privilege-dropped");

        // Cap the worker's blast radius: an exploit in the untrusted QUIC/TLS/H3
        // parsing can now only call the ~50 syscalls the worker legitimately
        // makes; anything else kills the process. Enforcing by default; the
        // monitor sets QUISH_NO_SECCOMP=true only when the operator passes
        // `--no-seccomp` (escape hatch for a kernel/glibc regression).
        let enforce = !ipc::env_bool(ipc::ENV_NO_SECCOMP);
        crate::privdrop::install_seccomp(enforce)?;
        info!(
            mode = if enforce { "enforcing" } else { "audit-only" },
            "seccomp filter installed"
        );

        // TLS with the signing proxy (host key stays in the monitor).
        let proxy = ProxySigningKey::new(sign_stream, scheme);
        let certified = Arc::new(CertifiedKey::new(vec![cert_der], Arc::new(proxy)));
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCert(certified)));
        tls.alpn_protocols = vec![quish_proto::ALPN.to_vec()];

        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .context("quinn rustls config")?;
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic));
        sc.transport_config(crate::transport::transport_config());
        let runtime = quinn::default_runtime().context("no async runtime for quinn")?;
        let endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(sc), socket, runtime)
                .context("building endpoint from bound socket")?;

        let client = Arc::new(MonitorClient::new(ctrl));
        let backend = Arc::new(crate::transport::Backend::Privsep { client });
        crate::transport::run(endpoint, path, backend, max_auth_fails, forwards).await
    })
}

/// Static single-cert resolver returning the monitor-provided chain + proxy key.
#[derive(Debug)]
struct SingleCert(Arc<CertifiedKey>);

impl ResolvesServerCert for SingleCert {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// The worker's serialized RPC client to the monitor.
pub struct MonitorClient {
    // A caller must always consume its reply before releasing this lock.
    sock: Arc<Mutex<UnixSeqpacket>>,
    pub fail_delay: Duration,
}

impl MonitorClient {
    fn new(sock: UnixSeqpacket) -> Self {
        Self {
            sock: Arc::new(Mutex::new(sock)),
            fail_delay: crate::FAIL_DELAY,
        }
    }

    async fn call(&self, req: &Request) -> Result<(Response, Vec<OwnedFd>)> {
        let sock = self.sock.lock().await;
        Self::exchange(&sock, req).await
    }

    async fn exchange(sock: &UnixSeqpacket, req: &Request) -> Result<(Response, Vec<OwnedFd>)> {
        ipc::ctrl_send(sock, req, &[]).await?;
        match ipc::ctrl_recv::<Response>(sock).await? {
            ipc::Recv::Msg(resp, fds) => Ok((resp, fds)),
            ipc::Recv::Bad | ipc::Recv::Closed => bail!("monitor closed control channel"),
        }
    }

    pub async fn authenticate(
        &self,
        conn_id: u64,
        authorization: Option<&str>,
        answer: Option<&quish_proto::ChallengeAnswer>,
        conn: &ConnInfo,
    ) -> Result<crate::transport::AuthOutcome> {
        use crate::transport::AuthOutcome;
        let req = Request::Authenticate {
            conn_id,
            authorization: authorization.map(str::to_string),
            peer: conn.peer_addr.to_string(),
            channel_binding: conn.channel_binding,
            challenge_answer: answer.cloned(),
        };
        // Request tasks can be aborted at connection close. Once sent, the
        // reply belongs to this RPC, not to the next socket lock holder.
        let sock = self.sock.clone().lock_owned().await;
        let reply = tokio::spawn(async move { Self::exchange(&sock, &req).await }).await??;
        match reply.0 {
            Response::Verdict(true) => Ok(AuthOutcome::Allow),
            Response::Verdict(false) => Ok(AuthOutcome::Deny),
            Response::Challenge { challenge } => Ok(AuthOutcome::Challenge(challenge)),
            _ => Ok(AuthOutcome::Deny),
        }
    }

    pub(crate) async fn spawn<const N: usize>(
        self: &Arc<Self>,
        request: Request,
    ) -> Result<(Session, [OwnedFd; N])> {
        let client = self.clone();
        let sock = self.sock.clone().lock_owned().await;
        // Install the guard *inside* the independent RPC task. If the caller
        // vanishes during spawn, dropping the undelivered result cancels it.
        tokio::spawn(async move {
            let (response, fds) = Self::exchange(&sock, &request).await?;
            let Response::Spawned { session_id } = response else {
                bail!("monitor refused session");
            };
            let (signals, rx) = mpsc::channel(8);
            let (collect, ready) = oneshot::channel();
            let exit = tokio::spawn(client.supervise(session_id, rx, ready));
            let session = Session {
                signals,
                collect: Some(collect),
                exit,
            };
            let fds = fds
                .try_into()
                .map_err(|_| anyhow::anyhow!("wrong session fd count"))?;
            Ok((session, fds))
        })
        .await?
    }

    async fn supervise(
        self: Arc<Self>,
        session_id: u64,
        mut signals: mpsc::Receiver<quish_proto::Signal>,
        mut ready: oneshot::Receiver<()>,
    ) -> Result<i32> {
        let mut polling = false;
        let mut next = tokio::time::Instant::now();
        let result = loop {
            tokio::select! {
                signal = signals.recv() => {
                    let Some(signal) = signal else { break Err(anyhow::anyhow!("session cancelled")) };
                    match self.call(&Request::Signal {session_id, signal}).await {
                        Ok((Response::Closed, _)) => {}
                        Ok(_) => break Err(anyhow::anyhow!("monitor rejected signal")),
                        Err(e) => break Err(e),
                    }
                }
                start = &mut ready, if !polling => {
                    if start.is_err() { break Err(anyhow::anyhow!("session cancelled before collection")); }
                    polling = true;
                }
                _ = tokio::time::sleep_until(next), if polling => {
                    match self.call(&Request::Status {session_id}).await {
                        Ok((Response::Exited(code), _)) => return Ok(code),
                        Ok((Response::Pending, _)) => {
                            next = tokio::time::Instant::now() + Duration::from_millis(25);
                        }
                        Ok(_) => break Err(anyhow::anyhow!("session status unavailable")),
                        Err(e) => break Err(e),
                    }
                }
            }
        };
        let _ = self.call(&Request::Terminate { session_id }).await;
        result
    }

    pub async fn close(&self, conn_id: u64) {
        let _ = self.call(&Request::Close { conn_id }).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_spawn_collects_late_reply_before_sibling_rpc() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (worker, monitor) = UnixSeqpacket::pair().unwrap();
            let client = Arc::new(MonitorClient::new(worker));
            let spawning = tokio::spawn({
                let client = client.clone();
                async move {
                    client
                        .spawn::<0>(Request::SpawnMkdir {
                            conn_id: 1,
                            path: "dir".into(),
                            mode: 0o700,
                        })
                        .await
                }
            });
            assert!(matches!(
                ipc::ctrl_recv::<Request>(&monitor).await.unwrap(),
                ipc::Recv::Msg(Request::SpawnMkdir { .. }, _)
            ));
            spawning.abort();
            assert!(matches!(spawning.await, Err(e) if e.is_cancelled()));
            let sibling =
                tokio::spawn(async move { client.call(&Request::Status { session_id: 2 }).await });
            ipc::ctrl_send(&monitor, &Response::Spawned { session_id: 1 }, &[])
                .await
                .unwrap();
            let mut terminated = false;
            let mut collected = false;
            for _ in 0..2 {
                let response = match ipc::ctrl_recv::<Request>(&monitor).await.unwrap() {
                    ipc::Recv::Msg(Request::Terminate { session_id: 1 }, _) => {
                        terminated = true;
                        Response::Closed
                    }
                    ipc::Recv::Msg(Request::Status { session_id: 2 }, _) => {
                        collected = true;
                        Response::Exited(37)
                    }
                    _ => panic!("unexpected session request"),
                };
                ipc::ctrl_send(&monitor, &response, &[]).await.unwrap();
            }
            assert!(terminated && collected);
            assert!(matches!(
                sibling.await.unwrap().unwrap().0,
                Response::Exited(37)
            ));
        })
        .await
        .expect("abandoned spawn wedged the control channel");
    }

    #[tokio::test]
    async fn cancellation_is_not_a_collected_exit_status() {
        let (worker, monitor) = UnixSeqpacket::pair().unwrap();
        let client = Arc::new(MonitorClient::new(worker));
        let (signals, rx) = mpsc::channel(1);
        let (collect, ready) = oneshot::channel();
        let supervisor = tokio::spawn(client.supervise(7, rx, ready));
        drop(collect);
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(matches!(
                ipc::ctrl_recv::<Request>(&monitor).await.unwrap(),
                ipc::Recv::Msg(Request::Terminate { session_id: 7 }, _)
            ));
            ipc::ctrl_send(&monitor, &Response::Closed, &[])
                .await
                .unwrap();
            assert!(supervisor.await.unwrap().is_err());
        })
        .await
        .expect("cancelled session did not terminate");
        drop(signals);
    }
}
