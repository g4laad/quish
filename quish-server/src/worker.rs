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
use quish_proto::ChannelOpen;
use rustls::SignatureScheme;
use rustls::pki_types::CertificateDer;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_seqpacket::UnixSeqpacket;
use tracing::{info, warn};

use crate::ipc::{self, Request, Response};
use crate::session::{
    FrameReader, FullStream, Session, SessionIo, allow_remote_forward, serve_forward,
    serve_remote_forward_data, serve_remote_forward_listen, set_allow_remote_forward,
};
use crate::signproxy::ProxySigningKey;

/// Max byte length of a client-supplied command/term forwarded to the monitor.
/// Kept well below ipc::IPC_CAP so the wrapped Request (enum tag + conn_id +
/// length varints) can never overflow the monitor's recv buffer — an overflow
/// would truncate the SEQPACKET message and fail decode.
const MAX_SPAWN_ARG_LEN: usize = 60 * 1024;

/// Whether a client-supplied spawn arg (command/term) length is within cap.
fn spawn_arg_ok(len: usize) -> bool {
    len <= MAX_SPAWN_ARG_LEN
}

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
    let allow_forward = ipc::env_bool(ipc::ENV_ALLOW_FORWARD);
    set_allow_remote_forward(ipc::env_bool(ipc::ENV_ALLOW_REMOTE_FORWARD));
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
        crate::transport::run(endpoint, path, backend, max_auth_fails, allow_forward).await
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

    async fn spawn<const N: usize>(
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

/// Serve one channel: read `ChannelOpen`, ask the monitor to spawn, pump fds.
pub async fn serve_channel(
    client: &Arc<MonitorClient>,
    conn_id: u64,
    stream: FullStream,
    allow_forward: bool,
    caps: quish_proto::Capabilities,
) -> Result<()> {
    let (send, recv) = stream.split();
    let mut reader = FrameReader::new(recv);
    let Some(body) = reader.next_frame().await? else {
        return Ok(());
    };
    match quish_proto::decode::<ChannelOpen>(&body).context("decoding ChannelOpen")? {
        ChannelOpen::Shell { term, cols, rows } => {
            if !spawn_arg_ok(term.len()) {
                warn!(%conn_id, len = term.len(), "rejecting over-length term");
                return Ok(());
            }
            info!(%conn_id, %cols, %rows, "shell channel");
            let (session, [master]) = client.spawn(Request::SpawnShell { conn_id, term }).await?;
            session
                .run(send, reader, SessionIo::Shell { master, cols, rows })
                .await
        }
        ChannelOpen::Exec { command } => {
            if !spawn_arg_ok(command.len()) {
                warn!(%conn_id, len = command.len(), "rejecting over-length command");
                return Ok(());
            }
            // do not log the command body — it may contain secrets
            info!(%conn_id, "exec channel");
            let (session, io) = client
                .spawn(Request::SpawnExec { conn_id, command })
                .await?;
            session
                .run(
                    send,
                    reader,
                    SessionIo::Exec {
                        pipes: io,
                        stdin_eof: caps.exec_stdin_eof,
                    },
                )
                .await
        }
        ChannelOpen::Forward { host, port } => {
            if !spawn_arg_ok(host.len()) {
                warn!(%conn_id, len = host.len(), "rejecting over-length forward host");
                return Ok(());
            }
            info!(%conn_id, %port, "forward channel");
            // Loopback-only egress policy + Data pump live in the shared helper;
            // no monitor RPC (the worker opens the socket unprivileged).
            serve_forward(send, reader, host, port, allow_forward).await
        }
        ChannelOpen::RemoteForwardListen { bind, port } => {
            if !spawn_arg_ok(bind.len()) {
                warn!(%conn_id, len = bind.len(), "rejecting over-length remote-forward bind");
                return Ok(());
            }
            info!(%conn_id, %port, "remote-forward listen channel");
            // No monitor RPC: the worker binds the loopback listener unprivileged
            // (the gate + bind policy live in the shared helper).
            serve_remote_forward_listen(send, reader, conn_id, bind, port, allow_remote_forward())
                .await
        }
        ChannelOpen::RemoteForwardData { conn_ref } => {
            info!(%conn_id, %conn_ref, "remote-forward data channel");
            serve_remote_forward_data(send, reader, conn_id, conn_ref).await
        }
        ChannelOpen::ReadFile { path } => {
            if !spawn_arg_ok(path.len()) {
                warn!(%conn_id, len = path.len(), "rejecting over-length path");
                return Ok(());
            }
            // do not log the path body — it may reveal the user's file layout.
            // The worker never resolves or opens the path: it forwards it to the
            // monitor, which hands it to the setuid'd helper that opens it as the
            // user. Only the length is bounded here (as term/command are).
            info!(%conn_id, "readfile channel");
            let (session, [out]) = client
                .spawn(Request::SpawnTransfer { conn_id, path })
                .await?;
            session.run(send, reader, SessionIo::Read(out)).await
        }
        ChannelOpen::WriteFile { path, mode } => {
            if !caps.upload_end {
                return crate::session::finish_session(send, 1).await;
            }
            if !spawn_arg_ok(path.len()) {
                warn!(%conn_id, len = path.len(), "rejecting over-length upload path");
                return Ok(());
            }
            info!(%conn_id, "writefile channel");
            let (session, [input]) = client
                .spawn(Request::SpawnTransferWrite {
                    conn_id,
                    path,
                    mode,
                })
                .await?;
            session.run(send, reader, SessionIo::Write(input)).await
        }
        ChannelOpen::MkDir { path, mode } => {
            if !spawn_arg_ok(path.len()) {
                warn!(%conn_id, len = path.len(), "rejecting over-length mkdir path");
                return Ok(());
            }
            // As with Read/WriteFile: never log or resolve the path here.
            info!(%conn_id, "mkdir channel");
            let (session, []) = client
                .spawn(Request::SpawnMkdir {
                    conn_id,
                    path,
                    mode,
                })
                .await?;
            session.run(send, reader, SessionIo::Mkdir).await
        }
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

    #[test]
    fn spawn_arg_boundary() {
        assert!(spawn_arg_ok(MAX_SPAWN_ARG_LEN));
        assert!(!spawn_arg_ok(MAX_SPAWN_ARG_LEN + 1));
        const { assert!(MAX_SPAWN_ARG_LEN < super::ipc::IPC_CAP) };
    }
}
