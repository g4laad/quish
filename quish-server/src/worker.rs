//! The worker: unprivileged, chrooted child. Terminates QUIC/TLS/HTTP/3 and does all
//! untrusted parsing. It never holds the host key (signs via the monitor proxy)
//! and never spawns sessions itself — it RPCs the monitor and pumps the returned
//! fds. The monitor owns login identities and authorizes each channel.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::prelude::{BASE64_STANDARD, Engine};
use quish_auth::ConnInfo;
use rustls::SignatureScheme;
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_seqpacket::UnixSeqpacket;
use tracing::info;

use crate::channel::{ForwardManager, Session};
use crate::ipc::{self, Grant, Request, Response};
use crate::ratelimit::PendingLimits;
use crate::signproxy::ProxySigningKey;

/// Room for the first flight of as many clients as may connect at once by default:
/// 512, with two packets each because of the post-quantum key share. The kernel charges
/// about 2.3 KB per packet, but doubles this value. Packets that do not fit are
/// lost, and clients resend them only after a second or more.
const RECEIVE_BUFFER: usize = 2 << 20;

/// Call this as root, or `net.core.rmem_max` limits the size.
fn enlarge_receive_buffer(socket: &std::net::UdpSocket) -> std::io::Result<()> {
    use rustix::net::sockopt;
    if sockopt::socket_recv_buffer_size(socket)? < 2 * RECEIVE_BUFFER {
        // Root in a container may lack CAP_NET_ADMIN.
        sockopt::set_socket_recv_buffer_size_force(socket, RECEIVE_BUFFER)
            .or_else(|_| sockopt::set_socket_recv_buffer_size(socket, RECEIVE_BUFFER))?;
    }
    Ok(())
}

/// `--internal-worker` entry. Connects to the monitor, drops privileges, then
/// serves QUIC and HTTP/3.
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
    let pending_limits = PendingLimits {
        per_source: ipc::env_u32(ipc::ENV_MAX_PENDING_PER_SOURCE)?,
        per_site: ipc::env_u32(ipc::ENV_MAX_PENDING_PER_SITE)?,
        total: ipc::env_u32(ipc::ENV_MAX_PENDING)?,
    };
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
        enlarge_receive_buffer(&socket).context("enlarging the UDP receive buffer")?;

        // Irrevocably drop privileges.
        crate::privdrop::drop_to_worker(&chroot_dir, &worker_user)?;
        info!(user = %worker_user, "worker privilege-dropped");

        // Cap the worker's blast radius: an exploit in the untrusted QUIC/TLS/HTTP/3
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
        let mut proxy = ProxySigningKey::new(sign_stream, scheme)?;
        let signing_lost = proxy.lost.take().context("no signing thread")?;
        let certified = CertifiedKey::new(vec![cert_der], Arc::new(proxy));
        let sc = crate::transport::server_config(certified)?;
        let runtime = quinn::default_runtime().context("no async runtime for quinn")?;
        let endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(sc), socket, runtime)
                .context("building endpoint from bound socket")?;

        let client = Arc::new(MonitorClient::new(ctrl));
        let backend = Arc::new(crate::transport::Backend::Privsep { client: client.clone() });
        tokio::select! {
            result = crate::transport::run(endpoint.clone(), path, backend, max_auth_fails, pending_limits, forwards) => result,
            // Without it no handshake can succeed. Exit so that the service
            // manager restarts us, instead of refusing every new connection.
            _ = signing_lost => {
                endpoint.close(0u32.into(), b"server restarting");
                let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
                bail!("lost the host-key signing channel")
            }
            _ = client.outgoing.closed() => {
                endpoint.close(0u32.into(), b"monitor disconnected");
                let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
                Ok(())
            }
        }
    })
}

/// The channel was admitted, but the login expired before the helper spawn.
#[derive(Debug)]
pub(crate) struct Expired;

impl std::fmt::Display for Expired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("login expired")
    }
}

impl std::error::Error for Expired {}

/// The settings do not allow this jump target.
#[derive(Debug)]
pub(crate) struct NotAllowed;

impl std::fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("jump target not allowed")
    }
}

impl std::error::Error for NotAllowed {}

type Reply = (Response, Vec<OwnedFd>);

struct Pending {
    reply: oneshot::Sender<Reply>,
    // Cancellation after send must not free capacity until the reply arrives.
    _permit: Option<OwnedSemaphorePermit>,
}

pub struct MonitorClient {
    outgoing: mpsc::Sender<(Request, Pending)>,
    auth: Arc<Semaphore>,
    passwords: Arc<Semaphore>,
    logins: Arc<Semaphore>,
    spawns: Arc<Semaphore>,
    urgent: Arc<Semaphore>,
    pub fail_delay: quish_auth::FailDelay,
}

impl MonitorClient {
    pub(crate) fn new(sock: UnixSeqpacket) -> Self {
        let (outgoing, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            if let Err(error) = Self::route(sock, rx).await {
                tracing::warn!(%error, "monitor control channel failed");
            }
        });
        Self {
            outgoing,
            auth: Arc::new(Semaphore::new(ipc::auth_limit(false))),
            passwords: Arc::new(Semaphore::new(ipc::auth_limit(true))),
            logins: Arc::new(Semaphore::new(ipc::SPAWN_LIMIT)),
            spawns: Arc::new(Semaphore::new(ipc::SPAWN_LIMIT)),
            urgent: Arc::new(Semaphore::new(32)),
            fail_delay: crate::FAIL_DELAY,
        }
    }

    async fn route(sock: UnixSeqpacket, mut rx: mpsc::Receiver<(Request, Pending)>) -> Result<()> {
        // Both halves run in this task. Never hold the map across socket I/O.
        // On either half's failure dropping the map and queue wakes every caller.
        let pending = std::sync::Mutex::new(HashMap::<u64, Pending>::new());
        let writer = async {
            let mut id = 0u64;
            // Serialize the entire envelope, including its variable-width RPC ID,
            // into one bounded buffer reused by this socket's sole writer.
            let mut buf = vec![0; ipc::IPC_CAP];
            while let Some((request, caller)) = rx.recv().await {
                if caller.reply.is_closed() {
                    continue;
                }
                id = id.checked_add(1).context("control request ID exhausted")?;
                let bytes = match postcard::to_slice(&(id, request), &mut buf) {
                    Ok(bytes) => bytes,
                    Err(postcard::Error::SerializeBufferFull) => {
                        let _ = caller.reply.send((Response::Failed, Vec::new()));
                        continue;
                    }
                    Err(e) => return Err(e).context("encode control request"),
                };
                pending.lock().unwrap().insert(id, caller);
                sock.send(bytes).await.context("send control request")?;
            }
            Ok(())
        };
        let reader = async {
            loop {
                let ipc::Recv::Msg((id, response), fds) =
                    ipc::ctrl_recv::<ipc::Packet<Response>>(&sock).await?
                else {
                    bail!("monitor closed or malformed control channel")
                };
                if let Some(caller) = pending.lock().unwrap().remove(&id) {
                    let _ = caller.reply.send((response, fds));
                } else {
                    tracing::warn!(id, "unknown monitor reply");
                }
            }
        };
        tokio::select! { result = writer => result, result = reader => result }
    }

    async fn exchange(&self, req: Request, permit: Option<OwnedSemaphorePermit>) -> Result<Reply> {
        let (reply, result) = oneshot::channel();
        self.outgoing
            .send((
                req,
                Pending {
                    reply,
                    _permit: permit,
                },
            ))
            .await
            .map_err(|_| anyhow::anyhow!("monitor disconnected"))?;
        result.await.context("monitor disconnected")
    }

    pub(crate) async fn call(&self, req: Request) -> Result<Reply> {
        let permit = self.reserve(&req).await?;
        self.exchange(req, permit).await
    }

    /// Passwords wait only for each other: checking one can take seconds.
    fn auth_slots(&self, authorization: Option<&str>) -> &Arc<Semaphore> {
        if quish_auth::is_password(authorization) {
            &self.passwords
        } else {
            &self.auth
        }
    }

    /// Wait for capacity to send `req`, if its kind is limited.
    async fn reserve(&self, req: &Request) -> Result<Option<OwnedSemaphorePermit>> {
        let slots = match req {
            Request::Authenticate { authorization, .. } => {
                self.auth_slots(authorization.as_deref())
            }
            // Lasts as long as the command, and each live session has one at most.
            // A shared limit would let one user's commands block everyone's exits.
            Request::Status { .. } => return Ok(None),
            Request::Close { .. } | Request::Signal { .. } | Request::Terminate { .. } => {
                &self.urgent
            }
            // These wait for PAM. Don't make anything else wait with them.
            Request::SpawnShell { .. } | Request::SpawnExec { .. } => &self.logins,
            Request::Admit { .. }
            | Request::SpawnTransfer { .. }
            | Request::SpawnList { .. }
            | Request::SpawnTransferWrite { .. }
            | Request::SpawnMkdir { .. }
            | Request::SpawnJump { .. } => &self.spawns,
        };
        Ok(Some(slots.clone().acquire_owned().await?))
    }

    pub async fn authenticate(
        &self,
        conn_id: u64,
        authorization: Option<&str>,
        answer: Option<&quish_proto::ChallengeAnswer>,
        conn: &ConnInfo,
    ) -> Result<crate::transport::AuthOutcome> {
        use crate::transport::AuthOutcome;
        // Don't duplicate credentials for requests waiting for monitor capacity.
        let slots = self.auth_slots(authorization);
        let permit = slots.clone().acquire_owned().await?;
        let req = Request::Authenticate {
            conn_id,
            authorization: authorization.map(str::to_string),
            peer: conn.peer_addr.to_string(),
            channel_binding: conn.channel_binding,
            challenge_answer: answer.cloned(),
        };
        match self.exchange(req, Some(permit)).await?.0 {
            Response::Authenticated {
                grant,
                account_header,
                remaining,
                expires_at,
            } => Ok(AuthOutcome::Allow {
                grant,
                account_header,
                deadline: crate::transport::Deadline::from_remaining(remaining, expires_at),
            }),
            Response::Challenge { challenge } => Ok(AuthOutcome::Challenge(challenge)),
            _ => Ok(AuthOutcome::Deny),
        }
    }

    pub(crate) async fn admit(&self, grant: Grant) -> Result<crate::transport::Admission> {
        use crate::transport::Admission;
        match self.call(Request::Admit { grant }).await?.0 {
            Response::Admitted => Ok(Admission::Allowed),
            Response::Denied => Ok(Admission::Denied),
            Response::Expired => Ok(Admission::Expired),
            _ => bail!("invalid channel admission response"),
        }
    }

    pub(crate) async fn spawn<const N: usize>(
        self: &Arc<Self>,
        request: Request,
    ) -> Result<(Session, [OwnedFd; N])> {
        let client = self.clone();
        let permit = self.reserve(&request).await?;
        // Install the guard *inside* the independent RPC task. If the caller
        // vanishes during spawn, dropping the undelivered result cancels it.
        tokio::spawn(async move {
            let (response, fds) = client.exchange(request, permit).await?;
            let session_id = match response {
                Response::Spawned { session_id } => session_id,
                Response::Expired => bail!(Expired),
                Response::NotAllowed => bail!(NotAllowed),
                _ => bail!("monitor refused session"),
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
        ready: oneshot::Receiver<()>,
    ) -> Result<i32> {
        let wait = async {
            ready.await.context("session cancelled before collection")?;
            self.call(Request::Status { session_id }).await
        };
        tokio::pin!(wait);
        let result = loop {
            tokio::select! {
                signal = signals.recv() => {
                    let Some(signal) = signal else { break Err(anyhow::anyhow!("session cancelled")) };
                    match self.call(Request::Signal {session_id, signal}).await {
                        Ok((Response::Closed, _)) => {}
                        Ok(_) => break Err(anyhow::anyhow!("monitor rejected signal")),
                        Err(e) => break Err(e),
                    }
                }
                reply = &mut wait => {
                    match reply {
                        Ok((Response::Exited(code), _)) => return Ok(code),
                        Ok(_) => break Err(anyhow::anyhow!("session status unavailable")),
                        Err(e) => break Err(e),
                    }
                }
            }
        };
        let _ = self.call(Request::Terminate { session_id }).await;
        result
    }

    pub async fn close(&self, conn_id: u64) {
        let _ = self.call(Request::Close { conn_id }).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn receive(sock: &UnixSeqpacket) -> ipc::Packet<Request> {
        let ipc::Recv::Msg(packet, _) = ipc::ctrl_recv(sock).await.unwrap() else {
            panic!("missing request");
        };
        packet
    }

    #[tokio::test]
    async fn auth_limit_includes_serialized_envelope_and_rejection_is_local() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (worker, monitor) = UnixSeqpacket::pair().unwrap();
            let client = MonitorClient::new(worker);
            let request = |size| Request::Authenticate {
                conn_id: u64::MAX,
                authorization: Some("a".repeat(size)),
                peer: "[2001:db8::1]:65535".into(),
                channel_binding: [255; 32],
                challenge_answer: Some(quish_proto::ChallengeAnswer {
                    token: "token".into(),
                    responses: vec!["123456".into()],
                }),
            };
            // Both RPC IDs use one varint byte; both Authorization lengths
            // use three. Size the request from the complete postcard envelope.
            let probe = postcard::to_stdvec(&(1u64, request(ipc::IPC_CAP))).unwrap();
            let size = ipc::IPC_CAP - (probe.len() - ipc::IPC_CAP);
            assert!(matches!(
                client.call(request(size + 1)).await.unwrap().0,
                Response::Failed
            ));
            let serve = async {
                let (id, req) = receive(&monitor).await;
                let bytes = postcard::to_stdvec(&(id, req)).unwrap();
                assert_eq!(bytes.len(), ipc::IPC_CAP);
                ipc::ctrl_send(&monitor, &(id, Response::Denied), &[])
                    .await
                    .unwrap();
            };
            let (reply, ()) = tokio::join!(client.call(request(size)), serve);
            assert!(matches!(reply.unwrap().0, Response::Denied));
        })
        .await
        .expect("oversized auth wedged the control channel");
    }

    #[tokio::test]
    async fn cancelled_auth_keeps_its_slot_until_the_monitor_replies() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (worker, monitor) = UnixSeqpacket::pair().unwrap();
            let client = Arc::new(MonitorClient::new(worker));
            let mut jobs = tokio::task::JoinSet::new();
            let mut first = None;
            for conn_id in 0..ipc::AUTH_LIMIT as u64 {
                let client = client.clone();
                jobs.spawn(async move {
                    let conn = ConnInfo {
                        peer_addr: "127.0.0.1:1234".parse().unwrap(),
                        channel_binding: [0; 32],
                        challenge: None,
                    };
                    client.authenticate(conn_id, None, None, &conn).await
                });
                let (id, req) = receive(&monitor).await;
                assert!(matches!(req, Request::Authenticate { .. }));
                first.get_or_insert(id);
            }
            jobs.shutdown().await;
            let next = client.call(Request::Authenticate {
                conn_id: 42,
                authorization: None,
                peer: "127.0.0.1:1234".into(),
                channel_binding: [0; 32],
                challenge_answer: None,
            });
            let serve = async {
                let (id, req) = receive(&monitor).await;
                assert!(matches!(req, Request::Close { .. }));
                ipc::ctrl_send(&monitor, &(id, Response::Closed), &[])
                    .await
                    .unwrap();
                ipc::ctrl_send(&monitor, &(first.unwrap(), Response::Denied), &[])
                    .await
                    .unwrap();
                let (id, req) = receive(&monitor).await;
                assert!(matches!(req, Request::Authenticate { conn_id: 42, .. }));
                ipc::ctrl_send(&monitor, &(id, Response::Denied), &[])
                    .await
                    .unwrap();
            };
            let (reply, (), ()) = tokio::join!(biased; next, client.close(1), serve);
            assert!(matches!(reply.unwrap().0, Response::Denied));
        })
        .await
        .expect("cancelled auth blocked unrelated control work");
    }

    #[tokio::test]
    async fn reversed_replies_keep_their_descriptors_and_disconnect_fails_pending() {
        use std::io::{Read, Write};
        use std::os::fd::AsFd;
        tokio::time::timeout(Duration::from_secs(3), async {
            let (worker, monitor) = UnixSeqpacket::pair().unwrap();
            let client = MonitorClient::new(worker);
            let request = async |conn_id| {
                let (reply, mut fds) = client
                    .call(Request::SpawnTransfer {
                        grant: Grant::issue(conn_id).unwrap(),
                        path: "file".into(),
                    })
                    .await
                    .unwrap();
                assert!(matches!(reply, Response::Spawned {session_id} if session_id == conn_id));
                let mut byte = [0];
                UnixStream::from(fds.pop().unwrap())
                    .read_exact(&mut byte)
                    .unwrap();
                assert_eq!(byte[0], conn_id as u8);
            };
            let serve = async move {
                let packets = [receive(&monitor).await, receive(&monitor).await];
                for (id, req) in packets.into_iter().rev() {
                    let Request::SpawnTransfer { grant, .. } = req else {
                        panic!()
                    };
                    let conn_id = grant.conn_id;
                    let (mut tx, rx) = UnixStream::pair().unwrap();
                    tx.write_all(&[conn_id as u8]).unwrap();
                    ipc::ctrl_send(&monitor, &(0u64, Response::Failed), &[rx.as_fd()])
                        .await
                        .unwrap();
                    ipc::ctrl_send(
                        &monitor,
                        &(
                            id,
                            Response::Spawned {
                                session_id: conn_id,
                            },
                        ),
                        &[rx.as_fd()],
                    )
                    .await
                    .unwrap();
                }
                receive(&monitor).await;
            };
            let calls = async {
                tokio::join!(request(1), request(2));
                assert!(client.call(Request::Close { conn_id: 1 }).await.is_err());
            };
            tokio::join!(serve, calls);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn lost_descriptors_fail_and_terminate_only_their_own_session() {
        use std::os::fd::AsFd;
        tokio::time::timeout(Duration::from_secs(3), async {
            let (worker, monitor) = UnixSeqpacket::pair().unwrap();
            let client = Arc::new(MonitorClient::new(worker));
            let serve = async {
                let (id, _) = receive(&monitor).await;
                // More than the receiver has room for sets MSG_CTRUNC, as
                // reaching the worker's descriptor limit does.
                let file = std::fs::File::open("/dev/null").unwrap();
                let mut storage = [0; 256];
                let mut anc = tokio_seqpacket::ancillary::AncillaryMessageWriter::new(&mut storage);
                anc.add_fds([file.as_fd(); 24]).unwrap();
                let reply =
                    postcard::to_stdvec(&(id, Response::Spawned { session_id: 9 })).unwrap();
                monitor
                    .send_vectored_with_ancillary(&[std::io::IoSlice::new(&reply)], &mut anc)
                    .await
                    .unwrap();
                let (id, req) = receive(&monitor).await;
                assert!(matches!(req, Request::Terminate { session_id: 9 }));
                ipc::ctrl_send(&monitor, &(id, Response::Closed), &[])
                    .await
                    .unwrap();
                let (id, _) = receive(&monitor).await;
                ipc::ctrl_send(&monitor, &(id, Response::Admitted), &[])
                    .await
                    .unwrap();
            };
            let calls = async {
                let grant = Grant::issue(1).unwrap();
                let exec = Request::SpawnExec {
                    grant,
                    command: "true".into(),
                };
                assert!(client.spawn::<3>(exec).await.is_err());
                assert_eq!(
                    client.admit(grant).await.unwrap(),
                    crate::transport::Admission::Allowed
                );
            };
            tokio::join!(serve, calls);
        })
        .await
        .expect("lost descriptors wedged the control channel");
    }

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
                            grant: Grant::issue(1).unwrap(),
                            path: "dir".into(),
                            mode: 0o700,
                        })
                        .await
                }
            });
            let (id, req) = receive(&monitor).await;
            assert!(matches!(req, Request::SpawnMkdir { .. }));
            spawning.abort();
            assert!(matches!(spawning.await, Err(e) if e.is_cancelled()));
            let sibling =
                tokio::spawn(async move { client.call(Request::Status { session_id: 2 }).await });
            ipc::ctrl_send(&monitor, &(id, Response::Spawned { session_id: 1 }), &[])
                .await
                .unwrap();
            let mut terminated = false;
            let mut collected = false;
            for _ in 0..2 {
                let (id, req) = receive(&monitor).await;
                let response = match req {
                    Request::Terminate { session_id: 1 } => {
                        terminated = true;
                        Response::Closed
                    }
                    Request::Status { session_id: 2 } => {
                        collected = true;
                        Response::Exited(37)
                    }
                    _ => panic!("unexpected session request"),
                };
                ipc::ctrl_send(&monitor, &(id, response), &[])
                    .await
                    .unwrap();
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
    async fn waiting_for_many_long_commands_does_not_block_another_exit() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (worker, monitor) = UnixSeqpacket::pair().unwrap();
            let client = Arc::new(MonitorClient::new(worker));
            let mut waits = tokio::task::JoinSet::new();
            for session_id in 0..2 * ipc::USER_SESSION_LIMIT as u64 {
                let client = client.clone();
                waits.spawn(async move { client.call(Request::Status { session_id }).await });
                assert!(matches!(
                    receive(&monitor).await.1,
                    Request::Status { session_id: id } if id == session_id
                ));
            }
            let serve = async {
                let (id, _) = receive(&monitor).await;
                ipc::ctrl_send(&monitor, &(id, Response::Exited(7)), &[])
                    .await
                    .unwrap();
            };
            let (reply, ()) =
                tokio::join!(client.call(Request::Status { session_id: 9999 }), serve);
            assert!(matches!(reply.unwrap().0, Response::Exited(7)));
        })
        .await
        .expect("long commands blocked an exit status");
    }

    #[tokio::test]
    async fn shells_stuck_in_pam_do_not_block_other_channels() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (worker, monitor) = UnixSeqpacket::pair().unwrap();
            let client = Arc::new(MonitorClient::new(worker));
            let grant = Grant::issue(1).unwrap();
            let mut stuck = tokio::task::JoinSet::new();
            for _ in 0..ipc::SPAWN_LIMIT {
                let client = client.clone();
                stuck.spawn(async move {
                    let shell = Request::SpawnShell {
                        grant,
                        command: None,
                        term: "xterm".into(),
                        cols: 80,
                        rows: 24,
                    };
                    client.spawn::<1>(shell).await
                });
                receive(&monitor).await;
            }
            let serve = async {
                let (id, req) = receive(&monitor).await;
                assert!(matches!(req, Request::Admit { .. }));
                ipc::ctrl_send(&monitor, &(id, Response::Admitted), &[])
                    .await
                    .unwrap();
            };
            let (admitted, ()) = tokio::join!(client.admit(grant), serve);
            assert_eq!(admitted.unwrap(), crate::transport::Admission::Allowed);
        })
        .await
        .expect("stuck shells blocked an unrelated channel");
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
            let (id, req) = receive(&monitor).await;
            assert!(matches!(req, Request::Terminate { session_id: 7 }));
            ipc::ctrl_send(&monitor, &(id, Response::Closed), &[])
                .await
                .unwrap();
            assert!(supervisor.await.unwrap().is_err());
        })
        .await
        .expect("cancelled session did not terminate");
        drop(signals);
    }
}
