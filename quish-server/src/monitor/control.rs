//! Worker control requests and connection-owned authentication and session state.

use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};
use std::process::Child;
use std::sync::Arc;

use anyhow::{Context, Result};
use nix::unistd::Pid;
use quish_auth::{ChallengeResponse, ConnInfo, Registry, Verdict};
use rustix::process;
use tokio::sync::{mpsc, oneshot};
use tokio_seqpacket::{UnixSeqpacket, UnixSeqpacketListener};
use tracing::{info, warn};

use super::sessions::{
    observe_exit, spawn_exec, spawn_mkdir, spawn_shell, spawn_transfer, spawn_transfer_write,
    supervise_child,
};
use crate::ipc::{self, Request, Response};

/// The control loop owns the session until collection or disconnect; its
/// supervisor owns all process operations and closes PAM before publishing exit.
struct Session {
    conn_id: u64,
    signals: mpsc::Sender<quish_proto::Signal>,
    exit: oneshot::Receiver<i32>,
}

#[derive(Default)]
struct State {
    /// conn_id → authenticated username (identity is monitor-owned).
    users: HashMap<u64, String>,
    sessions: HashMap<u64, Session>,
    challenges: crate::transport::ChallengeStore,
    next_session: u64,
}

pub(super) async fn serve_control(
    mut listener: UnixSeqpacketListener,
    registry: Arc<Registry>,
    worker: process::Pid,
) -> Result<()> {
    // A worker that dies before connecting will never produce a socket EOF.
    let sock = tokio::select! {
        sock = listener.accept() => sock.context("accept worker ctrl")?,
        result = observe_exit(worker) => {
            result?;
            anyhow::bail!("worker exited before opening control channel");
        }
    };
    control_loop(sock, registry, State::default()).await
}

async fn control_loop(sock: UnixSeqpacket, registry: Arc<Registry>, mut st: State) -> Result<()> {
    loop {
        let req = match ipc::ctrl_recv::<Request>(&sock).await? {
            ipc::Recv::Closed => break,
            ipc::Recv::Bad => continue, // skip a malformed request; keep serving
            ipc::Recv::Msg(req, _fds) => req,
        };
        match req {
            Request::Authenticate {
                conn_id,
                authorization,
                peer,
                channel_binding,
                challenge_answer,
            } => {
                let mut conn = ConnInfo {
                    peer_addr: peer
                        .parse()
                        .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
                    channel_binding,
                    challenge: None,
                };
                // Resume a parked challenge only if the echoed token matches the
                // state THIS connection parked (monitor owns the map, keyed by
                // conn_id — the worker never holds it, so it cannot be spoofed
                // across connections).
                if let Some(ans) = challenge_answer {
                    conn.challenge = st
                        .challenges
                        .take(conn_id, &ans.token)
                        .map(|state| ChallengeResponse::new(state, ans.responses));
                }
                let verdict = registry.verdict(authorization.as_deref(), &conn).await;
                let response = match verdict {
                    Verdict::Allow { user } => {
                        info!(%conn_id, %user, "authenticated");
                        st.users.insert(conn_id, user);
                        Response::Verdict(true)
                    }
                    Verdict::Challenge { state, prompts } => {
                        let token = state.token.clone();
                        st.challenges.insert(conn_id, state);
                        Response::Challenge {
                            challenge: quish_proto::Challenge { token, prompts },
                        }
                    }
                    Verdict::Deny => Response::Verdict(false),
                };
                ipc::ctrl_send(&sock, &response, &[]).await?;
            }

            Request::SpawnShell { conn_id, term } => {
                st.spawn(&sock, conn_id, true, |user, env| {
                    spawn_shell(user, &term, env)
                })
                .await?;
            }
            Request::SpawnExec { conn_id, command } => {
                st.spawn(&sock, conn_id, true, |user, env| {
                    spawn_exec(user, &command, env)
                })
                .await?;
            }
            Request::SpawnTransfer { conn_id, path } => {
                st.spawn(&sock, conn_id, false, |user, _| spawn_transfer(user, &path))
                    .await?;
            }
            Request::SpawnTransferWrite {
                conn_id,
                path,
                mode,
            } => {
                st.spawn(&sock, conn_id, false, |user, _| {
                    spawn_transfer_write(user, &path, mode)
                })
                .await?;
            }
            Request::SpawnMkdir {
                conn_id,
                path,
                mode,
            } => {
                st.spawn(&sock, conn_id, false, |user, _| {
                    spawn_mkdir(user, &path, mode)
                })
                .await?;
            }
            Request::Status { session_id } => {
                ipc::ctrl_send(&sock, &st.status(session_id), &[]).await?;
            }
            Request::Terminate { session_id } => {
                st.sessions.remove(&session_id);
                ipc::ctrl_send(&sock, &Response::Closed, &[]).await?;
            }
            Request::Close { conn_id } => {
                st.users.remove(&conn_id);
                st.challenges.clear(conn_id);
                st.sessions.retain(|_, session| session.conn_id != conn_id);
                ipc::ctrl_send(&sock, &Response::Closed, &[]).await?;
            }
            Request::Signal { session_id, signal } => {
                if let Some(session) = st.sessions.get(&session_id) {
                    let _ = session.signals.send(signal).await;
                }
                ipc::ctrl_send(&sock, &Response::Closed, &[]).await?;
            }
        }
    }

    info!("worker control channel closed; monitor exiting");
    Ok(())
}

impl State {
    async fn spawn<const N: usize>(
        &mut self,
        sock: &UnixSeqpacket,
        conn_id: u64,
        _login: bool,
        spawn: impl FnOnce(&str, Option<&str>) -> Result<(Child, [OwnedFd; N])>,
    ) -> Result<()> {
        let Some(user) = self.users.get(&conn_id) else {
            return ipc::ctrl_send(sock, &Response::Failed, &[]).await;
        };
        // Open only after authentication, before spawning, so login modules
        // can set limits and environment. Session failures remain fail-soft.
        #[cfg(feature = "pam")]
        let pam = if _login {
            match quish_auth::pam::open_session(user) {
                Ok(session) => Some(session),
                Err(e) => {
                    warn!(%conn_id, %user, error = %e, "pam open_session failed; spawning without a PAM session");
                    None
                }
            }
        } else {
            None
        };
        #[cfg(feature = "pam")]
        let env = pam
            .as_ref()
            .map(|session| ipc::encode_pam_env(session.env()));
        #[cfg(not(feature = "pam"))]
        let env: Option<String> = None;

        let (child, fds) = match spawn(user, env.as_deref()) {
            Ok(result) => result,
            Err(e) => {
                warn!(error = %e, "session spawn failed");
                return ipc::ctrl_send(sock, &Response::Failed, &[]).await;
            }
        };
        self.next_session += 1;
        let session_id = self.next_session;
        let (signals, rx) = mpsc::channel(8);
        let (done, exit) = oneshot::channel();
        self.sessions.insert(
            session_id,
            Session {
                conn_id,
                signals,
                exit,
            },
        );
        let pid = Pid::from_raw(child.id() as i32);
        tokio::task::spawn_local(async move {
            let result = supervise_child(pid, rx).await;
            #[cfg(feature = "pam")]
            drop(pam);
            match result {
                Ok(code) => {
                    let _ = done.send(code);
                }
                Err(e) => warn!(%session_id, error = %e, "session supervision failed"),
            }
        });
        ipc::ctrl_send(
            sock,
            &Response::Spawned { session_id },
            &fds.each_ref().map(AsFd::as_fd),
        )
        .await
    }

    fn status(&mut self, session_id: u64) -> Response {
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return Response::Failed;
        };
        let response = match session.exit.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => return Response::Pending,
            Err(oneshot::error::TryRecvError::Closed) => Response::Failed,
            Ok(code) => Response::Exited(code),
        };
        self.sessions.remove(&session_id);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    use rustix::io::Errno;
    use rustix::process::{WaitId, WaitIdOptions};

    use crate::monitor::identity::build_registry;

    async fn call(worker: &UnixSeqpacket, request: Request) -> Response {
        ipc::ctrl_send(worker, &request, &[]).await.unwrap();
        let ipc::Recv::Msg(reply, _) = ipc::ctrl_recv(worker).await.unwrap() else {
            panic!("missing monitor reply");
        };
        reply
    }

    // Use real children and control IPC without requiring root or a login.
    // Each child installs its handlers before acknowledging readiness, then
    // closes stdout and blocks on a socket that stays open through shutdown.
    async fn with_sessions<const N: usize>(
        connections: [u64; N],
        client: impl AsyncFnOnce(UnixSeqpacket, [u64; N]),
    ) {
        let local = tokio::task::LocalSet::new();
        let (monitor, worker) = UnixSeqpacket::pair().unwrap();
        let mut st = State::default();
        let mut ids = [0; N];
        let mut children = Vec::new();
        for (conn_id, id) in connections.into_iter().zip(&mut ids) {
            let (mut ready, io) = UnixStream::pair().unwrap();
            let child = Command::new("/bin/sh")
                .args([
                    "-c",
                    "trap '' HUP; trap 'exit 37' INT; printf r; exec >&- 2>&-; read -r line",
                ])
                .process_group(0)
                .stdin(OwnedFd::from(io.try_clone().unwrap()))
                .stdout(OwnedFd::from(io))
                .spawn()
                .unwrap();
            ready
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            ready.read_exact(&mut [0]).unwrap();
            children.push((process::Pid::from_child(&child), ready));
            st.users.entry(conn_id).or_default();
            local
                .run_until(st.spawn(&monitor, conn_id, false, |_, _| Ok((child, []))))
                .await
                .unwrap();
            let ipc::Recv::Msg(Response::Spawned { session_id }, _) =
                ipc::ctrl_recv(&worker).await.unwrap()
            else {
                panic!("missing session id");
            };
            *id = session_id;
        }

        let registry = build_registry(false, Default::default(), None);
        let serve = async move {
            local
                .run_until(control_loop(monitor, registry, st))
                .await
                .unwrap();
            local.await;
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(serve, client(worker, ids));
        })
        .await
        .expect("monitor stalled");
        for (pid, _input) in children {
            let flags = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            assert!(
                matches!(process::waitid(WaitId::Pid(pid), flags), Err(Errno::CHILD)),
                "child {pid:?} not reaped"
            );
        }
    }

    #[tokio::test]
    async fn termination_connection_close_and_worker_loss_reap_their_sessions() {
        with_sessions([1, 1, 2], async |worker, [a, b, c]| {
            for _ in 0..2 {
                assert!(matches!(
                    call(&worker, Request::Terminate { session_id: a }).await,
                    Response::Closed
                ));
            }
            assert!(matches!(
                call(&worker, Request::Status { session_id: a }).await,
                Response::Failed
            ));
            assert!(matches!(
                call(&worker, Request::Status { session_id: b }).await,
                Response::Pending
            ));
            assert!(matches!(
                call(&worker, Request::Close { conn_id: 1 }).await,
                Response::Closed
            ));
            assert!(matches!(
                call(&worker, Request::Status { session_id: b }).await,
                Response::Failed
            ));
            assert!(matches!(
                call(&worker, Request::Status { session_id: c }).await,
                Response::Pending
            ));
            // No Close for c: losing the control socket must terminate it.
        })
        .await;
    }

    #[tokio::test]
    async fn pending_session_accepts_signals_and_exit_races_with_termination() {
        with_sessions([1, 1], async |worker, [a, b]| {
            for session_id in [a, b] {
                assert!(matches!(
                    call(&worker, Request::Status { session_id }).await,
                    Response::Pending
                ));
                let interrupt = Request::Signal {
                    session_id,
                    signal: quish_proto::Signal::Int,
                };
                assert!(matches!(call(&worker, interrupt).await, Response::Closed));
            }
            assert!(matches!(
                call(&worker, Request::Terminate { session_id: b }).await,
                Response::Closed
            ));
            loop {
                match call(&worker, Request::Status { session_id: a }).await {
                    Response::Pending => tokio::task::yield_now().await,
                    Response::Exited(37) => break,
                    other => panic!("unexpected status: {other:?}"),
                }
            }
            assert!(matches!(
                call(&worker, Request::Terminate { session_id: a }).await,
                Response::Closed
            ));
        })
        .await;
    }
}
