//! Worker control requests and connection-owned authentication and session state.

use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsFd, OwnedFd};
use std::process::Child;
use std::sync::Arc;

use anyhow::{Context, Result};
use nix::unistd::Pid;
use quish_auth::{ChallengeResponse, ConnInfo, Registry, Verdict};
use rustix::process;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{Id, JoinSet};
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
    exit: Option<oneshot::Receiver<i32>>,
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

struct Authenticating {
    task: Id,
    queued: VecDeque<ipc::Packet<Request>>,
}

async fn reply(sock: &UnixSeqpacket, id: u64, response: Response) -> Result<()> {
    ipc::ctrl_send(sock, &(id, response), &[]).await
}

async fn control_loop(sock: UnixSeqpacket, registry: Arc<Registry>, mut st: State) -> Result<()> {
    let mut auth = JoinSet::<(u64, u64, Verdict)>::new();
    let mut active = HashMap::<u64, Authenticating>::new();
    let mut waits = JoinSet::new();
    let mut ready = VecDeque::new();
    // Keep one receive alive across completions. Never cancel a partial read.
    let mut read = std::pin::pin!(ipc::ctrl_recv::<ipc::Packet<Request>>(&sock));
    loop {
        let (id, req) = if let Some(packet) = ready.pop_front() {
            packet
        } else {
            tokio::select! {
                Some(result) = auth.join_next_with_id() => {
                    let (task, (id, conn_id, verdict)) = result?;
                    // Close invalidates the task, even if the ID has since been reused.
                    let response = if active.get(&conn_id).is_some_and(|job| job.task == task) {
                        ready = active.remove(&conn_id).unwrap().queued;
                        st.finish_auth(conn_id, verdict)
                    } else {
                        Response::Verdict(false)
                    };
                    reply(&sock, id, response).await?;
                    continue;
                }
                Some(result) = waits.join_next() => {
                    let (id, session_id, code) = result?;
                    let response = match (st.sessions.remove(&session_id), code) {
                        (Some(_), Ok(code)) => Response::Exited(code),
                        _ => Response::Failed,
                    };
                    reply(&sock, id, response).await?;
                    continue;
                }
                packet = &mut read => {
                    read.set(ipc::ctrl_recv(&sock));
                    match packet? {
                        ipc::Recv::Closed => break,
                        ipc::Recv::Bad => continue,
                        ipc::Recv::Msg(packet, _) => packet,
                    }
                }
            }
        };
        // Only identity-dependent work waits behind an earlier auth round.
        // Control operations always bypass this queue.
        if let Request::Authenticate { conn_id, .. }
        | Request::SpawnShell { conn_id, .. }
        | Request::SpawnExec { conn_id, .. }
        | Request::SpawnTransfer { conn_id, .. }
        | Request::SpawnTransferWrite { conn_id, .. }
        | Request::SpawnMkdir { conn_id, .. } = &req
            && let Some(job) = active.get_mut(conn_id)
        {
            if job.queued.len() < ipc::AUTH_LIMIT + ipc::SPAWN_LIMIT {
                job.queued.push_back((id, req));
            } else {
                reply(&sock, id, Response::Failed).await?;
            }
            continue;
        }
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
                    let Some(state) = st.challenges.take(conn_id, &ans.token) else {
                        tracing::debug!(failure_category = "challenge", "authentication denied");
                        reply(&sock, id, Response::Verdict(false)).await?;
                        continue;
                    };
                    conn.challenge = Some(ChallengeResponse::new(state, ans.responses));
                } else {
                    st.challenges.clear(conn_id);
                }
                if auth.len() >= ipc::AUTH_LIMIT {
                    tracing::debug!(failure_category = "capacity", "authentication denied");
                    reply(&sock, id, Response::Verdict(false)).await?;
                    continue;
                }
                let registry = registry.clone();
                let task = auth.spawn(async move {
                    let verdict = registry.verdict(authorization.as_deref(), &conn).await;
                    (id, conn_id, verdict)
                });
                active.insert(
                    conn_id,
                    Authenticating {
                        task: task.id(),
                        queued: VecDeque::new(),
                    },
                );
            }

            Request::SpawnShell { conn_id, term } => {
                st.spawn(&sock, id, conn_id, true, |user, env| {
                    spawn_shell(user, &term, env)
                })
                .await?;
            }
            Request::SpawnExec { conn_id, command } => {
                st.spawn(&sock, id, conn_id, true, |user, env| {
                    spawn_exec(user, &command, env)
                })
                .await?;
            }
            Request::SpawnTransfer { conn_id, path } => {
                st.spawn(&sock, id, conn_id, false, |user, _| {
                    spawn_transfer(user, &path)
                })
                .await?;
            }
            Request::SpawnTransferWrite {
                conn_id,
                path,
                mode,
            } => {
                st.spawn(&sock, id, conn_id, false, |user, _| {
                    spawn_transfer_write(user, &path, mode)
                })
                .await?;
            }
            Request::SpawnMkdir {
                conn_id,
                path,
                mode,
            } => {
                st.spawn(&sock, id, conn_id, false, |user, _| {
                    spawn_mkdir(user, &path, mode)
                })
                .await?;
            }
            Request::Status { session_id } => {
                if waits.len() < ipc::WAIT_LIMIT
                    && let Some(exit) = st.sessions.get_mut(&session_id).and_then(|s| s.exit.take())
                {
                    waits.spawn(async move { (id, session_id, exit.await) });
                } else {
                    reply(&sock, id, Response::Failed).await?;
                }
            }
            Request::Terminate { session_id } => {
                st.sessions.remove(&session_id);
                reply(&sock, id, Response::Closed).await?;
            }
            Request::Close { conn_id } => {
                if let Some(job) = active.remove(&conn_id) {
                    for (queued, _) in job.queued {
                        reply(&sock, queued, Response::Failed).await?;
                    }
                }
                st.users.remove(&conn_id);
                st.challenges.clear(conn_id);
                st.sessions.retain(|_, session| session.conn_id != conn_id);
                reply(&sock, id, Response::Closed).await?;
            }
            Request::Signal { session_id, signal } => {
                if let Some(session) = st.sessions.get(&session_id) {
                    let _ = session.signals.send(signal).await;
                }
                reply(&sock, id, Response::Closed).await?;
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
        id: u64,
        conn_id: u64,
        _login: bool,
        spawn: impl FnOnce(&str, Option<&str>) -> Result<(Child, [OwnedFd; N])>,
    ) -> Result<()> {
        let Some(user) = self.users.get(&conn_id) else {
            return reply(sock, id, Response::Failed).await;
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
                return reply(sock, id, Response::Failed).await;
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
                exit: Some(exit),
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
            &(id, Response::Spawned { session_id }),
            &fds.each_ref().map(AsFd::as_fd),
        )
        .await
    }

    fn finish_auth(&mut self, conn_id: u64, verdict: Verdict) -> Response {
        match verdict {
            Verdict::Allow { user } => {
                info!(%conn_id, "authenticated");
                self.users.insert(conn_id, user);
                Response::Verdict(true)
            }
            Verdict::Challenge { state, prompts } => {
                let token = state.token.clone();
                self.challenges.insert(conn_id, state);
                Response::Challenge {
                    challenge: quish_proto::Challenge { token, prompts },
                }
            }
            Verdict::Deny => Response::Verdict(false),
        }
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

    use crate::worker::MonitorClient;

    async fn call(worker: &MonitorClient, request: Request) -> Response {
        worker.call(request).await.unwrap().0
    }

    // Use real children and control IPC without requiring root or a login.
    // Each child installs its handlers before acknowledging readiness, then
    // closes stdout and blocks on a socket that stays open through shutdown.
    async fn with_sessions<const N: usize>(
        connections: [u64; N],
        client: impl AsyncFnOnce(MonitorClient, [u64; N]),
    ) {
        run_sessions(
            connections,
            build_registry(false, false, Default::default(), None).unwrap(),
            client,
        )
        .await;
    }

    async fn run_sessions<const N: usize>(
        connections: [u64; N],
        registry: Arc<Registry>,
        client: impl AsyncFnOnce(MonitorClient, [u64; N]),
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
                .run_until(st.spawn(&monitor, 0, conn_id, false, |_, _| Ok((child, []))))
                .await
                .unwrap();
            let ipc::Recv::Msg((0, Response::Spawned { session_id }), _) =
                ipc::ctrl_recv::<ipc::Packet<Response>>(&worker)
                    .await
                    .unwrap()
            else {
                panic!("missing session id");
            };
            *id = session_id;
        }

        let serve = async move {
            local
                .run_until(control_loop(monitor, registry, st))
                .await
                .unwrap();
            local.await;
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(serve, client(MonitorClient::new(worker), ids));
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

    #[derive(Default)]
    struct Gate {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    struct Delayed(Arc<Gate>);

    #[async_trait::async_trait]
    impl quish_auth::AuthBackend for Delayed {
        fn name(&self) -> &'static str {
            "gate"
        }
        fn supports(&self, _: &quish_auth::Credentials) -> bool {
            true
        }
        async fn authenticate(&self, conn: &ConnInfo, _: &quish_auth::Credentials) -> Verdict {
            if conn.challenge.is_some() {
                return Verdict::Allow {
                    user: "verified".into(),
                };
            }
            if conn.channel_binding[0] == 1 {
                return Verdict::Challenge {
                    state: quish_auth::ChallengeState {
                        token: "round".into(),
                        pending_user: Some("verified".into()),
                        factor: quish_auth::FirstFactor::Password,
                    },
                    prompts: Vec::new(),
                };
            }
            self.0.entered.notify_one();
            self.0.release.notified().await;
            Verdict::Allow {
                user: "late".into(),
            }
        }
    }

    fn auth(conn_id: u64) -> Request {
        Request::Authenticate {
            conn_id,
            authorization: Some("Basic dTpw".into()),
            peer: "127.0.0.1:1".into(),
            channel_binding: [0; 32],
            challenge_answer: None,
        }
    }

    #[tokio::test]
    async fn composite_totp_commits_only_the_final_monitor_identity() {
        use quish_auth::pubkey::{PubkeyBackend, build_token};
        use quish_auth::totp::{Secret, TotpBackend, Verifier, current_code};
        const SECRET: &[u8] = b"12345678901234567890";
        let keys = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../quish-auth/tests/fixtures/mldsa44-ed25519.pub");
        let key = include_bytes!("../../../quish-auth/tests/fixtures/mldsa44-ed25519");
        let header = quish_auth::bearer_header(&build_token(key, "alice", &[1; 32]).unwrap());
        let registry = Registry::new(
            vec![
                Box::new(TotpBackend::new(
                    Box::new(PubkeyBackend::new(keys)),
                    Verifier::new(|_| Some(Secret::sha1(SECRET.to_vec()))),
                )),
                Box::new(quish_auth::DevInsecureBackend::new("bob".into())),
            ],
            Duration::ZERO,
            quish_auth::UserPolicy {
                require_composite_users: vec!["alice".into()],
                ..Default::default()
            },
        );
        let mut state = State::default();
        let mut conn = ConnInfo {
            peer_addr: "127.0.0.1:1234".parse().unwrap(),
            channel_binding: [1; 32],
            challenge: None,
        };
        let first = registry.verdict(Some(&header), &conn).await;
        let Response::Challenge { challenge } = state.finish_auth(1, first) else {
            panic!("expected a second factor");
        };
        assert!(state.users.is_empty());
        assert!(state.challenges.take(2, &challenge.token).is_none());
        let parked = state.challenges.take(1, &challenge.token).unwrap();
        assert!(state.challenges.take(1, &challenge.token).is_none());
        conn.challenge = Some(ChallengeResponse::new(
            parked,
            vec![format!("{:06}", current_code(SECRET))],
        ));
        let switched = quish_auth::basic_header("bob", "pw");
        assert_eq!(
            registry.verdict(Some(&switched), &conn).await,
            Verdict::Deny
        );
        let final_verdict = registry.verdict(Some(&header), &conn).await;
        assert!(matches!(
            state.finish_auth(1, final_verdict),
            Response::Verdict(true)
        ));
        assert_eq!(state.users[&1], "alice");
    }

    #[tokio::test]
    async fn independent_challenge_rounds_are_ordered_and_single_use_during_slow_auth() {
        let gate = Arc::new(Gate::default());
        let registry = Arc::new(Registry::new(
            vec![Box::new(Delayed(gate.clone()))],
            Duration::ZERO,
            Default::default(),
        ));
        run_sessions([], registry, async |client, []| {
            let round = |answer: bool| {
                let mut req = auth(2);
                if let Request::Authenticate {
                    channel_binding,
                    challenge_answer,
                    ..
                } = &mut req
                {
                    channel_binding[0] = 1;
                    if answer {
                        *challenge_answer = Some(quish_proto::ChallengeAnswer {
                            token: "round".into(),
                            responses: vec!["answer".into()],
                        });
                    }
                }
                req
            };
            let control = async {
                gate.entered.notified().await;
                let (challenge, accepted, replay) = tokio::join!(biased;
                    call(&client, round(false)),
                    call(&client, round(true)),
                    call(&client, round(true))
                );
                assert!(matches!(challenge, Response::Challenge { .. }));
                assert!(matches!(accepted, Response::Verdict(true)));
                assert!(matches!(replay, Response::Verdict(false)));
                gate.release.notify_one();
            };
            let (held, ()) = tokio::join!(call(&client, auth(1)), control);
            assert!(matches!(held, Response::Verdict(true)));
        })
        .await;
    }

    #[tokio::test]
    async fn close_invalidates_active_and_queued_auth() {
        let gate = Arc::new(Gate::default());
        let registry = Arc::new(Registry::new(
            vec![Box::new(Delayed(gate.clone()))],
            Duration::ZERO,
            Default::default(),
        ));
        run_sessions([], registry, async |client, []| {
            let cancel = async {
                gate.entered.notified().await;
                client.close(3).await;
                gate.release.notify_one();
            };
            let (first, queued, ()) =
                tokio::join!(biased; call(&client, auth(3)), call(&client, auth(3)), cancel);
            assert!(matches!(first, Response::Verdict(false)));
            assert!(matches!(queued, Response::Failed));
        })
        .await;
    }

    #[tokio::test]
    async fn saturated_auth_reserves_control_and_shutdown_cancels_jobs() {
        let gate = Arc::new(Gate::default());
        let registry = Arc::new(Registry::new(
            vec![Box::new(Delayed(gate.clone()))],
            Duration::ZERO,
            Default::default(),
        ));
        run_sessions([1], registry, async |client, [session_id]| {
            let client = Arc::new(client);
            let mut jobs = JoinSet::new();
            for index in 0..ipc::AUTH_LIMIT {
                let client = client.clone();
                jobs.spawn(async move { call(&client, auth(10 + index as u64)).await });
                gate.entered.notified().await;
            }
            let overflow = call(&client, auth(100));
            tokio::pin!(overflow);
            tokio::select! {
                biased;
                _ = &mut overflow => panic!("auth capacity exceeded"),
                _ = async {
                    let ack = call(&client, Request::Signal {session_id, signal:quish_proto::Signal::Int}).await;
                    assert!(matches!(ack, Response::Closed));
                    assert!(matches!(call(&client, Request::Status {session_id}).await, Response::Exited(37)));
                    client.close(1).await;
                } => {}
            }
            jobs.shutdown().await;
        }).await;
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
                call(&worker, Request::Close { conn_id: 1 }).await,
                Response::Closed
            ));
            assert!(matches!(
                call(&worker, Request::Status { session_id: b }).await,
                Response::Failed
            ));
            // Lose the socket with a deferred wait in flight.
            let waiting = worker.call(Request::Status { session_id: c });
            tokio::pin!(waiting);
            tokio::select! {
                biased;
                _ = &mut waiting => panic!("live session collected"),
                _ = worker.close(1) => {}
            }
        })
        .await;
    }

    #[tokio::test]
    async fn pending_session_accepts_signals_and_exit_races_with_termination() {
        with_sessions([1, 1], async |worker, [a, b]| {
            let signal = |session_id| Request::Signal {
                session_id,
                signal: quish_proto::Signal::Int,
            };
            let (exit, ack) = tokio::join!(
                biased;
                call(&worker, Request::Status {session_id:a}),
                call(&worker, signal(a))
            );
            assert!(matches!(exit, Response::Exited(37)));
            assert!(matches!(ack, Response::Closed));
            assert!(matches!(call(&worker, signal(b)).await, Response::Closed));
            assert!(matches!(
                call(&worker, Request::Terminate { session_id: b }).await,
                Response::Closed
            ));
            assert!(matches!(
                call(&worker, Request::Terminate { session_id: a }).await,
                Response::Closed
            ));
        })
        .await;
    }
}
