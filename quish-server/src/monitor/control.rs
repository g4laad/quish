//! Worker control requests and connection-owned authentication and session state.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::process::Child;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::unistd::{Pid, User};
use quish_auth::{Account, AccountRegistry, ChallengeResponse, ConnInfo, Verdict};
use rustix::process;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_seqpacket::{UnixSeqpacket, UnixSeqpacketListener};
use tracing::{Instrument, info, warn};

use super::attempts::{Attempts, Event};
use super::login::{self, Opening, Start};
use super::lookups::{self, Lookups};
use super::sessions::{
    Program, observe_exit, spawn_jump, spawn_list, spawn_mkdir, spawn_transfer,
    spawn_transfer_write, supervise_child,
};
use crate::ipc::{self, Grant, Request, Response};
use crate::transport::{Deadline, login_span};

/// The control loop owns the session until collection or disconnect; its
/// supervisor owns all process operations. PAM closes before exit is published.
struct Session {
    conn_id: u64,
    uid: u32,
    signals: mpsc::Sender<quish_proto::Signal>,
    exit: Option<oneshot::Receiver<i32>>,
}

struct Login {
    grant: Grant,
    user: Account,
    /// Reported by the worker; for PAM only.
    peer: IpAddr,
    deadline: Deadline,
    /// Dropped with the login, which withdraws shells and commands still opening.
    open: watch::Sender<()>,
}

/// A login session waiting for its helper to open PAM.
struct Pending {
    id: u64,
    grant: Grant,
    program: Program,
    login: Opening,
}

/// Starts a file helper, which needs no login session.
type SpawnFile = Box<dyn FnOnce(&User) -> Result<(Child, Vec<OwnedFd>)>>;

/// What to start once the account is known.
enum Operation {
    Session(Program),
    File(SpawnFile),
    /// With the entry of the settings that allows it, for the log.
    Jump(SpawnFile, String),
}

/// A spawn request waiting for its account lookup.
struct Waiting {
    id: u64,
    grant: Grant,
    operation: Operation,
}

/// Run a supervisor to completion even if nobody waits for its result.
pub(super) fn supervise(
    session: impl Future<Output = Result<i32>> + 'static,
) -> oneshot::Receiver<i32> {
    let (done, exit) = oneshot::channel();
    tokio::task::spawn_local(async move {
        match session.await {
            Ok(code) => {
                let _ = done.send(code);
            }
            Err(error) => warn!(%error, "session supervision failed"),
        }
    });
    exit
}

/// Record a shell, command or jump from start to end, however it ends. Never record
/// the command itself: it can contain secrets.
fn record_session(
    session_id: u64,
    conn_id: u64,
    user: String,
    kind: &'static str,
    target: Option<String>,
    exit: oneshot::Receiver<i32>,
) -> oneshot::Receiver<i32> {
    info!(session_id, conn_id, user, kind, target, "session started");
    let (done, recorded) = oneshot::channel();
    tokio::task::spawn_local(async move {
        // Without a code, supervision failed and has logged why.
        let exit_code = exit.await.ok();
        info!(
            session_id,
            conn_id, user, kind, target, exit_code, "session ended"
        );
        if let Some(code) = exit_code {
            let _ = done.send(code);
        }
    });
    recorded
}

/// Logged-in connections that one account may have.
pub(crate) const DEFAULT_MAX_CONNECTIONS_PER_USER: u32 = 256;

struct State {
    max_connections_per_user: u32,
    jump_targets: crate::jump::Targets,
    logins: HashMap<u64, Login>,
    /// Inclusive ranges of closed IDs. IDs are allocated consecutively, so
    /// only still-live connections can leave gaps in this history.
    closed: BTreeMap<u64, u64>,
    sessions: HashMap<u64, Session>,
    lookups: Lookups<Waiting>,
    challenges: crate::transport::ChallengeStore,
    next_session: u64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            max_connections_per_user: DEFAULT_MAX_CONNECTIONS_PER_USER,
            jump_targets: Default::default(),
            logins: HashMap::new(),
            closed: BTreeMap::new(),
            sessions: HashMap::new(),
            lookups: Lookups::default(),
            challenges: Default::default(),
            next_session: 0,
        }
    }
}

pub(super) async fn serve_control(
    mut listener: UnixSeqpacketListener,
    registry: Arc<AccountRegistry>,
    worker: process::Pid,
    lifetime: Duration,
    max_connections_per_user: u32,
    jump_targets: crate::jump::Targets,
) -> Result<()> {
    // A worker that dies before connecting will never produce a socket EOF.
    let sock = tokio::select! {
        sock = listener.accept() => sock.context("accept worker ctrl")?,
        result = observe_exit(worker) => {
            result?;
            anyhow::bail!("worker exited before opening control channel");
        }
    };
    let state = State {
        max_connections_per_user,
        jump_targets,
        ..State::default()
    };
    control_loop(sock, registry, state, lifetime).await?;
    // The worker never leaves by itself. Fail so the service manager restarts us.
    anyhow::bail!("worker exited unexpectedly")
}

async fn reply(sock: &UnixSeqpacket, id: u64, response: Response) -> Result<()> {
    ipc::ctrl_send(sock, &(id, response), &[]).await
}

async fn control_loop(
    sock: UnixSeqpacket,
    registry: Arc<AccountRegistry>,
    mut st: State,
    lifetime: Duration,
) -> Result<()> {
    let mut auth = Attempts::default();
    let mut waits = JoinSet::new();
    let mut opening = JoinSet::<(Pending, bool)>::new();
    // Keep one receive alive across completions. Never cancel a partial read.
    let mut read = std::pin::pin!(ipc::ctrl_recv::<ipc::Packet<Request>>(&sock));
    loop {
        let (id, req) = tokio::select! {
            event = auth.next() => {
                let (id, response) = match event? {
                    Event::Finished { rpc, conn_id, peer, verdict: Some(verdict) } => {
                        (rpc, st.finish_auth(conn_id, peer, verdict, lifetime))
                    }
                    Event::Finished { rpc, .. } | Event::Stuck { rpc } => (rpc, Response::Denied),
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
            event = st.lookups.next() => {
                match event? {
                    lookups::Event::Finished { request, user } => {
                        st.begin(&sock, request, user, &mut opening).await?;
                    }
                    lookups::Event::Stuck { request } => {
                        reply(&sock, request.id, Response::Failed).await?;
                    }
                }
                continue;
            }
            Some(result) = opening.join_next() => {
                let (pending, opened) = result?;
                st.start(&sock, pending, opened).await?;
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
        };
        match req {
            Request::Authenticate {
                conn_id,
                authorization,
                peer,
                channel_binding,
                challenge_answer,
            } => {
                // Never queue a second login behind authentication.
                if auth.is_active(conn_id)
                    || st.logins.contains_key(&conn_id)
                    || st.is_closed(conn_id)
                {
                    reply(&sock, id, Response::Denied).await?;
                    continue;
                }
                let mut conn = ConnInfo {
                    peer_addr: peer
                        .parse()
                        .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
                    channel_binding,
                    challenge: None,
                };
                let peer = conn.peer_addr.ip();
                let span = login_span(conn_id, peer);
                // Resume a parked challenge only if the echoed token matches the
                // state THIS connection parked (monitor owns the map, keyed by
                // conn_id — the worker never holds it, so it cannot be spoofed
                // across connections).
                if let Some(ans) = challenge_answer {
                    let Some(state) = st.challenges.take(conn_id, &ans.token) else {
                        info!(parent: &span, failure_category = "challenge", "authentication denied");
                        reply(&sock, id, Response::Denied).await?;
                        continue;
                    };
                    conn.challenge = Some(ChallengeResponse::new(state, ans.responses));
                } else if st.challenges.clear(conn_id) {
                    info!(parent: &span, failure_category = "challenge", "authentication denied");
                    reply(&sock, id, Response::Denied).await?;
                    continue;
                }
                let user = quish_auth::claimed_user(authorization.as_deref());
                let password = quish_auth::is_password(authorization.as_deref());
                if !auth.has_capacity(user.as_deref(), password) {
                    info!(parent: &span, failure_category = "capacity", "authentication denied");
                    reply(&sock, id, Response::Denied).await?;
                    continue;
                }
                let registry = registry.clone();
                let verdict =
                    async move { registry.verdict(authorization.as_deref(), &conn).await };
                auth.start(id, conn_id, peer, user, password, verdict.instrument(span));
            }
            Request::Admit { grant } => {
                let response = match st.login(grant) {
                    Ok(_) => Response::Admitted,
                    Err(denial) => denial,
                };
                reply(&sock, id, response).await?;
            }
            Request::SpawnShell {
                grant,
                command,
                term,
                cols,
                rows,
            } => {
                let operation = Operation::Session(Program::Terminal {
                    command,
                    term,
                    cols,
                    rows,
                });
                st.look_up(&sock, id, grant, operation).await?;
            }
            Request::SpawnExec { grant, command } => {
                let operation = Operation::Session(Program::Exec { command });
                st.look_up(&sock, id, grant, operation).await?;
            }
            Request::SpawnTransfer { grant, path } => {
                let spawn = Box::new(move |user: &User| spawn_transfer(user, &path));
                st.look_up(&sock, id, grant, Operation::File(spawn)).await?;
            }
            Request::SpawnList { grant, path } => {
                let spawn = Box::new(move |user: &User| spawn_list(user, &path));
                st.look_up(&sock, id, grant, Operation::File(spawn)).await?;
            }
            Request::SpawnTransferWrite { grant, path, mode } => {
                let spawn = Box::new(move |user: &User| spawn_transfer_write(user, &path, mode));
                st.look_up(&sock, id, grant, Operation::File(spawn)).await?;
            }
            Request::SpawnMkdir { grant, path, mode } => {
                let spawn = Box::new(move |user: &User| spawn_mkdir(user, &path, mode));
                st.look_up(&sock, id, grant, Operation::File(spawn)).await?;
            }
            Request::SpawnJump { grant, host, port } => {
                let Some(entry) = st.jump_targets.matching(&host, port).map(str::to_owned) else {
                    reply(&sock, id, Response::NotAllowed).await?;
                    continue;
                };
                let spawn = Box::new(move |user: &User| spawn_jump(user, &host, port));
                let operation = Operation::Jump(spawn, entry);
                st.look_up(&sock, id, grant, operation).await?;
            }
            Request::Status { session_id } => {
                if let Some(exit) = st.sessions.get_mut(&session_id).and_then(|s| s.exit.take()) {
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
                auth.close(conn_id);
                st.close(conn_id);
                reply(&sock, id, Response::Closed).await?;
            }
            Request::Signal { session_id, signal } => {
                if let Some(session) = st.sessions.get(&session_id) {
                    // Never wait for one session. Eight are already queued.
                    let _ = session.signals.try_send(signal);
                }
                reply(&sock, id, Response::Closed).await?;
            }
        }
    }

    Ok(())
}

impl State {
    fn is_closed(&self, conn_id: u64) -> bool {
        self.closed
            .range(..=conn_id)
            .next_back()
            .is_some_and(|(_, &end)| conn_id <= end)
    }

    fn close(&mut self, conn_id: u64) {
        let start = match self.closed.range(..=conn_id).next_back() {
            Some((_, &end)) if conn_id <= end => return,
            Some((&start, &end)) if end + 1 == conn_id => start,
            _ => conn_id,
        };
        let end = conn_id
            .checked_add(1)
            .and_then(|next| self.closed.remove(&next))
            .unwrap_or(conn_id);
        self.closed.insert(start, end);
        self.logins.remove(&conn_id);
        self.challenges.clear(conn_id);
        self.sessions
            .retain(|_, session| session.conn_id != conn_id);
    }

    fn login(&self, grant: Grant) -> Result<&Login, Response> {
        let login = self
            .logins
            .get(&grant.conn_id)
            .filter(|login| login.grant == grant)
            .ok_or(Response::Denied)?;
        if login.deadline.expired() {
            return Err(Response::Expired);
        }
        Ok(login)
    }

    /// Resolve the login's account again: it can outlive its passwd entry.
    async fn look_up(
        &mut self,
        sock: &UnixSeqpacket,
        id: u64,
        grant: Grant,
        operation: Operation,
    ) -> Result<()> {
        let account = match self.login(grant) {
            Ok(login) => login.user.clone(),
            Err(denial) => return reply(sock, id, denial).await,
        };
        if !self.lookups.has_capacity(account.uid) {
            return reply(sock, id, Response::Failed).await;
        }
        let waiting = Waiting {
            id,
            grant,
            operation,
        };
        self.lookups.start(account, waiting);
        Ok(())
    }

    /// The account lookup has finished.
    async fn begin(
        &mut self,
        sock: &UnixSeqpacket,
        waiting: Waiting,
        user: Result<User>,
        opening: &mut JoinSet<(Pending, bool)>,
    ) -> Result<()> {
        let Waiting {
            id,
            grant,
            operation,
        } = waiting;
        let user = match self.admit(grant, user) {
            Ok(user) => user,
            Err(denial) => return reply(sock, id, denial).await,
        };
        match operation {
            Operation::Session(program) => {
                self.open(sock, id, grant, &user, program, opening).await
            }
            Operation::File(spawn) => self.spawn(sock, id, grant, &user, spawn, None).await,
            Operation::Jump(spawn, entry) => {
                self.spawn(sock, id, grant, &user, spawn, Some(entry)).await
            }
        }
    }

    /// Whether a looked-up account may start another session.
    fn admit(&self, grant: Grant, user: Result<User>) -> Result<User, Response> {
        // The login may have ended or expired during the lookup.
        self.login(grant)?;
        let user = user.map_err(|_| Response::Denied)?;
        let uid = user.uid.as_raw();
        if self.sessions.values().filter(|s| s.uid == uid).count() >= ipc::USER_SESSION_LIMIT {
            warn!(user = %user.name, "too many sessions; refusing another");
            return Err(Response::Failed);
        }
        Ok(user)
    }

    /// Spawn a helper that needs no login session. For a jump, `target` is recorded.
    async fn spawn(
        &mut self,
        sock: &UnixSeqpacket,
        id: u64,
        grant: Grant,
        user: &User,
        spawn: impl FnOnce(&User) -> Result<(Child, Vec<OwnedFd>)>,
        target: Option<String>,
    ) -> Result<()> {
        let (child, fds) = match spawn(user) {
            Ok(result) => result,
            Err(e) => {
                warn!(error = %e, "session spawn failed");
                return reply(sock, id, Response::Failed).await;
            }
        };
        let (signals, rx) = mpsc::channel(8);
        let pid = Pid::from_raw(child.id() as i32);
        let mut exit = supervise(async move { Ok(supervise_child(pid, rx, None).await?) });
        let session_id = self.next_session_id();
        if target.is_some() {
            let user = user.name.clone();
            exit = record_session(session_id, grant.conn_id, user, "jump", target, exit);
        }
        let session = Session {
            conn_id: grant.conn_id,
            uid: user.uid.as_raw(),
            signals,
            exit: Some(exit),
        };
        self.publish(sock, id, session_id, session, &fds).await
    }

    /// Begin a shell or command. PAM opens in the background.
    async fn open(
        &mut self,
        sock: &UnixSeqpacket,
        id: u64,
        grant: Grant,
        user: &User,
        program: Program,
        opening: &mut JoinSet<(Pending, bool)>,
    ) -> Result<()> {
        if opening.len() >= ipc::SPAWN_LIMIT {
            return reply(sock, id, Response::Failed).await;
        }
        let current = &self.logins[&grant.conn_id];
        let mut closed = current.open.subscribe();
        let peer = current.peer;
        let login = match login::open(user, &program, peer) {
            Ok(login) => login,
            Err(e) => {
                warn!(error = %e, "session spawn failed");
                return reply(sock, id, Response::Failed).await;
            }
        };
        opening.spawn(async move {
            let mut pending = Pending {
                id,
                grant,
                program,
                login,
            };
            // A stuck PAM module must not hold this slot after a disconnect.
            let opened = tokio::select! {
                opened = &mut pending.login.opened => opened.is_ok(),
                _ = closed.changed() => false,
            };
            (pending, opened)
        });
        Ok(())
    }

    /// PAM is ready, or refused. The login may have ended or expired meanwhile.
    async fn start(&mut self, sock: &UnixSeqpacket, pending: Pending, opened: bool) -> Result<()> {
        let Pending {
            id,
            grant,
            program,
            login,
        } = pending;
        if !opened {
            return reply(sock, id, Response::Failed).await;
        }
        let user = match self.login(grant) {
            Ok(login) => login.user.clone(),
            Err(denial) => return reply(sock, id, denial).await,
        };
        let streams = match program.streams(user.uid) {
            Ok(streams) => streams,
            Err(e) => {
                warn!(error = %e, "session streams failed");
                return reply(sock, id, Response::Failed).await;
            }
        };
        let start = Start { tty: streams.tty };
        if login.start.send((start, streams.child)).is_err() {
            return reply(sock, id, Response::Failed).await;
        }
        let session_id = self.next_session_id();
        let kind = match program {
            Program::Terminal { command: None, .. } => "shell",
            Program::Terminal { .. } | Program::Exec { .. } => "command",
        };
        let exit = record_session(session_id, grant.conn_id, user.name, kind, None, login.exit);
        let session = Session {
            conn_id: grant.conn_id,
            uid: user.uid,
            signals: login.signals,
            exit: Some(exit),
        };
        self.publish(sock, id, session_id, session, &streams.worker)
            .await
    }

    fn next_session_id(&mut self) -> u64 {
        self.next_session += 1;
        self.next_session
    }

    async fn publish(
        &mut self,
        sock: &UnixSeqpacket,
        id: u64,
        session_id: u64,
        session: Session,
        fds: &[OwnedFd],
    ) -> Result<()> {
        self.sessions.insert(session_id, session);
        let fds: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
        ipc::ctrl_send(sock, &(id, Response::Spawned { session_id }), &fds).await
    }

    fn finish_auth(
        &mut self,
        conn_id: u64,
        peer: IpAddr,
        verdict: Verdict<Account>,
        lifetime: Duration,
    ) -> Response {
        if self.logins.contains_key(&conn_id) {
            return Response::Denied;
        }
        match verdict {
            Verdict::Allow { user, expires_at } => {
                // By UID: several names can share one account.
                let connections = self.logins.values().filter(|l| l.user.uid == user.uid);
                if connections.count() >= self.max_connections_per_user as usize {
                    let span = login_span(conn_id, peer);
                    info!(parent: &span, failure_category = "connection_limit", user = user.name, "authentication denied");
                    return Response::Denied;
                }
                let Some(deadline) = Deadline::new(lifetime, expires_at) else {
                    let span = login_span(conn_id, peer);
                    info!(parent: &span, failure_category = "expired", user = user.name, "authentication denied");
                    return Response::Denied;
                };
                let Some(grant) = Grant::issue(conn_id) else {
                    warn!("cannot generate login grant");
                    return Response::Denied;
                };
                info!(conn_id, peer = %peer.to_canonical(), user = user.name, "authenticated");
                let account_header = quish_proto::account_header(&user.name);
                let login = Login {
                    grant,
                    user,
                    peer,
                    deadline,
                    open: watch::Sender::new(()),
                };
                self.logins.insert(conn_id, login);
                Response::Authenticated {
                    grant,
                    account_header,
                    remaining: deadline.remaining(),
                    expires_at,
                }
            }
            Verdict::Challenge { state, prompts } => {
                let token = state.token.clone();
                self.challenges.insert(conn_id, state);
                Response::Challenge {
                    challenge: quish_proto::Challenge { token, prompts },
                }
            }
            Verdict::Deny => Response::Denied,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashSet;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    use proptest::prelude::*;
    use quish_auth::{AuthBackend, Registry};
    use rustix::io::Errno;
    use rustix::process::{WaitId, WaitIdOptions};

    use crate::monitor::identity::build_registry;

    use crate::transport::{Admission, AuthOutcome};
    use crate::worker::MonitorClient;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const LIFETIME: Duration = Duration::from_secs(3600);

    fn current_account() -> Account {
        let uid = nix::unistd::geteuid();
        Account {
            name: User::from_uid(uid).unwrap().unwrap().name,
            uid: uid.as_raw(),
        }
    }

    fn current_user() -> User {
        User::from_uid(nix::unistd::geteuid()).unwrap().unwrap()
    }

    fn log_in(st: &mut State, conn_id: u64, user: Account, lifetime: Duration) -> Grant {
        let verdict = Verdict::Allow {
            user,
            expires_at: None,
        };
        let Response::Authenticated { grant, .. } =
            st.finish_auth(conn_id, PEER, verdict, lifetime)
        else {
            panic!("login denied");
        };
        grant
    }

    fn test_uid(name: &str) -> Result<Option<u32>> {
        Ok(match name {
            "alice" | "verified" => Some(1000),
            "bob" | "late" => Some(1001),
            "retry" => Some(1002),
            _ => None,
        })
    }

    fn test_registry(backends: Vec<Box<dyn AuthBackend>>) -> Arc<AccountRegistry> {
        Arc::new(
            Registry::new(backends, Duration::ZERO, Default::default())
                .with_account_ids(test_uid)
                .unwrap(),
        )
    }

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
        registry: Arc<AccountRegistry>,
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
            let login = st.logins.entry(conn_id).or_insert_with(|| Login {
                grant: Grant::issue(conn_id).unwrap(),
                user: current_account(),
                peer: PEER,
                deadline: Deadline::new(LIFETIME, None).unwrap(),
                open: watch::Sender::new(()),
            });
            let grant = login.grant;
            local
                .run_until(st.spawn(
                    &monitor,
                    0,
                    grant,
                    &current_user(),
                    |_| Ok((child, Vec::new())),
                    None,
                ))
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
                .run_until(control_loop(monitor, registry, st, LIFETIME))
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

    /// Collects what the daemon logs by default.
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        fn capture(&self) -> tracing::subscriber::DefaultGuard {
            use tracing::{Dispatch, subscriber::NoSubscriber};
            // While only one subscriber exists, a record that another test's thread
            // reaches first is disabled for good, because that thread has none.
            static SECOND: std::sync::LazyLock<Dispatch> =
                std::sync::LazyLock::new(|| Dispatch::new(NoSubscriber::new()));
            std::sync::LazyLock::force(&SECOND);
            let log = self.clone();
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_env_filter(crate::DEFAULT_LOG)
                    .with_writer(move || log.clone())
                    .finish(),
            )
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        #[track_caller]
        fn assert_line(&self, parts: &[&str]) {
            let text = self.text();
            assert!(
                text.lines().any(|l| parts.iter().all(|p| l.contains(p))),
                "no line with {parts:?} in:\n{text}"
            );
        }
    }

    #[tokio::test]
    async fn default_log_names_the_source_and_only_verified_accounts() {
        let log = Log::default();
        let _guard = log.capture();
        let registry = Registry::new(
            vec![
                Box::new(quish_auth::DevInsecureBackend::new("alice".into())),
                Box::new(Delayed(Arc::default())),
            ],
            Duration::ZERO,
            Default::default(),
        )
        .with_account_ids(test_uid)
        .unwrap()
        .with_account_check(|_, peer, _| {
            Box::pin(async move { peer != IpAddr::from([192, 0, 2, 9]) })
        });
        run_sessions([], Arc::new(registry), async |client, []| {
            let attempt = async |conn_id, peer: &str, name: &str| {
                let request = Request::Authenticate {
                    conn_id,
                    authorization: Some(quish_auth::basic_header(name, "pass-w0rd")),
                    peer: peer.into(),
                    channel_binding: [0; 32],
                    challenge_answer: None,
                };
                call(&client, request).await
            };
            // A password typed as the name.
            let denied = attempt(1, "[::ffff:192.0.2.7]:5", "typed-s3cret").await;
            assert!(matches!(denied, Response::Denied));
            let denied = attempt(2, "192.0.2.9:5", "alice").await;
            assert!(matches!(denied, Response::Denied));
            let allowed = attempt(3, "192.0.2.8:5", "alice").await;
            assert!(matches!(allowed, Response::Authenticated { .. }));
        })
        .await;

        log.assert_line(&[
            "login{conn_id=1 peer=192.0.2.7}",
            "authentication denied",
            r#"failure_category="verification""#,
            r#"auth_algorithm="password""#,
        ]);
        log.assert_line(&[
            "login{conn_id=2 peer=192.0.2.9}",
            "authentication denied",
            r#"failure_category="policy""#,
            r#"user="alice""#,
        ]);
        log.assert_line(&[
            "login{conn_id=3 peer=192.0.2.8}",
            "authentication accepted",
            r#"user="alice""#,
            r#"auth_algorithm="password""#,
        ]);
        log.assert_line(&[
            " authenticated ",
            "conn_id=3",
            "peer=192.0.2.8",
            r#"user="alice""#,
        ]);
        let text = log.text();
        assert!(!text.contains("typed-s3cret") && !text.contains("pass-w0rd"));
    }

    #[tokio::test]
    async fn default_log_records_a_command_without_its_text() {
        let log = Log::default();
        let _guard = log.capture();
        let mut st = State::default();
        let verdict = Verdict::Allow {
            user: current_account(),
            expires_at: None,
        };
        let Response::Authenticated { grant, .. } = st.finish_auth(1, PEER, verdict, LIFETIME)
        else {
            panic!("login denied");
        };
        let (monitor, _worker) = UnixSeqpacket::pair().unwrap();
        tokio::task::LocalSet::new()
            .run_until(async {
                let command = || "deploy --token s3cret".to_owned();
                let exec = Program::Exec { command: command() };
                let terminal = Program::Terminal {
                    command: Some(command()),
                    term: "xterm".into(),
                    cols: 80,
                    rows: 24,
                };
                for (program, code) in [(exec, Some(37)), (terminal, None)] {
                    let (start, _streams) = oneshot::channel();
                    let (finish, exit) = oneshot::channel();
                    let pending = Pending {
                        id: 1,
                        grant,
                        program,
                        login: Opening {
                            opened: oneshot::channel().1,
                            start,
                            signals: mpsc::channel(1).0,
                            exit,
                        },
                    };
                    st.start(&monitor, pending, true).await.unwrap();
                    match code {
                        Some(code) => finish.send(code).unwrap(),
                        None => drop(finish),
                    }
                    let session = st.sessions.get_mut(&st.next_session).unwrap();
                    assert_eq!(session.exit.take().unwrap().await.ok(), code);
                }
            })
            .await;
        let user = format!("user={:?}", current_account().name);
        for id in ["session_id=1", "session_id=2"] {
            log.assert_line(&["session started", id, "conn_id=1", &user, "command"]);
            log.assert_line(&["session ended", id, "conn_id=1", &user]);
        }
        log.assert_line(&["session ended", "session_id=1", "exit_code=37"]);
        assert!(!log.text().contains("s3cret"));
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
        fn supports(&self, creds: &quish_auth::Credentials) -> bool {
            matches!(creds, quish_auth::Credentials::Password { username, .. } if username == "u")
        }
        async fn authenticate(&self, conn: &ConnInfo, _: &quish_auth::Credentials) -> Verdict {
            if conn.challenge.is_some() {
                return Verdict::Allow {
                    user: "verified".into(),
                    expires_at: None,
                };
            }
            if conn.channel_binding[0] == 1 {
                return Verdict::Challenge {
                    state: quish_auth::ChallengeState {
                        token: "round".into(),
                        pending_user: Some("verified".into()),
                        factor: quish_auth::FirstFactor::Password,
                        expires_at: None,
                    },
                    prompts: Vec::new(),
                };
            }
            self.0.entered.notify_one();
            self.0.release.notified().await;
            Verdict::Allow {
                user: "late".into(),
                expires_at: None,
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
    async fn invalid_proof_bursts_leave_capacity_for_authenticated_retries() {
        use quish_auth::pubkey::{Identity, KeyAlgorithm, PubkeyBackend, generate_keypair};

        for algorithm in [
            KeyAlgorithm::Ed25519,
            KeyAlgorithm::P384,
            KeyAlgorithm::MlDsa44Ed25519,
        ] {
            let (key, public) = generate_keypair("alice", algorithm, None).unwrap();
            let key = Identity::from_openssh(key.as_bytes()).unwrap();
            let keys = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(keys.path(), public).unwrap();
            let registry = test_registry(vec![Box::new(PubkeyBackend::new(keys.path().into()))]);
            let proof = |binding| quish_auth::bearer_header(&key.prove("alice", &binding).unwrap());
            // Both proofs match the authorized identity. Only the signature
            // over the wrong exporter should fail, not parsing or key lookup.
            let invalid = proof([1; 32]);
            let valid = proof([0; 32]);
            run_sessions([], registry, async |client, []| {
                let client = Arc::new(client);
                for (header, allowed) in [(&invalid, false), (&valid, true)] {
                    let mut jobs = JoinSet::new();
                    for conn_id in 1..=ipc::AUTH_LIMIT as u64 + 1 {
                        let client = client.clone();
                        let request = Request::Authenticate {
                            conn_id,
                            authorization: Some(header.clone()),
                            peer: "127.0.0.1:1".into(),
                            channel_binding: [0; 32],
                            challenge_answer: None,
                        };
                        jobs.spawn(async move { call(&client, request).await });
                    }
                    while let Some(reply) = jobs.join_next().await {
                        assert!(matches!(
                            (allowed, reply.unwrap()),
                            (false, Response::Denied) | (true, Response::Authenticated { .. })
                        ));
                    }
                }
            })
            .await;
        }
    }

    #[tokio::test]
    async fn composite_totp_commits_only_the_final_monitor_identity() {
        use quish_auth::pubkey::{Identity, PubkeyBackend};
        use quish_auth::totp::{Secret, TotpBackend, Verifier, current_code};
        const SECRET: &[u8] = b"12345678901234567890";
        let keys = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../quish-auth/tests/fixtures/mldsa44-ed25519.pub");
        let key = include_bytes!("../../../quish-auth/tests/fixtures/mldsa44-ed25519");
        let key = Identity::from_openssh(key).unwrap();
        let header = quish_auth::bearer_header(&key.prove("alice", &[1; 32]).unwrap());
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
        )
        .with_account_ids(test_uid)
        .unwrap();
        let mut state = State::default();
        let mut conn = ConnInfo {
            peer_addr: "127.0.0.1:1234".parse().unwrap(),
            channel_binding: [1; 32],
            challenge: None,
        };
        let first = registry.verdict(Some(&header), &conn).await;
        let Response::Challenge { challenge } = state.finish_auth(1, PEER, first, LIFETIME) else {
            panic!("expected a second factor");
        };
        assert!(matches!(
            state.login(Grant::issue(1).unwrap()),
            Err(Response::Denied)
        ));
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
        let Response::Authenticated {
            grant,
            account_header,
            ..
        } = state.finish_auth(1, PEER, final_verdict, LIFETIME)
        else {
            panic!("second factor denied");
        };
        assert_eq!(account_header, quish_proto::account_header("alice"));
        let relogin = registry
            .verdict(
                Some(&switched),
                &ConnInfo {
                    challenge: None,
                    ..conn
                },
            )
            .await;
        assert!(matches!(relogin, Verdict::Allow { .. }));
        assert!(matches!(
            state.finish_auth(1, PEER, relogin, LIFETIME),
            Response::Denied
        ));
        let user = &state.login(grant).unwrap().user;
        assert_eq!(user.name, "alice");
        assert_eq!(user.uid, 1000);
    }

    #[tokio::test]
    async fn independent_challenge_rounds_are_ordered_and_single_use_during_slow_auth() {
        let gate = Arc::new(Gate::default());
        let registry = test_registry(vec![Box::new(Delayed(gate.clone()))]);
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
                assert!(matches!(
                    call(&client, round(false)).await,
                    Response::Challenge { .. }
                ));
                assert_eq!(
                    client.admit(Grant::issue(2).unwrap()).await.unwrap(),
                    Admission::Denied
                );
                let Response::Authenticated {
                    grant,
                    account_header,
                    ..
                } = call(&client, round(true)).await
                else {
                    panic!("challenge reply rejected");
                };
                assert_eq!(account_header, quish_proto::account_header("verified"));
                assert!(matches!(call(&client, round(true)).await, Response::Denied));
                assert_eq!(client.admit(grant).await.unwrap(), Admission::Allowed);
                gate.release.notify_one();
            };
            let (held, ()) = tokio::join!(call(&client, auth(1)), control);
            assert!(matches!(
                held,
                Response::Authenticated { account_header, .. }
                    if account_header == quish_proto::account_header("late")
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn racing_login_and_opens_do_not_wait_for_commit() {
        let gate = Arc::new(Gate::default());
        let registry = test_registry(vec![Box::new(Delayed(gate.clone()))]);
        run_sessions([], registry, async |client, []| {
            let conn = ConnInfo {
                peer_addr: "127.0.0.1:1234".parse().unwrap(),
                channel_binding: [0; 32],
                challenge: None,
            };
            let unverified = Grant::issue(1).unwrap();
            assert_eq!(client.admit(unverified).await.unwrap(), Admission::Denied);
            let race = async {
                gate.entered.notified().await;
                assert!(matches!(call(&client, auth(1)).await, Response::Denied));
                assert_eq!(client.admit(unverified).await.unwrap(), Admission::Denied);
                let spawn = Request::SpawnExec {
                    grant: unverified,
                    command: "true".into(),
                };
                assert!(matches!(call(&client, spawn).await, Response::Denied));
                gate.release.notify_one();
            };
            let (login, ()) = tokio::join!(
                client.authenticate(1, Some("Basic dTpw"), None, &conn),
                race
            );
            let AuthOutcome::Allow {
                grant,
                account_header,
                deadline,
            } = login.unwrap()
            else {
                panic!("login denied");
            };
            assert_eq!(account_header, quish_proto::account_header("late"));
            assert!(!deadline.expired() && deadline.remaining() <= LIFETIME);
            assert!(matches!(call(&client, auth(1)).await, Response::Denied));
            assert_eq!(client.admit(grant).await.unwrap(), Admission::Allowed);
            client.close(1).await;
            assert_eq!(client.admit(grant).await.unwrap(), Admission::Denied);
        })
        .await;
    }

    #[tokio::test]
    async fn opens_queued_before_commit_are_denied_even_when_dispatched_after_it() {
        let (monitor, worker) = UnixSeqpacket::pair().unwrap();
        let grant = Grant::issue(1).unwrap();
        let queued = [
            Request::Admit { grant },
            Request::SpawnTransfer {
                grant,
                path: "file".into(),
            },
        ];
        for (i, request) in queued.into_iter().enumerate() {
            ipc::ctrl_send(&worker, &(i as u64, request), &[])
                .await
                .unwrap();
        }

        // Force the ordering where select! collects the verdict before it
        // reads either of the already complete packets.
        let mut st = State::default();
        let verdict = Verdict::Allow {
            user: current_account(),
            expires_at: None,
        };
        let Response::Authenticated { grant, .. } = st.finish_auth(1, PEER, verdict, LIFETIME)
        else {
            panic!("login denied");
        };
        let registry = build_registry(false, false, Default::default(), None).unwrap();
        let test = async move {
            for id in 0..2 {
                let ipc::Recv::Msg((reply_id, Response::Denied), fds) =
                    ipc::ctrl_recv::<ipc::Packet<Response>>(&worker)
                        .await
                        .unwrap()
                else {
                    panic!("pre-commit open accepted");
                };
                assert_eq!(reply_id, id);
                assert!(fds.is_empty());
            }
            let client = MonitorClient::new(worker);
            assert_eq!(client.admit(grant).await.unwrap(), Admission::Allowed);
        };
        let (result, ()) = tokio::join!(control_loop(monitor, registry, st, LIFETIME), test);
        result.unwrap();
    }

    #[tokio::test]
    async fn timed_out_login_retires_monitor_identity_and_allows_retry_on_same_connection() {
        let gate = Arc::new(Gate::default());
        let registry = test_registry(vec![
            Box::new(Delayed(gate.clone())),
            Box::new(quish_auth::DevInsecureBackend::new("retry".into())),
        ]);
        run_sessions([], registry, async |mut client, []| {
            client.fail_delay = Duration::from_millis(5).into();
            let client = Arc::new(client);
            let grant = crate::transport::tls_tests::timeout_then_retry(client.clone()).await;
            gate.entered.notified().await;
            gate.release.notify_one();
            assert!(matches!(call(&client, auth(1)).await, Response::Denied));
            assert_eq!(client.admit(grant).await.unwrap(), Admission::Allowed);
        })
        .await;
    }

    #[tokio::test]
    async fn close_invalidates_late_verdict_and_prevents_reopening() {
        let gate = Arc::new(Gate::default());
        let registry = test_registry(vec![Box::new(Delayed(gate.clone()))]);
        run_sessions([], registry, async |client, []| {
            let cancel = async {
                gate.entered.notified().await;
                client.close(3).await;
                gate.release.notify_one();
            };
            let (first, ()) = tokio::join!(call(&client, auth(3)), cancel);
            assert!(matches!(first, Response::Denied));
            assert_eq!(
                client.admit(Grant::issue(3).unwrap()).await.unwrap(),
                Admission::Denied
            );
            assert!(matches!(call(&client, auth(3)).await, Response::Denied));
        })
        .await;
    }

    #[test]
    fn out_of_order_closes_preserve_live_connections_and_coalesce() {
        let mut st = State::default();
        for id in [2, 4, 5, 1, 2] {
            st.close(id);
        }
        assert!(!st.is_closed(3));
        st.close(3);
        assert!((1..=5).all(|id| st.is_closed(id)));
        assert!(!st.is_closed(6));
        assert_eq!(st.closed.len(), 1);
    }

    #[test]
    fn user_limit_counts_an_account_under_all_its_names_and_frees_places() {
        let log = Log::default();
        let _guard = log.capture();
        let mut st = State {
            max_connections_per_user: 2,
            ..State::default()
        };
        let account = |name: &str, uid| Account {
            name: name.into(),
            uid,
        };
        log_in(&mut st, 1, account("alice", 1000), LIFETIME);
        log_in(&mut st, 2, account("alias", 1000), LIFETIME);
        for name in ["alice", "alias"] {
            let verdict = Verdict::Allow {
                user: account(name, 1000),
                expires_at: None,
            };
            let response = st.finish_auth(3, PEER, verdict, LIFETIME);
            assert!(matches!(response, Response::Denied));
        }
        log.assert_line(&[
            "login{conn_id=3 peer=127.0.0.1}",
            "authentication denied",
            r#"failure_category="connection_limit""#,
            r#"user="alias""#,
        ]);
        log_in(&mut st, 4, account("bob", 1001), LIFETIME);
        st.close(1);
        // The refused connection may try again.
        log_in(&mut st, 3, account("alias", 1000), LIFETIME);
    }

    #[derive(Clone, Debug)]
    enum LoginOp {
        Allow { conn_id: u64, uid: u32 },
        Close { conn_id: u64 },
    }

    fn login_op() -> impl Strategy<Value = LoginOp> {
        prop_oneof![
            (0..8u64, 1000..1003u32).prop_map(|(conn_id, uid)| LoginOp::Allow { conn_id, uid }),
            (0..8u64).prop_map(|conn_id| LoginOp::Close { conn_id }),
        ]
    }

    proptest! {
        #[test]
        fn grants_resolve_only_to_their_live_login(
            ops in prop::collection::vec(login_op(), 0..40),
        ) {
            let mut st = State { max_connections_per_user: 2, ..State::default() };
            let mut live = HashMap::<u64, (Grant, u32)>::new();
            let mut revoked = Vec::new();
            let mut closed = HashSet::new();
            for op in ops {
                match op {
                    // The control loop drops verdicts for closed connections.
                    LoginOp::Allow { conn_id, .. } if closed.contains(&conn_id) => {}
                    LoginOp::Allow { conn_id, uid } => {
                        let user = Account { name: format!("u{uid}"), uid };
                        let verdict = Verdict::Allow { user, expires_at: None };
                        let full = live.values().filter(|(_, live)| *live == uid).count() == 2;
                        match st.finish_auth(conn_id, PEER, verdict, LIFETIME) {
                            Response::Authenticated { grant, .. } => {
                                prop_assert!(!full);
                                prop_assert!(live.insert(conn_id, (grant, uid)).is_none());
                            }
                            _ => prop_assert!(full || live.contains_key(&conn_id)),
                        }
                    }
                    LoginOp::Close { conn_id } => {
                        st.close(conn_id);
                        closed.insert(conn_id);
                        revoked.extend(live.remove(&conn_id).map(|(grant, _)| grant));
                    }
                }
                for (&conn_id, &(grant, uid)) in &live {
                    prop_assert!(st.login(grant).is_ok_and(|login| login.user.uid == uid));
                    // Knowing the connection is not enough.
                    let forged = Grant::issue(conn_id).unwrap();
                    prop_assert!(st.login(forged).is_err());
                }
                for &grant in &revoked {
                    prop_assert!(st.login(grant).is_err());
                }
                for conn_id in 0..8 {
                    prop_assert_eq!(st.is_closed(conn_id), closed.contains(&conn_id));
                }
            }
        }
    }

    const CONNECTIONS: u64 = 4;

    /// The password selects the outcome of a login; "hold" waits for its gate.
    struct Scripted {
        gates: Arc<[Gate; CONNECTIONS as usize]>,
        rounds: std::sync::atomic::AtomicU64,
    }

    #[async_trait::async_trait]
    impl AuthBackend for Scripted {
        fn name(&self) -> &'static str {
            "scripted"
        }
        fn supports(&self, creds: &quish_auth::Credentials) -> bool {
            matches!(creds, quish_auth::Credentials::Password { .. })
        }
        async fn authenticate(&self, conn: &ConnInfo, creds: &quish_auth::Credentials) -> Verdict {
            let quish_auth::Credentials::Password { username, password } = creds else {
                return Verdict::Deny;
            };
            let mut user = username.clone();
            if let Some(reply) = &conn.challenge {
                user = reply.state.pending_user.clone().unwrap();
            } else {
                match password.as_str() {
                    "accept" => {}
                    "hold" => {
                        let gate = &self.gates[usize::from(conn.channel_binding[0])];
                        gate.entered.notify_one();
                        gate.release.notified().await;
                    }
                    "challenge" => {
                        let round = self
                            .rounds
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Verdict::Challenge {
                            state: quish_auth::ChallengeState {
                                token: format!("round-{round}"),
                                pending_user: Some(user),
                                factor: quish_auth::FirstFactor::Password,
                                expires_at: None,
                            },
                            prompts: Vec::new(),
                        };
                    }
                    _ => return Verdict::Deny,
                }
            }
            Verdict::Allow {
                user,
                expires_at: None,
            }
        }
    }

    #[derive(Clone, Debug)]
    enum LoopOp {
        Login {
            conn_id: u64,
            user: &'static str,
            password: &'static str,
        },
        /// Answer with the connection's latest token, or with any token issued.
        Answer {
            conn_id: u64,
            token: Option<prop::sample::Index>,
        },
        /// Let a held login finish.
        Release {
            conn_id: u64,
        },
        Close {
            conn_id: u64,
        },
    }

    fn loop_op() -> impl Strategy<Value = LoopOp> {
        let user = prop::sample::select(vec!["alice", "bob", "retry"]);
        let password = prop::sample::select(vec!["accept", "deny", "challenge", "hold"]);
        prop_oneof![
            4 => (0..CONNECTIONS, user, password).prop_map(|(conn_id, user, password)| {
                LoopOp::Login { conn_id, user, password }
            }),
            3 => (0..CONNECTIONS, any::<Option<prop::sample::Index>>())
                .prop_map(|(conn_id, token)| LoopOp::Answer { conn_id, token }),
            2 => (0..CONNECTIONS).prop_map(|conn_id| LoopOp::Release { conn_id }),
            1 => (0..CONNECTIONS).prop_map(|conn_id| LoopOp::Close { conn_id }),
        ]
    }

    /// What the monitor must believe about a connection.
    enum Phase {
        Idle,
        Challenged { token: String, user: &'static str },
        Held,
        LoggedIn(Grant),
        Closed,
    }

    #[track_caller]
    fn accepted(response: Response, user: &str) -> Phase {
        let Response::Authenticated {
            grant,
            account_header,
            ..
        } = response
        else {
            panic!("login of {user} refused: {response:?}");
        };
        assert_eq!(account_header, quish_proto::account_header(user));
        Phase::LoggedIn(grant)
    }

    #[track_caller]
    fn refused(response: Response) {
        assert!(matches!(response, Response::Denied), "{response:?}");
    }

    async fn check_logins(ops: Vec<LoopOp>) {
        let gates = Arc::new(std::array::from_fn(|_| Gate::default()));
        let registry = test_registry(vec![Box::new(Scripted {
            gates: gates.clone(),
            rounds: Default::default(),
        })]);
        run_sessions([], registry, async |client, []| {
            let login = |conn_id, user: &str, password: &str, answer: Option<String>| {
                let mut channel_binding = [0; 32];
                channel_binding[0] = conn_id as u8;
                let request = Request::Authenticate {
                    conn_id,
                    authorization: Some(quish_auth::basic_header(user, password)),
                    peer: "127.0.0.1:1".into(),
                    channel_binding,
                    challenge_answer: answer.map(|token| quish_proto::ChallengeAnswer {
                        token,
                        responses: Vec::new(),
                    }),
                };
                Box::pin(call(&client, request))
            };
            let mut phases = [const { Phase::Idle }; CONNECTIONS as usize];
            let mut tokens = Vec::<(u64, String)>::new();
            let mut held = HashMap::new();
            let mut revoked = Vec::new();
            // Finish every held login, including those of closed connections.
            let finish = (0..CONNECTIONS).map(|conn_id| LoopOp::Release { conn_id });
            for op in ops.into_iter().chain(finish) {
                match op {
                    LoopOp::Login {
                        conn_id,
                        user,
                        password,
                    } => {
                        let phase = &mut phases[conn_id as usize];
                        let mut attempt = login(conn_id, user, password, None);
                        match (&*phase, password) {
                            (Phase::Idle, "accept") => *phase = accepted(attempt.await, user),
                            (Phase::Idle, "challenge") => {
                                let response = attempt.await;
                                let Response::Challenge { challenge } = response else {
                                    panic!("no challenge: {response:?}");
                                };
                                let token = challenge.token;
                                tokens.push((conn_id, token.clone()));
                                *phase = Phase::Challenged { token, user };
                            }
                            (Phase::Idle, "hold") => {
                                tokio::select! {
                                    response = &mut attempt => panic!("not held: {response:?}"),
                                    () = gates[conn_id as usize].entered.notified() => {}
                                }
                                held.insert(conn_id, (attempt, user));
                                *phase = Phase::Held;
                            }
                            // Starting over spends the pending challenge.
                            (Phase::Challenged { .. }, _) => {
                                refused(attempt.await);
                                *phase = Phase::Idle;
                            }
                            _ => refused(attempt.await),
                        }
                    }
                    LoopOp::Answer { conn_id, token } => {
                        let answer = match token {
                            Some(any) if !tokens.is_empty() => any.get(&tokens).1.clone(),
                            _ => tokens
                                .iter()
                                .rfind(|(owner, _)| *owner == conn_id)
                                .map_or_else(|| "never issued".into(), |(_, t)| t.clone()),
                        };
                        let phase = &mut phases[conn_id as usize];
                        // The account comes from the first round, not the answer.
                        let response = login(conn_id, "late", "accept", Some(answer.clone())).await;
                        match &*phase {
                            Phase::Challenged { token, user } if *token == answer => {
                                *phase = accepted(response, user);
                            }
                            Phase::Challenged { .. } => {
                                refused(response);
                                *phase = Phase::Idle;
                            }
                            _ => refused(response),
                        }
                    }
                    LoopOp::Release { conn_id } => {
                        if let Some((attempt, user)) = held.remove(&conn_id) {
                            gates[conn_id as usize].release.notify_one();
                            let phase = &mut phases[conn_id as usize];
                            match phase {
                                Phase::Held => *phase = accepted(attempt.await, user),
                                _ => refused(attempt.await),
                            }
                        }
                    }
                    LoopOp::Close { conn_id } => {
                        client.close(conn_id).await;
                        let phase = &mut phases[conn_id as usize];
                        if let Phase::LoggedIn(grant) = std::mem::replace(phase, Phase::Closed) {
                            revoked.push(grant);
                        }
                    }
                }
                for (conn_id, phase) in (0..).zip(&phases) {
                    if let Phase::LoggedIn(grant) = phase {
                        assert_eq!(client.admit(*grant).await.unwrap(), Admission::Allowed);
                    }
                    let forged = Grant::issue(conn_id).unwrap();
                    assert_eq!(client.admit(forged).await.unwrap(), Admission::Denied);
                }
                for &grant in &revoked {
                    assert_eq!(client.admit(grant).await.unwrap(), Admission::Denied);
                }
            }
        })
        .await;
    }

    proptest! {
        #[test]
        fn control_loop_logs_in_only_as_the_login_rules_allow(
            ops in prop::collection::vec(loop_op(), 0..40),
        ) {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_logins(ops));
        }
    }

    #[tokio::test]
    async fn replaced_account_cannot_spawn_under_an_existing_grant() {
        let mut st = State::default();
        let mut user = current_account();
        // Model the UID that owned this same login name before replacement.
        user.uid ^= 1;
        let grant = log_in(&mut st, 1, user, LIFETIME);
        run_state(st, async |client| {
            for request in [
                download(grant),
                Request::SpawnExec {
                    grant,
                    command: "true".into(),
                },
            ] {
                assert!(matches!(call(&client, request).await, Response::Denied));
            }
        })
        .await;
    }

    fn download(grant: Grant) -> Request {
        Request::SpawnTransfer {
            grant,
            path: "file".into(),
        }
    }

    async fn run_state(st: State, client: impl AsyncFnOnce(Arc<MonitorClient>)) {
        let (monitor, worker) = UnixSeqpacket::pair().unwrap();
        let registry = test_registry(vec![Box::new(quish_auth::DevInsecureBackend::new(
            "retry".into(),
        ))]);
        let local = tokio::task::LocalSet::new();
        let serve = local.run_until(control_loop(monitor, registry, st, LIFETIME));
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(
                async { serve.await.unwrap() },
                client(Arc::new(MonitorClient::new(worker)))
            );
        })
        .await
        .expect("monitor stalled");
        local.await;
    }

    /// An account whose lookups block until the returned sender is dropped, and
    /// the number of its lookups that have started.
    fn stall(
        st: &mut State,
        limit: Duration,
    ) -> (Account, std::sync::mpsc::Sender<()>, watch::Receiver<u32>) {
        let slow = Account {
            name: "slow".into(),
            uid: current_account().uid ^ 1,
        };
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Mutex::new(wait);
        let (started, starts) = watch::channel(0);
        let resolve = move |name: &str, uid| {
            if name != "slow" {
                return crate::privdrop::session_user(name, uid);
            }
            started.send_modify(|count| *count += 1);
            let _ = wait.lock().unwrap().recv();
            Ok(User {
                uid,
                ..current_user()
            })
        };
        st.lookups = Lookups::new(Arc::new(resolve), limit);
        (slow, release, starts)
    }

    #[tokio::test]
    async fn stalled_lookup_delays_only_its_own_account() {
        let mut st = State::default();
        let (slow, release, mut starts) = stall(&mut st, LIFETIME);
        let slow = log_in(&mut st, 1, slow, LIFETIME);
        let other = log_in(&mut st, 2, current_account(), LIFETIME);
        run_state(st, async |client| {
            let blocked = call(&client, download(slow));
            let others = async {
                starts.wait_for(|&count| count == 1).await.unwrap();
                let Response::Spawned { session_id } = call(&client, download(other)).await else {
                    panic!("another account was refused");
                };
                let exit = call(&client, Request::Status { session_id }).await;
                assert!(matches!(exit, Response::Exited(_)));
                let login = Request::Authenticate {
                    conn_id: 3,
                    authorization: Some(quish_auth::basic_header("retry", "x")),
                    peer: "127.0.0.1:1".into(),
                    channel_binding: [0; 32],
                    challenge_answer: None,
                };
                let login = call(&client, login).await;
                assert!(matches!(login, Response::Authenticated { .. }));
                let close = call(&client, Request::Close { conn_id: 2 }).await;
                assert!(matches!(close, Response::Closed));
                drop(release);
            };
            let (blocked, ()) = tokio::join!(blocked, others);
            assert!(matches!(blocked, Response::Spawned { .. }));
        })
        .await;
    }

    #[tokio::test]
    async fn stuck_lookup_fails_and_refuses_its_account_until_it_returns() {
        let mut st = State::default();
        let (slow, release, starts) = stall(&mut st, Duration::from_millis(50));
        let slow = log_in(&mut st, 1, slow, LIFETIME);
        run_state(st, async |client| {
            for _ in 0..3 {
                let refused = call(&client, download(slow)).await;
                assert!(matches!(refused, Response::Failed));
            }
            assert_eq!(*starts.borrow(), 1, "a retry blocked another thread");
            drop(release);
            while !matches!(
                call(&client, download(slow)).await,
                Response::Spawned { .. }
            ) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn login_that_ends_during_a_lookup_starts_nothing() {
        let lifetime = Duration::from_millis(200);
        for close in [true, false] {
            let mut st = State::default();
            let (slow, release, mut starts) = stall(&mut st, LIFETIME);
            let slow = log_in(&mut st, 1, slow, if close { LIFETIME } else { lifetime });
            run_state(st, async |client| {
                let end = async {
                    starts.wait_for(|&count| count == 1).await.unwrap();
                    if close {
                        client.close(1).await;
                    } else {
                        tokio::time::sleep(lifetime).await;
                    }
                    drop(release);
                };
                let (response, ()) = tokio::join!(call(&client, download(slow)), end);
                if close {
                    assert!(matches!(response, Response::Denied));
                } else {
                    assert!(matches!(response, Response::Expired));
                }
            })
            .await;
        }
    }

    #[tokio::test]
    async fn lookups_finishing_together_cannot_exceed_the_session_limit() {
        let mut st = State::default();
        let (slow, release, mut starts) = stall(&mut st, LIFETIME);
        let uid = slow.uid;
        let slow = log_in(&mut st, 1, slow, LIFETIME);
        for id in 1..ipc::USER_SESSION_LIMIT as u64 {
            let session = Session {
                conn_id: 9,
                uid,
                signals: mpsc::channel(1).0,
                exit: None,
            };
            st.sessions.insert(1000 + id, session);
        }
        run_state(st, async |client| {
            let release = async {
                starts.wait_for(|&count| count == 2).await.unwrap();
                drop(release);
            };
            let (a, b, ()) = tokio::join!(
                call(&client, download(slow)),
                call(&client, download(slow)),
                release
            );
            let started = [a, b].map(|r| matches!(r, Response::Spawned { .. }));
            assert_eq!(started.iter().filter(|&&started| started).count(), 1);
        })
        .await;
    }

    #[tokio::test]
    async fn one_account_cannot_exceed_its_session_limit_across_connections() {
        let mut st = State::default();
        let [_, grant] = [1, 2].map(|id| log_in(&mut st, id, current_account(), LIFETIME));
        let live = |conn_id, uid| Session {
            conn_id,
            uid,
            signals: mpsc::channel(1).0,
            exit: None,
        };
        let uid = current_account().uid;
        for id in 1..ipc::USER_SESSION_LIMIT as u64 {
            st.sessions.insert(id, live(1, uid));
        }
        st.sessions.insert(1000, live(3, uid ^ 1));
        assert!(st.admit(grant, Ok(current_user())).is_ok());
        st.sessions.insert(1001, live(1, uid));
        let refused = st.admit(grant, Ok(current_user()));
        assert!(matches!(refused, Err(Response::Failed)));
        st.close(1);
        assert!(st.admit(grant, Ok(current_user())).is_ok());
    }

    #[tokio::test]
    async fn verified_expiry_caps_reuse_and_blocks_admission_and_spawn() {
        use std::time::SystemTime;
        let mut st = State::default();
        let allow = |expires_at| Verdict::Allow {
            user: current_account(),
            expires_at: Some(expires_at),
        };
        assert!(matches!(
            st.finish_auth(1, PEER, allow(SystemTime::UNIX_EPOCH), LIFETIME),
            Response::Denied
        ));
        assert!(!st.logins.contains_key(&1));
        let cap = Duration::from_secs(60);
        let expiry = SystemTime::now() + cap;
        let mut grants = Vec::new();
        for id in [1, 2] {
            let Response::Authenticated {
                grant,
                remaining,
                expires_at,
                ..
            } = st.finish_auth(id, PEER, allow(expiry), LIFETIME)
            else {
                panic!("login denied");
            };
            assert_eq!(expires_at, Some(expiry));
            assert!(!remaining.is_zero() && remaining <= cap);
            grants.push(grant);
        }
        // Either clock can expire first: e.g. suspend advances the wall
        // clock while CLOCK_MONOTONIC remains paused.
        st.logins.get_mut(&1).unwrap().deadline =
            Deadline::from_remaining(Duration::ZERO, Some(expiry));
        st.logins.get_mut(&2).unwrap().deadline =
            Deadline::from_remaining(cap, Some(SystemTime::UNIX_EPOCH));
        let (monitor, worker) = UnixSeqpacket::pair().unwrap();
        let registry = build_registry(false, false, Default::default(), None).unwrap();
        let test = async move {
            let client = Arc::new(MonitorClient::new(worker));
            for grant in grants {
                assert_eq!(client.admit(grant).await.unwrap(), Admission::Expired);
                let spawn = Request::SpawnTransfer {
                    grant,
                    path: "file".into(),
                };
                assert!(matches!(
                    client.spawn::<1>(spawn).await,
                    Err(error) if error.is::<crate::worker::Expired>()
                ));
                assert!(matches!(
                    call(&client, auth(grant.conn_id)).await,
                    Response::Denied
                ));
            }
        };
        let (result, ()) = tokio::join!(control_loop(monitor, registry, st, LIFETIME), test);
        result.unwrap();
    }

    #[tokio::test]
    async fn stalled_passwords_leave_room_for_keys_and_control_and_end_at_shutdown() {
        let gate = Arc::new(Gate::default());
        let registry = test_registry(vec![Box::new(Delayed(gate.clone()))]);
        run_sessions([1], registry, async |client, [session_id]| {
            let client = Arc::new(client);
            let mut jobs = JoinSet::new();
            for index in 0..ipc::PASSWORD_LIMIT {
                let client = client.clone();
                jobs.spawn(async move { call(&client, auth(10 + index as u64)).await });
                gate.entered.notified().await;
            }
            let overflow = call(&client, auth(100));
            tokio::pin!(overflow);
            tokio::select! {
                biased;
                _ = &mut overflow => panic!("password capacity exceeded"),
                _ = async {
                    let mut token = auth(200);
                    if let Request::Authenticate { authorization, .. } = &mut token {
                        *authorization = Some(quish_auth::bearer_header("a.b.c"));
                    }
                    assert!(matches!(call(&client, token).await, Response::Denied));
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
