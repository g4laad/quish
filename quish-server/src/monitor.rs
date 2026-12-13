//! The monitor: the root parent process. Owns the host private key (signs via a
//! proxy so it never reaches the worker), the auth registry (PAM + pubkey), and
//! session spawning. Re-execs the worker and serves its control + signing RPCs.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use base64::prelude::{BASE64_STANDARD, Engine};
use nix::fcntl::OFlag;
use nix::pty::{grantpt, posix_openpt, ptsname_r, unlockpt};
use nix::unistd::{Pid, User};
use quish_auth::pubkey::PubkeyBackend;
use quish_auth::{AuthBackend, ChallengeResponse, ConnInfo, Registry, Verdict};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{self, PidfdFlags, Signal, WaitId, WaitIdOptions, WaitOptions};
use rustls::SignatureScheme;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::SigningKey;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, oneshot};
use tokio_seqpacket::{UnixSeqpacket, UnixSeqpacketListener};
use tracing::{info, warn};

use crate::ipc::{self, Request, Response, SignRequest, SignResponse};

/// Monitor configuration, from CLI/args.
pub struct Config {
    pub listen: SocketAddr,
    pub path: String,
    pub chroot_dir: String,
    pub worker_user: String,
    pub host_key: Option<PathBuf>,
    pub max_auth_fails: u32,
    pub allow_forward: bool,
    pub allow_remote_forward: bool,
    pub no_seccomp: bool,
    pub totp: bool,
    pub policy: quish_auth::UserPolicy,
    pub oidc: Option<quish_auth::oidc::OidcConfig>,
}

/// Run the monitor: generate the host key, wire up sockets, launch the worker,
/// and serve RPCs until it exits.
pub fn run(cfg: Config) -> Result<()> {
    // Host identity: self-signed ECDSA P-256 (client pins via TOFU). The key lives
    // here only — the worker gets the cert and a signing proxy.
    let (cert_der, key_der) = host_identity(cfg.host_key.as_deref())?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .context("loading host signing key")?;
    let scheme = SignatureScheme::ECDSA_NISTP256_SHA256;

    let fingerprint = quish_proto::cert_fingerprint(&cert_der);
    info!(%fingerprint, "host certificate SHA-256 (pin as: localhost:PORT <fingerprint>)");

    // Root-only socket dir: a sibling of the chroot dir so it isn't exposed inside
    // the chroot. Created exclusively (fails if it already exists) so a local
    // attacker can't pre-create it and own the path our sockets live in.
    let sock_dir = socket_dir_for(&cfg.chroot_dir);
    prepare_socket_dir(&sock_dir)?;
    let ctrl_path = sock_dir.join("ctrl");
    let sign_path = sock_dir.join("sign");

    // Signing channel: blocking UnixListener; a thread signs with the host key.
    let sign_listener = UnixListener::bind(&sign_path).context("bind sign socket")?;
    spawn_sign_thread(sign_listener, signing_key, scheme);

    // Auth registry (pubkey per-user; PAM when compiled in).
    let registry = build_registry(cfg.totp, cfg.policy, cfg.oidc);
    let exe = std::env::current_exe().context("current_exe")?;

    // Everything below needs the reactor (seqpacket listener registers with it).
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async move {
        let ctrl_listener = UnixSeqpacketListener::bind(&ctrl_path).context("bind ctrl socket")?;

        // Re-exec the worker with everything it needs.
        let worker = Command::new(&exe)
            .arg("--internal-worker")
            .env(ipc::ENV_CTRL_PATH, &ctrl_path)
            .env(ipc::ENV_SIGN_PATH, &sign_path)
            .env(ipc::ENV_LISTEN, cfg.listen.to_string())
            .env(ipc::ENV_PATH, &cfg.path)
            .env(ipc::ENV_CHROOT, &cfg.chroot_dir)
            .env(ipc::ENV_USER, &cfg.worker_user)
            .env(ipc::ENV_SIGN_SCHEME, u16::from(scheme).to_string())
            .env(ipc::ENV_MAX_AUTH_FAILS, cfg.max_auth_fails.to_string())
            .env(ipc::ENV_ALLOW_FORWARD, cfg.allow_forward.to_string())
            .env(
                ipc::ENV_ALLOW_REMOTE_FORWARD,
                cfg.allow_remote_forward.to_string(),
            )
            .env(ipc::ENV_NO_SECCOMP, cfg.no_seccomp.to_string())
            .env(ipc::ENV_CERT, BASE64_STANDARD.encode(&cert_der))
            .spawn()
            .context("spawning worker")?;
        info!(pid = worker.id(), "worker started");

        let mut worker = worker;
        // PAM guards stay on the thread that opened them. Returning from the
        // control loop (including send/recv errors) drops every session sender.
        // Drain even supervisors already detached by a Close or Terminate.
        let sessions = tokio::task::LocalSet::new();
        let result = sessions
            .run_until(serve_control(
                ctrl_listener,
                registry,
                process::Pid::from_child(&worker),
            ))
            .await;
        let _ = worker.kill();
        sessions.await;
        let _ = worker.wait();
        result
    });

    let _ = std::fs::remove_dir_all(&sock_dir);
    result
}

/// Sibling-of-chroot socket dir, pid-suffixed to avoid colliding with a
/// concurrent instance. Absolute so the pre-chroot worker can reach it.
fn socket_dir_for(chroot_dir: &str) -> PathBuf {
    PathBuf::from(format!(
        "{}.sock.d-{}",
        chroot_dir.trim_end_matches('/'),
        std::process::id()
    ))
}

/// Create `dir` exclusively, 0700, and verify it is root-owned. Fails closed if
/// the path already exists (a pre-existing dir is untrusted) unless it is a
/// root-owned dir left by a crashed prior run (then clear+recreate), or if it
/// isn't root-owned after creation.
fn prepare_socket_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        let meta = std::fs::symlink_metadata(dir).context("stat existing socket dir")?;
        if meta.uid() != 0 || !meta.file_type().is_dir() {
            anyhow::bail!(
                "socket dir {} exists and is not a root-owned directory; refusing",
                dir.display()
            );
        }
        std::fs::remove_dir_all(dir).context("clearing stale socket dir")?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir) // NOT recursive: fails if it already exists (exclusive)
        .with_context(|| format!("exclusively creating socket dir {}", dir.display()))?;
    let meta = std::fs::symlink_metadata(dir).context("stat new socket dir")?;
    if meta.uid() != 0 {
        anyhow::bail!(
            "socket dir {} is not root-owned after creation",
            dir.display()
        );
    }
    Ok(())
}

/// Load the persisted host key + cert (DER), or generate and persist a fresh
/// pair. Ephemeral (new each start) when `path` is `None`.
fn host_identity(path: Option<&Path>) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let Some(path) = path else {
        warn!("no --host-key: using an ephemeral host key (fingerprint changes each restart)");
        let (cert, key, _) = generate_identity()?;
        return Ok((cert, key));
    };

    let cert_path = path.with_extension("crt");
    if path.exists() && cert_path.exists() {
        let key = std::fs::read(path).context("reading host key")?;
        let cert = std::fs::read(&cert_path).context("reading host cert")?;
        return Ok((
            CertificateDer::from(cert),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        ));
    }

    let (cert, key, key_bytes) = generate_identity()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(path, &key_bytes).context("writing host key")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    std::fs::write(&cert_path, cert.as_ref()).context("writing host cert")?;
    info!(path = %path.display(), "generated + persisted host key");
    Ok((cert, key))
}

fn generate_identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, Vec<u8>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .context("generating host cert")?;
    let cert_der = cert.cert.der().clone();
    let key_bytes = cert.signing_key.serialize_der();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.clone()));
    Ok((cert_der, key_der, key_bytes))
}

fn build_registry(
    totp: bool,
    policy: quish_auth::UserPolicy,
    oidc: Option<quish_auth::oidc::OidcConfig>,
) -> Arc<Registry> {
    let pubkey: Box<dyn AuthBackend> =
        Box::new(PubkeyBackend::with_resolver(Box::new(per_user_keys)));
    #[cfg(feature = "pam")]
    let mut backends = {
        // With TOTP enabled, wrap PAM as the FIRST factor and require a per-user
        // TOTP code as the second (always-challenge — a bogus user is challenged
        // identically). Otherwise PAM stays single-shot. One vec entry either way.
        let password: Box<dyn AuthBackend> = if totp {
            Box::new(quish_auth::totp::TotpBackend::new(
                Box::new(quish_auth::pam::PamBackend),
                Box::new(per_user_totp_secret),
            ))
        } else {
            Box::new(quish_auth::pam::PamBackend)
        };
        vec![pubkey, password]
    };
    #[cfg(not(feature = "pam"))]
    let mut backends = {
        if totp {
            warn!(
                "totp is enabled but this build lacks the `pam` feature; there is \
                 no password first factor, so the TOTP backend is not wired"
            );
        }
        vec![pubkey]
    };
    if let Some(oidc) = oidc {
        backends.push(Box::new(quish_auth::oidc::OidcBackend::new(oidc)));
    }
    Arc::new(Registry::new(backends, crate::FAIL_DELAY, policy))
}

/// Resolve a user's `~/.config/quish/authorized_keys` (root reads any home).
fn per_user_keys(user: &str) -> Option<PathBuf> {
    let u = User::from_name(user).ok()??;
    Some(u.dir.join(".config/quish/authorized_keys"))
}

/// Resolve a user's TOTP shared secret from `~/.config/quish/totp` (base32,
/// RFC 4648; root reads any home). `None` if the user/file is absent or the
/// contents aren't valid base32. Only used under the `pam` feature (the first
/// factor); gated so a no-PAM build doesn't carry a dead helper.
#[cfg(feature = "pam")]
fn per_user_totp_secret(user: &str) -> Option<Vec<u8>> {
    let u = User::from_name(user).ok()??;
    let text = std::fs::read_to_string(u.dir.join(".config/quish/totp")).ok()?;
    quish_auth::totp::decode_base32_secret(&text)
}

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

/// Blocking signing loop: proxy each worker signature request to the host key. The
/// scheme is pinned to `scheme` (the monitor's choice) — the worker cannot select it.
/// A token bucket bounds oracle-abuse throughput and every refusal is logged.
fn spawn_sign_thread(listener: UnixListener, key: Arc<dyn SigningKey>, scheme: SignatureScheme) {
    std::thread::spawn(move || {
        let mut throttle = SignThrottle::new();
        let mut signed: u64 = 0;
        // One worker -> one sign connection; loop to tolerate reconnects.
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            loop {
                let req: SignRequest = match ipc::sign_read(&mut stream) {
                    Ok(Some(r)) => r,
                    _ => break,
                };
                let resp = if !throttle.allow(Instant::now()) {
                    warn!(
                        "host-key signing rate limit exceeded; refusing (possible worker compromise)"
                    );
                    SignResponse::Failed
                } else {
                    match sign_with(&key, scheme, &req.message) {
                        Some(sig) => {
                            signed += 1;
                            if signed.is_multiple_of(SIGN_AUDIT_INTERVAL) {
                                info!(signed, "host-key signatures served (audit)");
                            }
                            SignResponse::Signature(sig)
                        }
                        None => SignResponse::Failed,
                    }
                };
                if ipc::sign_write(&mut stream, &resp).is_err() {
                    break;
                }
            }
        }
    });
}

fn sign_with(
    key: &Arc<dyn SigningKey>,
    scheme: SignatureScheme,
    message: &[u8],
) -> Option<Vec<u8>> {
    let signer = key.choose_scheme(&[scheme])?;
    signer.sign(message).ok()
}

/// Observe exit without reaping: the unreaped leader reserves the numeric pid
/// until the very last group signal, even if the command has already exited.
async fn observe_exit(pid: process::Pid) -> io::Result<()> {
    let fd = process::pidfd_open(pid, PidfdFlags::empty())
        .map_err(io::Error::from)
        .and_then(AsyncFd::new);
    let flags = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    while retry_on_intr(|| process::waitid(WaitId::Pid(pid), flags))?.is_none() {
        if let Ok(fd) = &fd
            && let Ok(mut ready) = fd.readable().await
        {
            ready.clear_ready();
        } else {
            // Older kernels and fd exhaustion must not strand a spawned child.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    Ok(())
}

fn signal_group(pid: process::Pid, signal: Signal) {
    // Transfer helpers don't setsid, and cancellation can race setsid at startup.
    if process::kill_process_group(pid, signal) == Err(Errno::SRCH) {
        let _ = process::kill_process(pid, signal);
    }
}

/// Shell job control puts jobs in separate process groups. Signal those via
/// pidfds, checking session membership *after* opening each handle so a reused
/// numeric pid can never redirect a privileged signal to an unrelated process.
/// Report whether any jobs (including the leader's own group) need a grace period.
fn signal_jobs(leader: process::Pid, signal: Signal) -> io::Result<bool> {
    // /proc can include kernel threads with group/session 0. nix represents
    // that value; rustix::process::Pid requires a nonzero result.
    let leader_id = Pid::from_raw(leader.as_raw_nonzero().get());
    let session_leader = nix::unistd::getsid(Some(leader_id)) == Ok(leader_id);
    let mut found = false;
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
            .and_then(process::Pid::from_raw)
        else {
            continue;
        };
        if pid == leader {
            continue;
        }
        let id = Pid::from_raw(pid.as_raw_nonzero().get());
        if nix::unistd::getpgid(Some(id)) == Ok(leader_id) {
            found = true; // Already covered by signal_group.
            continue;
        }
        if !session_leader || nix::unistd::getsid(Some(id)) != Ok(leader_id) {
            continue;
        }
        let fd = match process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(Errno::SRCH) => continue,
            Err(e) => return Err(e.into()),
        };
        if nix::unistd::getsid(Some(id)) == Ok(leader_id) {
            found = true;
            if let Err(e) = process::pidfd_send_signal(fd, signal)
                && e != Errno::SRCH
            {
                return Err(e.into());
            }
        }
    }
    Ok(found)
}

/// Sole waiter and signal owner for a spawned session. The caller must not
/// wait on its Child handle. Dropping the last sender requests cancellation.
pub(crate) async fn supervise_child(
    pid: Pid,
    mut signals: mpsc::Receiver<quish_proto::Signal>,
) -> io::Result<i32> {
    let pid = process::Pid::from_raw(pid.as_raw()).ok_or(io::ErrorKind::InvalidInput)?;
    let exit = observe_exit(pid);
    tokio::pin!(exit);
    let cancelled = loop {
        tokio::select! {
            result = &mut exit => {
                result?;
                break false;
            }
            signal = signals.recv() => {
                let signal = match signal {
                    Some(quish_proto::Signal::Int) => Signal::INT,
                    Some(quish_proto::Signal::Quit) => Signal::QUIT,
                    Some(quish_proto::Signal::Term) => Signal::TERM,
                    None => break true,
                };
                signal_group(pid, signal);
            }
        }
    };
    signals.close();

    tokio::task::spawn_blocking(move || {
        // A normally exited transfer helper never headed a group. A shell or
        // exec leader, on the other hand, may leave jobs holding output open.
        if cancelled || process::getpgid(Some(pid)) == Ok(pid) {
            signal_group(pid, Signal::HUP);
            let jobs = signal_jobs(pid, Signal::HUP).unwrap_or_else(|e| {
                warn!(error = %e, "could not enumerate session jobs");
                true
            });
            if cancelled || jobs {
                std::thread::sleep(Duration::from_millis(100));
                signal_group(pid, Signal::KILL);
                if let Err(e) = signal_jobs(pid, Signal::KILL) {
                    warn!(error = %e, "could not terminate session jobs");
                }
            }
        }
        let (_, status) = retry_on_intr(|| process::waitpid(Some(pid), WaitOptions::empty()))?
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(status.exit_status().unwrap_or(-1))
    })
    .await?
}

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

async fn serve_control(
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

/// Spawn an interactive shell for `user` on a fresh PTY. Returns the child (for
/// reaping) and the PTY master (its fd is passed to the worker).
///
/// `pam_env` (when `Some`) is the serialized PAM environment from the open
/// session (see `ipc::encode_pam_env`); it is handed to the session helper via
/// `ENV_SESS_PAM_ENV`. Always `None` in no-PAM builds.
fn spawn_shell(user: &str, term: &str, pam_env: Option<&str>) -> Result<(Child, [OwnedFd; 1])> {
    let u = crate::privdrop::lookup_user(user)?;
    let master = posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY).context("posix_openpt")?;
    grantpt(&master).context("grantpt")?;
    unlockpt(&master).context("unlockpt")?;
    let slave_path = ptsname_r(&master).context("ptsname")?;

    let s0 = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&slave_path)
        .context("open pts")?;
    let s1 = s0.try_clone()?;
    let s2 = s0.try_clone()?;

    let mut cmd = session_command(&u);
    cmd.env(ipc::ENV_SESS_TERM, term)
        .env(ipc::ENV_SESS_TTY, &slave_path)
        .stdin(Stdio::from(s0))
        .stdout(Stdio::from(s1))
        .stderr(Stdio::from(s2));
    if let Some(env) = pam_env {
        cmd.env(ipc::ENV_SESS_PAM_ENV, env);
    }
    let child = cmd.spawn().context("spawn shell session")?;
    Ok((child, [master.into()]))
}

/// Spawn `command` for `user` with piped stdio. Returns the child and the three
/// pipe fds (stdin, stdout, stderr) passed to the worker.
///
/// `pam_env` (when `Some`) is the serialized PAM environment from the open
/// session (see `ipc::encode_pam_env`); it is handed to the session helper via
/// `ENV_SESS_PAM_ENV`. Always `None` in no-PAM builds.
fn spawn_exec(user: &str, command: &str, pam_env: Option<&str>) -> Result<(Child, [OwnedFd; 3])> {
    let u = crate::privdrop::lookup_user(user)?;
    let mut cmd = session_command(&u);
    cmd.env(ipc::ENV_SESS_COMMAND, command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(env) = pam_env {
        cmd.env(ipc::ENV_SESS_PAM_ENV, env);
    }
    let mut child = cmd.spawn().context("spawn exec session")?;
    let i = child.stdin.take().context("no stdin")?;
    let o = child.stdout.take().context("no stdout")?;
    let e = child.stderr.take().context("no stderr")?;
    Ok((child, [i.into(), o.into(), e.into()]))
}

/// Spawn a transfer helper for `user` that opens `path` (as the user) and copies
/// it to its stdout. Only stdout is piped; the helper never reads stdin. Returns
/// the child (for reaping) and the stdout read fd passed to the worker.
fn spawn_transfer(user: &str, path: &str) -> Result<(Child, [OwnedFd; 1])> {
    let u = crate::privdrop::lookup_user(user)?;
    let mut child = session_command(&u)
        .env(ipc::ENV_SESS_TRANSFER_PATH, path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn transfer session")?;
    let o = child.stdout.take().context("no stdout")?;
    Ok((child, [o.into()]))
}

/// Spawn a mkdir helper for `user` with no worker-facing pipes.
fn spawn_mkdir(user: &str, path: &str, mode: u32) -> Result<(Child, [OwnedFd; 0])> {
    let u = crate::privdrop::lookup_user(user)?;
    let child = session_command(&u)
        .env(ipc::ENV_SESS_MKDIR_PATH, path)
        .env(ipc::ENV_SESS_TRANSFER_MODE, mode.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .context("spawn mkdir session")?;
    Ok((child, []))
}

/// Spawn an upload helper; stdin carries framed chunks and a counted commit.
fn spawn_transfer_write(user: &str, path: &str, mode: u32) -> Result<(Child, [OwnedFd; 1])> {
    let u = crate::privdrop::lookup_user(user)?;
    let mut child = session_command(&u)
        .env(ipc::ENV_SESS_TRANSFER_WRITE_PATH, path)
        .env(ipc::ENV_SESS_TRANSFER_MODE, mode.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .context("spawn upload transfer session")?;
    let i = child.stdin.take().context("no stdin")?;
    Ok((child, [i.into()]))
}

/// Base `--internal-run-session` command for `user` (identity envs common to
/// shell and exec).
fn session_command(u: &User) -> Command {
    let shell = if u.shell.as_os_str().is_empty() {
        "/bin/sh".to_string()
    } else {
        u.shell.display().to_string()
    };
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.arg("--internal-run-session")
        .env(ipc::ENV_SESS_UID, u.uid.as_raw().to_string())
        .env(ipc::ENV_SESS_GID, u.gid.as_raw().to_string())
        .env(ipc::ENV_SESS_USER, &u.name)
        .env(ipc::ENV_SESS_HOME, u.dir.display().to_string())
        .env(ipc::ENV_SESS_SHELL, shell);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;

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

    #[tokio::test]
    async fn normal_exit_stops_background_job_holding_output_open() {
        let (mut output, writer) = UnixStream::pair().unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "trap '' HUP; sleep 10 & exit 37"])
            .process_group(0)
            .stdout(OwnedFd::from(writer))
            .spawn()
            .unwrap();
        let (_signals, rx) = mpsc::channel(1);
        let pid = Pid::from_raw(child.id() as i32);
        drop(child); // supervise_child owns waitpid.
        let code = tokio::time::timeout(Duration::from_secs(3), supervise_child(pid, rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code, 37);
        output
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(output.read(&mut [0]).unwrap(), 0, "job still holds stdout");
    }

    #[test]
    fn exclusive_create_rejects_existing() {
        let d = std::env::temp_dir().join(format!("quish-sockdir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        // Second exclusive create must fail (EEXIST) — the anti-race guard.
        assert!(std::fs::DirBuilder::new().mode(0o700).create(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn socket_dir_is_sibling_of_chroot() {
        let d = socket_dir_for("/run/quishd");
        let s = d.to_string_lossy();
        assert!(s.starts_with("/run/quishd.sock.d-"), "got {s}");
        // A sibling, not a child of the chroot dir.
        assert_ne!(d.parent(), Some(Path::new("/run/quishd")));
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
