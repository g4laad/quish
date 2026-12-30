//! Local login selection. Only a verified absence can reach bootstrap.
mod admission;
mod bootstrap;
mod control;
mod relay;
mod runtime;
mod service;
mod wire;

use crate::{
    Target,
    config::ClientConfig,
    connection::{Direct, Driver},
    identity::Signer,
    jump::Tunnel,
    prompt::Asker,
    signals::interruptible,
};
use anyhow::{Context, Result, bail, ensure};
pub(crate) use bootstrap::{Binding, approve, challenge, master};
pub(crate) use control::Control;
use quish_client::{Admission, Channel, Connection};
use runtime::Runtime;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot},
    time::{Instant, timeout},
};
use wire::{Reply, Request};
use zeroize::Zeroizing;

const STARTUP: Duration = Duration::from_secs(120);
const HANDSHAKE: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_millis(20);
const DRAIN: u8 = 2;
type TicketRequest = oneshot::Sender<Option<wire::Token>>;

#[cfg(test)]
pub(crate) use service::with_lease;

#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    No,
    Auto,
    Require,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "String")]
struct Persist(Duration);
impl TryFrom<String> for Persist {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl std::str::FromStr for Persist {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const ERROR: &str = "expected 0 or a duration in s, m or h (maximum 24h)";
        if value == "0" {
            return Ok(Self(Duration::ZERO));
        }
        let factor = match value.as_bytes().last() {
            Some(b's') => 1,
            Some(b'm') => 60,
            Some(b'h') => 3600,
            _ => return Err(ERROR),
        };
        let digits = &value[..value.len() - 1];
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ERROR);
        }
        let seconds = digits
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(factor))
            .filter(|n| *n <= 86400)
            .ok_or(ERROR)?;
        Ok(Self(Duration::from_secs(seconds)))
    }
}

#[derive(Debug, Default, clap::Args, Deserialize)]
pub(crate) struct Options {
    /// Share a live login: no (default, fresh login), auto (reuse or start), require (reuse only).
    ///
    /// Any process with this UID can use the login. Attach checks host trust, not a new
    /// password. Use `control exit` to revoke reuse, or `control list` then `control exit
    /// --id ID` after trust or identity changes. Lost work is never replayed.
    #[arg(long, value_enum)]
    control_master: Option<Mode>,
    /// Idle time after the last invocation ends (default 0; 30s, 10m, 1h; max 24h).
    /// Only the starter sets it. Does not extend the server login lifetime.
    #[arg(long)]
    control_persist: Option<Persist>,
    /// Non-secret OIDC account label required for sharing bearer logins.
    #[arg(long)]
    oidc_profile: Option<String>,
}
impl Options {
    pub(crate) fn resolve(&self, alias: &str, cfg: &ClientConfig) -> Self {
        let host = cfg.hosts.get(alias).map(|h| &h.mux);
        let defaults = &cfg.defaults.mux;
        Self {
            control_master: self
                .control_master
                .or_else(|| host?.control_master)
                .or(defaults.control_master),
            control_persist: self
                .control_persist
                .or_else(|| host?.control_persist)
                .or(defaults.control_persist),
            oidc_profile: self
                .oidc_profile
                .as_ref()
                .or_else(|| host?.oidc_profile.as_ref())
                .or(defaults.oidc_profile.as_ref())
                .cloned(),
        }
    }
}

/// What to log in with. Chosen once, before connecting. A refused login never
/// falls back to another source.
pub(crate) enum Source {
    Oidc(Zeroizing<Vec<u8>>),
    Key(PathBuf),
    Password,
}

impl Source {
    /// `configured` is the identity from the config file, if any.
    pub(crate) fn select(flag: Option<&Path>, configured: Option<&str>) -> Result<Self> {
        let token = std::env::var("QUISH_OIDC_TOKEN").ok().map(Zeroizing::new);
        Self::choose(flag, token, configured)
    }

    /// Anyone who receives the token can reuse it, so a key named for this very
    /// invocation must keep the token from being sent.
    pub(crate) fn choose(
        flag: Option<&Path>,
        token: Option<Zeroizing<String>>,
        configured: Option<&str>,
    ) -> Result<Self> {
        if let Some(key) = flag {
            return Ok(Self::Key(key.to_owned()));
        }
        if let Some(token) = token.filter(|token| !token.is_empty()) {
            return Ok(Self::Oidc(Zeroizing::new(token.as_bytes().to_vec())));
        }
        Ok(match configured {
            Some(key) => Self::Key(crate::config::expand_tilde(key)?),
            None => Self::Password,
        })
    }

    async fn read(&self, user: &str, asker: &Asker) -> Result<Secret<'static>> {
        match self {
            Self::Oidc(token) => Ok(Secret::Oidc(token.clone())),
            Self::Key(path) => Ok(Secret::Key(Signer::open(path, asker).await?)),
            Self::Password => {
                let password = match asker.variable("QUISH_PASSWORD") {
                    Some(password) => password,
                    None => {
                        let question = asker.name(&format!("{user}'s password: "));
                        let mut answer = crate::prompt::ask(&question, false)
                            .await
                            .context("reading the password")?;
                        std::mem::take(&mut *answer)
                    }
                };
                Ok(Secret::Password(Zeroizing::new(password.into_bytes())))
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Method {
    Password,
    Key(String),
    Oidc(String),
}
impl Method {
    fn new(source: &Source, profile: Option<String>) -> Result<Self> {
        match source {
            Source::Oidc(_) => Ok(Self::Oidc(profile.unwrap_or_default())),
            // Never asks for a passphrase: a running master may not need the key.
            Source::Key(path) => Ok(Self::Key(
                crate::identity::read(path)?.public().fingerprint(),
            )),
            Source::Password => Ok(Self::Password),
        }
    }
    fn shareable(&self) -> bool {
        !matches!(self, Self::Oidc(p) if p.trim().is_empty())
    }
    fn id(&self, target: &Target) -> Result<String> {
        ensure!(self.shareable(), "sharing OIDC requires --oidc-profile");
        let scope = crate::known_hosts::known_hosts_path()?;
        ensure!(
            scope.is_absolute(),
            "shared logins require an absolute HOME"
        );
        // Postcard strings and slices are length-prefixed. Never resolve hostnames to IPs here.
        let context = (
            "quish-mux-v1",
            rustix::process::geteuid().as_raw(),
            target,
            scope.as_os_str().as_encoded_bytes(),
            self,
            quish_proto::PROTOCOL,
            // A client must not meet a master that speaks another local protocol.
            wire::VERSION,
            "h3/tls13/X25519MLKEM768/pin-or-webpki-v1",
        );
        use sha2::{Digest, Sha256};
        Ok(quish_proto::lowercase_hex(&Sha256::digest(
            postcard::to_stdvec(&context)?,
        )))
    }
}

pub(crate) enum Credentials<'a> {
    Foreground(&'a Source, &'a Asker),
    Bootstrap(&'a Method),
}

impl<'a> Credentials<'a> {
    /// A master passes its questions on, so it has none of its own.
    pub(crate) fn asker(&self) -> &'a Asker {
        match self {
            Self::Foreground(_, asker) => asker,
            Self::Bootstrap(_) => &Asker::ONLY,
        }
    }

    pub(crate) async fn read(&self, user: &str) -> Result<Secret<'a>> {
        match self {
            Self::Bootstrap(method) => Ok(Secret::Starter(method)),
            Self::Foreground(source, asker) => source.read(user, asker).await,
        }
    }
}

/// A credential that was read, typed or unlocked, ready for any number of
/// connections.
pub(crate) enum Secret<'a> {
    Password(Zeroizing<Vec<u8>>),
    Oidc(Zeroizing<Vec<u8>>),
    Key(Signer),
    /// This process is a master. Only the `quish` that started it has the secret.
    Starter(&'a Method),
}

impl Secret<'_> {
    /// The password, the token, or a key's proof for this user and connection.
    async fn credential(&self, user: &str, binding: &Binding) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Password(secret) | Self::Oidc(secret) => Ok(secret.clone()),
            Self::Key(key) => Ok(Zeroizing::new(key.prove(user, binding).await?.into_bytes())),
            Self::Starter(_) => bootstrap::credential(user, binding),
        }
    }

    /// The value of the `Authorization` header.
    pub(crate) async fn authorization(
        &self,
        user: &str,
        binding: &Binding,
    ) -> Result<Zeroizing<String>> {
        let credential = self.credential(user, binding).await?;
        let credential = std::str::from_utf8(&credential)?;
        let header = Zeroizing::new(match self {
            Self::Password(_) | Self::Starter(Method::Password) => {
                quish_auth::basic_header(user, credential)
            }
            _ => quish_auth::bearer_header(credential),
        });
        if let Self::Starter(Method::Key(fingerprint)) = self {
            ensure!(
                quish_auth::pubkey::is_proof_of(&header, fingerprint, user, binding),
                "identity changed during login"
            );
        }
        Ok(header)
    }
}

pub(crate) enum Session<'a> {
    Direct(&'a Direct),
    Shared(&'a relay::Shared),
}
impl Connection for Session<'_> {
    async fn closed(&self) {
        match self {
            Self::Direct(c) => c.closed().await,
            Self::Shared(c) => c.closed().await,
        }
    }
    fn admission(&self) -> &Admission {
        match self {
            Self::Direct(c) => c.admission(),
            Self::Shared(c) => c.admission(),
        }
    }
    fn capabilities(&self) -> quish_proto::Capabilities {
        match self {
            Self::Direct(c) => c.capabilities(),
            Self::Shared(c) => c.capabilities(),
        }
    }
    async fn open_channel(&self, open: &quish_proto::ChannelOpen) -> Result<Channel> {
        match self {
            Self::Direct(c) => c.open_channel(open).await,
            Self::Shared(c) => c.open_channel(open).await,
        }
    }
    async fn open_extra(&self, open: &quish_proto::ChannelOpen) -> Result<Channel> {
        match self {
            Self::Direct(c) => c.open_extra(open).await,
            Self::Shared(c) => c.open_extra(open).await,
        }
    }
}

/// A server and how to log in to it.
pub(crate) struct Hop {
    pub(crate) target: Target,
    pub(crate) source: Source,
    pub(crate) options: Options,
}

/// Log in and run `operation`, through the server `jump` if there is one.
pub(crate) async fn run(
    hop: Hop,
    jump: Option<Hop>,
    operation: impl AsyncFnOnce(&Session<'_>) -> Result<i32>,
) -> Result<i32> {
    let Some(jump) = jump else {
        return run_hop(hop, &Asker::ONLY, operation).await;
    };
    ensure!(
        hop.options.control_master != Some(Mode::Require),
        "a login through a jump host cannot be shared; only the one to the jump host can"
    );
    let bastion = jump.target.host.clone();
    let mut arrived = false;
    let asker = Asker::jump_host(&bastion);
    let result = run_hop(jump, &asker, async |conn| {
        arrived = true;
        let asker = Asker::through_jump(&hop.target.host);
        let (tunnel, mut carrier) = interruptible(Tunnel::open(conn, &hop.target)).await?;
        let work = async {
            let credentials = Credentials::Foreground(&hop.source, &asker);
            let login = Driver::connect(&hop.target, credentials, Some(&tunnel));
            let (driver, _) = interruptible(login).await?;
            driver
                .run(async |direct| operation(&Session::Direct(direct)).await)
                .await
        };
        let result = tokio::select! {
            result = work => result,
            error = carrier.lost() => Err(error),
        };
        // The target must hear that we left before the way to it is gone.
        carrier.close().await;
        result
    })
    .await;
    result.map_err(|error| {
        if arrived {
            error
        } else {
            error.context(format!("jump host {bastion}"))
        }
    })
}

async fn run_hop(
    hop: Hop,
    asker: &Asker,
    operation: impl AsyncFnOnce(&Session<'_>) -> Result<i32>,
) -> Result<i32> {
    let Hop {
        target,
        source,
        options,
    } = &hop;
    let mode = options.control_master.unwrap_or_default();
    let method = (mode != Mode::No)
        .then(|| Method::new(source, options.oidc_profile.clone()))
        .transpose()?;
    let Some(method) = method.filter(|m| mode == Mode::Require || m.shareable()) else {
        let login = Driver::connect(target, Credentials::Foreground(source, asker), None);
        let (driver, _) = interruptible(login).await?;
        return driver
            .run(async |direct| operation(&Session::Direct(direct)).await)
            .await;
    };
    let id = method.id(target)?;
    let runtime = Runtime::open()?;
    let persist = options.control_persist.map_or(Duration::ZERO, |p| p.0);
    let attach = timeout(STARTUP, async {
        let mut waited = false;
        loop {
            let (mut lease, started) = match elect(&runtime, &id, mode, waited).await? {
                Election::Running(lease) => (lease, false),
                Election::Won(lock) => {
                    runtime::begin_election(&lock)?;
                    let lease =
                        bootstrap::start(lock, target, &method, source, asker, persist).await?;
                    (lease, true)
                }
            };
            let reply = async {
                wire::send(&mut lease, &Request::Attach(id.clone())).await?;
                wire::recv(&mut lease).await
            };
            match reply.await {
                Ok(Reply::Attached(generation, lease_id, lifetime, capabilities)) => {
                    return Ok((lease, generation, lease_id, lifetime, capabilities));
                }
                Ok(Reply::Untrusted) => {
                    bail!("shared host trust changed; refusing attachment")
                }
                Ok(_) => bail!("master refused attachment"),
                // Someone else's master ended, and no work had been sent. The
                // next election knows whether it had ever been ready.
                Err(error) if !started && hung_up(&error) => {
                    waited = true;
                    tokio::time::sleep(RETRY).await;
                }
                Err(error) => {
                    return Err(error).context(
                        "the shared login ended before accepting this command; run it again",
                    );
                }
            }
        }
    });
    let (mut lease, generation, lease_id, lifetime, capabilities) =
        interruptible(async { attach.await.context("master startup timed out")? })
            .await
            .inspect_err(|_| tracing::debug!("master admission denied"))?;
    tracing::debug!(
        master = %quish_proto::lowercase_hex(&generation),
        event = if lease_id == 0 { "cold start" } else { "warm attach" },
        "shared login"
    );
    let deadline = Instant::now()
        .checked_add(lifetime)
        .context("invalid admission lifetime")?;
    let (closed, rx) = tokio::sync::watch::channel(false);
    let (tickets, requests) = mpsc::channel(8);
    let shared = relay::Shared::new(
        Admission::new(deadline, deadline),
        capabilities,
        move || {
            let runtime = runtime.clone();
            let id = id.clone();
            let tickets = tickets.clone();
            Box::pin(async move {
                timeout(HANDSHAKE, async {
                    let mut socket = runtime.connect(&id).await?.context("master disappeared")?;
                    let ticket = ticket(&tickets).await?;
                    wire::send(
                        &mut socket,
                        &Request::Channel {
                            generation,
                            lease: lease_id,
                            ticket,
                        },
                    )
                    .await?;
                    ensure!(
                        matches!(wire::recv(&mut socket).await?, Reply::Ok),
                        "lease rejected"
                    );
                    Ok(socket)
                })
                .await?
            })
        },
        rx,
    );
    let monitor = async {
        monitor_lease(&mut lease, requests, shared.admission()).await;
        closed.send_replace(true);
    };
    let session = Session::Shared(&shared);
    let work = operation(&session);
    tokio::pin!(work);
    tokio::select! {
        result = &mut work => result.map_err(|error| {
            if error.is::<crate::terminal::Disconnected>() {
                // On a dead network, the next command would wait for it, too.
                error.context(
                    "this session has ended, but the shared login stays open; \
                     `quish control exit HOST` ends it",
                )
            } else {
                error
            }
        }),
        _ = monitor => {
            // Give ready channel errors (in particular ambiguous uploads) priority,
            // but never wait for unrelated local I/O after losing the lease.
            use futures_util::FutureExt;
            work.now_or_never().unwrap_or_else(|| {
                Err(anyhow::anyhow!("master lost; operation outcome unknown"))
            })
        }
    }
}

async fn ticket(tickets: &mpsc::Sender<TicketRequest>) -> Result<wire::Token> {
    let (reply, issued) = oneshot::channel();
    tickets
        .try_send(reply)
        .context("lease ticket queue unavailable")?;
    issued
        .await
        .context("lease closed before channel open")?
        .context("lease busy")
}

// Only the one-byte event tag races a new request. Once a ticket is requested,
// read the entire response even if the foreground cancels its dial.
async fn monitor_lease(
    lease: &mut UnixStream,
    mut requests: mpsc::Receiver<TicketRequest>,
    admission: &Admission,
) {
    loop {
        let reply = tokio::select! {
            event = lease.read_u8() => match event {
                Ok(DRAIN) => {
                    admission.expire();
                    continue;
                }
                _ => return,
            },
            Some(reply) = requests.recv() => reply,
        };
        let issue = async {
            lease.write_u8(wire::TICKET).await?;
            let mut tag = lease.read_u8().await?;
            if tag == DRAIN {
                admission.expire();
                tag = lease.read_u8().await?;
            }
            ensure!(tag == wire::TICKET, "invalid lease event");
            wire::recv::<Option<wire::Token>>(lease).await
        };
        let Ok(Ok(ticket)) = timeout(HANDSHAKE, issue).await else {
            return;
        };
        let _ = reply.send(ticket);
    }
}

enum Election {
    /// A master that is ready, or still logging in for another process.
    Running(UnixStream),
    /// Nobody else has a master. The lock holder may start one.
    Won(File),
}

/// `waited` says that we already depended on someone else's master. If that one
/// never became ready, report it instead of asking the user to log in again.
async fn elect(runtime: &Runtime, id: &str, mode: Mode, mut waited: bool) -> Result<Election> {
    loop {
        if let Some(stream) = runtime.connect(id).await? {
            return Ok(Election::Running(stream));
        }
        ensure!(mode == Mode::Auto, "no ready master");
        if let Some(lock) = runtime.try_lock(id)? {
            ensure!(
                !waited || !runtime::election_failed(&lock)?,
                "another quish could not start the shared login; run this again to see why"
            );
            return Ok(Election::Won(lock));
        }
        waited = true;
        tokio::time::sleep(RETRY).await;
    }
}

fn hung_up(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| matches!(e.kind(), BrokenPipe | ConnectionReset | UnexpectedEof))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn drain_during_ticket_exchange_does_not_signal_lease_loss() -> Result<()> {
        let (mut lease, mut master) = UnixStream::pair()?;
        let deadline = Instant::now() + Duration::from_secs(60);
        let admission = Admission::new(deadline, deadline);
        let (tickets, requests) = mpsc::channel(1);
        let exchange = async {
            let (reply, issued) = oneshot::channel();
            tickets.send(reply).await?;
            assert_eq!(master.read_u8().await?, wire::TICKET);
            master.write_u8(DRAIN).await?;
            master.write_u8(wire::TICKET).await?;
            wire::send(&mut master, &None::<wire::Token>).await?;
            assert_eq!(issued.await?, None);
            assert!(admission.is_expired());
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            _ = monitor_lease(&mut lease, requests, &admission) => panic!("lease lost"),
            result = timeout(HANDSHAKE, exchange) => result?,
        }
    }

    #[tokio::test]
    async fn waiters_replace_a_finished_master_but_report_a_failed_start() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir_in("/tmp")?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let runtime = Runtime::open_at(dir.path())?;
        let id = "a".repeat(64);
        for ready in [true, false] {
            let lock = runtime.try_lock(&id)?.unwrap();
            runtime::begin_election(&lock)?;
            let held = lock.try_clone()?;
            let master = runtime.bind(&id, lock)?;
            if ready {
                master.ready()?;
            }
            // One command is connected but not accepted, as during a shutdown.
            let Election::Running(mut lease) = elect(&runtime, &id, Mode::Auto, false).await?
            else {
                panic!("elected next to a live master");
            };
            wire::send(&mut lease, &Request::Attach(id.clone())).await?;
            drop(master);
            let error = wire::recv::<Reply>(&mut lease).await.err().unwrap();
            assert!(hung_up(&error), "{error:#}");
            assert!(elect(&runtime, &id, Mode::Require, true).await.is_err());

            // Another one finds the lock still held but the name gone.
            let waiter = elect(&runtime, &id, Mode::Auto, false);
            tokio::pin!(waiter);
            assert!(futures_util::poll!(&mut waiter).is_pending());
            drop(held);
            let check = |result: Result<Election>| match result {
                Ok(Election::Won(_)) => assert!(ready),
                Ok(Election::Running(_)) => panic!("connected to a dead master"),
                Err(error) => {
                    assert!(!ready);
                    assert!(error.to_string().contains("could not start"), "{error:#}");
                }
            };
            check(timeout(HANDSHAKE, waiter).await?);
            check(elect(&runtime, &id, Mode::Auto, true).await);
        }
        // A fresh invocation may try again after the failure.
        let retry = elect(&runtime, &id, Mode::Auto, false).await?;
        assert!(matches!(retry, Election::Won(_)));
        Ok(())
    }

    #[test]
    fn bounded_persistence() {
        for (text, secs) in [
            ("0", 0),
            ("30s", 30),
            ("10m", 600),
            ("1h", 3600),
            ("24h", 86400),
        ] {
            assert_eq!(text.parse::<Persist>().unwrap().0.as_secs(), secs);
        }
        for invalid in [
            "",
            "s",
            "+1m",
            "-1h",
            "1",
            "25h",
            "1.5h",
            "18446744073709551615h",
        ] {
            assert!(invalid.parse::<Persist>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn identity_flag_beats_the_token_which_beats_a_configured_identity() {
        let flag = Some(Path::new("flag"));
        for (flag, token, configured, expected) in [
            (flag, Some("t.o.k"), Some("configured"), "key flag"),
            (flag, None, None, "key flag"),
            (None, Some("t.o.k"), Some("configured"), "token t.o.k"),
            (None, Some("t.o.k"), None, "token t.o.k"),
            (None, Some(""), Some("configured"), "key configured"),
            (None, None, Some("configured"), "key configured"),
            (None, Some(""), None, "password"),
            (None, None, None, "password"),
        ] {
            let token = token.map(|token| Zeroizing::new(token.to_owned()));
            let chosen = match Source::choose(flag, token, configured).unwrap() {
                Source::Oidc(token) => format!("token {}", str::from_utf8(&token).unwrap()),
                Source::Key(path) => format!("key {}", path.display()),
                Source::Password => "password".into(),
            };
            assert_eq!(chosen, expected);
        }
    }

    #[test]
    fn scoped_ids_follow_resolved_ipv6_authority_not_alias() {
        let cfg = toml::from_str("[hosts.work]\nhost='::1'\nport=4422\npath='/x@y'\nuser='alice'")
            .unwrap();
        let id = |s: &str| {
            Method::Password
                .id(
                    &crate::resolve_target(crate::parse_target(s).unwrap(), &cfg)
                        .unwrap()
                        .target,
                )
                .unwrap()
        };
        assert_eq!(id("work"), id("alice@[::1]:4422/x@y"));
        for other in [
            "bob@work",
            "work:4433",
            "work/other",
            "alice@localhost:4422/x@y",
        ] {
            assert_ne!(id("work"), id(other));
        }
    }
}
