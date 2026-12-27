//! One root helper process per shell or command.
//!
//! PAM session modules change the process that calls them: `pam_limits` sets its
//! resource limits and `pam_loginuid` its audit identity. The helper takes those
//! changes instead of the monitor, so they reach only its own session and vanish
//! with it. A module that blocks or crashes also affects only that session.
//!
//! Over a socketpair, the helper reports [`Event::Opened`] once PAM is ready. The
//! monitor rechecks the login and replies with [`Start`] and the session's
//! descriptors, then forwards signals. The helper closes PAM before reporting
//! [`Event::Exited`]. EOF, including loss of the monitor, ends the session.

use std::fs::File;
use std::io::Write;
use std::net::IpAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

use anyhow::{Context, Result, bail};
use nix::unistd::{Pid, User};
use quish_proto::Signal;
use rustix::process;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio_seqpacket::UnixSeqpacket;

use super::sessions::{Program, helper_command, observe_exit, supervise_child};
use crate::ipc::{self, Recv};

#[derive(Serialize, Deserialize)]
pub(super) struct Start {
    pub tty: Option<String>,
}

#[derive(Serialize, Deserialize)]
enum Event {
    Opened,
    Exited(i32),
}

/// A helper opening PAM. Dropping `start` or the last signal sender ends it.
pub(super) struct Opening {
    /// Resolves when PAM is ready, or fails if the login was refused.
    pub opened: oneshot::Receiver<()>,
    pub start: oneshot::Sender<(Start, [OwnedFd; 3])>,
    pub signals: mpsc::Sender<Signal>,
    pub exit: oneshot::Receiver<i32>,
}

pub(super) fn open(user: &User, program: &Program, peer: IpAddr) -> Result<Opening> {
    let (ours, theirs) = UnixSeqpacket::pair().context("login helper socket")?;
    let mut cmd = helper_command("--internal-login-session", user);
    match program {
        Program::Shell { term } => cmd.env(ipc::ENV_SESS_TERM, term),
        Program::Exec { command } => cmd.env(ipc::ENV_SESS_COMMAND, command),
    };
    let child = cmd
        .env(ipc::ENV_SESS_RHOST, peer.to_string())
        .stdin(OwnedFd::from(theirs))
        // A terminal's Ctrl-C must not kill it before it closes PAM.
        .process_group(0)
        .spawn()
        .context("spawn login helper")?;
    let (ready, opened) = oneshot::channel();
    let (start, streams) = oneshot::channel();
    let (signals, rx) = mpsc::channel(8);
    let exit = super::control::supervise(drive(child, ours, ready, streams, rx));
    Ok(Opening {
        opened,
        start,
        signals,
        exit,
    })
}

/// Monitor side. Owns the helper until it has been reaped.
async fn drive(
    mut child: Child,
    sock: UnixSeqpacket,
    ready: oneshot::Sender<()>,
    start: oneshot::Receiver<(Start, [OwnedFd; 3])>,
    signals: mpsc::Receiver<Signal>,
) -> Result<i32> {
    let result = converse(&sock, ready, start, signals).await;
    drop(sock);
    observe_exit(process::Pid::from_child(&child)).await?;
    child.wait()?;
    result
}

async fn converse(
    sock: &UnixSeqpacket,
    ready: oneshot::Sender<()>,
    start: oneshot::Receiver<(Start, [OwnedFd; 3])>,
    mut signals: mpsc::Receiver<Signal>,
) -> Result<i32> {
    const CANCELLED: i32 = -1;

    let Recv::Msg(Event::Opened, _) = ipc::ctrl_recv(sock).await? else {
        bail!("login helper refused the session");
    };
    let _ = ready.send(());
    let Ok((start, streams)) = start.await else {
        return Ok(CANCELLED);
    };
    ipc::ctrl_send(sock, &start, &streams.each_ref().map(AsFd::as_fd)).await?;
    drop(streams);

    let event = ipc::ctrl_recv(sock);
    tokio::pin!(event);
    loop {
        tokio::select! {
            event = &mut event => match event? {
                Recv::Msg(Event::Exited(code), _) => return Ok(code),
                _ => bail!("login helper lost its session"),
            },
            signal = signals.recv() => match signal {
                Some(signal) => ipc::ctrl_send(sock, &signal, &[]).await?,
                None => return Ok(CANCELLED),
            },
        }
    }
}

/// `--internal-login-session` entry. Stays root and single-threaded while PAM
/// opens, then supervises the session that drops to the user.
pub(crate) fn run_login_helper() -> Result<()> {
    crate::nofile::restore()?;
    // Descriptor 0 would otherwise leak the socket into PAM's own children.
    let control = std::io::stdin().as_fd().try_clone_to_owned()?;
    nix::unistd::dup2_stdin(File::open("/dev/null")?)?;
    let mut report = File::from(control.try_clone()?);

    #[cfg(feature = "pam")]
    let code = {
        let user = ipc::env(ipc::ENV_SESS_USER)?;
        let peer = ipc::env(ipc::ENV_SESS_RHOST)?.parse().context("rhost")?;
        quish_auth::pam::with_session(&user, peer, |env| {
            serve(control, Some(ipc::encode_pam_env(&env)))
        })
        .with_context(|| format!("PAM refused a session for {user}"))??
    };
    #[cfg(not(feature = "pam"))]
    let code = serve(control, None)?;

    if let Some(code) = code {
        // One write is one packet.
        report.write_all(&postcard::to_stdvec(&Event::Exited(code))?)?;
    }
    Ok(())
}

/// Returns `None` if the monitor withdrew before starting the session. The
/// runtime and its threads are gone on return, before PAM closes.
fn serve(control: OwnedFd, pam_env: Option<String>) -> Result<Option<i32>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let sock = UnixSeqpacket::try_from(control)?;
            ipc::ctrl_send(&sock, &Event::Opened, &[]).await?;
            let Recv::Msg(Start { tty }, fds) = ipc::ctrl_recv(&sock).await? else {
                return Ok(None);
            };
            let [stdin, stdout, stderr]: [OwnedFd; 3] = fds
                .try_into()
                .map_err(|_| anyhow::anyhow!("wrong session fd count"))?;
            // The identity and program are already in our environment. Drop the
            // command with its descriptors, or the worker never sees EOF.
            let child = {
                let mut cmd = Command::new(std::env::current_exe()?);
                cmd.arg("--internal-run-session")
                    // Keep the limit that PAM may have set since.
                    .env_remove(ipc::ENV_SESS_NOFILE)
                    .stdin(stdin)
                    .stdout(stdout)
                    .stderr(stderr);
                if let Some(tty) = tty {
                    cmd.env(ipc::ENV_SESS_TTY, tty);
                }
                if let Some(env) = pam_env {
                    cmd.env(ipc::ENV_SESS_PAM_ENV, env);
                }
                cmd.spawn().context("spawn session")?
            };
            let (signals, rx) = mpsc::channel(8);
            let forward = async move {
                while let Ok(Recv::Msg(signal, _)) = ipc::ctrl_recv(&sock).await {
                    let _ = signals.send(signal).await;
                }
            };
            let exit = supervise_child(Pid::from_raw(child.id() as i32), rx);
            tokio::pin!(exit);
            let code = tokio::select! {
                code = &mut exit => code,
                // The dropped sender cancels the session.
                () = forward => exit.await,
            };
            Ok(Some(code?))
        })
}
