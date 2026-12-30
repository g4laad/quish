//! One root helper process per shell or command.
//!
//! PAM session modules change the process that calls them: `pam_limits` sets its
//! resource limits and `pam_loginuid` its audit identity. The helper takes those
//! changes instead of the monitor, so they reach only its own session and vanish
//! with it. A module that blocks or crashes also affects only that session: the
//! monitor kills a helper that spends longer than [`PAM_TIMEOUT`] in PAM.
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
use std::process::Child;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use nix::unistd::{Pid, User};
use quish_proto::Signal;
use rustix::process;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_seqpacket::UnixSeqpacket;
use tracing::warn;

use super::sessions::{Program, helper_command, observe_exit, own_program, supervise_child};
use crate::ipc::{self, Recv};

/// Limit for opening PAM, and again for ending the session and closing PAM.
const PAM_TIMEOUT: Duration = Duration::from_secs(30);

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
    let child = program
        .configure(&mut helper_command("--internal-login-session", user))
        .env(ipc::ENV_SESS_RHOST, peer.to_string())
        .stdin(OwnedFd::from(theirs))
        // A terminal's Ctrl-C must not kill it before it closes PAM.
        .process_group(0)
        .spawn()
        .context("spawn login helper")?;
    let (ready, opened) = oneshot::channel();
    let (start, streams) = oneshot::channel();
    let (signals, rx) = mpsc::channel(8);
    let exit = super::control::supervise(drive(child, ours, ready, streams, rx, PAM_TIMEOUT));
    Ok(Opening {
        opened,
        start,
        signals,
        exit,
    })
}

/// Monitor side. Owns the helper until it has been reaped.
async fn drive(
    child: Child,
    sock: UnixSeqpacket,
    ready: oneshot::Sender<()>,
    start: oneshot::Receiver<(Start, [OwnedFd; 3])>,
    signals: mpsc::Receiver<Signal>,
    limit: Duration,
) -> Result<i32> {
    // Even if the login ends meanwhile, let PAM finish opening so that the
    // helper can close it.
    let result = match timeout(limit, ipc::ctrl_recv(&sock)).await {
        Ok(Ok(Recv::Msg(Event::Opened, _))) => converse(&sock, ready, start, signals).await,
        Ok(_) => Err(anyhow!("login helper refused the session")),
        Err(_) => {
            kill(&child);
            Err(anyhow!("PAM took too long to open a session"))
        }
    };
    drop(sock);
    reap(child, limit).await?;
    result
}

/// Kill a helper, including processes that its PAM modules started. It must lead
/// its own process group and not have been reaped.
pub(super) fn kill(child: &Child) {
    let _ = process::kill_process_group(process::Pid::from_child(child), process::Signal::KILL);
}

/// Wait for a helper that has nothing left to do but close PAM.
pub(super) async fn reap(mut child: Child, limit: Duration) -> Result<()> {
    match timeout(limit, observe_exit(process::Pid::from_child(&child))).await {
        Ok(exited) => exited?,
        Err(_) => {
            warn!("PAM took too long to close; killing its helper");
            kill(&child);
        }
    }
    // Reap off the reactor: a killed helper may still be leaving the kernel.
    tokio::task::spawn_blocking(move || child.wait()).await??;
    Ok(())
}

async fn converse(
    sock: &UnixSeqpacket,
    ready: oneshot::Sender<()>,
    start: oneshot::Receiver<(Start, [OwnedFd; 3])>,
    mut signals: mpsc::Receiver<Signal>,
) -> Result<i32> {
    const CANCELLED: i32 = -1;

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

/// The socket to the monitor, which starts a helper with it as descriptor 0. There
/// it would leak into the children of PAM modules.
pub(super) fn take_control() -> Result<OwnedFd> {
    let control = std::io::stdin().as_fd().try_clone_to_owned()?;
    nix::unistd::dup2_stdin(File::open("/dev/null")?)?;
    Ok(control)
}

/// `--internal-login-session` entry. Stays root and single-threaded while PAM
/// opens, then supervises the session that drops to the user.
pub(crate) fn run_login_helper() -> Result<()> {
    crate::nofile::restore()?;
    let control = take_control()?;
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
            let output = stdout.try_clone()?;
            // The identity and program are already in our environment. Drop the
            // command with its descriptors, except one copy of the output.
            let child = {
                let mut cmd = own_program("--internal-run-session");
                cmd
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
            let exit = supervise_child(Pid::from_raw(child.id() as i32), rx, Some(output));
            tokio::pin!(exit);
            let code = tokio::select! {
                code = &mut exit => code,
                // The dropped sender cancels the session.
                () = forward => exit.await,
            };
            Ok(Some(code?))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::process::Command;

    #[tokio::test]
    async fn helper_stuck_in_pam_is_killed_and_reaped() {
        // The module's own child would otherwise keep the pipe open.
        let (mut output, writer) = std::io::pipe().unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "sleep 60; exit 0"])
            .stdout(writer)
            .process_group(0)
            .spawn()
            .unwrap();
        let (ours, _theirs) = UnixSeqpacket::pair().unwrap();
        let (ready, opened) = oneshot::channel();
        let (_start, streams) = oneshot::channel();
        let (_signals, rx) = mpsc::channel(1);
        let limit = Duration::from_millis(50);
        let result = timeout(
            Duration::from_secs(5),
            drive(child, ours, ready, streams, rx, limit),
        )
        .await
        .expect("stuck helper was not killed");
        assert!(result.unwrap_err().to_string().contains("too long"));
        assert!(opened.await.is_err());
        std::io::Read::read_to_end(&mut output, &mut Vec::new()).unwrap();
    }
}
