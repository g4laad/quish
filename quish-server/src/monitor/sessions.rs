//! Spawn session helpers and supervise their process groups through exit.

use std::io;
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use nix::fcntl::OFlag;
use nix::pty::{grantpt, posix_openpt, ptsname_r, unlockpt};
use nix::unistd::{Pid, User};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{self, PidfdFlags, Signal, WaitId, WaitIdOptions, WaitOptions};
use tokio::sync::mpsc;
use tracing::warn;

use crate::ipc;
use crate::registered_fd::RegisteredFd;

/// Observe exit without reaping: the unreaped leader reserves the numeric pid
/// until the very last group signal, even if the command has already exited.
pub(super) async fn observe_exit(pid: process::Pid) -> io::Result<()> {
    let fd = process::pidfd_open(pid, PidfdFlags::empty())
        .map_err(io::Error::from)
        .and_then(RegisteredFd::new);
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

/// Spawn an interactive shell for `user` on a fresh PTY. Returns the child (for
/// reaping) and the PTY master (its fd is passed to the worker).
///
/// `pam_env` (when `Some`) is the serialized PAM environment from the open
/// session (see `ipc::encode_pam_env`); it is handed to the session helper via
/// `ENV_SESS_PAM_ENV`. Always `None` in no-PAM builds.
pub(super) fn spawn_shell(
    user: &str,
    term: &str,
    pam_env: Option<&str>,
) -> Result<(Child, [OwnedFd; 1])> {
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
pub(super) fn spawn_exec(
    user: &str,
    command: &str,
    pam_env: Option<&str>,
) -> Result<(Child, [OwnedFd; 3])> {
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
pub(super) fn spawn_transfer(user: &str, path: &str) -> Result<(Child, [OwnedFd; 1])> {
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
pub(super) fn spawn_mkdir(user: &str, path: &str, mode: u32) -> Result<(Child, [OwnedFd; 0])> {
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
pub(super) fn spawn_transfer_write(
    user: &str,
    path: &str,
    mode: u32,
) -> Result<(Child, [OwnedFd; 1])> {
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
}
