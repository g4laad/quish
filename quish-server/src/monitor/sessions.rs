//! Spawn session helpers and supervise their process groups through exit.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, fchown};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use nix::fcntl::OFlag;
use nix::pty::{grantpt, posix_openpt, ptsname_r, unlockpt};
use nix::unistd::{Pid, User};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::{self, PidfdFlags, Signal, WaitId, WaitIdOptions, WaitOptions};
use tokio::sync::mpsc;
use tracing::warn;

use crate::ipc::{self, Request};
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
fn signal_jobs(leader: process::Pid, signal: Signal) -> io::Result<()> {
    // /proc can include kernel threads with group/session 0. nix represents
    // that value; rustix::process::Pid requires a nonzero result.
    let leader_id = Pid::from_raw(leader.as_raw_nonzero().get());
    let session_leader = nix::unistd::getsid(Some(leader_id)) == Ok(leader_id);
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
            continue; // Already covered by signal_group.
        }
        if !session_leader || nix::unistd::getsid(Some(id)) != Ok(leader_id) {
            continue;
        }
        let fd = match process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(Errno::SRCH) => continue,
            Err(e) => return Err(e.into()),
        };
        if nix::unistd::getsid(Some(id)) == Ok(leader_id)
            && let Err(e) = process::pidfd_send_signal(fd, signal)
            && e != Errno::SRCH
        {
            return Err(e.into());
        }
    }
    Ok(())
}

/// Whether the reader of a pipe, or the master of a terminal, is gone.
fn is_disconnected(output: &OwnedFd) -> bool {
    let mut fds = [PollFd::new(output, PollFlags::empty())];
    retry_on_intr(|| poll(&mut fds, Some(&Timespec::default()))).is_ok()
        && fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR)
}

/// Sole waiter and signal owner for a spawned session. The caller must not
/// wait on its Child handle. Dropping the last sender requests cancellation,
/// which ends the whole session. After a normal exit, leave other processes
/// alone, as OpenSSH does: even SIGHUP could reach a `nohup` job too early.
///
/// `output` is a copy of the program's standard output. Losing the connection
/// closes its other end, which can make the program exit before the request to
/// cancel arrives.
pub(crate) async fn supervise_child(
    pid: Pid,
    mut signals: mpsc::Receiver<quish_proto::Signal>,
    output: Option<OwnedFd>,
) -> io::Result<i32> {
    let pid = process::Pid::from_raw(pid.as_raw()).ok_or(io::ErrorKind::InvalidInput)?;
    let exit = observe_exit(pid);
    tokio::pin!(exit);
    let cancelled = loop {
        tokio::select! {
            biased;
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
    let cancelled = cancelled || output.is_some_and(|output| is_disconnected(&output));

    tokio::task::spawn_blocking(move || {
        if cancelled {
            for (signal, grace) in [(Signal::HUP, 100), (Signal::KILL, 0)] {
                signal_group(pid, signal);
                if let Err(error) = signal_jobs(pid, signal) {
                    warn!(%error, "could not signal all session jobs");
                }
                std::thread::sleep(Duration::from_millis(grace));
            }
        }
        let (_, status) = retry_on_intr(|| process::waitpid(Some(pid), WaitOptions::empty()))?
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(status.exit_status().unwrap_or(-1))
    })
    .await?
}

/// What a login session runs.
pub(super) enum Program {
    /// A command on a PTY, or else a login shell.
    Terminal {
        command: Option<String>,
        term: String,
        cols: u16,
        rows: u16,
    },
    Exec {
        command: String,
    },
}

/// Both ends of a login session's standard streams.
pub(super) struct Streams {
    pub child: [OwnedFd; 3],
    /// PTY slave path for the program to acquire as its controlling terminal.
    pub tty: Option<String>,
    /// PTY master, or the stdin, stdout and stderr pipe ends, for the worker.
    pub worker: Vec<OwnedFd>,
}

impl Program {
    pub(super) fn configure<'a>(&self, cmd: &'a mut Command) -> &'a mut Command {
        match self {
            Self::Terminal { command, term, .. } => {
                if let Some(command) = command {
                    cmd.env(ipc::ENV_SESS_COMMAND, command);
                }
                cmd.env(ipc::ENV_SESS_TERM, term)
            }
            Self::Exec { command } => cmd.env(ipc::ENV_SESS_COMMAND, command),
        }
    }

    pub(super) fn streams(&self, uid: u32) -> Result<Streams> {
        match self {
            &Self::Terminal { cols, rows, .. } => {
                let master = posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC)
                    .context("posix_openpt")?;
                grantpt(&master).context("grantpt")?;
                unlockpt(&master).context("unlockpt")?;
                let path = ptsname_r(&master).context("ptsname")?;
                let slave: OwnedFd = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(OFlag::O_NOCTTY.bits())
                    .open(&path)
                    .context("open pts")?
                    .into();
                // It belongs to whoever opened the master. Programs such as
                // screen and pinentry reopen it by name as the user.
                fchown(&slave, Some(uid), None).context("chown pts")?;
                // Before the program starts: it may read the size only once.
                crate::channel::resize(&slave, cols, rows).context("size pts")?;
                Ok(Streams {
                    child: [slave.try_clone()?, slave.try_clone()?, slave],
                    tty: Some(path),
                    worker: vec![master.into()],
                })
            }
            Self::Exec { .. } => {
                let (stdin, input) = io::pipe()?;
                let (output, stdout) = io::pipe()?;
                let (errors, stderr) = io::pipe()?;
                Ok(Streams {
                    child: [stdin.into(), stdout.into(), stderr.into()],
                    tty: None,
                    worker: vec![input.into(), output.into(), errors.into()],
                })
            }
        }
    }
}

/// A child, the worker's descriptors and the `output` for [`supervise_child`].
type Spawned = (Child, Vec<OwnedFd>, Option<OwnedFd>);

/// Dev mode: serve a spawn request as the current user, without PAM. Uses the
/// production helpers, which have no privileges to drop here.
pub(crate) fn spawn_local(request: Request) -> Result<Spawned> {
    let mut user = User::from_uid(nix::unistd::geteuid())?.context("no account for this user")?;
    if let Some(home) = std::env::var_os("HOME") {
        user.dir = home.into();
    }
    if let Some(shell) = std::env::var_os("SHELL") {
        user.shell = shell.into();
    }
    let program = match request {
        Request::SpawnShell {
            command,
            term,
            cols,
            rows,
            ..
        } => Program::Terminal {
            command,
            term,
            cols,
            rows,
        },
        Request::SpawnExec { command, .. } => Program::Exec { command },
        other => {
            let (child, fds) = match other {
                Request::SpawnTransfer { path, .. } => spawn_transfer(&user, &path),
                Request::SpawnList { path, .. } => spawn_list(&user, &path),
                Request::SpawnTransferWrite { path, mode, .. } => {
                    spawn_transfer_write(&user, &path, mode)
                }
                Request::SpawnMkdir { path, mode, .. } => spawn_mkdir(&user, &path, mode),
                Request::SpawnJump { host, port, .. } => spawn_jump(&user, &host, port),
                _ => anyhow::bail!("not a spawn request"),
            }?;
            return Ok((child, fds, None));
        }
    };
    let Streams { child, tty, worker } = program.streams(user.uid.as_raw())?;
    let [stdin, stdout, stderr] = child;
    let output = stdout.try_clone()?;
    let mut cmd = session_command(&user);
    program
        .configure(&mut cmd)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr);
    if let Some(tty) = tty {
        cmd.env(ipc::ENV_SESS_TTY, tty);
    }
    let child = cmd.spawn().context("spawn session")?;
    Ok((child, worker, Some(output)))
}

/// Spawn a transfer helper for `user` that opens `path` (as the user) and copies
/// it to its stdout. Only stdout is piped; the helper never reads stdin. Returns
/// the child (for reaping) and the stdout read fd passed to the worker.
pub(super) fn spawn_transfer(user: &User, path: &str) -> Result<(Child, Vec<OwnedFd>)> {
    spawn_reader(user, ipc::ENV_SESS_TRANSFER_PATH, path)
}

/// Like [`spawn_transfer`], for the entries of a directory.
pub(super) fn spawn_list(user: &User, path: &str) -> Result<(Child, Vec<OwnedFd>)> {
    spawn_reader(user, ipc::ENV_SESS_LIST_PATH, path)
}

fn spawn_reader(user: &User, operation: &str, path: &str) -> Result<(Child, Vec<OwnedFd>)> {
    let mut child = file_command(user)
        .env(operation, path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn transfer session")?;
    let o = child.stdout.take().context("no stdout")?;
    Ok((child, vec![o.into()]))
}

/// Spawn a mkdir helper for `user` with no worker-facing pipes.
pub(super) fn spawn_mkdir(user: &User, path: &str, mode: u32) -> Result<(Child, Vec<OwnedFd>)> {
    let child = file_command(user)
        .env(ipc::ENV_SESS_MKDIR_PATH, path)
        .env(ipc::ENV_SESS_TRANSFER_MODE, mode.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .context("spawn mkdir session")?;
    Ok((child, Vec::new()))
}

/// Spawn an upload helper; stdin carries framed chunks and a counted commit.
pub(super) fn spawn_transfer_write(
    user: &User,
    path: &str,
    mode: u32,
) -> Result<(Child, Vec<OwnedFd>)> {
    let mut child = file_command(user)
        .env(ipc::ENV_SESS_TRANSFER_WRITE_PATH, path)
        .env(ipc::ENV_SESS_TRANSFER_MODE, mode.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .context("spawn upload transfer session")?;
    let i = child.stdin.take().context("no stdin")?;
    Ok((child, vec![i.into()]))
}

/// Spawn a helper that carries packets to `host:port`.
pub(super) fn spawn_jump(user: &User, host: &str, port: u16) -> Result<(Child, Vec<OwnedFd>)> {
    let mut child = file_command(user)
        .env(ipc::ENV_SESS_JUMP_HOST, host)
        .env(ipc::ENV_SESS_JUMP_PORT, port.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn jump session")?;
    let i = child.stdin.take().context("no stdin")?;
    let o = child.stdout.take().context("no stdout")?;
    Ok((child, vec![i.into(), o.into()]))
}

/// `--internal-run-session` command for `user`, without a program.
fn session_command(user: &User) -> Command {
    helper_command("--internal-run-session", user)
}

/// Like [`session_command`], for a file helper. Its errors can name the path that
/// the client chose. Our standard error is the service log, where such a name
/// could imitate a record, for example of a failed login from another address.
fn file_command(user: &User) -> Command {
    let mut cmd = session_command(user);
    cmd.stderr(Stdio::null());
    cmd
}

/// This very program, even if its file was replaced or removed since it started,
/// as on an upgrade. A new version may speak another internal protocol. After
/// fork, `/proc/self` is the child, which still runs the original file.
pub(super) fn own_program(mode: &str) -> Command {
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0("quishd").arg(mode);
    cmd
}

/// Re-exec this binary as root with the identity to drop to.
pub(super) fn helper_command(mode: &str, u: &User) -> Command {
    let shell = if u.shell.as_os_str().is_empty() {
        "/bin/sh".to_string()
    } else {
        u.shell.display().to_string()
    };
    let mut cmd = own_program(mode);
    cmd.env(ipc::ENV_SESS_UID, u.uid.as_raw().to_string())
        .env(ipc::ENV_SESS_GID, u.gid.as_raw().to_string())
        .env(ipc::ENV_SESS_USER, &u.name)
        .env(ipc::ENV_SESS_HOME, u.dir.display().to_string())
        .env(ipc::ENV_SESS_SHELL, shell);
    if let Some(limit) = crate::nofile::original() {
        cmd.env(ipc::ENV_SESS_NOFILE, limit.to_string());
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[tokio::test]
    async fn only_cancellation_ends_background_jobs() {
        for cancel in [false, true] {
            let (mut output, writer) = UnixStream::pair().unwrap();
            let end = if cancel { "wait" } else { "exit 37" };
            let child = Command::new("/bin/sh")
                .args(["-c", &format!("sleep 60 & echo; {end}")])
                .process_group(0)
                .stdout(OwnedFd::from(writer))
                .spawn()
                .unwrap();
            output.read_exact(&mut [0]).unwrap();
            let (signals, rx) = mpsc::channel(1);
            let pid = Pid::from_raw(child.id() as i32);
            drop(child); // supervise_child owns waitpid.
            let mut signals = Some(signals);
            if cancel {
                signals.take();
            }
            let code = tokio::time::timeout(Duration::from_secs(3), supervise_child(pid, rx, None))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(code == 37, !cancel);
            // The job holds the other end for as long as it runs.
            output
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let read = output.read(&mut [0]);
            if cancel {
                assert_eq!(read.unwrap(), 0, "job survived cancellation");
            } else {
                assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
                nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL).unwrap();
            }
        }
    }
}
