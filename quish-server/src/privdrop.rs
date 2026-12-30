//! Privilege-drop helpers (all via nix's safe wrappers — no `unsafe`).
//!
//! Two callers: the **worker** drops to the fixed unprivileged `quish` user inside
//! a chroot; the **session helper** (`--internal-run-session`) drops to the
//! *authenticated* user and execs their shell.

use std::ffi::CString;
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result, bail};
use nix::unistd::{Gid, Uid, User, chdir, chroot, execve, initgroups, setgid, setgroups, setuid};
use quish_proto::FileError;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

use crate::ipc;

/// Look up a user's uid/gid/home/shell from the passwd database.
pub fn lookup_user(name: &str) -> Result<User> {
    find_user(name)?.with_context(|| format!("no such user: {name}"))
}

/// `None` if the account does not exist. An error means that it is unknown.
pub(crate) fn find_user(name: &str) -> Result<Option<User>> {
    use nix::errno::Errno;
    match User::from_name(name) {
        // Some name services report a missing account like this.
        Err(Errno::ENOENT | Errno::ESRCH) => Ok(None),
        result => result.with_context(|| format!("looking up user {name}")),
    }
}

/// Resolve current account details without ever changing the login's UID.
pub(crate) fn session_user(name: &str, uid: Uid) -> Result<User> {
    let user = lookup_user(name)?;
    if user.uid != uid {
        bail!("login account changed");
    }
    Ok(user)
}

fn drop_to_session(user: &str, uid: Uid, gid: Gid) -> Result<()> {
    let current = nix::unistd::geteuid();
    if !current.is_root() && current == uid {
        return Ok(()); // Dev mode: already this user, with nothing to drop.
    }
    let cuser = CString::new(user).context("user cstring")?;
    initgroups(&cuser, gid).context("initgroups")?;
    // initgroups is name-based. Reject replacement during PAM or re-exec
    // before allowing those groups to be used with the monitor's numeric IDs.
    session_user(user, uid)?;
    setgid(gid).context("setgid")?;
    setuid(uid).context("setuid")?;
    Ok(())
}

/// The account that the worker runs as, which must not be root.
pub(crate) fn worker_account(name: &str) -> Result<User> {
    let user = lookup_user(name).context("privsep_user")?;
    if user.uid.is_root() {
        bail!("refusing to run worker as root user {name}");
    }
    Ok(user)
}

/// Worker privilege drop: chroot into `chroot_dir`, then irrevocably drop to
/// `username` (fixed unprivileged account) and set `no_new_privs`. Must run while
/// still root, after all root-only setup (binding, socket connect) is done.
pub fn drop_to_worker(chroot_dir: &str, username: &str) -> Result<()> {
    let user = worker_account(username)?;

    chroot(chroot_dir).with_context(|| format!("chroot {chroot_dir}"))?;
    chdir("/").context("chdir / after chroot")?;

    // Drop groups → gid → uid, in that order (uid last, while still privileged).
    setgroups(&[user.gid]).context("setgroups")?;
    setgid(user.gid).context("setgid")?;
    setuid(user.uid).context("setuid")?;

    nix::sys::prctl::set_no_new_privs().context("set_no_new_privs")?;

    // Die with the monitor: if the root parent goes away, the kernel SIGKILLs us
    // so an orphaned worker can't linger holding the port. Must be set *after*
    // the credential change (setuid clears PR_SET_PDEATHSIG).
    nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL).context("set_pdeathsig")?;

    // Sanity: privilege must be unrecoverable.
    if setuid(Uid::from_raw(0)).is_ok() {
        bail!("worker could still regain root — aborting");
    }
    Ok(())
}

/// Syscall allowlist for the seccomp-bpf filter installed on the worker right
/// after [`drop_to_worker`]. Derived by running the worker under `strace -ff`
/// across every channel type (shell, exec, `-L` forward, `quish cp`
/// upload/download, mkdir) and both auth methods (PAM password + signed-token
/// pubkey), taking the union over the worker process and all its
/// `spawn_blocking` threads, counting only syscalls made AFTER the filter
/// installs (so privileged setup like `chroot`/`setuid`/`prctl` is excluded).
/// `dist/test/run-privsep-e2e.sh` covers all of these on x86-64 and ARM64 with
/// the filter enforcing.
///
/// Entries are the observed syscalls plus a small margin of same-family
/// siblings (batched/vectored I/O, `clone`/`exit_group`, `rt_sigreturn`,
/// vDSO-fallback time calls) that glibc/tokio/quinn use interchangeably across
/// kernel/libc versions and load — the failure mode (SIGKILL in the field) is
/// catastrophic while the security delta versus the observed call is nil. The
/// list still EXCLUDES the dangerous majority (`openat`, `execve`, `ptrace`,
/// `io_uring_*`, `bpf`, `keyctl`, mount/kexec, `process_vm_*`, …): a
/// memory-corruption exploit in the worker is capped to what the worker
/// already does.
///
/// The TCP syscalls (`socket`/`connect`/`getsock*`/`setsock*`/`getpeername`)
/// are included unconditionally rather than gated behind `allow_forward`, to
/// avoid a second fragile allowlist matrix; `socket()` is limited to TCP and UDP
/// over IP, which a forward channel needs already, and quinn's GSO/GRO probing
/// in `Endpoint::new` needs `socket`/`bind` regardless.
const WORKER_SYSCALLS: &[libc::c_long] = &[
    // Datagram/stream socket I/O: QUIC UDP, the control/signing seqpackets
    // (SCM_RIGHTS rides recvmsg/sendmsg), and TCP-forward payload.
    libc::SYS_recvmsg,
    libc::SYS_sendmsg,
    libc::SYS_recvmmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvfrom,
    libc::SYS_sendto,
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_close,
    // Socket management: QUIC socket + quinn GSO/GRO probes, TCP forward.
    // `socket` itself has argument rules in `install_seccomp`.
    libc::SYS_bind,
    libc::SYS_connect,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    // Remote (`-R`) forward listener: bind()/socket() are above; a listener also
    // needs listen() + accept4() (tokio's TcpListener::accept uses accept4).
    libc::SYS_listen,
    libc::SYS_accept4,
    // PTY window-size (TIOCSWINSZ) + terminal probes (TCGETS).
    libc::SYS_ioctl,
    // tokio reactor: epoll + eventfd wakeups + futex.
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    // Other architectures only have `epoll_pwait`.
    #[cfg(target_arch = "x86_64")]
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_eventfd2,
    libc::SYS_futex,
    // Time + sleeps (mostly vDSO; listed for the rare real-syscall fallback).
    libc::SYS_clock_gettime,
    libc::SYS_gettimeofday,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    // The kernel resumes timed waits with this after SIGSTOP and SIGCONT.
    libc::SYS_restart_syscall,
    // Randomness (rustls / getrandom).
    libc::SYS_getrandom,
    // Memory management (allocator, thread stacks, mmap'd regions).
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_mprotect,
    libc::SYS_madvise,
    libc::SYS_brk,
    // Signals (delivery + return; tokio installs a SIGRT handler).
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    // Scheduling + identity.
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_uname,
    // Thread lifecycle for `spawn_blocking` fd pumps + glibc thread setup.
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_set_robust_list,
    libc::SYS_set_tid_address,
    libc::SYS_rseq,
    // fd flags/options.
    libc::SYS_fcntl,
    // Exit.
    libc::SYS_exit,
    libc::SYS_exit_group,
];

/// Install the worker's seccomp-bpf syscall allowlist ([`WORKER_SYSCALLS`]).
///
/// When `enforce` is true, a syscall outside the allowlist kills the whole
/// process (`SECCOMP_RET_KILL_PROCESS`) — the loudest, safest response to an
/// exploit in the worker's untrusted parsing. When false (audit mode), the
/// syscall is allowed but logged (`SECCOMP_RET_LOG`) so the allowlist can be
/// derived/checked against observed behavior without breaking the worker.
///
/// Applied with `SECCOMP_FILTER_FLAG_TSYNC` so every existing thread is covered
/// atomically; threads spawned afterward inherit the filter via `clone`. Must be
/// called only in the worker, only after [`drop_to_worker`] (privilege is
/// already dropped and `no_new_privs` is set, which is what lets an
/// unprivileged process install a filter). No `unsafe` in our code — the raw
/// `seccomp(2)` call lives inside the `seccompiler` crate.
pub fn install_seccomp(enforce: bool) -> Result<()> {
    // AWS-LC's first RNG use probes /dev/sysgenid with stat(2). Do this once
    // inside the empty chroot, before filtering, rather than allow filesystem
    // access during handshakes. Subsequent entropy comes from getrandom(2).
    quish_tls::PROVIDER
        .secure_random
        .fill(&mut [0; 1])
        .map_err(|_| anyhow::anyhow!("initializing worker TLS randomness"))?;

    let default_action = if enforce {
        SeccompAction::KillProcess
    } else {
        SeccompAction::Log
    };
    // Empty rule chain per syscall = allow it unconditionally (match_action).
    let mut rules: std::collections::BTreeMap<i64, Vec<SeccompRule>> =
        WORKER_SYSCALLS.iter().map(|&nr| (nr, Vec::new())).collect();
    // TCP forwarding propagates request FIN without closing the read half.
    let write_only = SeccompCondition::new(
        1,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::SHUT_WR as u64,
    )?;
    rules.insert(
        libc::SYS_shutdown,
        vec![SeccompRule::new(vec![write_only])?],
    );
    // Keep other protocol families and raw sockets out of an exploit's reach.
    let mut sockets = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
            sockets.push(SeccompRule::new(vec![
                SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, family as u64)?,
                // The remaining bits are SOCK_NONBLOCK and SOCK_CLOEXEC.
                SeccompCondition::new(
                    1,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::MaskedEq(0xf),
                    kind as u64,
                )?,
            ])?);
        }
    }
    rules.insert(libc::SYS_socket, sockets);
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| anyhow::anyhow!("no seccomp arch mapping for {}", std::env::consts::ARCH))?;
    let filter = SeccompFilter::new(rules, default_action, SeccompAction::Allow, arch)
        .context("building seccomp filter")?;
    let program: BpfProgram = filter.try_into().context("compiling seccomp filter")?;
    seccompiler::apply_filter_all_threads(&program).context("installing seccomp filter")?;
    Ok(())
}

/// `--internal-run-session` entry: drop to the target user and exec their shell
/// (login shell, or `shell -c <command>` for exec channels). Never returns on
/// success (the process image is replaced).
pub fn run_session_helper() -> Result<()> {
    crate::nofile::restore()?;
    // Transfer channels branch off before any tty/exec setup: the helper opens
    // the requested file AS the user and streams it, never execing a shell.
    if let Ok(path) = std::env::var(ipc::ENV_SESS_TRANSFER_PATH) {
        return exit_with_reason(run_transfer_helper(path));
    }
    if let Ok(path) = std::env::var(ipc::ENV_SESS_LIST_PATH) {
        return exit_with_reason(run_list_helper(path));
    }
    if let Ok(path) = std::env::var(ipc::ENV_SESS_TRANSFER_WRITE_PATH) {
        return exit_with_reason(run_transfer_write_helper(path));
    }
    if let Ok(path) = std::env::var(ipc::ENV_SESS_MKDIR_PATH) {
        return exit_with_reason(run_mkdir_helper(path));
    }
    if let Ok(host) = std::env::var(ipc::ENV_SESS_JUMP_HOST) {
        // Like the other forwards, this needs no usable login shell.
        become_user()?;
        return crate::jump::run_helper(&host);
    }
    let uid = Uid::from_raw(ipc::env_u32(ipc::ENV_SESS_UID)?);
    let gid = Gid::from_raw(ipc::env_u32(ipc::ENV_SESS_GID)?);
    let user = ipc::env(ipc::ENV_SESS_USER)?;
    let home = ipc::env(ipc::ENV_SESS_HOME)?;
    let shell = ipc::env(ipc::ENV_SESS_SHELL)?;
    let term = std::env::var(ipc::ENV_SESS_TERM)
        .ok()
        .filter(|term| !term.is_empty())
        .unwrap_or_else(|| "xterm".into());
    let command = std::env::var(ipc::ENV_SESS_COMMAND).ok();

    // Commands without a terminal have no controlling TTY, but still become a
    // session/group leader so the monitor can signal the whole command group (see
    // plan 009). With a terminal, the tty branch below calls setsid() instead.
    if command.is_some() && std::env::var(ipc::ENV_SESS_TTY).is_err() {
        nix::unistd::setsid().context("setsid (exec)")?;
    }

    // With a terminal: become a session leader and acquire the pty as our
    // controlling terminal (job control, Ctrl-C, …). stdin/out/err are already the
    // slave; opening the pts path as a fresh session leader (no O_NOCTTY) makes it
    // controlling — no `unsafe` ioctl needed.
    if let Ok(tty) = std::env::var(ipc::ENV_SESS_TTY) {
        nix::unistd::setsid().context("setsid")?;
        let ctty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tty)
            .with_context(|| format!("reopen tty {tty}"))?;
        nix::unistd::dup2_stdin(&ctty).context("dup2 stdin")?;
        nix::unistd::dup2_stdout(&ctty).context("dup2 stdout")?;
        nix::unistd::dup2_stderr(&ctty).context("dup2 stderr")?;
    }

    drop_to_session(&user, uid, gid)?;
    let _ = chdir(home.as_str());

    let shell_c = CString::new(shell.clone()).context("shell cstring")?;
    let argv: Vec<CString> = match &command {
        Some(cmd) => vec![
            shell_c.clone(),
            CString::new("-c").unwrap(),
            CString::new(cmd.as_str()).context("command cstring")?,
        ],
        // Login shell: argv[0] = "-<basename>" is the classic login convention.
        None => {
            let base = shell.rsplit('/').next().unwrap_or(&shell);
            vec![CString::new(format!("-{base}")).context("argv0")?]
        }
    };

    // Build a clean, login-like environment explicitly (std::env::set_var is
    // `unsafe` in edition 2024; execve takes the env array directly).
    //
    // The helper controls these six vars; they are security-relevant (they
    // decide which account/home the shell runs as and its search PATH). PAM env
    // (from `pam_env`/`pam_systemd`/…, passed via `ENV_SESS_PAM_ENV`) is merged
    // in FIRST, then these overwrite any collision — helper-set values ALWAYS
    // win, so a hostile PAM module cannot redirect HOME/USER/SHELL/etc. Extra
    // PAM vars (XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS, …) pass through.
    let mut helper_env = login_env(&user, &home, &shell).to_vec();
    helper_env.push(("TERM", &term));

    let mut envp: Vec<CString> = Vec::new();
    // No-op in no-PAM builds (the var is absent) and for pubkey/first-slice paths
    // that don't open a session.
    if let Ok(encoded) = std::env::var(ipc::ENV_SESS_PAM_ENV) {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        for (k, v) in ipc::decode_pam_env(&encoded) {
            // Drop any PAM entry that would collide with a helper-controlled key.
            if helper_env
                .iter()
                .any(|(key, _)| k.as_bytes() == key.as_bytes())
            {
                continue;
            }
            let mut entry = k.into_vec();
            entry.push(b'=');
            entry.extend_from_slice(v.as_bytes());
            if let Ok(c) = CString::new(entry) {
                envp.push(c);
            }
        }
    }
    envp.extend(
        helper_env
            .into_iter()
            .map(|(k, v)| CString::new(format!("{k}={v}")).expect("env has no nul")),
    );

    execve(&shell_c, &argv, &envp)
        .context("exec shell")
        .map(|never| match never {})
}

/// The exit status is all that the client learns about a failed file operation.
/// Nobody sees the text of the error, which can contain names from the client.
fn exit_with_reason(result: Result<()>) -> Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) => std::process::exit(file_error(&error).status()),
    }
}

fn file_error(error: &anyhow::Error) -> FileError {
    if let Some(reason) = error.downcast_ref() {
        return *reason;
    }
    error
        .chain()
        .find_map(|cause| {
            let error = cause.downcast_ref::<std::io::Error>()?;
            let os = error.raw_os_error().map(FileError::Os);
            os.or_else(|| error.get_ref()?.downcast_ref().copied())
        })
        .unwrap_or(FileError::Other)
}

/// Become the authenticated user, in their home directory.
fn become_user() -> Result<()> {
    let uid = Uid::from_raw(ipc::env_u32(ipc::ENV_SESS_UID)?);
    let gid = Gid::from_raw(ipc::env_u32(ipc::ENV_SESS_GID)?);
    drop_to_session(&ipc::env(ipc::ENV_SESS_USER)?, uid, gid)?;
    let _ = chdir(ipc::env(ipc::ENV_SESS_HOME)?.as_str());
    Ok(())
}

/// Like [`become_user`], for a file operation. This must come before any access to
/// the requested path, so that the kernel applies the user's permissions.
fn become_file_user() -> Result<()> {
    become_user()?;
    let user = ipc::env(ipc::ENV_SESS_USER)?;
    let home = ipc::env(ipc::ENV_SESS_HOME)?;
    let shell = ipc::env(ipc::ENV_SESS_SHELL)?;
    ensure_shell_runs_commands(&user, &home, &shell).context(FileError::NoShell)
}

/// Refuse accounts whose shell runs nothing, such as `nologin`. OpenSSH does so
/// by running its file server through the shell, where output from startup files
/// can corrupt a transfer. Ask the shell separately instead.
fn ensure_shell_runs_commands(user: &str, home: &str, shell: &str) -> Result<()> {
    const REPLY: &str = "quish-shell-runs-commands";
    let output = std::process::Command::new(shell)
        .args(["-c", &format!("echo {REPLY}")])
        .env_clear()
        .envs(login_env(user, home, shell))
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .with_context(|| format!("running login shell {shell}"))?;
    let replied = output
        .stdout
        .windows(REPLY.len())
        .any(|part| part == REPLY.as_bytes());
    if !output.status.success() || !replied {
        bail!("login shell {shell} runs no commands; refusing file access for {user}");
    }
    Ok(())
}

/// Variables that every session gets, whatever PAM sets.
fn login_env<'a>(user: &'a str, home: &'a str, shell: &'a str) -> [(&'static str, &'a str); 5] {
    [
        ("HOME", home),
        ("USER", user),
        ("LOGNAME", user),
        ("SHELL", shell),
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    ]
}

/// Transfer-channel entry: drop to the target user, then open `path` and copy it
/// to stdout (the pipe the monitor handed the worker). The credential drop
/// happens BEFORE open() — identical ordering to the shell/exec path — so the
/// kernel enforces the *user's* permissions on the open, never root's or the
/// worker's. Only regular files are served (fstat refuses devices/FIFOs/etc.).
fn run_transfer_helper(path: String) -> Result<()> {
    become_file_user()?;

    // O_NONBLOCK so opening a FIFO/device/socket can't hang the helper; it is a
    // no-op on regular files. We fstat the opened fd and serve ONLY regular
    // files — everything else exits nonzero (→ terminal ExitStatus).
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
        .open(&path)
        .with_context(|| format!("open {path}"))?;
    let meta = file.metadata().context("fstat")?;
    if meta.is_dir() {
        return Err(FileError::Os(quish_proto::IS_DIRECTORY).into());
    }
    if !meta.file_type().is_file() {
        return Err(FileError::NotRegular.into());
    }

    let mut stdout = std::io::stdout().lock();
    std::io::copy(&mut file, &mut stdout).context("copy file to stdout")?;
    crate::channel::flush_writer(&mut stdout).context("flush stdout")?;
    Ok(())
}

/// Listing-channel entry: drop to the target user, then write the entries of the
/// directory `path` to stdout. The kernel enforces the *user's* permissions.
fn run_list_helper(path: String) -> Result<()> {
    use quish_proto::{DirEntry, EntryKind};
    use std::io::Write;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;

    become_file_user()?;

    let context = || format!("list {path}");
    let root = std::fs::metadata(&path).with_context(context)?;
    if !root.is_dir() {
        return Err(FileError::Os(quish_proto::NOT_DIRECTORY).into());
    }
    let entries = std::fs::read_dir(&path).with_context(context)?;
    let mut stdout = std::io::BufWriter::new(std::io::stdout().lock());
    let mut send = |name: Vec<u8>, meta: std::fs::Metadata| -> Result<()> {
        let kind = match meta.file_type() {
            ty if ty.is_file() => EntryKind::File,
            ty if ty.is_dir() => EntryKind::Directory,
            _ => EntryKind::Other,
        };
        let mode = meta.permissions().mode() & 0o777;
        stdout.write_all(&quish_proto::encode(&DirEntry { name, kind, mode })?)?;
        Ok(())
    };
    send(b".".to_vec(), root)?;
    for entry in entries {
        let entry = entry.with_context(context)?;
        // This does not follow links.
        match entry.metadata() {
            Ok(meta) => send(entry.file_name().into_vec(), meta)?,
            // Removed meanwhile.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(context),
        }
    }
    crate::channel::flush_writer(&mut stdout).context("flush stdout")?;
    Ok(())
}

/// Only the authenticated user may inspect, stage or publish the destination.
fn run_transfer_write_helper(path: String) -> Result<()> {
    let mode = ipc::env_u32(ipc::ENV_SESS_TRANSFER_MODE)?;
    become_file_user()?;

    crate::publication::replace(&path, mode, |file| {
        crate::upload::receive(std::io::stdin().lock(), file)
    })
    .context("receiving upload")
}

/// Mkdir-channel entry: drop to the target user, then create `path` (one
/// level; the client creates parents first). The credential drop happens
/// BEFORE mkdir() — identical ordering to the other helper modes — so the
/// kernel enforces the *user's* permissions. An existing directory at `path`
/// is success (idempotent re-upload); anything else is a nonzero exit.
fn run_mkdir_helper(path: String) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mode = ipc::env_u32(ipc::ENV_SESS_TRANSFER_MODE)?;
    become_file_user()?;

    match std::fs::DirBuilder::new().mode(mode).create(&path) {
        Ok(()) => Ok(()),
        Err(e)
            if e.kind() == std::io::ErrorKind::AlreadyExists
                && std::fs::metadata(&path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false) =>
        {
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("mkdir {path}")),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    #[test]
    fn reason_is_found_below_any_context() {
        use super::{Context, FileError, file_error};
        use std::io::Error;

        let os = |number| Error::from_raw_os_error(number);
        let check = |error: anyhow::Error, reason| {
            assert_eq!(file_error(&error), reason, "{error:#}");
            assert_eq!(file_error(&error.context("copying")), reason);
        };
        check(os(libc::ENOSPC).into(), FileError::Os(libc::ENOSPC));
        check(Error::other(FileError::Changed).into(), FileError::Changed);
        check(FileError::NotRegular.into(), FileError::NotRegular);
        check(anyhow::anyhow!("unknown"), FileError::Other);
        // A missing shell is not a missing file.
        let shell = Err::<(), _>(os(libc::ENOENT)).context(FileError::NoShell);
        check(shell.unwrap_err(), FileError::NoShell);
    }

    const CHILD: &str = "QUISH_TEST_FILTERED";

    /// The filter covers a whole process, so rerun the calling test in a child.
    fn filtered_child() -> Child {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                std::thread::current().name().unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let ready = BufReader::new(child.stdout.as_mut().unwrap())
            .lines()
            .any(|line| line.unwrap().ends_with("filtered"));
        assert!(ready, "child did not install the filter");
        child
    }

    fn install_in_child() -> bool {
        if std::env::var_os(CHILD).is_none() {
            return false;
        }
        nix::sys::prctl::set_no_new_privs().unwrap();
        super::install_seccomp(true).unwrap();
        println!("filtered");
        std::io::stdout().flush().unwrap();
        true
    }

    #[test]
    fn filter_survives_a_stop_during_a_timed_wait() {
        if install_in_child() {
            let (_tx, rx) = std::sync::mpsc::channel::<()>();
            rx.recv_timeout(Duration::from_secs(1)).unwrap_err();
            return;
        }
        use nix::sys::signal::{Signal, kill};
        let mut child = filtered_child();
        let pid = nix::unistd::Pid::from_raw(child.id() as i32);
        std::thread::sleep(Duration::from_millis(200));
        kill(pid, Signal::SIGSTOP).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        kill(pid, Signal::SIGCONT).unwrap();
        // Don't close its output early.
        std::io::copy(child.stdout.as_mut().unwrap(), &mut std::io::sink()).unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "{status}");
    }

    #[test]
    fn filter_kills_on_a_socket_outside_ip() {
        if install_in_child() {
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let _ = std::os::unix::net::UnixDatagram::unbound();
            return;
        }
        let status = filtered_child().wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGSYS));
    }
}
