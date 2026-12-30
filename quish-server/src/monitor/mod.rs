//! The monitor: the root parent process. Owns the host private key (signs via a
//! proxy so it never reaches the worker), the auth registry, and session spawning.
//! Re-execs the worker and serves its control + signing RPCs. PAM modules run only
//! in helper processes (see `check` and `login`).

mod attempts;
#[cfg(any(feature = "pam", test))]
mod check;
mod control;
mod identity;
mod login;
mod lookups;
mod sessions;
mod signing;

use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::prelude::{BASE64_STANDARD, Engine};
use quish_auth::AccountRegistry;
use rustix::process;
use tokio_seqpacket::UnixSeqpacketListener;
use tracing::info;

use crate::ipc;
use crate::ratelimit::PendingLimits;
#[cfg(feature = "pam")]
pub(crate) use check::run_check_helper;
pub(crate) use control::DEFAULT_MAX_CONNECTIONS_PER_USER;
use control::serve_control;
use identity::{HostIdentity, build_registry, host_identity};
pub(crate) use identity::{generate_identity, provision};
pub(crate) use login::run_login_helper;
pub(crate) use sessions::{spawn_local, supervise_child};
use signing::spawn_sign_thread;

/// Monitor configuration, from CLI/args.
pub struct Config {
    pub listen: SocketAddr,
    pub path: String,
    pub chroot_dir: String,
    pub worker_user: String,
    pub host_key: PathBuf,
    pub max_auth_fails: u32,
    pub admission_lifetime: std::time::Duration,
    pub pending_limits: PendingLimits,
    pub max_connections_per_user: u32,
    pub allow_forward: bool,
    pub allow_remote_forward: bool,
    pub jump_targets: crate::jump::Targets,
    pub no_seccomp: bool,
    pub totp: bool,
    pub pubkey_totp: bool,
    pub policy: quish_auth::UserPolicy,
    pub oidc: Option<quish_auth::oidc::OidcConfig>,
}

/// A configuration that passed every check a start makes before it opens the port.
pub struct Prepared {
    cfg: Config,
    identity: HostIdentity,
    registry: Arc<AccountRegistry>,
}

/// Check the configuration and load what the monitor needs. `--check-config` runs
/// only this, so it must not change or create anything, nor contact a running
/// server.
pub fn prepare(mut cfg: Config) -> Result<Prepared> {
    anyhow::ensure!(
        nix::unistd::geteuid().is_root(),
        "quishd must run as root: it reads the host key and starts sessions as other users"
    );
    let identity = host_identity(&cfg.host_key)?;
    crate::privdrop::worker_account(&cfg.worker_user)?;
    #[cfg(feature = "pam")]
    if !["/etc/pam.d/quish", "/usr/lib/pam.d/quish"]
        .iter()
        .any(|policy| Path::new(policy).exists())
    {
        tracing::warn!(
            "no PAM policy /etc/pam.d/quish; PAM uses its policy for other services, which \
             often refuses every login"
        );
    }
    let policy = std::mem::take(&mut cfg.policy);
    let registry = build_registry(cfg.totp, cfg.pubkey_totp, policy, cfg.oidc.take())?;
    Ok(Prepared {
        cfg,
        identity,
        registry,
    })
}

/// Run the monitor: wire up sockets, launch the worker, and serve RPCs until it
/// exits.
pub fn run(prepared: Prepared) -> Result<()> {
    let Prepared {
        cfg,
        identity,
        registry,
    } = prepared;
    let scheme = identity.signer.scheme();
    let fingerprint = quish_proto::cert_fingerprint(&identity.cert);
    info!(%fingerprint, ?scheme, "host certificate SHA-256");
    crate::nofile::raise();

    // Root-only socket dir: a sibling of the chroot dir so it isn't exposed inside
    // the chroot. Created exclusively (fails if it already exists) so a local
    // attacker can't pre-create it and own the path our sockets live in.
    let sock_dir = socket_dir_for(&cfg.chroot_dir);
    prepare_socket_dir(&sock_dir)?;
    let ctrl_path = sock_dir.join("ctrl");
    let sign_path = sock_dir.join("sign");

    // Signing channel: blocking UnixListener; a thread signs with the host key.
    let sign_listener = UnixListener::bind(&sign_path).context("bind sign socket")?;
    spawn_sign_thread(sign_listener, identity.signer);

    // Everything below needs the reactor (seqpacket listener registers with it).
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async move {
        let ctrl_listener = UnixSeqpacketListener::bind(&ctrl_path).context("bind ctrl socket")?;

        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;

        // Re-exec the worker with everything it needs.
        let worker = sessions::own_program("--internal-worker")
            .env(ipc::ENV_CTRL_PATH, &ctrl_path)
            .env(ipc::ENV_SIGN_PATH, &sign_path)
            .env(ipc::ENV_LISTEN, cfg.listen.to_string())
            .env(ipc::ENV_PATH, &cfg.path)
            .env(ipc::ENV_CHROOT, &cfg.chroot_dir)
            .env(ipc::ENV_USER, &cfg.worker_user)
            .env(ipc::ENV_SIGN_SCHEME, u16::from(scheme).to_string())
            .env(ipc::ENV_MAX_AUTH_FAILS, cfg.max_auth_fails.to_string())
            .env(
                ipc::ENV_MAX_PENDING_PER_SOURCE,
                cfg.pending_limits.per_source.to_string(),
            )
            .env(
                ipc::ENV_MAX_PENDING_PER_SITE,
                cfg.pending_limits.per_site.to_string(),
            )
            .env(ipc::ENV_MAX_PENDING, cfg.pending_limits.total.to_string())
            .env(ipc::ENV_ALLOW_FORWARD, cfg.allow_forward.to_string())
            .env(
                ipc::ENV_ALLOW_REMOTE_FORWARD,
                cfg.allow_remote_forward.to_string(),
            )
            .env(ipc::ENV_NO_SECCOMP, cfg.no_seccomp.to_string())
            .env(ipc::ENV_CERT, BASE64_STANDARD.encode(identity.cert))
            .spawn()
            .context("spawning worker")?;
        info!(pid = worker.id(), "worker started");

        let mut worker = worker;
        // Returning from the control loop (including send/recv errors) drops every
        // session sender. Each login helper then ends its session and closes PAM.
        // Drain even supervisors already detached by a Close or Terminate.
        let sessions = tokio::task::LocalSet::new();
        let pid = process::Pid::from_child(&worker);
        let result = sessions.run_until(async {
            tokio::select! {
                // Terminal Ctrl-C also kills the worker. Prefer the clean exit.
                biased;
                _ = term.recv() => Ok(()),
                _ = interrupt.recv() => Ok(()),
                result = serve_control(ctrl_listener, registry, pid, cfg.admission_lifetime, cfg.max_connections_per_user, cfg.jump_targets) => result,
            }
        }).await;
        // Closing control revokes all sessions. Let the worker send QUIC
        // CONNECTION_CLOSE, but never trust it to exit voluntarily.
        let stop_worker = async {
            if !matches!(
                tokio::time::timeout(std::time::Duration::from_secs(2), sessions::observe_exit(pid)).await,
                Ok(Ok(()))
            ) {
                let _ = worker.kill();
            }
        };
        tokio::join!(sessions, stop_worker);
        let _ = worker.wait();
        result
    });

    let _ = std::fs::remove_dir_all(&sock_dir);
    // The sessions have ended. Dropping the runtime would also wait for logins and
    // account lookups that block, maybe for good, and delay the service's restart.
    rt.shutdown_background();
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
