//! The monitor: the root parent process. Owns the host private key (signs via a
//! proxy so it never reaches the worker), the auth registry (PAM + pubkey), and
//! session spawning. Re-execs the worker and serves its control + signing RPCs.

mod control;
mod identity;
mod sessions;
mod signing;

use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use base64::prelude::{BASE64_STANDARD, Engine};
use rustix::process;
use rustls::SignatureScheme;
use tokio_seqpacket::UnixSeqpacketListener;
use tracing::info;

use crate::ipc;
use control::serve_control;
use identity::{build_registry, host_identity};
pub(crate) use sessions::supervise_child;
use signing::spawn_sign_thread;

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
    let signing_key = quish_tls::PROVIDER
        .key_provider
        .load_private_key(key_der)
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
