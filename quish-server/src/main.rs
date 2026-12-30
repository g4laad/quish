//! `quishd` — the quish server.
//!
//! Runs in one of six process modes:
//!   * **monitor** (default): root parent; owns the host key + auth registry,
//!     re-execs and serves the worker (see `monitor`).
//!   * **worker** (`--internal-worker`): unprivileged chrooted child running all
//!     QUIC/TLS/HTTP/3 (see `worker.rs`).
//!   * **login check** (`--internal-check-login`): asks PAM about one login, so that
//!     no PAM module runs in the monitor (see `monitor/check.rs`).
//!   * **login helper** (`--internal-login-session`): root parent of one shell or
//!     command; holds its PAM session (see `monitor/login.rs`).
//!   * **session helper** (`--internal-run-session`): setuids to the target user
//!     and execs their shell, copies a file or carries a jump (see `privdrop.rs`).
//!   * **dev** (`--dev-insecure-user`): single process, in-process auth, no
//!     privilege drop — for root-free local e2e.

mod channel;
mod config;
mod ipc;
mod jump;
mod monitor;
mod nofile;
mod privdrop;
mod publication;
mod ratelimit;
mod registered_fd;
mod signproxy;
mod transport;
mod upload;
mod worker;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::Context;
use clap::Parser;
use quish_auth::{AuthBackend, DevInsecureBackend, Registry, pubkey::PubkeyBackend};
use ratelimit::PendingLimits;

/// Constant-time floor every auth failure is padded to (anti-enumeration). The PAM
/// rules of current distributions take up to 2.5 seconds to refuse a password.
pub(crate) const FAIL_DELAY: quish_auth::FailDelay = quish_auth::FailDelay {
    password: Duration::from_secs(4),
    other: Duration::from_secs(1),
};

/// Used without `RUST_LOG`. Both parts are needed to record logins.
const DEFAULT_LOG: &str = "quishd=info,quish_auth=info";

/// quish server (HTTP/3 remote shell).
#[derive(Parser, Debug)]
#[command(name = "quishd", version)]
struct Args {
    /// TOML config file (see dist/server.toml). CLI flags override its values.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// UDP address to listen on. [default: [::]:4433, or 127.0.0.1:4433 in dev mode]
    #[arg(long)]
    listen: Option<SocketAddr>,

    /// Secret request path; any other path gets a generic 404. [default: /quish]
    #[arg(long)]
    path: Option<String>,

    /// Dev mode: accept any password for this user, single process, no privilege
    /// drop — root-free local e2e. Refuses to run as root.
    #[arg(long, value_name = "USER")]
    dev_insecure_user: Option<String>,

    /// Dev mode only: also require a TOTP second factor after the dev password.
    /// The value is the shared secret (base32, RFC 4648). Turns on the
    /// challenge/2FA path for root-free local e2e.
    #[arg(long, value_name = "SECRET", requires = "dev_insecure_user")]
    dev_insecure_totp_secret: Option<String>,

    /// Require a per-user TOTP second factor (privsep mode). Each user's base32
    /// secret is read from `~/.config/quish/totp`. Needs the `pam` feature for
    /// the password first factor. Or set `totp = true` in the config file.
    #[arg(long)]
    totp: bool,

    /// Require TOTP after public-key login (also without PAM).
    #[arg(long)]
    pubkey_totp: bool,

    /// Chroot directory for the worker (privsep mode). [default: /run/quishd]
    #[arg(long)]
    privsep_dir: Option<String>,

    /// Unprivileged user the worker drops to (privsep mode). [default: quish]
    #[arg(long)]
    privsep_user: Option<String>,

    /// Create a new P-384 host key and sibling .crt, print the SHA-256 pin and exit.
    #[arg(long, value_name = "PATH", exclusive = true)]
    provision_host_key: Option<PathBuf>,

    /// Check the settings as a start would, then exit. Needs root. Opens no port and
    /// leaves a running server alone.
    #[arg(long, conflicts_with = "dev_insecure_user")]
    check_config: bool,

    /// Existing PKCS#8 DER host key with a sibling .crt (required outside dev mode).
    #[arg(long, value_name = "PATH")]
    host_key: Option<PathBuf>,

    /// Failed auth attempts tolerated per connection before further attempts get
    /// cheap 401s (connection stays up). [default: 6]
    #[arg(long)]
    max_auth_fails: Option<u32>,

    /// Absolute time for opening new channels after login, in seconds [default: 3600].
    #[arg(long)]
    admission_lifetime_secs: Option<std::num::NonZeroU32>,

    /// Enable local (`-L`) TCP port forwarding (loopback-only). OFF by default;
    /// this flag or `allow_forward = true` in the config file turns it on.
    #[arg(long)]
    allow_forward: bool,

    /// Enable remote (`-R`) TCP port forwarding (loopback-only). OFF by default;
    /// this flag or `allow_remote_forward = true` in the config file turns it on.
    #[arg(long)]
    allow_remote_forward: bool,

    /// Disable the worker's seccomp-bpf syscall filter (privsep mode only).
    /// Enforcing by default; use only to work around a kernel/glibc/tokio
    /// regression where the allowlist SIGSYS-kills the worker.
    #[arg(long)]
    no_seccomp: bool,

    /// Only these users may log in (repeatable). Empty = all authenticated
    /// users. `--deny-user` always wins. Or `allow_users = [...]` in the config.
    #[arg(long = "allow-user", value_name = "USER")]
    allow_users: Vec<String>,

    /// Refuse these users even if they authenticate (repeatable).
    #[arg(long = "deny-user", value_name = "USER")]
    deny_users: Vec<String>,

    /// Require a composite public-key proof for this user (repeatable).
    /// Overrides `require_composite_users = [...]` in the config.
    #[arg(long = "require-composite-user", value_name = "USER")]
    require_composite_users: Vec<String>,

    /// Internal: run as the privilege-dropped worker (spawned by the monitor).
    #[arg(long, hide = true)]
    internal_worker: bool,

    /// Internal: setuid to the target user and exec their shell.
    #[arg(long, hide = true)]
    internal_run_session: bool,
}

fn main() -> anyhow::Result<()> {
    let raw: Vec<String> = std::env::args().collect();
    if raw.iter().any(|a| a.starts_with("--internal-")) {
        // Linux named us after the `exe` link that started us.
        nix::sys::prctl::set_name(c"quishd")?;
    }
    // The session helper must exec before touching tokio/tracing/rustls.
    if raw.iter().any(|a| a == "--internal-run-session") {
        return privdrop::run_session_helper();
    }

    tracing_subscriber::fmt()
        // tracing-subscriber never tty-detects; without this, ANSI escapes land
        // in piped logs (journald, the e2e harness) and break `field=` parsing.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| DEFAULT_LOG.into()),
        )
        .init();

    #[cfg(feature = "pam")]
    if raw.iter().any(|a| a == "--internal-check-login") {
        return monitor::run_check_helper();
    }
    if raw.iter().any(|a| a == "--internal-login-session") {
        return monitor::run_login_helper();
    }

    let mut args = Args::parse();

    if let Some(path) = args.provision_host_key {
        println!("{}", monitor::provision(&path)?);
        return Ok(());
    }

    if args.internal_worker {
        return worker::run();
    }

    // Merge: CLI flag → config file → built-in default.
    let file = match &args.config {
        Some(p) => config::FileConfig::load(p)?,
        None => config::FileConfig::default(),
    };
    let check_config = args.check_config;
    let dev_user = args.dev_insecure_user.clone();
    let dev_totp_secret = args.dev_insecure_totp_secret.take();
    let settings = Settings::merge(args, file)?;
    if let Some(user) = dev_user {
        return run_dev(user, dev_totp_secret, settings);
    }
    let prepared = monitor::prepare(monitor::Config {
        listen: settings.listen,
        path: settings.path,
        chroot_dir: settings.privsep_dir,
        worker_user: settings.privsep_user,
        host_key: settings.host_key.context("production requires --host-key or host_key in config; provision a new identity separately with --provision-host-key")?,
        max_auth_fails: settings.max_auth_fails,
        admission_lifetime: settings.admission_lifetime,
        pending_limits: settings.pending_limits,
        max_connections_per_user: settings.max_connections_per_user,
        allow_forward: settings.allow_forward,
        allow_remote_forward: settings.allow_remote_forward,
        jump_targets: settings.jump_targets,
        no_seccomp: settings.no_seccomp,
        totp: settings.totp,
        pubkey_totp: settings.pubkey_totp,
        policy: settings.policy,
        oidc: settings.oidc,
    })?;
    if check_config {
        println!("configuration OK");
        return Ok(());
    }
    monitor::run(prepared)
}

/// Effective configuration: CLI flag, then config file, then built-in default.
struct Settings {
    listen: SocketAddr,
    path: String,
    privsep_dir: String,
    privsep_user: String,
    host_key: Option<PathBuf>,
    max_auth_fails: u32,
    admission_lifetime: Duration,
    pending_limits: PendingLimits,
    max_connections_per_user: u32,
    allow_forward: bool,
    allow_remote_forward: bool,
    jump_targets: jump::Targets,
    no_seccomp: bool,
    totp: bool,
    pubkey_totp: bool,
    policy: quish_auth::UserPolicy,
    oidc: Option<quish_auth::oidc::OidcConfig>,
}

impl Settings {
    fn merge(args: Args, file: config::FileConfig) -> anyhow::Result<Self> {
        let path = args
            .path
            .or(file.path)
            .unwrap_or_else(|| quish_proto::DEFAULT_PATH.to_string());
        config::check_path(&path)?;
        let pubkey_totp = args.pubkey_totp || file.pubkey_totp.unwrap_or(false);
        anyhow::ensure!(
            !pubkey_totp || file.oidc.is_none(),
            "remove [oidc] before enabling pubkey_totp: bearer tokens cannot satisfy key MFA"
        );
        let defaults = PendingLimits::default();
        let pending_limits = PendingLimits {
            per_source: file.max_pending_per_source.unwrap_or(defaults.per_source),
            per_site: file.max_pending_per_site.unwrap_or(defaults.per_site),
            total: file.max_pending.unwrap_or(defaults.total),
        };
        let max_connections_per_user = file
            .max_connections_per_user
            .unwrap_or(monitor::DEFAULT_MAX_CONNECTIONS_PER_USER);
        for (name, limit) in [
            ("max_pending_per_source", pending_limits.per_source),
            ("max_pending_per_site", pending_limits.per_site),
            ("max_pending", pending_limits.total),
            ("max_connections_per_user", max_connections_per_user),
        ] {
            anyhow::ensure!(limit > 0, "{name} must be at least 1");
        }
        anyhow::ensure!(
            pending_limits.per_source <= pending_limits.total,
            "max_pending_per_source ({}) must not exceed max_pending ({})",
            pending_limits.per_source,
            pending_limits.total
        );
        // Lists replace each other as a whole.
        let users = |flags: Vec<String>, file: Option<Vec<String>>| {
            if flags.is_empty() {
                file.unwrap_or_default()
            } else {
                flags
            }
        };
        // Dev mode accepts any password, so exposing it takes an explicit address.
        let default_ip: IpAddr = if args.dev_insecure_user.is_some() {
            Ipv4Addr::LOCALHOST.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        Ok(Self {
            listen: args
                .listen
                .or(file.listen)
                .unwrap_or_else(|| (default_ip, 4433).into()),
            path,
            privsep_dir: args
                .privsep_dir
                .or(file.privsep_dir)
                .unwrap_or_else(|| "/run/quishd".to_string()),
            privsep_user: args
                .privsep_user
                .or(file.privsep_user)
                .unwrap_or_else(|| "quish".to_string()),
            host_key: args.host_key.or(file.host_key),
            max_auth_fails: args
                .max_auth_fails
                .or(file.max_auth_fails)
                .unwrap_or(transport::DEFAULT_MAX_AUTH_FAILS),
            admission_lifetime: Duration::from_secs(
                args.admission_lifetime_secs
                    .or(file.admission_lifetime_secs)
                    .map_or(3600, |secs| u64::from(secs.get())),
            ),
            pending_limits,
            max_connections_per_user,
            allow_forward: args.allow_forward || file.allow_forward.unwrap_or(false),
            allow_remote_forward: args.allow_remote_forward
                || file.allow_remote_forward.unwrap_or(false),
            jump_targets: jump::Targets::parse(file.allow_jump_to.unwrap_or_default())?,
            no_seccomp: args.no_seccomp || file.no_seccomp.unwrap_or(false),
            totp: args.totp || file.totp.unwrap_or(false),
            pubkey_totp,
            policy: quish_auth::UserPolicy {
                allow_users: users(args.allow_users, file.allow_users),
                deny_users: users(args.deny_users, file.deny_users),
                require_composite_users: users(
                    args.require_composite_users,
                    file.require_composite_users,
                ),
            },
            oidc: file
                .oidc
                .map(config::OidcConfig::into_backend)
                .transpose()?,
        })
    }
}

/// Single-process dev server: in-process registry + local session spawning.
fn run_dev(
    dev_user: String,
    dev_totp_secret: Option<String>,
    settings: Settings,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !nix::unistd::geteuid().is_root(),
        "dev mode accepts any password, so it refuses to run as root; run it as a normal user"
    );
    anyhow::ensure!(
        !settings.totp,
        "totp requires PAM in production; use --dev-insecure-totp-secret in dev mode"
    );
    use quish_auth::totp::{Secret, TotpBackend, Verifier};
    nofile::raise();
    let mut password: Box<dyn AuthBackend> = Box::new(DevInsecureBackend::new(dev_user));
    let mut pubkey: Box<dyn AuthBackend> = Box::new(PubkeyBackend::new(authorized_keys_path()?));
    if let Some(record) = dev_totp_secret {
        let secret = Secret::parse(&record).context("invalid --dev-insecure-totp-secret")?;
        let verifier = Verifier::new(move |_| Some(secret.clone()));
        password = Box::new(TotpBackend::new(password, verifier.clone()));
        if settings.pubkey_totp {
            pubkey = Box::new(TotpBackend::new(pubkey, verifier));
        }
    } else {
        anyhow::ensure!(
            !settings.pubkey_totp,
            "dev pubkey_totp requires --dev-insecure-totp-secret"
        );
    }
    let mut backends = vec![password, pubkey];
    if let Some(oidc) = settings.oidc {
        backends.push(Box::new(quish_auth::oidc::OidcBackend::new(oidc)));
    }
    let registry = Arc::new(Registry::new(backends, FAIL_DELAY, settings.policy));
    let backend = Arc::new(transport::Backend::Dev {
        registry,
        challenges: transport::ChallengeStore::default(),
        admission_lifetime: settings.admission_lifetime,
        jump_targets: settings.jump_targets,
    });
    let forwards =
        channel::ForwardManager::new(settings.allow_forward, settings.allow_remote_forward);

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            let endpoint = transport::dev_endpoint(settings.listen)?;
            transport::run(
                endpoint,
                settings.path,
                backend,
                settings.max_auth_fails,
                settings.pending_limits,
                forwards,
            )
            .await
        })
}

fn authorized_keys_path() -> anyhow::Result<PathBuf> {
    let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME not set"))?;
    Ok(PathBuf::from(home).join(".config/quish/authorized_keys"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(flags: &[&str], file: &str) -> anyhow::Result<Settings> {
        let args = Args::parse_from([&["quishd"], flags].concat());
        Settings::merge(args, toml::from_str(file).unwrap())
    }

    #[test]
    fn flags_override_the_file_and_the_file_overrides_defaults() {
        let file = r#"
            path = "/file"
            max_auth_fails = 2
            allow_forward = true
            deny_users = ["root", "bob"]
            allow_users = ["alice"]
        "#;
        let merged = settings(&["--path", "/flag", "--deny-user", "eve"], file).unwrap();
        assert_eq!(merged.path, "/flag");
        assert_eq!(merged.max_auth_fails, 2);
        assert!(merged.allow_forward && !merged.allow_remote_forward);
        // A list from flags replaces the whole list from the file.
        assert_eq!(merged.policy.deny_users, ["eve"]);
        assert_eq!(merged.policy.allow_users, ["alice"]);
        assert_eq!(merged.admission_lifetime, Duration::from_secs(3600));
        assert_eq!(merged.listen, "[::]:4433".parse().unwrap());
    }

    #[test]
    fn dev_mode_listens_beyond_this_machine_only_on_request() {
        let listen = |flags: &[&str], file| {
            let dev = [&["--dev-insecure-user", "alice"], flags].concat();
            settings(&dev, file).unwrap().listen.to_string()
        };
        assert_eq!(listen(&[], ""), "127.0.0.1:4433");
        assert_eq!(listen(&[], "listen = '[::]:443'"), "[::]:443");
        assert_eq!(listen(&["--listen", "0.0.0.0:1"], ""), "0.0.0.0:1");
    }

    #[test]
    fn only_a_production_start_can_be_checked() {
        let parse = |flags: &[&str]| Args::try_parse_from([&["quishd"], flags].concat());
        assert!(parse(&["--check-config", "--host-key", "k", "--totp"]).is_ok());
        assert!(parse(&["--check-config", "--dev-insecure-user", "alice"]).is_err());
        assert!(parse(&["--check-config", "--provision-host-key", "k"]).is_err());
    }

    #[test]
    fn unusable_combinations_are_refused() {
        assert!(settings(&["--path", "quish"], "").is_err());
        let oidc = "[oidc]\nissuer='i'\naudience='a'\njwks_file='/nonexistent'";
        let error = settings(&["--pubkey-totp"], oidc).err().unwrap();
        assert!(error.to_string().contains("remove [oidc]"), "{error}");
    }

    #[test]
    fn connection_limits_are_checked_before_the_worker_starts() {
        let merged = settings(&[], "").unwrap();
        let defaults = (merged.pending_limits, merged.max_connections_per_user);
        assert_eq!(defaults, (PendingLimits::default(), 256));

        let file = "max_pending_per_source = 100\nmax_pending_per_site = 200\n\
                    max_pending = 1000\nmax_connections_per_user = 5";
        let merged = settings(&[], file).unwrap();
        let expected = PendingLimits {
            per_source: 100,
            per_site: 200,
            total: 1000,
        };
        assert_eq!(merged.pending_limits, expected);
        assert_eq!(merged.max_connections_per_user, 5);

        for name in [
            "max_pending_per_source",
            "max_pending_per_site",
            "max_pending",
            "max_connections_per_user",
        ] {
            let error = settings(&[], &format!("{name} = 0")).err().unwrap();
            assert_eq!(error.to_string(), format!("{name} must be at least 1"));
        }
        assert!(settings(&[], "max_pending_per_source = 512").is_ok());
        assert!(settings(&[], "max_pending_per_source = 513").is_err());
    }
}
