//! `quish` — the client CLI.
//!
//! Verify the server over QUIC, log in once, then use independent WebTransport
//! streams as channels for shell, exec, forwarding and file transfers.

mod agent;
mod config;
mod connect;
mod connection;
mod cp;
mod escape;
mod forward;
mod identity;
mod jump;
mod known_hosts;
mod mux;
mod prompt;
mod signals;
mod terminal;

use std::{path::Path, time::Duration};

use anyhow::{Context, Result, bail};
use clap::Parser;
use quish_auth::totp::{self, Algorithm as TotpAlgorithm};
use quish_client::Connection;
use quish_proto::{ChannelMessage, ChannelOpen};
use tokio::io::AsyncWriteExt;
use tracing::warn;

use escape::Escape;
use forward::Forwards;

/// quish client (HTTP/3 remote shell).
#[derive(Parser, Debug)]
#[command(name = "quish", version, args_conflicts_with_subcommands = true)]
struct Args {
    #[command(subcommand)]
    action: Option<Command>,
    #[command(flatten)]
    connect: ConnectArgs,
}

#[derive(clap::Args, Debug)]
struct ConnectArgs {
    /// Target as `[user@]host[:port][/path]`.
    target: Option<String>,
    #[command(flatten)]
    mux: mux::Options,

    /// OpenSSH composite, ECDSA P-384 or Ed25519 private key, or the .pub file of a key
    /// that your SSH agent holds. Wins over an OIDC token in
    /// `QUISH_OIDC_TOKEN`, which wins over a configured identity. Without any of these,
    /// password auth is used (prompted, or read from `QUISH_PASSWORD`).
    #[arg(short, long)]
    identity: Option<std::path::PathBuf>,

    /// Local forward: `-L [bind:]lport:rhost:rport` (repeatable). `rhost:rport`
    /// is opened on the server; connections to the local port are tunneled to it.
    #[arg(short = 'L', long = "local-forward")]
    local_forward: Vec<String>,

    /// Remote forward: `-R [bind:]rport:lhost:lport` (repeatable). Asks the
    /// server to bind `rport` (loopback-only); each inbound connection is
    /// tunneled back and dialed to `lhost:lport` on this client. Requires the
    /// server's `--allow-remote-forward`.
    #[arg(short = 'R', long = "remote-forward")]
    remote_forward: Vec<String>,

    /// Give the command a terminal, for programs such as `sudo` and `vim`. Its error
    /// output arrives mixed with its output. Needs a terminal here, too, and quishd
    /// 0.5.0 or newer. A shell on a terminal always has one.
    #[arg(short, long)]
    terminal: bool,

    /// Character for the escape sequences on a terminal, or `none`. At the start of
    /// a line, `~.` disconnects even if the server does not answer, `~~` sends `~`
    /// and `~?` lists them. [default: ~]
    #[arg(short, long, value_name = "CHAR")]
    escape: Option<Escape>,

    /// Go through another server, `[user@]host[:port][/path]` or an alias. It carries
    /// the encrypted connection but cannot read it, and its settings must allow the
    /// target. `none` ignores a configured one.
    #[arg(short = 'J', long, value_name = "HOST")]
    jump: Option<String>,

    /// Run no shell or command: only forward ports until interrupted.
    #[arg(short = 'N', long, conflicts_with_all = ["command", "terminal"])]
    no_command: bool,

    /// Command to run (empty = interactive shell). Forwards run alongside it.
    #[arg(trailing_var_arg = true)]
    command: Vec<String>,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Manage local shared logins without opening a network connection.
    Control {
        #[command(subcommand)]
        action: mux::Control,
    },
    /// Manage SHA-256 pins of the complete DER server certificate.
    KnownHosts {
        #[command(subcommand)]
        action: known_hosts::Action,
    },
    /// Copy a file or folder to/from a server (scp-like). Exactly one of
    /// SRC/DST is remote (`[user@]host:path`). Folders are copied recursively;
    /// symlinks in them are skipped, never followed.
    ///
    /// Progress and totals appear only on terminal stderr. Uploads require
    /// upload-end on both peers; older peers can still download. Each file
    /// replaces its destination by rename, requiring directory write access.
    /// Existing hard links keep the old contents. Check the destination before
    /// retrying an upload whose outcome is unknown.
    Cp(cp::CpArgs),
    /// Generate an OpenSSH identity and print the authorized_keys line to
    /// install on the server. Neither the private key nor its .pub file may exist.
    /// Asks for a passphrase to encrypt the private key with. Without a terminal,
    /// the key is not encrypted.
    Keygen {
        /// Key algorithm.
        #[arg(short = 't', long = "type", value_enum, default_value_t = KeyType::MlDsa44Ed25519)]
        key_type: KeyType,
        /// Private key path under ~/.config/quish by default: id_mldsa44_ed25519,
        /// id_ecdsa_p384 or id_ed25519, depending on key type.
        #[arg(short, long)]
        output: Option<std::path::PathBuf>,
        /// Key comment. [default: user@host]
        #[arg(short, long)]
        comment: Option<String>,
        /// Do not ask for a passphrase. Anyone who copies the private key can then use it.
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Generate a TOTP second-factor secret: prints the base32 secret, an
    /// otpauth:// URI, a QR code, and where to install it server-side.
    Totp {
        #[command(subcommand)]
        action: TotpAction,
    },
    /// Print a completion script for your shell. The packages install these
    /// for bash, zsh and fish.
    Completions { shell: clap_complete::Shell },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum KeyType {
    #[value(name = "mldsa44-ed25519")]
    MlDsa44Ed25519,
    P384,
    Ed25519,
}

#[derive(clap::Subcommand, Debug)]
enum TotpAction {
    /// Generate a fresh secret for USER on HOST (labels the authenticator entry).
    Generate {
        user: String,
        host: String,
        /// HMAC digest: sha1 or sha256. Check your app supports it before enabling MFA.
        #[arg(long, default_value = "sha1")]
        algorithm: TotpAlgorithm,
    },
}

/// Parsed connection target.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Target {
    pub(crate) user: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}

/// A parsed target with CLI *explicitness* preserved: a `None` field means "not
/// given on the CLI", so a config-file value can win in [`resolve_target`]. The
/// built-in defaults (`whoami()`, port 4433, `DEFAULT_PATH`) are applied there,
/// after alias resolution — never here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawTarget {
    pub(crate) user: Option<String>,
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
    pub(crate) path: Option<String>,
}

fn parse_target(s: &str) -> Result<RawTarget> {
    let (user, rest) = match s.split_once('@') {
        Some((u, r)) if !u.contains('/') => (Some(u.to_string()), r),
        _ => (None, s),
    };
    // Path is everything from the first '/'; the rest is host[:port].
    let (hostport, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, Some(format!("/{p}"))),
        None => (rest, None),
    };
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        // Bracketed IPv6: [addr] or [addr]:port
        let (addr, after) = rest
            .split_once(']')
            .context("missing closing ']' in IPv6 target")?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().context("invalid port")?),
            None if after.is_empty() => None,
            None => bail!("unexpected text after ']' in target `{s}`"),
        };
        (addr.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if h.contains(':') {
            // Bare IPv6 literal (multiple colons, no brackets): no port present.
            (hostport.to_string(), None)
        } else {
            (h.to_string(), Some(p.parse().context("invalid port")?))
        }
    } else {
        (hostport.to_string(), None)
    };
    if host.is_empty() {
        bail!("missing host in target `{s}`");
    }
    Ok(RawTarget {
        user,
        host,
        port,
        path,
    })
}

/// A `RawTarget` merged with the config file: the connection `Target` plus the
/// config-derived identity and forward lists. The CLI `-i` flag and `-L`/`-R`
/// specs are layered on by the caller (they win / append respectively).
pub(crate) struct Resolved {
    pub(crate) target: Target,
    /// Block identity → `[defaults]` identity, still unexpanded (`~/` intact).
    configured_identity: Option<String>,
    escape: Option<Escape>,
    /// The jump host of the block.
    configured_jump: Option<String>,
    pub(crate) local_forward: Vec<String>,
    pub(crate) remote_forward: Vec<String>,
}

impl Resolved {
    /// What to log in with, given the `-i` flag.
    pub(crate) fn source(&self, flag: Option<&Path>) -> Result<mux::Source> {
        mux::Source::select(flag, self.configured_identity.as_deref())
    }

    /// The server to go through, given the `-J` flag. It is logged in to as its own
    /// host block says: the flags and environment variables are for the target.
    pub(crate) fn jump(
        &self,
        flag: Option<&str>,
        cfg: &config::ClientConfig,
    ) -> Result<Option<mux::Hop>> {
        let jump = flag.or(self.configured_jump.as_deref());
        let Some(jump) = jump.filter(|jump| *jump != "none") else {
            return Ok(None);
        };
        anyhow::ensure!(
            !jump.contains(','),
            "only one jump host is supported, not `{jump}`"
        );
        let raw = parse_target(jump).context("jump host")?;
        let options = mux::Options::default().resolve(&raw.host, cfg);
        let resolved = resolve_target(raw, cfg).context("jump host")?;
        anyhow::ensure!(
            resolved.configured_jump.is_none_or(|other| other == "none"),
            "the jump host `{jump}` has a jump host itself; only one is supported"
        );
        Ok(Some(mux::Hop {
            target: resolved.target,
            source: mux::Source::choose(None, None, resolved.configured_identity.as_deref())?,
            options,
        }))
    }
}

/// Apply the merge matrix (see `config.rs`): a case-sensitive `[hosts.<token>]`
/// lookup on the bare host token, then field-by-field precedence
/// (CLI → block → `[defaults]`/built-in). A miss means the token is a literal
/// host and only `[defaults]` applies.
pub(crate) fn resolve_target(raw: RawTarget, cfg: &config::ClientConfig) -> Result<Resolved> {
    let block = cfg.hosts.get(&raw.host);
    let host = block
        .map(|b| b.host.clone())
        .unwrap_or_else(|| raw.host.clone());
    let user = match raw.user.or_else(|| block.and_then(|b| b.user.clone())) {
        Some(user) => user,
        None => whoami().context("no user to log in as; use user@host")?,
    };
    let port = raw
        .port
        .or_else(|| block.and_then(|b| b.port))
        .unwrap_or(4433);
    let path = raw
        .path
        .or_else(|| block.and_then(|b| b.path.clone()))
        .unwrap_or_else(|| quish_proto::DEFAULT_PATH.to_string());
    anyhow::ensure!(
        path.starts_with('/'),
        "secret path `{path}` must start with '/'"
    );
    let configured_identity = block
        .and_then(|b| b.identity.clone())
        .or_else(|| cfg.defaults.identity.clone());
    let escape = block.and_then(|b| b.escape).or(cfg.defaults.escape);
    let configured_jump = block.and_then(|b| b.jump.clone());
    let local_forward = block.map(|b| b.local_forward.clone()).unwrap_or_default();
    let remote_forward = block.map(|b| b.remote_forward.clone()).unwrap_or_default();
    Ok(Resolved {
        target: Target {
            user,
            host,
            port,
            path,
        },
        configured_identity,
        escape,
        configured_jump,
        local_forward,
        remote_forward,
    })
}

fn whoami() -> Result<String> {
    local_user(std::env::var("USER").ok(), nix::unistd::geteuid())
}

/// `$USER`, or the account that runs this process. Never guess a name: it
/// decides whose password or key goes to the server.
fn local_user(name: Option<String>, uid: nix::unistd::Uid) -> Result<String> {
    if let Some(name) = name.filter(|name| !name.is_empty()) {
        return Ok(name);
    }
    let account = nix::unistd::User::from_uid(uid)
        .with_context(|| format!("USER is not set and looking up UID {uid} failed"))?
        .with_context(|| format!("USER is not set and UID {uid} has no account name"))?;
    Ok(account.name)
}

async fn run_keygen(
    key_type: KeyType,
    output: Option<std::path::PathBuf>,
    comment: Option<String>,
    no_passphrase: bool,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    use quish_auth::pubkey::{KeyAlgorithm, generate_keypair};

    let (algorithm, filename) = match key_type {
        KeyType::MlDsa44Ed25519 => (KeyAlgorithm::MlDsa44Ed25519, "id_mldsa44_ed25519"),
        KeyType::P384 => (KeyAlgorithm::P384, "id_ecdsa_p384"),
        KeyType::Ed25519 => (KeyAlgorithm::Ed25519, "id_ed25519"),
    };
    let output = match output {
        Some(p) => p,
        None => {
            let home = std::env::var_os("HOME").context("HOME not set")?;
            std::path::PathBuf::from(home)
                .join(".config/quish")
                .join(filename)
        }
    };
    let comment = match comment {
        Some(comment) => comment,
        None => {
            let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "quish".into());
            let user = whoami().context("no default key comment; use --comment")?;
            format!("{user}@{host}")
        }
    };

    // Ask before creating any file, so that Ctrl-C leaves nothing behind.
    let passphrase = if no_passphrase {
        None
    } else {
        identity::new_passphrase().await?
    };
    let passphrase = passphrase.as_ref().map(|passphrase| passphrase.as_str());
    let (pem, pub_line) = generate_keypair(&comment, algorithm, passphrase)?;

    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }

    let mut pub_os = output.as_os_str().to_owned();
    pub_os.push(".pub");
    let pub_path = std::path::PathBuf::from(pub_os);

    // Reserve both names exclusively before writing any key material.
    let create = |path: &std::path::Path, mode| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .with_context(|| format!("creating {} (refusing to overwrite)", path.display()))
    };
    let cleanup = |path: &std::path::Path| {
        if let Err(err) = std::fs::remove_file(path) {
            warn!("could not remove incomplete key {}: {err}", path.display());
        }
    };
    let mut public = create(&pub_path, 0o644)?;
    let mut private = create(&output, 0o600).inspect_err(|_| cleanup(&pub_path))?;
    private
        .write_all(pem.as_bytes())
        .with_context(|| format!("writing {}", output.display()))
        .and_then(|()| {
            writeln!(public, "{pub_line}")
                .with_context(|| format!("writing {}", pub_path.display()))
        })
        .inspect_err(|_| {
            cleanup(&output);
            cleanup(&pub_path);
        })?;

    println!("{pub_line}");
    println!();
    println!("Wrote private key to {} (mode 0600)", output.display());
    println!("Wrote public key to  {} (mode 0644)", pub_path.display());
    println!();
    println!("To authorize this key, append the public line above to the target");
    println!("user's server-side ~<user>/.config/quish/authorized_keys. No group or other");
    println!("user may have write access to that file or its directories. Then connect:");
    println!("  quish -i {} user@host", output.display());
    Ok(())
}

/// Keep the account label separate from the URI's provisioning parameters.
fn otpauth_uri(user: &str, host: &str, b32: &str, algorithm: TotpAlgorithm) -> String {
    use std::fmt::Write;

    let mut uri = String::from("otpauth://totp/quish:");
    for byte in user
        .bytes()
        .chain(std::iter::once(b'@'))
        .chain(host.bytes())
    {
        if byte.is_ascii_alphanumeric() || b"-._~@".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    let digest = match algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
    };
    write!(
        uri,
        "?secret={b32}&issuer=quish&algorithm={digest}&digits={}&period={}",
        totp::DIGITS,
        totp::STEP_SECS
    )
    .expect("writing to a String cannot fail");
    uri
}

/// `quish totp generate`: mint a fresh second-factor secret and print it (base32),
/// its `otpauth://` URI, a terminal QR code, the current code, and server-side
/// install instructions. The secret goes to stdout only — never logged, never
/// written to a client-side file. Synchronous — no runtime.
fn run_totp(action: TotpAction) -> Result<()> {
    match action {
        TotpAction::Generate {
            user,
            host,
            algorithm,
        } => {
            let secret = totp::Secret::generate(algorithm).context("generating TOTP secret")?;
            let b32 = secret.base32();
            let uri = otpauth_uri(&user, &host, &b32, algorithm);

            println!("secret: {}:{b32}", algorithm.tag());
            println!("{uri}");
            let qr = qrcode::QrCode::new(&uri)
                .map_err(|e| anyhow::anyhow!("building QR code: {e}"))?
                .render::<qrcode::render::unicode::Dense1x2>()
                .build();
            println!("{qr}");
            println!("current code: {:06}", secret.current_code());
            println!();
            println!("Check that your app shows the same code. Install the entire");
            println!("{}:BASE32 value above on the server at", algorithm.tag());
            println!("  ~{user}/.config/quish/totp   (mode 0600)");
            println!("Verify recovery access before requiring TOTP for the login method.");
            Ok(())
        }
    }
}

fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--internal-master")) {
        std::process::exit(i32::from(mux::master().is_err()));
    }
    if let Err(error) = cli() {
        let ended = error.downcast_ref::<signals::Ended>();
        if ended != Some(&signals::INT) {
            let error = terminal::printable(&format!("{error:#}"));
            terminal::notice(format_args!("{error}"));
        }
        if let Some(ended) = ended {
            std::process::exit(ended.status());
        }
        std::process::exit(1);
    }
}

/// Run `work`, then give blocking calls that outlived it up to `grace`. A write
/// to a full pipe or a name lookup may never return.
fn block_on<T>(work: impl Future<Output = Result<T>>, grace: Duration) -> Result<T> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(work);
    runtime.shutdown_timeout(grace);
    result
}

fn cli() -> Result<()> {
    // Logs go to stderr and stay quiet by default: stdout is the remote channel's
    // stdout (piping `quish host cmd > file` must yield clean output).
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "quish=warn".into()),
        )
        .init();

    let args = Args::parse();

    match args.action {
        Some(Command::Control { action }) => return action.run(),
        Some(Command::KnownHosts { action }) => return action.run(),
        Some(Command::Cp(a)) => {
            // An abandoned download removes its staging file in this time.
            std::process::exit(block_on(cp::run_cp(a), Duration::from_secs(5))?);
        }
        Some(Command::Keygen {
            key_type,
            output,
            comment,
            no_passphrase,
        }) => {
            let keygen = run_keygen(key_type, output, comment, no_passphrase);
            return block_on(signals::interruptible(keygen), Duration::ZERO);
        }
        Some(Command::Totp { action }) => {
            return run_totp(action);
        }
        Some(Command::Completions { shell }) => {
            // Not directly to stdout: `generate` panics if a write fails.
            let mut script = Vec::new();
            let mut command = <Args as clap::CommandFactory>::command();
            clap_complete::generate(shell, &mut command, "quish", &mut script);
            std::io::Write::write_all(&mut std::io::stdout(), &script)?;
            return Ok(());
        }
        None => {}
    }

    let target_str = args
        .connect
        .target
        .context("a target ([user@]host[:port]) is required")?;
    let cfg = config::load()?;
    let raw = parse_target(&target_str)?;
    let options = args.connect.mux.resolve(&raw.host, &cfg);
    let resolved = resolve_target(raw, &cfg)?;
    let source = resolved.source(args.connect.identity.as_deref())?;
    let jump = resolved.jump(args.connect.jump.as_deref(), &cfg)?;
    let escape = args.connect.escape.or(resolved.escape).unwrap_or_default();

    // CLI `-L`/`-R` append to the block's lists (both apply; ssh semantics).
    let mut local_forward = resolved.local_forward;
    let mut remote_forward = resolved.remote_forward;
    local_forward.extend(args.connect.local_forward);
    remote_forward.extend(args.connect.remote_forward);
    // A malformed spec must fail before any network I/O.
    let forwards = Forwards::parse(&local_forward, &remote_forward)?;

    // Output that belongs to the result was written before `run` returned.
    let code = block_on(
        run(
            mux::Hop {
                target: resolved.target,
                source,
                options,
            },
            jump,
            Work {
                command: args.connect.command,
                terminal: args.connect.terminal,
                no_command: args.connect.no_command,
                escape,
                forwards,
            },
        ),
        Duration::ZERO,
    )?;
    if code != 0 {
        terminal::notice(format_args!("remote session exited with status {code}"));
    }
    std::process::exit(code);
}

/// What to do once logged in.
struct Work {
    command: Vec<String>,
    terminal: bool,
    no_command: bool,
    escape: Escape,
    forwards: Forwards,
}

async fn run(hop: mux::Hop, jump: Option<mux::Hop>, work: Work) -> Result<i32> {
    let Work {
        command,
        terminal,
        no_command,
        escape,
        forwards,
    } = work;
    anyhow::ensure!(
        !no_command || !forwards.is_empty(),
        "-N needs a forward: pass -L or -R, or configure one for this host"
    );

    let on_terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    if terminal && !on_terminal && !command.is_empty() {
        terminal::notice(format_args!(
            "standard input is not a terminal, so the command gets none either"
        ));
    }

    mux::run(hop, jump, async |conn| {
        if no_command {
            return forward::run(conn, forwards).await;
        }
        let open = program(&command, terminal, on_terminal);
        // Without a terminal, the command could hang at a question for a password,
        // or show it.
        anyhow::ensure!(
            !matches!(open, ChannelOpen::ExecTerminal { .. }) || conn.capabilities().exec_terminal,
            "the server cannot give commands a terminal; it needs quishd 0.5.0 or newer"
        );
        let session = terminal::run_channel(conn, open, escape);
        if forwards.is_empty() {
            return session.await;
        }
        forward::during(conn, forwards, session).await
    })
    .await
}

/// The command, or else a login shell. Like OpenSSH, only stdin decides whether
/// the shell gets a terminal. A terminal has no end of input, so a shell that
/// reads a pipe or file runs as a command instead. A command only gets a terminal
/// if the user also asks for it with `terminal`.
fn program(command: &[String], terminal: bool, on_terminal: bool) -> ChannelOpen {
    let shell = command.is_empty();
    if !on_terminal || !(shell || terminal) {
        return ChannelOpen::Exec {
            command: if shell {
                r#"exec "$SHELL" -l"#.into()
            } else {
                command.join(" ")
            },
        };
    }
    let (cols, rows) = terminal::winsize();
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm".into());
    if shell {
        return ChannelOpen::Shell { term, cols, rows };
    }
    ChannelOpen::ExecTerminal {
        command: command.join(" "),
        term,
        cols,
        rows,
    }
}

/// Read one chunk for a Data frame. Only a successful zero-length read is EOF.
fn read_chunk<'a>(
    reader: &mut impl std::io::Read,
    buf: &'a mut [u8],
) -> std::io::Result<Option<&'a [u8]>> {
    loop {
        match reader.read(buf) {
            Ok(0) => return Ok(None),
            Ok(n) => return Ok(Some(&buf[..n])),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// `write_all_buf` advances the slice on each write, so retrying an interrupted
/// write never replays bytes already delivered to the terminal or TCP peer.
async fn write_chunk(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    mut data: &[u8],
) -> std::io::Result<()> {
    while !data.is_empty() {
        match writer.write_all_buf(&mut data).await {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        }
    }
    loop {
        match writer.flush().await {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

/// The peer finished a channel properly, but never said how the work ended.
#[derive(Debug)]
pub(crate) struct NoStatus;

impl std::fmt::Display for NoStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("channel ended without an exit status")
    }
}

/// A terminal status is valid only as the last frame before a clean FIN.
async fn validate_output(
    msg: Result<Option<ChannelMessage>>,
    next: impl Future<Output = Result<Option<ChannelMessage>>>,
) -> Result<ChannelMessage> {
    let msg = msg?.ok_or_else(|| anyhow::Error::msg(NoStatus))?;
    if matches!(msg, ChannelMessage::ExitStatus(_)) && next.await?.is_some() {
        bail!("unexpected frame after exit status");
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otpauth_uri_formats_exactly() {
        let uri = otpauth_uri(
            "alice",
            "example.com",
            "JBSWY3DPEHPK3PXP",
            TotpAlgorithm::Sha1,
        );
        assert_eq!(
            uri,
            "otpauth://totp/quish:alice@example.com?secret=JBSWY3DPEHPK3PXP\
             &issuer=quish&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn sha256_uri_keeps_label_delimiters_out_of_provisioning_parameters() {
        let uri = otpauth_uri(
            "a b",
            "host?algorithm=SHA1#x",
            "JBSWY3DPEHPK3PXP",
            TotpAlgorithm::Sha256,
        );
        assert_eq!(
            uri,
            "otpauth://totp/quish:a%20b@host%3Falgorithm%3DSHA1%23x?secret=JBSWY3DPEHPK3PXP\
             &issuer=quish&algorithm=SHA256&digits=6&period=30"
        );
    }

    /// Parse `s`, then resolve against an empty config — with a default config
    /// the observable `Target` must be identical to the pre-config-file behavior
    /// (the regression gate for the `RawTarget` refactor).
    fn resolved_target(s: &str) -> Target {
        resolve_target(parse_target(s).unwrap(), &config::ClientConfig::default())
            .unwrap()
            .target
    }

    #[test]
    fn missing_user_variable_never_selects_another_account() {
        use nix::unistd::Uid;

        let root = Uid::from_raw(0);
        assert_eq!(local_user(Some("alice".into()), root).unwrap(), "alice");
        for unset in [None, Some(String::new())] {
            assert_eq!(local_user(unset.clone(), root).unwrap(), "root");
            // Beyond any range that Linux assigns to accounts.
            assert!(local_user(unset, Uid::from_raw(u32::MAX - 2)).is_err());
        }
    }

    #[test]
    fn parses_full_target() {
        let t = resolved_target("alice@example.com:8443/secret");
        assert_eq!(
            t,
            Target {
                user: "alice".into(),
                host: "example.com".into(),
                port: 8443,
                path: "/secret".into(),
            }
        );
    }

    #[test]
    fn defaults_port_and_path() {
        let t = resolved_target("host");
        assert_eq!(t.host, "host");
        assert_eq!(t.port, 4433);
        assert_eq!(t.path, quish_proto::DEFAULT_PATH);
    }

    #[test]
    fn rejects_bad_port() {
        assert!(parse_target("host:notaport").is_err());
    }

    #[test]
    fn parses_bracketed_ipv6() {
        let t = resolved_target("alice@[2001:db8::1]:22/x");
        assert_eq!(t.user, "alice");
        assert_eq!(t.host, "2001:db8::1");
        assert_eq!(t.port, 22);
        assert_eq!(t.path, "/x");
    }

    #[test]
    fn bracketed_ipv6_default_port() {
        let t = resolved_target("[::1]");
        assert_eq!(t.host, "::1");
        assert_eq!(t.port, 4433);
    }

    #[test]
    fn bare_ipv6_defaults_port() {
        let t = resolved_target("::1");
        assert_eq!(t.host, "::1");
        assert_eq!(t.port, 4433);
    }

    /// A `HostBlock` with only `host` set; callers fill the fields they exercise.
    fn empty_block(host: &str) -> config::HostBlock {
        config::HostBlock {
            host: host.into(),
            port: None,
            mux: Default::default(),
            user: None,
            path: None,
            jump: None,
            identity: None,
            escape: None,
            local_forward: vec![],
            remote_forward: vec![],
        }
    }

    #[test]
    fn alias_hit_pulls_host_user_port_from_block() {
        let mut cfg = config::ClientConfig::default();
        let mut b = empty_block("prod.example.com");
        b.user = Some("alice".into());
        b.port = Some(2222);
        cfg.hosts.insert("prod".into(), b);
        let r = resolve_target(parse_target("prod").unwrap(), &cfg).unwrap();
        assert_eq!(r.target.host, "prod.example.com");
        assert_eq!(r.target.user, "alice");
        assert_eq!(r.target.port, 2222);
    }

    #[test]
    fn cli_beats_block_for_user_and_port() {
        let mut cfg = config::ClientConfig::default();
        let mut b = empty_block("prod.example.com");
        b.user = Some("alice".into());
        b.port = Some(2222);
        cfg.hosts.insert("prod".into(), b);
        let r = resolve_target(parse_target("bob@prod:9000").unwrap(), &cfg).unwrap();
        assert_eq!(r.target.user, "bob");
        assert_eq!(r.target.port, 9000);
        // Host still comes from the block (the CLI token only names the alias).
        assert_eq!(r.target.host, "prod.example.com");
    }

    #[test]
    fn alias_miss_applies_defaults_identity_only() {
        let mut cfg = config::ClientConfig::default();
        cfg.defaults.identity = Some("~/id_default".into());
        let r = resolve_target(parse_target("literal.example.com").unwrap(), &cfg).unwrap();
        assert_eq!(r.target.host, "literal.example.com");
        assert_eq!(r.target.port, 4433);
        assert_eq!(r.configured_identity.as_deref(), Some("~/id_default"));
    }

    #[test]
    fn commands_get_a_terminal_only_on_request_and_shells_whenever_there_is_one() {
        let command = ["echo".to_owned(), "a  b".to_owned()];
        for (terminal, on_terminal) in [(false, true), (false, false), (true, false)] {
            assert!(matches!(
                program(&command, terminal, on_terminal),
                ChannelOpen::Exec { command } if command == "echo a  b"
            ));
        }
        assert!(matches!(
            program(&command, true, true),
            ChannelOpen::ExecTerminal { command, .. } if command == "echo a  b"
        ));
        for terminal in [true, false] {
            let shell = |on_terminal| program(&[], terminal, on_terminal);
            assert!(matches!(shell(true), ChannelOpen::Shell { .. }));
            assert!(matches!(shell(false), ChannelOpen::Exec { .. }));
        }
    }

    #[test]
    fn terminal_flag_excludes_no_command_and_stays_out_of_the_command() {
        let parse = |args: &[&str]| Args::try_parse_from([&["quish"], args].concat());
        let error = parse(&["-t", "-N", "host"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        let args = parse(&["-t", "host", "ls", "-t"]).unwrap().connect;
        assert!(args.terminal);
        assert_eq!(args.command, ["ls", "-t"]);
        assert!(!parse(&["host", "ls", "-t"]).unwrap().connect.terminal);
    }

    #[test]
    fn identity_of_the_block_beats_the_defaults() {
        let mut cfg = config::ClientConfig::default();
        cfg.defaults.identity = Some("~/id_default".into());
        let mut b = empty_block("h");
        b.identity = Some("~/id_block".into());
        cfg.hosts.insert("prod".into(), b);
        let r = resolve_target(parse_target("prod").unwrap(), &cfg).unwrap();
        assert_eq!(r.configured_identity.as_deref(), Some("~/id_block"));
        // With no block identity, [defaults] is used.
        let mut cfg2 = config::ClientConfig::default();
        cfg2.defaults.identity = Some("~/id_default".into());
        cfg2.hosts.insert("prod".into(), empty_block("h"));
        let r2 = resolve_target(parse_target("prod").unwrap(), &cfg2).unwrap();
        assert_eq!(r2.configured_identity.as_deref(), Some("~/id_default"));
        // Only a source that is used needs expanding.
        let mux::Source::Key(path) =
            mux::Source::choose(None, None, r2.configured_identity.as_deref()).unwrap()
        else {
            panic!("configured identity ignored");
        };
        assert_eq!(
            path,
            Path::new(&std::env::var_os("HOME").unwrap()).join("id_default")
        );
    }

    #[test]
    fn escape_of_the_block_beats_the_defaults() {
        let cfg: config::ClientConfig = toml::from_str(
            "[defaults]\nescape='none'\n[hosts.a]\nhost='h'\nescape='^'\n[hosts.b]\nhost='h'",
        )
        .unwrap();
        let escape = |alias: &str| resolve_target(parse_target(alias).unwrap(), &cfg).unwrap();
        assert_eq!(escape("a").escape, Some(Escape::Char(b'^')));
        assert_eq!(escape("b").escape, Some(Escape::Off));
        assert!(toml::from_str::<config::ClientConfig>("[defaults]\nescape='.'").is_err());
    }

    #[test]
    fn forwards_append_block_then_cli() {
        let mut cfg = config::ClientConfig::default();
        let mut b = empty_block("h");
        b.local_forward = vec!["5432:127.0.0.1:5432".into()];
        cfg.hosts.insert("prod".into(), b);
        let r = resolve_target(parse_target("prod").unwrap(), &cfg).unwrap();
        // main() appends CLI -L after the block's list.
        let mut local = r.local_forward.clone();
        local.extend(vec!["8080:127.0.0.1:80".to_string()]);
        assert_eq!(
            local,
            vec![
                "5432:127.0.0.1:5432".to_string(),
                "8080:127.0.0.1:80".to_string(),
            ]
        );
    }

    #[test]
    fn expand_tilde_expands_home_and_passes_absolute() {
        let home = std::env::var("HOME").unwrap();
        assert_eq!(
            config::expand_tilde("~/x").unwrap(),
            std::path::PathBuf::from(format!("{home}/x"))
        );
        assert_eq!(
            config::expand_tilde("/abs/x").unwrap(),
            std::path::PathBuf::from("/abs/x")
        );
    }

    #[test]
    fn load_rejects_malformed_and_unknown_fields() {
        let dir = std::env::temp_dir();
        let bad_key = dir.join("quish-cfg-unknown-key.toml");
        std::fs::write(&bad_key, "[defaults]\nbogus = 1\n").unwrap();
        let unknown = config::load_from(&bad_key);
        let _ = std::fs::remove_file(&bad_key);
        assert!(unknown.is_err(), "unknown field must fail loud");

        let syntax = dir.join("quish-cfg-malformed.toml");
        std::fs::write(&syntax, "this is not = = toml\n").unwrap();
        let malformed = config::load_from(&syntax);
        let _ = std::fs::remove_file(&syntax);
        assert!(malformed.is_err(), "malformed TOML must fail loud");
    }

    #[test]
    fn load_missing_file_is_ok_default() {
        let path = std::env::temp_dir().join("quish-cfg-does-not-exist-xyzzy.toml");
        let _ = std::fs::remove_file(&path);
        let cfg = config::load_from(&path).unwrap();
        assert!(cfg.hosts.is_empty());
        assert!(cfg.defaults.identity.is_none());
    }
}
