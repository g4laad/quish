//! `quish` — the client CLI.
//!
//! Verify the server over QUIC, log in once, then use independent HTTP/3
//! Extended CONNECT channels for shell, exec, forwarding and file transfers.

mod config;
mod connect;
mod connection;
mod cp;
mod known_hosts;
mod mux;
mod prompt;
mod terminal;

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, Result, bail};
use clap::Parser;
use futures_util::{FutureExt, StreamExt, TryStreamExt, stream};
use quish_auth::totp::{self, Algorithm as TotpAlgorithm};
use quish_client::Connection;
use quish_proto::{ChannelMessage, ChannelOpen};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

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

    /// OpenSSH composite, ECDSA P-384 or Ed25519 private key. Without a configured key,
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

    /// Run no shell or command: only forward ports until interrupted.
    #[arg(short = 'N', long, conflicts_with = "command")]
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
    /// SRC/DST is remote (`[user@]host:path`); a local folder SRC uploads
    /// recursively (symlinks are skipped, never followed).
    ///
    /// Progress and totals appear only on terminal stderr. Uploads require
    /// upload-end on both peers; older peers can still download. Each file
    /// replaces its destination by rename, requiring directory write access.
    /// Existing hard links keep the old contents. Check the destination before
    /// retrying an upload whose outcome is unknown.
    Cp(cp::CpArgs),
    /// Generate an OpenSSH identity and print the authorized_keys line to
    /// install on the server. Neither the private key nor its .pub file may exist.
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
    },
    /// Generate a TOTP second-factor secret: prints the base32 secret, an
    /// otpauth:// URI, a QR code, and where to install it server-side.
    Totp {
        #[command(subcommand)]
        action: TotpAction,
    },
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
    pub(crate) identity: Option<String>,
    pub(crate) local_forward: Vec<String>,
    pub(crate) remote_forward: Vec<String>,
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
    let identity = block
        .and_then(|b| b.identity.clone())
        .or_else(|| cfg.defaults.identity.clone());
    let local_forward = block.map(|b| b.local_forward.clone()).unwrap_or_default();
    let remote_forward = block.map(|b| b.remote_forward.clone()).unwrap_or_default();
    Ok(Resolved {
        target: Target {
            user,
            host,
            port,
            path,
        },
        identity,
        local_forward,
        remote_forward,
    })
}

/// A parsed `-L` local-forward spec: bind a local `bind:lport` and tunnel every
/// accepted connection to `rhost:rport` on the server side.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ForwardSpec {
    bind: IpAddr,
    lport: u16,
    rhost: String,
    rport: u16,
}

/// Parse `-L [bind:]lport:rhost:rport` (modeled on [`parse_target`]). Bracket
/// IPv6 literals (`[::1]`) so their colons don't split; a bare `bind` defaults to
/// `127.0.0.1`. The local bind MUST be loopback (loopback-only PoC policy).
fn parse_forward(s: &str) -> Result<ForwardSpec> {
    let tokens = split_forward_tokens(s)?;
    let (bind_tok, lport_tok, rhost_tok, rport_tok) = match tokens.as_slice() {
        [l, rh, rp] => (None, l.as_str(), rh.as_str(), rp.as_str()),
        [b, l, rh, rp] => (Some(b.as_str()), l.as_str(), rh.as_str(), rp.as_str()),
        _ => bail!("forward spec `{s}` must be [bind:]lport:rhost:rport"),
    };
    let lport: u16 = lport_tok
        .parse()
        .with_context(|| format!("invalid local port in forward spec `{s}`"))?;
    let rport: u16 = rport_tok
        .parse()
        .with_context(|| format!("invalid remote port in forward spec `{s}`"))?;
    if rhost_tok.is_empty() {
        bail!("missing remote host in forward spec `{s}`");
    }
    let bind: IpAddr = match bind_tok {
        Some(b) => b
            .parse()
            .with_context(|| format!("invalid bind address in forward spec `{s}`"))?,
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    if !bind.is_loopback() {
        bail!("refusing non-loopback bind address {bind} in forward spec `{s}` (loopback-only)");
    }
    Ok(ForwardSpec {
        bind,
        lport,
        rhost: rhost_tok.to_string(),
        rport,
    })
}

/// A parsed `-R` remote-forward spec: ask the server to bind `bind:rport` and
/// tunnel every inbound connection back to `lhost:lport` on the client side.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteForwardSpec {
    bind: IpAddr,
    rport: u16,
    lhost: String,
    lport: u16,
}

/// Parse `-R [bind:]rport:lhost:lport` (mirrors [`parse_forward`]). Bracket IPv6
/// literals (`[::1]`) so their colons don't split; a bare `bind` defaults to
/// `127.0.0.1`. The server-side bind MUST be loopback (loopback-only policy; the
/// server enforces this and the `<1024` refusal independently).
fn parse_remote_forward(s: &str) -> Result<RemoteForwardSpec> {
    let tokens = split_forward_tokens(s)?;
    let (bind_tok, rport_tok, lhost_tok, lport_tok) = match tokens.as_slice() {
        [r, lh, lp] => (None, r.as_str(), lh.as_str(), lp.as_str()),
        [b, r, lh, lp] => (Some(b.as_str()), r.as_str(), lh.as_str(), lp.as_str()),
        _ => bail!("remote forward spec `{s}` must be [bind:]rport:lhost:lport"),
    };
    let rport: u16 = rport_tok
        .parse()
        .with_context(|| format!("invalid remote port in remote forward spec `{s}`"))?;
    let lport: u16 = lport_tok
        .parse()
        .with_context(|| format!("invalid local port in remote forward spec `{s}`"))?;
    if lhost_tok.is_empty() {
        bail!("missing local host in remote forward spec `{s}`");
    }
    let bind: IpAddr = match bind_tok {
        Some(b) => b
            .parse()
            .with_context(|| format!("invalid bind address in remote forward spec `{s}`"))?,
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    if !bind.is_loopback() {
        bail!(
            "refusing non-loopback bind address {bind} in remote forward spec `{s}` (loopback-only)"
        );
    }
    Ok(RemoteForwardSpec {
        bind,
        rport,
        lhost: lhost_tok.to_string(),
        lport,
    })
}

/// Split a forward spec on `:`, keeping a bracketed IPv6 literal (`[::1]`) as one
/// token (brackets stripped). A bare IPv6 literal (unbracketed) yields too many
/// tokens and is rejected upstream — bracket it.
fn split_forward_tokens(s: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut rest = s;
    loop {
        if let Some(inner) = rest.strip_prefix('[') {
            let (addr, after) = inner
                .split_once(']')
                .context("missing closing ']' in forward spec")?;
            tokens.push(addr.to_string());
            match after.strip_prefix(':') {
                Some(r) => rest = r,
                None if after.is_empty() => return Ok(tokens),
                None => bail!("unexpected text after ']' in forward spec `{s}`"),
            }
        } else {
            match rest.split_once(':') {
                Some((tok, r)) => {
                    tokens.push(tok.to_string());
                    rest = r;
                }
                None => {
                    tokens.push(rest.to_string());
                    return Ok(tokens);
                }
            }
        }
    }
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

fn run_keygen(
    key_type: KeyType,
    output: Option<std::path::PathBuf>,
    comment: Option<String>,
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

    let (pem, pub_line) = generate_keypair(&comment, algorithm)?;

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
        if error.is::<prompt::Interrupted>() {
            std::process::exit(130);
        }
        eprintln!("quish: {}", terminal::printable(&format!("{error:#}")));
        std::process::exit(1);
    }
}

fn block_on(work: impl Future<Output = Result<i32>>) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(work);
    if matches!(&result, Err(error) if error.is::<prompt::Interrupted>()) {
        // Nothing has started that needs cleanup. Do not wait for a name lookup.
        runtime.shutdown_background();
    }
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
            std::process::exit(block_on(cp::run_cp(a))?);
        }
        Some(Command::Keygen {
            key_type,
            output,
            comment,
        }) => {
            return run_keygen(key_type, output, comment);
        }
        Some(Command::Totp { action }) => {
            return run_totp(action);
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

    // CLI `-L`/`-R` append to the block's lists (both apply; ssh semantics).
    let mut local_forward = resolved.local_forward;
    let mut remote_forward = resolved.remote_forward;
    local_forward.extend(args.connect.local_forward);
    remote_forward.extend(args.connect.remote_forward);

    // Identity chain: `-i` flag → block identity → `[defaults]` identity → none.
    let identity = match args.connect.identity {
        Some(p) => Some(p),
        None => resolved
            .identity
            .map(|s| config::expand_tilde(&s))
            .transpose()?,
    };

    let code = block_on(run(
        resolved.target,
        identity,
        options,
        args.connect.command,
        args.connect.no_command,
        local_forward,
        remote_forward,
    ))?;
    if code != 0 {
        eprintln!("quish: remote session exited with status {code}");
    }
    std::process::exit(code);
}

async fn run(
    target: Target,
    identity: Option<std::path::PathBuf>,
    options: mux::Options,
    command: Vec<String>,
    no_command: bool,
    local_forwards: Vec<String>,
    remote_forwards: Vec<String>,
) -> Result<i32> {
    // Parse `-L` specs up front so a malformed spec fails before any network I/O.
    let forwards = local_forwards
        .iter()
        .map(|s| parse_forward(s))
        .collect::<Result<Vec<_>>>()?;
    let remote_forwards = remote_forwards
        .iter()
        .map(|s| parse_remote_forward(s))
        .collect::<Result<Vec<_>>>()?;

    anyhow::ensure!(
        !no_command || !forwards.is_empty() || !remote_forwards.is_empty(),
        "-N needs a forward: pass -L or -R, or configure one for this host"
    );

    mux::run(&target, identity.as_deref(), options, async |conn| {
        if no_command {
            return run_forwarding(conn, forwards, remote_forwards).await;
        }
        let open = if command.is_empty() {
            let (cols, rows) = terminal::winsize();
            ChannelOpen::Shell {
                term: std::env::var("TERM").unwrap_or_else(|_| "xterm".into()),
                cols,
                rows,
            }
        } else {
            ChannelOpen::Exec {
                command: command.join(" "),
            }
        };
        let session = terminal::run_channel(conn, open);
        if forwards.is_empty() && remote_forwards.is_empty() {
            return session.await;
        }
        forward_during(conn, forwards, remote_forwards, session).await
    })
    .await
}

/// Forward while `session` runs, like OpenSSH: a forward that cannot start is
/// only a warning, and when the session ends the listeners close but connections
/// already forwarded may finish.
async fn forward_during(
    conn: &impl Connection,
    forwards: Vec<ForwardSpec>,
    remote_forwards: Vec<RemoteForwardSpec>,
    session: impl Future<Output = Result<i32>>,
) -> Result<i32> {
    // Request every listener first, since the command may use it right away.
    let listeners = prompt::interruptible(async {
        let listeners = stream::FuturesUnordered::new();
        for spec in forwards {
            match bind_local(&spec).await {
                Ok(listener) => listeners.push(accept_loop(conn, listener, spec).left_future()),
                Err(error) => warn!("{error:#}"),
            }
        }
        for spec in remote_forwards {
            match open_remote_forward(conn, &spec).await {
                Ok(control) => {
                    listeners.push(serve_remote_forward(conn, control, spec).right_future());
                }
                Err(error) => {
                    let error = terminal::printable(&format!("{error:#}"));
                    warn!("remote forward of port {}: {error}", spec.rport);
                }
            }
        }
        Ok(listeners)
    })
    .await?;
    let forwarding = listeners.for_each(|result| {
        if let Err(error) = result {
            let error = terminal::printable(&format!("{error:#}"));
            warn!("forward stopped: {error}");
        }
        std::future::ready(())
    });
    tokio::pin!(forwarding, session);
    let code = tokio::select! {
        code = &mut session => code?,
        // Every listener failed, or the login expired. The session continues.
        () = &mut forwarding => return session.await,
    };
    conn.admission().expire();
    let drained = async {
        if tokio::time::timeout(std::time::Duration::from_secs(1), &mut forwarding)
            .await
            .is_err()
        {
            eprintln!("quish: waiting for forwarded connections to finish (Ctrl-C to quit)");
            forwarding.await;
        }
    };
    tokio::select! {
        () = drained => {}
        () = conn.closed() => {}
        // Handlers installed for a shell stay in place after it ends.
        _ = terminal::killed() => {}
    }
    Ok(code)
}

async fn bind_local(spec: &ForwardSpec) -> Result<TcpListener> {
    let listener = TcpListener::bind((spec.bind, spec.lport))
        .await
        .with_context(|| format!("binding local forward {}:{}", spec.bind, spec.lport))?;
    info!(
        bind = %spec.bind, lport = spec.lport, rhost = %spec.rhost, rport = spec.rport,
        "local forward listening"
    );
    Ok(listener)
}

/// Forward without a session (`-N`), failing if any forward cannot start.
/// All listeners and bridges borrow the connection. Returning, including on a
/// later bind failure or cancellation, drops them before the driver is joined.
async fn run_forwarding(
    conn: &impl Connection,
    forwards: Vec<ForwardSpec>,
    remote_forwards: Vec<RemoteForwardSpec>,
) -> Result<i32> {
    let listeners = stream::FuturesUnordered::new();
    for spec in forwards {
        let listener = bind_local(&spec).await?;
        listeners.push(accept_loop(conn, listener, spec).left_future());
    }
    for spec in remote_forwards {
        listeners.push(remote_forward_listen(conn, spec).right_future());
    }
    tokio::select! {
        result = listeners.try_collect::<()>() => {
            result?;
            // Listeners end cleanly only when admission stops and their bridges drain.
            bail!("login expired");
        }
        _ = conn.closed() => bail!(conn.admission().error("connection closed while forwarding")),
        signal = tokio::signal::ctrl_c() => {
            signal.context("waiting for SIGINT")?;
            Ok(130)
        }
    }
}

async fn remote_forward_listen(conn: &impl Connection, spec: RemoteForwardSpec) -> Result<()> {
    match open_remote_forward(conn, &spec).await {
        // Other listeners may already have active data bridges to drain.
        Err(_) if conn.admission().is_expired() => Ok(()),
        control => serve_remote_forward(conn, control?, spec).await,
    }
}

type RemoteControl = (quish_client::ChannelWriter, quish_client::ChannelReader);

async fn open_remote_forward(
    conn: &impl Connection,
    spec: &RemoteForwardSpec,
) -> Result<RemoteControl> {
    let open = ChannelOpen::RemoteForwardListen {
        bind: spec.bind.to_string(),
        port: spec.rport,
    };
    let (control, recv, _) = conn.open_channel(&open).await?;
    info!(
        bind = %spec.bind, rport = spec.rport, lhost = %spec.lhost, lport = spec.lport,
        "remote forward requested"
    );
    Ok((control, recv))
}

/// Keep the control stream open and its single reader alive across data
/// channel completions. A failed bridge does not take down the listener.
async fn serve_remote_forward(
    conn: &impl Connection,
    control: RemoteControl,
    spec: RemoteForwardSpec,
) -> Result<()> {
    let lhost = spec.lhost.as_str();
    let incoming = stream::try_unfold(control, |(control, mut reader)| async move {
        let body = match reader.next_frame().await {
            // Admission can be refused by trailer after a successful CONNECT.
            Err(err) if err.is::<quish_client::LoginExpired>() => return Ok(None),
            result => result?.context("remote-forward control channel closed")?,
        };
        let quish_proto::AcceptedSignal { conn_ref } =
            quish_proto::decode::<quish_proto::AcceptedSignal>(&body)
                .context("decoding remote-forward accept signal")?;
        Ok(Some((conn_ref, (control, reader))))
    });
    serve_forwards(conn.admission(), incoming, |conn_ref| async move {
        if let Err(e) = remote_forward_data(conn, lhost, spec.lport, conn_ref).await {
            let error = terminal::printable(&e.to_string());
            warn!(%error, "remote-forward connection ended");
        }
    })
    .await
}

/// A failed local dial leaves the server's parked socket to time out.
async fn remote_forward_data(
    conn: &impl Connection,
    lhost: &str,
    lport: u16,
    conn_ref: u64,
) -> Result<()> {
    let tcp = tokio::select! {
        biased;
        _ = conn.admission().expired() => return Ok(()),
        result = TcpStream::connect((lhost, lport)) => result
            .with_context(|| format!("remote-forward: local dial to {lhost}:{lport} failed"))?,
    };
    bridge(conn, tcp, &ChannelOpen::RemoteForwardData { conn_ref }).await
}

/// Accept connections on one local listener; tunnel each over its own channel.
async fn accept_loop(
    conn: &impl Connection,
    listener: TcpListener,
    spec: ForwardSpec,
) -> Result<()> {
    let open = ChannelOpen::Forward {
        host: spec.rhost,
        port: spec.rport,
    };
    let incoming = stream::try_unfold(listener, |listener| async move {
        let (tcp, peer) = listener.accept().await.context("accepting local forward")?;
        info!(%peer, "forward connection accepted");
        Ok(Some((tcp, listener)))
    });
    serve_forwards(conn.admission(), incoming, |tcp| async {
        if let Err(e) = bridge(conn, tcp, &open).await {
            let error = terminal::printable(&e.to_string());
            warn!(%error, "forward connection ended");
        }
    })
    .await
}

/// Expiry must remain observable even when all bridge slots are occupied.
/// Drop the listener (including any pending accept) before draining bridges.
async fn serve_forwards<T, F: Future<Output = ()>>(
    admission: &quish_client::Admission,
    incoming: impl stream::Stream<Item = Result<T>>,
    start: impl Fn(T) -> F,
) -> Result<()> {
    let mut bridges = stream::FuturesUnordered::new();
    {
        tokio::pin!(incoming);
        let expired = admission.expired();
        tokio::pin!(expired);
        loop {
            tokio::select! {
                biased;
                _ = &mut expired => break,
                _ = bridges.next(), if !bridges.is_empty() => {}
                next = incoming.next(), if bridges.len() < 16 => match next {
                    Some(item) => bridges.push(start(item?)),
                    None => break,
                },
            }
        }
    }
    while bridges.next().await.is_some() {}
    Ok(())
}

/// Each EOF half-closes only its destination. The dedicated receive loop stays
/// pinned until both directions finish or an error aborts the whole bridge.
async fn bridge(conn: &impl Connection, mut tcp: TcpStream, open: &ChannelOpen) -> Result<()> {
    let (mut writer, mut reader, _) = conn.open_channel(open).await?;
    let (mut tcp_read, mut tcp_write) = tcp.split();
    let down = async move {
        let mut eof = false;
        while let Some(msg) = reader.next().await? {
            match msg {
                // A zero-byte probe keeps cancellation observable after TCP EOF.
                ChannelMessage::Data(data) if data.is_empty() => {}
                ChannelMessage::Data(data) if !eof => write_chunk(&mut tcp_write, &data)
                    .await
                    .context("writing forwarded data")?,
                ChannelMessage::ForwardEof if !eof => {
                    tcp_write.shutdown().await?;
                    eof = true;
                }
                _ => bail!("unexpected message on forward channel"),
            }
        }
        if !eof {
            tcp_write.shutdown().await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    // Keep the request open after TCP EOF: dropping the bridge must still
    // reset a server pump blocked on a silent destination.
    let up = async {
        let mut buf = vec![0u8; 8192];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) => return writer.send(&ChannelMessage::ForwardEof).await,
                Ok(n) => writer.send_data(&buf[..n]).await?,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("reading forwarded data"),
            }
        }
    };
    tokio::try_join!(down, up)?;
    writer.finish().await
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

/// A terminal status is valid only as the last frame before a clean FIN.
async fn validate_output(
    msg: Result<Option<ChannelMessage>>,
    next: impl Future<Output = Result<Option<ChannelMessage>>>,
) -> Result<ChannelMessage> {
    let msg = msg?.context("channel ended without an exit status")?;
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

    #[test]
    fn parse_forward_lport_rhost_rport() {
        let f = parse_forward("8080:127.0.0.1:5432").unwrap();
        assert_eq!(
            f,
            ForwardSpec {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                lport: 8080,
                rhost: "127.0.0.1".into(),
                rport: 5432,
            }
        );
    }

    #[test]
    fn parse_forward_bind_lport_rhost_rport() {
        let f = parse_forward("127.0.0.1:8080:127.0.0.1:5432").unwrap();
        assert_eq!(
            f,
            ForwardSpec {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                lport: 8080,
                rhost: "127.0.0.1".into(),
                rport: 5432,
            }
        );
    }

    #[test]
    fn parse_forward_rejects_non_loopback_bind() {
        assert!(parse_forward("0.0.0.0:8080:127.0.0.1:5432").is_err());
        assert!(parse_forward("192.168.1.10:8080:127.0.0.1:5432").is_err());
    }

    #[test]
    fn parse_forward_rejects_malformed() {
        assert!(parse_forward("nonsense").is_err()); // too few fields
        assert!(parse_forward("8080:127.0.0.1").is_err()); // missing rport
        assert!(parse_forward("notaport:127.0.0.1:5432").is_err()); // bad lport
        assert!(parse_forward("8080:127.0.0.1:notaport").is_err()); // bad rport
        assert!(parse_forward("a:8080:127.0.0.1:5432").is_err()); // bad bind
    }

    #[test]
    fn parse_remote_forward_rport_lhost_lport() {
        let f = parse_remote_forward("8080:127.0.0.1:5432").unwrap();
        assert_eq!(
            f,
            RemoteForwardSpec {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                rport: 8080,
                lhost: "127.0.0.1".into(),
                lport: 5432,
            }
        );
    }

    #[test]
    fn parse_remote_forward_bind_rport_lhost_lport() {
        let f = parse_remote_forward("127.0.0.1:8080:127.0.0.1:5432").unwrap();
        assert_eq!(
            f,
            RemoteForwardSpec {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                rport: 8080,
                lhost: "127.0.0.1".into(),
                lport: 5432,
            }
        );
    }

    #[test]
    fn parse_remote_forward_rejects_non_loopback_bind() {
        assert!(parse_remote_forward("0.0.0.0:8080:127.0.0.1:5432").is_err());
        assert!(parse_remote_forward("192.168.1.10:8080:127.0.0.1:5432").is_err());
    }

    #[test]
    fn parse_remote_forward_rejects_malformed() {
        assert!(parse_remote_forward("nonsense").is_err()); // too few fields
        assert!(parse_remote_forward("8080:127.0.0.1").is_err()); // missing lport
        assert!(parse_remote_forward("notaport:127.0.0.1:5432").is_err()); // bad rport
        assert!(parse_remote_forward("8080:127.0.0.1:notaport").is_err()); // bad lport
        assert!(parse_remote_forward("a:8080:127.0.0.1:5432").is_err()); // bad bind
    }

    /// A `HostBlock` with only `host` set; callers fill the fields they exercise.
    fn empty_block(host: &str) -> config::HostBlock {
        config::HostBlock {
            host: host.into(),
            port: None,
            mux: Default::default(),
            user: None,
            path: None,
            identity: None,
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
        assert_eq!(r.identity.as_deref(), Some("~/id_default"));
    }

    #[test]
    fn identity_chain_flag_then_block_then_defaults() {
        let mut cfg = config::ClientConfig::default();
        cfg.defaults.identity = Some("~/id_default".into());
        let mut b = empty_block("h");
        b.identity = Some("~/id_block".into());
        cfg.hosts.insert("prod".into(), b);
        // Block identity beats [defaults].
        let r = resolve_target(parse_target("prod").unwrap(), &cfg).unwrap();
        assert_eq!(r.identity.as_deref(), Some("~/id_block"));
        // With no block identity, [defaults] is used.
        let mut cfg2 = config::ClientConfig::default();
        cfg2.defaults.identity = Some("~/id_default".into());
        cfg2.hosts.insert("prod".into(), empty_block("h"));
        let r2 = resolve_target(parse_target("prod").unwrap(), &cfg2).unwrap();
        assert_eq!(r2.identity.as_deref(), Some("~/id_default"));
        // The `-i` flag wins over both (mirrors main()'s chain).
        let flag: Option<std::path::PathBuf> = Some("/flag/id".into());
        let chosen = match flag {
            Some(p) => Some(p),
            None => r
                .identity
                .map(|s| config::expand_tilde(&s))
                .transpose()
                .unwrap(),
        };
        assert_eq!(chosen, Some(std::path::PathBuf::from("/flag/id")));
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
