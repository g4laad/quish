//! End-to-end tests against the REAL privilege-separated path: a root monitor
//! that binds + re-execs a chrooted, setuid `quish` worker, authenticates with
//! PAM (`/etc/pam.d/quish`), and spawns per-channel session helpers that setuid
//! to the authenticated login user and exec their shell.
//!
//! Unlike `e2e.rs` (dev mode: single process, no PAM, no privdrop), these MUST
//! run as root in a Linux userland with libpam, a `quish` PAM policy, a `quish`
//! worker account, and a login user with a password. That environment is the
//! podman image built from `dist/test/Containerfile`; run the whole thing with
//! `dist/test/run-privsep-e2e.sh`.
//!
//! `#[ignore]`d by default: they spawn the `quish` client binary (which
//! `cargo test -p quish-server` does not build) and require root + PAM. The
//! image CMD runs them with `--ignored`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Unique-per-call temp dir, matching the style in `quish-auth/src/pubkey.rs`.
fn fresh_temp_dir(prefix: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

/// Pull a `127.0.0.1:PORT` token out of a log line, tolerating a wrapper like
/// `addr=Some(127.0.0.1:49873)`.
fn extract_addr(line: &str) -> Option<SocketAddr> {
    for tok in line.split_whitespace() {
        if let Some(idx) = tok.find("127.0.0.1:") {
            let rest = &tok[idx..];
            let end = rest
                .find(|c: char| !c.is_ascii_digit() && c != '.' && c != ':')
                .unwrap_or(rest.len());
            if let Ok(addr) = rest[..end].parse::<SocketAddr>() {
                return Some(addr);
            }
        }
    }
    None
}

/// Pull the hex fingerprint out of quishd's `... fingerprint=<hex>` startup log.
fn extract_fingerprint(line: &str) -> Option<String> {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix("fingerprint=").map(str::to_string))
}

/// The login user + password provisioned in the container (see Containerfile).
fn test_user() -> String {
    std::env::var("QUISH_TEST_USER").expect("QUISH_TEST_USER must be set (see Containerfile)")
}
fn test_password() -> String {
    std::env::var("QUISH_TEST_PASSWORD")
        .expect("QUISH_TEST_PASSWORD must be set (see Containerfile)")
}
/// Root's password in the test container (see Containerfile, plan 020).
fn root_password() -> String {
    std::env::var("QUISH_TEST_ROOT_PASSWORD")
        .expect("QUISH_TEST_ROOT_PASSWORD must be set (see Containerfile)")
}

/// A running privsep `quishd` (root monitor + chrooted worker), killed on drop
/// so no daemon leaks if a test panics.
struct PrivsepServer {
    child: Child,
    addr: SocketAddr,
    fingerprint: String,
}

impl PrivsepServer {
    fn start() -> PrivsepServer {
        Self::start_with_args(&[])
    }

    /// Like [`start`], but appends `extra` to the `quishd` argv (e.g.
    /// `--allow-forward`, which enables `-L` forwarding for the daemon).
    fn start_with_args(extra: &[&str]) -> PrivsepServer {
        Self::start_from(Path::new(env!("CARGO_BIN_EXE_quishd")), extra)
    }

    fn start_from(quishd: &Path, extra: &[&str]) -> PrivsepServer {
        // Guardrail: privsep mode forks/chroots/setuids and requires root. The
        // real gate is `#[ignore]` + the container CMD; this just fails clearly
        // if someone runs the file directly on a non-root host.
        assert!(
            nix::unistd::geteuid().is_root(),
            "privsep_e2e tests must run as root inside the privsep container \
             (see dist/test/run-privsep-e2e.sh)"
        );

        // Privsep mode: no --dev-insecure-user. The monitor binds and re-execs
        // the worker, which logs the resolved listen address on inherited
        // stdout (transport.rs), exactly like dev mode.
        let dir = private_dir();
        let mut daemon = Command::new(quishd);
        if !extra.contains(&"--host-key") {
            let path = dir.path().join("host.der");
            let provision = Command::new(quishd)
                .arg("--provision-host-key")
                .arg(&path)
                .output()
                .unwrap();
            assert!(provision.status.success(), "{provision:?}");
            daemon.arg("--host-key").arg(path);
        }
        let mut child = daemon
            .args([
                "--listen",
                "127.0.0.1:0",
                "--privsep-dir",
                "/run/quishd",
                "--privsep-user",
                "quish",
            ])
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn quishd");

        let stdout = child.stdout.take().expect("piped stdout");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            let mut fingerprint: Option<String> = None;
            for line in reader.lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(_) => break,
                };
                if let Some(fp) = extract_fingerprint(&line) {
                    fingerprint = Some(fp);
                }
                if line.contains("quishd listening")
                    && let Some(addr) = extract_addr(&line)
                {
                    let _ = tx.send((addr, fingerprint.clone()));
                }
                // Keep draining after the match (loop to EOF) so quishd's later
                // per-connection log lines can't fill the pipe and block it.
            }
        });

        let (addr, fingerprint) = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(ready) => ready,
            Err(_) => {
                // Don't leak the child: Drop hasn't taken ownership yet.
                let _ = child.kill();
                let _ = child.wait();
                panic!("quishd did not report a listen address within 10s");
            }
        };
        let fingerprint =
            fingerprint.expect("quishd logged a listen address but no certificate fingerprint");

        PrivsepServer {
            child,
            addr,
            fingerprint,
        }
    }

    /// Seed a fresh client `$HOME` with `known_hosts` pre-trusting this server's
    /// host cert, returning the home dir. Callers that drive the client
    /// directly (PTY scenarios) reuse this instead of `run_client`.
    fn client_home(&self) -> PathBuf {
        let home = fresh_temp_dir("quish-client-home");
        let output = Command::new(quish_client())
            .env("HOME", &home)
            .args([
                "known-hosts",
                "add",
                &self.addr.to_string(),
                &self.fingerprint,
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        home
    }
}

impl Drop for PrivsepServer {
    fn drop(&mut self) {
        // The socket dir is `{chroot}.sock.d-{monitor-pid}`; the monitor we
        // spawned IS that pid (main -> monitor::run, same process). SIGKILL
        // skips the monitor's own cleanup (monitor.rs), so remove the leaked
        // dir ourselves — keeping /run clean for the next scenario.
        let pid = self.child.id();
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(format!("/run/quishd.sock.d-{pid}"));
    }
}

/// Path to the real `quish` client binary, next to `CARGO_BIN_EXE_quishd`.
fn quish_client() -> PathBuf {
    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    if !quish.exists() {
        panic!(
            "quish client binary not found at {}; run `cargo build --workspace` first",
            quish.display()
        );
    }
    quish
}

/// Run the real `quish` client binary against `server`. The `server` borrow ties
/// the lifetime (so callers can't run a client after the server is dropped) and
/// supplies the cert fingerprint we pre-trust below.
fn run_client(server: &PrivsepServer, args: &[&str], password: Option<&str>) -> Output {
    let quish = quish_client();
    let home = server.client_home();
    let mut cmd = Command::new(&quish);
    cmd.args(args).env("HOME", &home);
    if let Some(p) = password {
        cmd.env("QUISH_PASSWORD", p);
    }
    cmd.output().expect("spawn quish client")
}

#[test]
#[ignore]
fn dev_mode_refuses_to_run_as_root() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_quishd"))
        .args(["--dev-insecure-user", "root", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A server that starts anyway would run until killed.
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("refuses to run as root"));
}

#[test]
#[ignore]
fn exec_runs_command_and_returns_output_privsep() {
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let target = format!("{user}@{}", server.addr);

    let out = run_client(&server, &[&target, "echo", "quish-privsep-ok"], Some(&pw));

    assert!(out.status.success(), "client failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("quish-privsep-ok"),
        "unexpected stdout: {out:?}"
    );
}

/// Provision a P-256 PKCS#8/DER pair independently of the current TLS provider.
#[test]
#[ignore]
fn hybrid_login_preserves_existing_host_certificate_under_seccomp() {
    let dir = private_dir();
    for args in [
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "key.pem",
        ][..],
        &[
            "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER", "-out", "host.key",
        ],
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "key.pem",
            "-subj",
            "/CN=localhost",
            "-outform",
            "DER",
            "-out",
            "host.crt",
        ],
    ] {
        assert!(
            Command::new("openssl")
                .current_dir(dir.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let key = dir.path().join("host.key");
    let cert = dir.path().join("host.crt");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o644)).unwrap();
    let original = std::fs::read(&cert).unwrap();
    let server = PrivsepServer::start_with_args(&["--host-key", key.to_str().unwrap()]);
    assert_eq!(server.fingerprint, quish_proto::cert_fingerprint(&original));
    let target = format!("{}@{}", test_user(), server.addr);
    let out = run_client(
        &server,
        &[&target, "echo", "hybrid-ok"],
        Some(&test_password()),
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"hybrid-ok\n");
    assert_eq!(std::fs::read(cert).unwrap(), original);
}

#[test]
#[ignore]
fn no_seccomp_flag_still_serves_privsep() {
    // Escape hatch: `--no-seccomp` puts the worker's seccomp filter in audit
    // (log-only) mode instead of enforcing. Every other scenario in this suite
    // runs with enforcement ON (the default), so those are the enforcing proof;
    // this test only needs to show the opt-out path still completes a session.
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start_with_args(&["--no-seccomp"]);
    let target = format!("{user}@{}", server.addr);

    let out = run_client(&server, &[&target, "echo", "no-seccomp-ok"], Some(&pw));

    assert!(out.status.success(), "client failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no-seccomp-ok"),
        "unexpected stdout: {out:?}"
    );
}

/// Spawn the real `quish` client in INTERACTIVE (shell) mode against `server`.
/// Only a terminal on stdin gets a remote PTY. Waits for the prompt.
fn spawn_interactive_client(
    server: &PrivsepServer,
    user: &str,
    password: &str,
) -> (Child, std::fs::File) {
    // No command => shell channel.
    spawn_on_terminal(server, &[&format!("{user}@{}", server.addr)], password)
}

/// Run the real `quish` client on a new terminal. Returns the end of it to type
/// into, once there is output: raw mode is then set.
fn spawn_on_terminal(
    server: &PrivsepServer,
    args: &[&str],
    password: &str,
) -> (Child, std::fs::File) {
    let quish = quish_client();
    let home = server.client_home();
    let pty = nix::pty::openpty(None, None).unwrap();
    let mut child = Command::new(&quish)
        .args(args)
        .env("HOME", &home)
        .env("QUISH_PASSWORD", password)
        .stdin(pty.slave)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn interactive quish client");
    let stdout = child.stdout.as_mut().unwrap();
    stdout.read_exact(&mut [0]).expect("no output");
    (child, pty.master.into())
}

/// `-t` serves programs that insist on a terminal, such as `sudo`: they open it by
/// name and turn its echo off while someone types a password.
#[test]
#[ignore]
fn command_with_a_terminal_reads_a_password_without_showing_it_privsep() {
    let server = PrivsepServer::start();
    let target = format!("{}@{}", test_user(), server.addr);
    let ask = "exec </dev/tty || exit 9; stty -echo; printf Password:; read -r secret; \
               stty echo; echo; echo length-${#secret}; id -un; exit 7";

    let out = run_client(&server, &[&target, ask], Some(&test_password()));
    assert!(!out.status.success(), "found a terminal: {out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let once = "open_session\nclose_session\n";
    assert_eq!(server.pam_events(), once);

    let (mut child, mut keyboard) =
        spawn_on_terminal(&server, &["-t", &target, ask], &test_password());
    keyboard.write_all(b"typed-s3cret\n").unwrap();
    // The first letter showed that it was running.
    let mut output = String::new();
    let mut stdout = child.stdout.take().unwrap();
    stdout.read_to_string(&mut output).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(7), "{output}");
    let expected = format!("assword:\r\nlength-12\r\n{}\r\n", test_user());
    assert_eq!(output, expected);
    assert_eq!(server.pam_events(), once.repeat(2));
}

#[tokio::test]
#[ignore]
async fn losing_the_client_ends_a_command_with_a_terminal_privsep() {
    lifecycle::bounded(async {
        let server = PrivsepServer::start();
        let target = format!("{}@{}", test_user(), server.addr);
        // It ignores the hangup of its terminal.
        let command = "trap '' HUP; echo; echo $$; exec sleep 60";
        let args = ["-t", &target, command];
        let (mut child, _keyboard) = spawn_on_terminal(&server, &args, &test_password());
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        // The rest of the first, empty line.
        lines.next().unwrap().unwrap();
        let pid = lines.next().unwrap().unwrap().trim().parse().unwrap();
        assert_eq!(server.pam_events(), "open_session\n");
        let client = nix::unistd::Pid::from_raw(child.id() as i32);
        nix::sys::signal::kill(client, nix::sys::signal::Signal::SIGHUP).unwrap();
        lifecycle::reaped(pid).await;
        assert_eq!(child.wait().unwrap().code(), Some(129));
        while server.pam_events() == "open_session\n" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(server.pam_events(), "open_session\nclose_session\n");
    })
    .await;
}

/// Without a terminal, a login shell runs what it reads and ends.
#[test]
#[ignore]
fn piped_input_runs_in_a_login_shell_privsep() {
    let server = PrivsepServer::start();
    let mut child = Command::new(quish_client())
        .arg(format!("{}@{}", test_user(), server.addr))
        .env("HOME", server.client_home())
        .env("QUISH_PASSWORD", test_password())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = b"shopt -q login_shell && echo login; tty; id -un; exit 7\n";
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    let expected = format!("login\nnot a tty\n{}\n", test_user());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
    assert_eq!(server.pam_events(), "open_session\nclose_session\n");
}

#[test]
#[ignore]
fn wrong_password_is_denied_privsep() {
    // The dev backend accepts any password; real PAM must reject a wrong one.
    // This is what distinguishes the privsep/PAM path from dev mode.
    let user = test_user();
    let server = PrivsepServer::start();
    let target = format!("{user}@{}", server.addr);

    let out = run_client(
        &server,
        &[&target, "echo", "should-not-run"],
        Some("not-the-pw"),
    );

    assert!(
        !out.status.success(),
        "client succeeded despite a wrong password: {out:?}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("should-not-run"),
        "command output leaked despite rejected auth: {out:?}"
    );
}

#[test]
#[ignore]
fn interactive_shell_runs_a_command_privsep() {
    // The remote PTY echoes input, so `pty-marker-` may appear twice (echo +
    // command output) — assert `contains`, not an exact match.
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();

    let out = shell_output(&server, &user, &pw, "echo pty-marker-$$\nexit\n");
    assert!(
        out.contains("pty-marker-"),
        "shell did not run the command (no marker): {out:?}"
    );
}

/// Run `input` in an interactive shell, which must end the client within 10 s.
fn shell_output(server: &PrivsepServer, user: &str, password: &str, input: &str) -> String {
    let (mut child, mut stdin) = spawn_interactive_client(server, user, password);
    stdin
        .write_all(input.as_bytes())
        .expect("write to client stdin");

    let mut stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.read_to_string(&mut buf);
        let _ = tx.send(buf);
    });
    let out = rx.recv_timeout(Duration::from_secs(10));
    if out.is_err() {
        let _ = child.kill();
    }
    child.wait().expect("wait interactive client");
    out.expect("interactive client did not end within 10s")
}

#[test]
#[ignore]
fn shell_user_can_reopen_the_terminal_by_name_privsep() {
    let server = PrivsepServer::start();
    // The echoed input contains the expression, only the output its value.
    let input = "exec 3<>$(tty) && echo reopened-$((40 + 2))\nexit\n";
    let out = shell_output(&server, &test_user(), &test_password(), input);
    assert!(out.contains("reopened-42"), "{out:?}");
}

#[test]
#[ignore]
fn shell_exit_does_not_wait_for_a_detached_process_privsep() {
    let server = PrivsepServer::start();
    let input = "setsid sleep 30 &\nseq -s, 5000\nexit\n";
    let out = shell_output(&server, &test_user(), &test_password(), input);
    // Output still queued when the shell exits must not be lost.
    assert!(out.contains(",4999,5000"), "{out:?}");
}

#[test]
#[ignore]
fn oversized_command_does_not_kill_the_monitor_privsep() {
    // Guards plan 001: a ~63 KiB argument is above the worker's 60 KiB
    // MAX_SPAWN_ARG_LEN cap (but below the ~2 MB argv limit), so the channel is
    // rejected. The monitor must survive so the NEXT request still works.
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let target = format!("{user}@{}", server.addr);

    let big = "x".repeat(63 * 1024);
    let out = run_client(&server, &[&target, "echo", &big], Some(&pw));
    assert!(
        !(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(&big)),
        "oversized command was accepted (channel not rejected): status={:?}",
        out.status
    );

    // Same server: a normal exec must still succeed — proof the monitor survived.
    let out2 = run_client(&server, &[&target, "echo", "still-alive"], Some(&pw));
    assert!(
        out2.status.success(),
        "normal exec after oversized request failed: {out2:?}"
    );
    assert!(
        String::from_utf8_lossy(&out2.stdout).contains("still-alive"),
        "monitor did not survive the oversized request: {out2:?}"
    );
}

#[test]
#[ignore]
fn socket_dir_is_root_only_privsep() {
    // Guards plan 004: the control/signing socket dir is a root-owned, 0700
    // sibling of the chroot dir under /run — never on /tmp.
    use std::os::unix::fs::MetadataExt;

    let server = PrivsepServer::start();

    let mut matches: Vec<PathBuf> = std::fs::read_dir("/run")
        .expect("read_dir /run")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("quishd.sock.d-"))
        })
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one /run/quishd.sock.d-* dir while the server is up, found: {matches:?}"
    );
    let dir = matches.pop().unwrap();
    let md = std::fs::metadata(&dir).expect("stat socket dir");
    assert!(md.is_dir(), "socket path is not a directory: {dir:?}");
    assert_eq!(md.uid(), 0, "socket dir not owned by uid 0: {dir:?}");
    assert_eq!(
        md.mode() & 0o777,
        0o700,
        "socket dir mode is {:o}, expected 0700: {dir:?}",
        md.mode() & 0o777
    );

    // No socket dir must live under the temp dir (sockets are off /tmp).
    let tmp = std::env::temp_dir();
    let stray: Vec<PathBuf> = std::fs::read_dir(&tmp)
        .expect("read_dir temp")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("quishd-"))
        })
        .collect();
    assert!(
        stray.is_empty(),
        "found socket dir(s) under the temp dir (should be under /run): {stray:?}"
    );

    drop(server);
}

/// What a start with a configuration file says before it opens the port.
struct Startup {
    dir: tempfile::TempDir,
    config: PathBuf,
}

impl Startup {
    /// Provisions a host key and writes a configuration that ends with `extra`.
    fn new(extra: &str) -> Self {
        let dir = private_dir();
        let key = dir.path().join("host.der");
        let output = Command::new(env!("CARGO_BIN_EXE_quishd"))
            .arg("--provision-host-key")
            .arg(&key)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let config = dir.path().join("server.toml");
        let text = format!(
            "listen = '127.0.0.1:0'\nprivsep_dir = '/run/quishd'\nhost_key = '{}'\n{extra}\n",
            key.display()
        );
        std::fs::write(&config, text).unwrap();
        Self { dir, config }
    }

    fn check(&self) -> Output {
        self.quishd(&["--check-config"])
    }

    fn quishd(&self, args: &[&str]) -> Output {
        // A start that should fail but works would otherwise run for good.
        Command::new("timeout")
            .args(["10", env!("CARGO_BIN_EXE_quishd"), "--config"])
            .arg(&self.config)
            .args(args)
            .output()
            .unwrap()
    }

    /// The check and a real start must both fail, for the same reason.
    fn assert_refused(&self, reason: &str) {
        let check = self.check();
        let start = self.quishd(&[]);
        for output in [&check, &start] {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
        }
        assert_eq!(check.stderr, start.stderr);
        let error = String::from_utf8(check.stderr).unwrap();
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
#[ignore]
fn check_config_refuses_what_a_start_refuses_privsep() {
    use std::os::unix::fs::PermissionsExt;

    let good = Startup::new("");
    let output = good.check();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.ends_with("configuration OK\n"), "{stdout}");

    Startup::new("no_such_key = 1").assert_refused("no_such_key");
    Startup::new("allow_jump_to = ['web.internal']").assert_refused("allow_jump_to");
    Startup::new("privsep_user = 'nosuchuser'").assert_refused("no such user: nosuchuser");
    Startup::new("privsep_user = 'root'").assert_refused("as root user");
    Startup::new("require_composite_users = ['nosuchuser']").assert_refused("no such user");
    Startup::new("[oidc]\nissuer = 'i'\naudience = 'a'\njwks_file = '/nonexistent'")
        .assert_refused("[oidc.users]");
    let key = good.dir.path().join("host.der");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    good.assert_refused("ownership or permissions");
    std::fs::remove_file(key).unwrap();
    good.assert_refused("reading host key");
}

#[test]
#[ignore]
fn check_config_leaves_a_running_server_alone_privsep() {
    let server = PrivsepServer::start();
    let (mut shell, _stdin) = spawn_interactive_client(&server, &test_user(), &test_password());
    let run = || {
        let mut names: Vec<_> = std::fs::read_dir("/run")
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = run();
    let startup = Startup::new("");
    let listen = format!("--listen={}", server.addr);
    let output = startup.quishd(&["--check-config", &listen]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(run(), before);
    assert_eq!(std::fs::read_dir(&startup.dir).unwrap().count(), 3);
    assert!(shell.try_wait().unwrap().is_none(), "the shell ended");
    let target = format!("{}@{}", test_user(), server.addr);
    let output = run_client(&server, &[&target, "true"], Some(&test_password()));
    assert!(output.status.success(), "{output:?}");
    shell.kill().unwrap();
    shell.wait().unwrap();
}

#[path = "common/lifecycle.rs"]
mod lifecycle;
#[path = "common/network.rs"]
mod network;
#[path = "common/oidc.rs"]
mod oidc;

#[test]
#[ignore]
fn oidc_accounts_come_only_from_the_map_privsep() {
    // The name in the token never matters, not even `root`.
    let whoami = |account: &str, name: &str| {
        let map = &format!("[oidc.users]\n'idp|1' = '{account}'");
        let (config, signing) = oidc::oidc_setup_with(map);
        let server = PrivsepServer::start_with_args(&["--config", config.to_str().unwrap()]);
        let output = Command::new(quish_client())
            .args([&format!("{account}@{}", server.addr), "id -un"])
            .env("HOME", server.client_home())
            .env("QUISH_OIDC_TOKEN", oidc::token_for(&signing, "idp|1", name))
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let user = test_user();
    assert_eq!(whoami(&user, "root"), format!("{user}\n"));
    assert_eq!(whoami("root", &user), "root\n");
}

#[tokio::test]
#[ignore]
async fn reconnect_with_loss_and_1200_byte_udp_payloads_privsep() {
    let server = PrivsepServer::start();
    network::reconnect(
        server.addr,
        &server.fingerprint,
        &test_user(),
        &test_password(),
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn sessions_survive_a_change_of_the_client_address_privsep() {
    let server = PrivsepServer::start();
    network::roam(
        server.addr,
        &server.fingerprint,
        &test_user(),
        &test_password(),
    )
    .await;
}

/// The helper of a jump is an ordinary process of the user, for whom no shell starts.
#[test]
#[ignore]
fn jump_helper_runs_as_the_user_and_ends_with_the_client_or_the_server_privsep() {
    let _shell = LoginShell::set("/usr/sbin/nologin");
    let dir = private_dir();
    let config = dir.path().join("jump.toml");
    std::fs::write(&config, "allow_jump_to = ['127.0.0.1:*']\n").unwrap();
    let mut server = PrivsepServer::start_with_args(&["--config", config.to_str().unwrap()]);
    let login = TestKey::authorize();
    let key = login.dir.path().join("id");
    let bastion = format!("{}@{}", test_user(), server.addr);
    // A target that never answers, so that the jump stays open.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let home = server.client_home();
    let config_dir = home.join(".config/quish");
    std::fs::write(
        config_dir.join("config.toml"),
        format!("[defaults]\nidentity = '{}'\n", key.display()),
    )
    .unwrap();
    let port = silent.local_addr().unwrap().port();
    // Both servers are pinned, but nobody ever answers for the second.
    let pinned = Command::new(quish_client())
        .env("HOME", &home)
        .args([
            "known-hosts",
            "add",
            &format!("127.0.0.1:{port}"),
            &server.fingerprint,
        ])
        .status()
        .unwrap();
    assert!(pinned.success());
    for ends_first in ["client", "server"] {
        let mut client = Command::new(quish_client())
            .env("HOME", &home)
            .args(["-J", &bastion, &format!("nobody@127.0.0.1:{port}"), "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (_, from) = silent.recv_from(&mut [0; 2048]).unwrap();
        // The socket belongs to the user, not to root and not to the worker.
        let owner = |port: u16| {
            std::fs::read_to_string("/proc/net/udp")
                .unwrap()
                .lines()
                .skip(1)
                .find_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    let local = fields[1].rsplit_once(':')?.1;
                    (u16::from_str_radix(local, 16).unwrap() == port)
                        .then(|| fields[7].parse::<u32>().unwrap())
                })
        };
        let user = nix::unistd::User::from_name(&test_user()).unwrap().unwrap();
        assert_eq!(owner(from.port()), Some(user.uid.as_raw()));
        if ends_first == "client" {
            let pid = nix::unistd::Pid::from_raw(client.id() as i32);
            nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        } else {
            server.child.kill().unwrap();
            server.child.wait().unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while owner(from.port()).is_some() {
            assert!(
                Instant::now() < deadline,
                "helper outlived the {ends_first}"
            );
            thread::sleep(Duration::from_millis(20));
        }
        let _ = client.kill();
        client.wait().unwrap();
        // Packets of the first round must not count for the second.
        silent.set_nonblocking(true).unwrap();
        while silent.recv_from(&mut [0; 2048]).is_ok() {}
        silent.set_nonblocking(false).unwrap();
    }
}

fn lifecycle_server() -> PrivsepServer {
    PrivsepServer::start()
}

fn lifecycle_server_from(quishd: &Path) -> PrivsepServer {
    PrivsepServer::start_from(quishd, &[])
}

fn lifecycle_server_with_args(args: &[&str]) -> PrivsepServer {
    PrivsepServer::start_with_args(args)
}

fn lifecycle_auth() -> String {
    quish_auth::basic_header(&test_user(), &test_password())
}

impl PrivsepServer {
    async fn lifecycle_client(&self) -> lifecycle::Client {
        lifecycle::Client::connect(self.addr, &self.fingerprint).await
    }

    // Before any sessions are opened the monitor has exactly one child.
    fn worker_pid(&self) -> u32 {
        let pid = self.child.id();
        std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            .unwrap()
            .trim()
            .parse()
            .expect("expected the worker as the monitor's only child")
    }

    fn pam_events(&self) -> String {
        std::fs::read_to_string(format!("/run/quish-pam-{}", self.child.id()))
            .expect("missing test PAM session trace")
    }
}

#[tokio::test]
#[ignore]
async fn lifecycle_concurrent_logins_commit_only_the_winning_identity() {
    use http::StatusCode;

    lifecycle::bounded(async {
        let server = lifecycle_server();
        let mut client = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
        let user = client.login_request(lifecycle_auth());
        let root = client.login_request(quish_auth::basic_header("root", &root_password()));
        let (user, root) = tokio::join!(client.exchange(user), client.exchange(root));
        let winner = match (user.status, root.status) {
            (StatusCode::OK, StatusCode::UNAUTHORIZED) => test_user(),
            (StatusCode::UNAUTHORIZED, StatusCode::OK) => "root".into(),
            statuses => panic!("expected exactly one successful login, got {statuses:?}"),
        };
        let mut stream = client
            .open(quish_proto::ChannelOpen::Exec {
                command: "id -un".into(),
            })
            .await;
        stream.finish().unwrap();
        lifecycle::expect_exit(stream, format!("{winner}\n").as_bytes(), 0).await;
    })
    .await;
}

/// The settings reach the monitor and the sandboxed worker, and a refusal over the
/// user limit looks like a wrong password.
#[tokio::test]
#[ignore]
async fn connection_limits_apply_and_do_not_show_privsep() {
    use http::StatusCode;

    lifecycle::bounded(async {
        let dir = private_dir();
        let config = dir.path().join("server.toml");
        std::fs::write(
            &config,
            "max_pending_per_source = 1\nmax_connections_per_user = 1\n",
        )
        .unwrap();
        let server = PrivsepServer::start_with_args(&["--config", config.to_str().unwrap()]);
        let held = server.lifecycle_client().await;
        // The first one has logged in, so this takes the only pending place.
        let next = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
        let target = format!("{}@{}", test_user(), server.addr);
        let third = run_client(&server, &[&target, "true"], Some(&test_password()));
        assert!(!third.status.success(), "{third:?}");
        let stderr = String::from_utf8_lossy(&third.stderr);
        assert!(!stderr.contains("authentication failed"), "{third:?}");

        let wrong = quish_auth::basic_header(&test_user(), "wrong");
        let wrong = next.exchange(next.login_request(wrong)).await;
        let started = Instant::now();
        let over = next.exchange(next.login_request(lifecycle_auth())).await;
        assert!(started.elapsed() >= Duration::from_secs(1));
        assert_eq!(over.status, StatusCode::UNAUTHORIZED);
        assert_eq!((wrong.status, wrong.headers), (over.status, over.headers));

        held.close();
        // The delay after two failures leaves the server time to notice.
        let freed = next.exchange(next.login_request(lifecycle_auth())).await;
        assert_eq!(freed.status, StatusCode::OK);
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn shared_exit_and_monitor_shutdown_reap_and_close_each_pam_session() {
    use tokio::io::AsyncBufReadExt;
    for terminate_monitor in [false, true] {
        lifecycle::bounded(async {
            let mut server = PrivsepServer::start_with_args(&["--allow-remote-forward"]);
            let runtime = private_dir();
            let home = server.client_home();
            let target = format!("{}@{}", test_user(), server.addr);
            let client = || {
                let mut cmd = tokio::process::Command::new(quish_client());
                cmd.env("HOME", &home)
                    .env("XDG_RUNTIME_DIR", runtime.path())
                    .env("QUISH_PASSWORD", test_password())
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .kill_on_drop(true);
                cmd
            };
            let mut exec = client()
                .args([
                    "--control-master",
                    "auto",
                    &target,
                    "echo $$; exec sleep 60",
                ])
                .spawn()
                .unwrap();
            let mut lines = tokio::io::BufReader::new(exec.stdout.take().unwrap()).lines();
            let pid = lines.next_line().await.unwrap().unwrap().parse().unwrap();
            let port = free_local_port();
            let mut forward = client()
                .args([
                    "--control-master",
                    "require",
                    "-N",
                    "-R",
                    &format!("{port}:127.0.0.1:80"),
                    &target,
                ])
                .spawn()
                .unwrap();
            drop(connect_retry(port, Duration::from_secs(5)));
            assert_eq!(server.pam_events(), "open_session\n");
            if terminate_monitor {
                nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(server.child.id() as i32),
                    nix::sys::signal::Signal::SIGTERM,
                )
                .unwrap();
            } else {
                assert!(
                    client()
                        .args(["control", "exit", &target])
                        .output()
                        .await
                        .unwrap()
                        .status
                        .success()
                );
            }
            assert!(!exec.wait().await.unwrap().success());
            assert!(!forward.wait().await.unwrap().success());
            lifecycle::reaped(pid).await;
            while server.pam_events() == "open_session\n" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if terminate_monitor {
                let status = loop {
                    if let Some(status) = server.child.try_wait().unwrap() {
                        break status;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                };
                assert!(status.success(), "requested shutdown failed: {status}");
            }
            assert_eq!(server.pam_events(), "open_session\nclose_session\n");
            drop(TcpListener::bind(("127.0.0.1", port)).unwrap());
            assert!(
                client()
                    .args(["control", "list"])
                    .output()
                    .await
                    .unwrap()
                    .stdout
                    .is_empty()
            );
        })
        .await;
    }
}

#[tokio::test]
#[ignore]
async fn lifecycle_worker_loss_reaps_session_and_closes_pam() {
    lifecycle::bounded(async {
        let mut server = lifecycle_server();
        let worker = server.worker_pid();
        let mut client = server.lifecycle_client().await;
        let (_channel, _gate, pid) = client.blocked("trap \"\" HUP TERM").await;
        assert_eq!(server.pam_events(), "open_session\n");

        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(worker.try_into().unwrap()),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
        lifecycle::reaped(pid).await;
        let status = loop {
            if let Some(status) = server.child.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        // systemd's Restart=on-failure ignores a zero exit.
        assert_eq!(status.code(), Some(1));
        assert_eq!(server.pam_events(), "open_session\nclose_session\n");
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn lifecycle_worker_survives_running_out_of_descriptors() {
    lifecycle::bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        client.sibling().await;
        let pid = server.worker_pid();
        let idle = lifecycle::fd_count(pid);
        // Room for two commands, which take three descriptors each.
        let limit = idle + 7;
        // Its own user may lower the limit even without CAP_SYS_RESOURCE.
        let status = Command::new("setpriv")
            .args([
                "--reuid=quish",
                "--regid=quish",
                "--clear-groups",
                "prlimit",
            ])
            .args([format!("--pid={pid}"), format!("--nofile={limit}")])
            .status()
            .unwrap();
        assert!(status.success());
        let mut streams = Vec::new();
        for _ in 0..4 {
            let command = "sleep 60".into();
            streams.push(
                client
                    .open(quish_proto::ChannelOpen::Exec { command })
                    .await,
            );
        }
        // The commands that did not fit end without an exit status. Which ones,
        // and when, depends on how fast each login helper starts.
        while streams.len() > 2 {
            let mut open = Vec::new();
            for mut stream in streams {
                match tokio::time::timeout(Duration::from_millis(50), stream.recv_data()).await {
                    Err(_) => open.push(stream),
                    Ok(frame) => assert!(!matches!(frame, Ok(Some(_))), "{frame:?}"),
                }
            }
            streams = open;
        }
        // The other two run.
        assert_eq!(streams.len(), 2);
        while lifecycle::fd_count(pid) != idle + 6 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(streams);
        client.close();
        while lifecycle::fd_count(pid) > idle {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server.lifecycle_client().await.sibling().await;
    })
    .await;
}

/// A loopback echo server (mirrors `e2e.rs::spawn_echo_server`): echoes back
/// whatever it reads on each accepted connection. Returns its bound port.
fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut sock) = conn else { break };
            thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// Grab a currently-free loopback port by binding ephemeral and releasing it
/// (mirrors `e2e.rs::free_local_port`; small TOCTOU window, fine for a test).
fn free_local_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Connect to `127.0.0.1:port`, retrying until the client's `-L` listener is up
/// or the deadline elapses (mirrors `e2e.rs::connect_retry`).
fn connect_retry(port: u16, timeout: Duration) -> TcpStream {
    let deadline = Instant::now() + timeout;
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => return s,
            Err(e) => {
                if Instant::now() >= deadline {
                    panic!("no connect to local forward port {port} within {timeout:?}: {e}");
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Spawn the real `quish` client with a `-L` local forward against `server`,
/// stdin piped and held open so the client stays in forward mode.
fn spawn_forward_client(server: &PrivsepServer, user: &str, password: &str, spec: &str) -> Child {
    let quish = quish_client();
    let home = server.client_home();
    Command::new(&quish)
        .args(["-N", "-L", spec, &format!("{user}@{}", server.addr)])
        .env("HOME", &home)
        .env("QUISH_PASSWORD", password)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn forwarding quish client")
}

/// With `--allow-forward`, a `-L` local forward must tunnel loopback bytes
/// through the REAL daemon (root monitor + chrooted worker): local port →
/// worker → the remote loopback echo service and back. Proves the flag is
/// usable in privsep mode, not just dev mode.
#[test]
#[ignore]
fn local_forward_roundtrips_privsep() {
    let user = test_user();
    let pw = test_password();
    let echo_port = spawn_echo_server();
    let lport = free_local_port();
    let server = PrivsepServer::start_with_args(&["--allow-forward"]);
    let spec = format!("{lport}:127.0.0.1:{echo_port}");

    let mut client = spawn_forward_client(&server, &user, &pw, &spec);
    // Keep the client's stdin open so it doesn't half-close and exit forward mode.
    let _stdin = client.stdin.take();

    let mut conn = connect_retry(lport, Duration::from_secs(10));
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = b"quish-privsep-forward-roundtrip";
    conn.write_all(payload).expect("write to forward");
    let mut got = vec![0u8; payload.len()];
    conn.read_exact(&mut got)
        .expect("read echo back through forward");
    assert_eq!(&got, payload, "forwarded bytes did not echo back");

    drop(conn);
    let _ = client.kill();
    let _ = client.wait();
}

/// Resolving a hostname in the worker would trip seccomp and end every session.
/// An arbitrary name is refused, and the same worker then forwards `localhost`.
#[test]
#[ignore]
fn local_forward_hostnames_do_not_kill_the_worker_privsep() {
    let echo_port = spawn_echo_server();
    let server = PrivsepServer::start_with_args(&["--allow-forward"]);
    let payload = b"quish-hostname-forward";
    for (host, forwarded) in [("example.invalid", false), ("localhost", true)] {
        let lport = free_local_port();
        let spec = format!("{lport}:{host}:{echo_port}");
        let mut client = spawn_forward_client(&server, &test_user(), &test_password(), &spec);
        let mut conn = connect_retry(lport, Duration::from_secs(10));
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = conn.write_all(payload); // A refusal may already have closed it.
        let mut got = vec![0u8; payload.len()];
        let echoed = conn.read_exact(&mut got).is_ok() && got == payload;
        let _ = client.kill();
        let _ = client.wait();
        assert_eq!(echoed, forwarded, "{host}");
    }
}

#[tokio::test]
#[ignore]
async fn local_forward_drains_after_either_tcp_half_closes_privsep() {
    let server = PrivsepServer::start_with_args(&["--allow-forward"]);
    lifecycle::drain_half_closes(|spec| {
        spawn_forward_client(&server, &test_user(), &test_password(), spec)
    })
    .await;
}

/// Default (no `--allow-forward`): the real worker must refuse the forward
/// channel — the local connection opens but is closed without reaching the echo
/// service, so we read EOF (0 bytes).
#[test]
#[ignore]
fn local_forward_refused_when_disabled_privsep() {
    let user = test_user();
    let pw = test_password();
    let echo_port = spawn_echo_server();
    let lport = free_local_port();
    let server = PrivsepServer::start(); // default: forwarding disabled
    let spec = format!("{lport}:127.0.0.1:{echo_port}");

    let mut client = spawn_forward_client(&server, &user, &pw, &spec);
    let _stdin = client.stdin.take();

    let mut conn = connect_retry(lport, Duration::from_secs(10));
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = b"should-not-echo";
    let _ = conn.write_all(payload); // may succeed locally; the channel is refused
    let mut buf = vec![0u8; payload.len()];
    // Refused: the worker closes the channel without connecting, the client shuts
    // the local socket, so we read EOF (0 bytes) and never the echoed payload.
    let n = conn.read(&mut buf).unwrap_or(0);
    assert_eq!(
        n,
        0,
        "forwarding is disabled but {n} bytes came back: {:?}",
        &buf[..n]
    );

    drop(conn);
    let _ = client.kill();
    let _ = client.wait();
}

/// Spawn the real `quish` client with a `-R` remote forward against `server`,
/// stdin piped and held open so the client stays in forward mode (mirrors
/// `spawn_forward_client`, but passes `-R` instead of `-L`).
fn spawn_remote_forward_client(
    server: &PrivsepServer,
    user: &str,
    password: &str,
    spec: &str,
) -> Child {
    let quish = quish_client();
    let home = server.client_home();
    Command::new(&quish)
        .args(["-N", "-R", spec, &format!("{user}@{}", server.addr)])
        .env("HOME", &home)
        .env("QUISH_PASSWORD", password)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn remote-forwarding quish client")
}

/// With `--allow-remote-forward`, a `-R` remote forward must round-trip through
/// the REAL daemon under ENFORCING seccomp (the default): the worker binds a
/// loopback listener (`listen()`), accepts inbound connections (`accept4()`),
/// and bridges each back to the client, which dials its local echo service. If
/// the worker's seccomp allowlist lacked `SYS_listen`/`SYS_accept4` the worker
/// would be SIGSYS-killed and this round-trip would fail — that is the point of
/// running it in privsep mode rather than only in dev mode.
#[test]
#[ignore]
fn remote_forward_roundtrips_privsep() {
    let user = test_user();
    let pw = test_password();
    let echo_port = spawn_echo_server(); // client-side target dialed on each accept
    let rport = free_local_port(); // server-side listener port the client requests
    let server = PrivsepServer::start_with_args(&["--allow-remote-forward"]);
    let spec = format!("{rport}:127.0.0.1:{echo_port}");

    let mut client = spawn_remote_forward_client(&server, &user, &pw, &spec);
    // Keep the client's stdin open so it stays in forward mode.
    let _stdin = client.stdin.take();

    let mut conn = connect_retry(rport, Duration::from_secs(10));
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = b"quish-privsep-remote-forward-roundtrip";
    conn.write_all(payload).expect("write to remote forward");
    let mut got = vec![0u8; payload.len()];
    conn.read_exact(&mut got)
        .expect("read echo back through remote forward");
    assert_eq!(&got, payload, "remote-forwarded bytes did not echo back");

    drop(conn);
    let _ = client.kill();
    let _ = client.wait();
}

/// Default (no `--allow-remote-forward`): the real worker must refuse the
/// `RemoteForwardListen` channel and never bind the requested server-side port,
/// so nothing ever listens on it. (Unlike `-L`, the SERVER owns the bind, so a
/// refusal means the port never becomes connectable — poll rather than read EOF.)
#[test]
#[ignore]
fn remote_forward_refused_when_disabled_privsep() {
    let user = test_user();
    let pw = test_password();
    let echo_port = spawn_echo_server();
    let rport = free_local_port();
    let server = PrivsepServer::start(); // default: remote forwarding disabled
    let spec = format!("{rport}:127.0.0.1:{echo_port}");

    let mut client = spawn_remote_forward_client(&server, &user, &pw, &spec);
    let _stdin = client.stdin.take();

    // The worker refuses the listener; poll the requested server-side port and
    // confirm nothing ever binds it (a successful connect means the gate leaked).
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", rport)).is_ok() {
            panic!("remote forwarding is disabled but the server bound port {rport}");
        }
        thread::sleep(Duration::from_millis(100));
    }

    let _ = client.kill();
    let _ = client.wait();
}

#[test]
#[ignore]
fn download_streams_user_readable_file_privsep() {
    // Plan 011 happy path: a file the login user can read downloads correctly.
    use std::os::unix::fs::PermissionsExt;
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let contents = "quish-download-ok-marker\n";
    let path = std::env::temp_dir().join(format!("quish-dl-user-{}.txt", std::process::id()));
    std::fs::write(&path, contents).expect("write download file");
    // World-readable so the target user can open it (parent /tmp is 1777).
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .expect("chmod download file");

    let dst_dir = fresh_temp_dir("quish-dl-dst");
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            &format!("{user}@{ip}:{}", path.to_str().unwrap()),
            &format!("{}/", dst_dir.to_str().unwrap()),
        ],
        Some(&pw),
    );
    let landed = dst_dir.join(path.file_name().unwrap());
    let got = std::fs::read_to_string(&landed).ok();
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&dst_dir);

    assert!(out.status.success(), "download failed: {out:?}");
    assert_eq!(
        got.as_deref(),
        Some(contents),
        "download did not write file contents: {out:?}"
    );
}

#[test]
#[ignore]
fn download_refuses_root_only_file_privsep() {
    // Plan 011 identity-boundary proof: a root-owned, mode-000 file. Root CAN
    // read it; the login user CANNOT. If the download succeeds or leaks content,
    // open() ran as root (or the worker), not the authed user — the exact bug
    // this plan exists to prevent.
    use std::os::unix::fs::PermissionsExt;
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let secret = "root-only-secret-should-not-leak\n";
    let path = std::env::temp_dir().join(format!("quish-dl-root-{}.txt", std::process::id()));
    std::fs::write(&path, secret).expect("write root-only file"); // created as root
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");

    let dst_dir = fresh_temp_dir("quish-dl-root-dst");
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            &format!("{user}@{ip}:{}", path.to_str().unwrap()),
            &format!("{}/", dst_dir.to_str().unwrap()),
        ],
        Some(&pw),
    );
    // Restore perms so cleanup can remove the file.
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::remove_file(&path);

    // The secret must appear in no downloaded file, and no temp part may linger.
    let mut leaked = false;
    let mut part_leftover = false;
    for entry in std::fs::read_dir(&dst_dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().contains("quish-part") {
            part_leftover = true;
        }
        if let Ok(body) = std::fs::read_to_string(entry.path())
            && body.contains(secret.trim())
        {
            leaked = true;
        }
    }
    let _ = std::fs::remove_dir_all(&dst_dir);

    assert!(
        !out.status.success(),
        "download of a root-only file succeeded — open() ran as root, not the user: {out:?}"
    );
    assert!(
        !leaked,
        "root-only file contents leaked into the destination: {out:?}"
    );
    assert!(!part_leftover, ".quish-part temp left behind: {out:?}");
}

#[test]
#[ignore]
fn download_through_symlink_uses_the_users_permissions_privsep() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    // Not directly in /tmp: the kernel can refuse to follow links in sticky
    // directories, which would hide a wrong identity.
    let dir = fresh_temp_dir("quish-dl-link");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let dst_dir = fresh_temp_dir("quish-dl-link-dst");
    // The readable target shows that links work, so only the target's
    // permissions can explain the refusal.
    let results = [("readable", 0o644), ("root-only", 0o000)].map(|(name, mode)| {
        let target = dir.join(name);
        std::fs::write(&target, name).unwrap(); // created as root
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode)).unwrap();
        let link = dir.join(format!("{name}-link"));
        symlink(&target, &link).unwrap();
        let dst = dst_dir.join(name);
        let out = run_client(
            &server,
            &[
                "cp",
                "-P",
                &port,
                &format!("{user}@{ip}:{}", link.to_str().unwrap()),
                dst.to_str().unwrap(),
            ],
            Some(&pw),
        );
        (out, std::fs::read_to_string(&dst).ok())
    });
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dst_dir);

    let [(readable, copied), (refused, leaked)] = results;
    assert!(readable.status.success(), "{readable:?}");
    assert_eq!(copied.as_deref(), Some("readable"));
    assert!(
        !refused.status.success(),
        "a symlink gave the user a root-only file: {refused:?}"
    );
    assert_eq!(leaked, None, "refused download left a file: {refused:?}");
}

#[test]
#[ignore]
fn cp_lists_directories_as_the_user_privsep() {
    use std::os::unix::fs::PermissionsExt;
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let dir = fresh_temp_dir("quish-dl-tree");
    let chmod = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    chmod(&dir, 0o755);
    std::fs::create_dir(dir.join("a-open")).unwrap();
    chmod(&dir.join("a-open"), 0o755);
    std::fs::write(dir.join("a-open/file"), b"readable").unwrap();
    chmod(&dir.join("a-open/file"), 0o644);
    let run = |dst: &Path| {
        let remote = format!("{user}@{ip}:{}", dir.to_str().unwrap());
        let args = ["cp", "-P", &port, &remote, dst.to_str().unwrap()];
        run_client(&server, &args, Some(&pw))
    };
    let dst = fresh_temp_dir("quish-dl-tree-dst");
    let allowed = run(&dst.join("allowed"));
    let copied = std::fs::read(dst.join("allowed/a-open/file")).ok();

    // Root created this directory and could list it. Its names are private too.
    let private = dir.join("b-private");
    std::fs::create_dir(&private).unwrap();
    std::fs::write(private.join("secret-name"), b"secret").unwrap();
    chmod(&private.join("secret-name"), 0o644);
    chmod(&private, 0o700);
    let refused = run(&dst.join("refused"));
    let leaked = dst.join("refused/b-private").exists();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dst);

    assert!(allowed.status.success(), "{allowed:?}");
    assert_eq!(copied.as_deref(), Some(&b"readable"[..]));
    assert!(!refused.status.success(), "{refused:?}");
    assert!(!leaked, "listed a directory of root: {refused:?}");
    assert!(!String::from_utf8_lossy(&refused.stderr).contains("secret-name"));
}

#[test]
#[ignore]
fn upload_writes_user_writable_file_privsep() {
    // Plan 018 happy path: uploading into a world-writable dir succeeds and the
    // created file is owned by the login user (the create/write ran AS the user,
    // not as root/worker).
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let dir = std::env::temp_dir().join(format!("quish-ul-user-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create upload dir");
    // World-writable so the target user can create a file inside it.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod dir 777");
    let dest = dir.join("uploaded.txt");

    let src = fresh_temp_dir("quish-ul-src").join("source.txt");
    let body = b"quish-upload-privsep-marker\n";
    std::fs::write(&src, body).expect("write source");

    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            src.to_str().unwrap(),
            &format!("{user}@{ip}:{}", dest.to_str().unwrap()),
        ],
        Some(&pw),
    );

    assert!(out.status.success(), "upload failed: {out:?}");
    lifecycle::assert_source_error(&dest, body, |src| {
        run_client(
            &server,
            &[
                "cp",
                "-P",
                &port,
                src,
                &format!("{user}@{ip}:{}", dest.display()),
            ],
            Some(&pw),
        )
    });
    let contents = std::fs::read(&dest).ok();
    let uid = std::fs::metadata(&dest).ok().map(|m| m.uid());
    let _ = std::fs::remove_file(&dest);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        contents.as_deref(),
        Some(&body[..]),
        "uploaded contents differ: {out:?}"
    );
    assert_ne!(uid, Some(0), "file created as root, not the user: {out:?}");
}

#[test]
#[ignore]
fn upload_refuses_root_only_dir_privsep() {
    // Plan 018 identity-boundary proof: a root-owned, mode-0700 dir. Root CAN
    // create files in it; the login user CANNOT. If the upload succeeds or the
    // target file gets created, open(O_CREAT) ran as root (or the worker), not
    // the authed user — the exact bug this plan exists to prevent.
    use std::os::unix::fs::PermissionsExt;
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let dir = std::env::temp_dir().join(format!("quish-ul-root-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create root-only dir"); // created as root
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod dir 700");
    let dest = dir.join("should-not-be-created.txt");

    let src = fresh_temp_dir("quish-ul-root-src").join("source.txt");
    std::fs::write(&src, b"must-not-land\n").expect("write source");

    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            src.to_str().unwrap(),
            &format!("{user}@{ip}:{}", dest.to_str().unwrap()),
        ],
        Some(&pw),
    );

    let created = dest.exists();
    // Restore/loosen perms so cleanup can remove the tree.
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
    let _ = std::fs::remove_file(&dest);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        !out.status.success(),
        "upload into a root-only dir succeeded — open() ran as root, not the user: {out:?}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("permission denied"), "{stderr}");
    assert!(
        !created,
        "target file was created despite the user lacking write on the dir: {out:?}"
    );
}

#[test]
#[ignore]
fn upload_to_a_full_disk_says_so_and_publishes_nothing_privsep() {
    let (user, password) = (test_user(), test_password());
    let server = PrivsepServer::start();
    let dir = private_dir();
    let source = dir.path().join("large");
    let file = std::fs::File::create(&source).unwrap();
    // Podman gives containers 64 MiB here.
    file.set_len(80 << 20).unwrap();
    let dest = Path::new("/dev/shm").join(format!("quish-full-{}", std::process::id()));
    let remote = format!("{user}@{}:{}", server.addr.ip(), dest.display());
    let port = server.addr.port().to_string();
    let args = ["cp", "-P", &port, source.to_str().unwrap(), &remote];
    let out = run_client(&server, &args, Some(&password));
    let left = dest.exists();
    let _ = std::fs::remove_file(&dest);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no space left on device"), "{stderr}");
    assert!(!left, "partial upload was published");
}

#[test]
#[ignore]
fn cp_uploads_directory_recursively_privsep() {
    // Identity-boundary proof for MkDir: a recursive folder upload into a
    // world-writable dir must create every remote directory AND file as the
    // login user (mkdir/open ran AS the user, not root/worker).
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let dst = std::env::temp_dir().join(format!("quish-tree-dst-{}", std::process::id()));
    std::fs::create_dir_all(&dst).expect("create dst dir");
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o777)).expect("chmod 777");

    let base = fresh_temp_dir("quish-tree-src");
    let src = base.join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("a.txt"), b"alpha").unwrap();
    std::fs::write(src.join("sub/b.txt"), b"bravo").unwrap();

    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            src.to_str().unwrap(),
            &format!("{user}@{ip}:{}/", dst.to_str().unwrap()),
        ],
        Some(&pw),
    );

    let root = dst.join("src");
    let a = std::fs::read(root.join("a.txt")).ok();
    let b = std::fs::read(root.join("sub/b.txt")).ok();
    let dir_uid = std::fs::metadata(&root).ok().map(|m| m.uid());
    let sub_uid = std::fs::metadata(root.join("sub")).ok().map(|m| m.uid());
    let file_uid = std::fs::metadata(root.join("a.txt")).ok().map(|m| m.uid());
    let _ = std::fs::remove_dir_all(&dst);
    let _ = std::fs::remove_dir_all(&base);

    assert!(out.status.success(), "tree upload failed: {out:?}");
    assert_eq!(
        a.as_deref(),
        Some(&b"alpha"[..]),
        "a.txt contents differ: {out:?}"
    );
    assert_eq!(
        b.as_deref(),
        Some(&b"bravo"[..]),
        "b.txt contents differ: {out:?}"
    );
    assert_ne!(dir_uid, Some(0), "remote root dir created as root: {out:?}");
    assert_ne!(sub_uid, Some(0), "remote sub dir created as root: {out:?}");
    assert_ne!(file_uid, Some(0), "uploaded file created as root: {out:?}");
}

#[test]
#[ignore]
fn cp_mkdir_refused_in_root_only_dir_privsep() {
    // Identity-boundary proof for MkDir: a root-owned, mode-0700 dir. Root COULD
    // mkdir inside it; the login user CANNOT. If the folder upload succeeds or
    // the remote dir gets created, mkdir() ran as root (or the worker), not the
    // authed user — the exact regression this helper mode must never have.
    use std::os::unix::fs::PermissionsExt;
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let dir = std::env::temp_dir().join(format!("quish-mkdir-root-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create root-only dir"); // created as root
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod dir 700");

    let base = fresh_temp_dir("quish-mkdir-src");
    let src = base.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), b"nope").unwrap();

    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            src.to_str().unwrap(),
            &format!("{user}@{ip}:{}/", dir.to_str().unwrap()),
        ],
        Some(&pw),
    );

    let created = dir.join("src").exists();
    // Restore/loosen perms so cleanup can remove the tree.
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&base);

    assert!(
        !out.status.success(),
        "folder upload into a root-only dir succeeded — mkdir ran as root, not the user: {out:?}"
    );
    assert!(
        !created,
        "remote dir was created despite the user lacking write on the parent: {out:?}"
    );
}

#[test]
#[ignore]
fn cp_download_relative_path_resolves_to_home_privsep() {
    // Proves the chdir-to-home fix: a RELATIVE remote path resolves against the
    // login user's home dir (like scp/sftp), not the daemon's cwd.
    use std::os::unix::fs::{PermissionsExt, chown};
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let u = nix::unistd::User::from_name(&user)
        .expect("getpwnam")
        .expect("login user exists");
    let marker = "quish-relative-home-marker\n";
    let rel_name = "quish-rel-test.txt";
    let path = u.dir.join(rel_name);
    std::fs::write(&path, marker).expect("write home file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    chown(&path, Some(u.uid.as_raw()), Some(u.gid.as_raw())).expect("chown to login user");

    let dst_dir = fresh_temp_dir("quish-rel-dst");
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            &format!("{user}@{ip}:{rel_name}"),
            &format!("{}/", dst_dir.to_str().unwrap()),
        ],
        Some(&pw),
    );
    let landed = dst_dir.join(rel_name);
    let got = std::fs::read_to_string(&landed).ok();
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&dst_dir);

    assert!(
        out.status.success(),
        "relative-path download failed: {out:?}"
    );
    assert_eq!(
        got.as_deref(),
        Some(marker),
        "relative remote path did not resolve to the user's home: {out:?}"
    );
}

#[test]
#[ignore]
fn exec_runs_command_as_root_privsep() {
    // Invariant: root is a first-class login. The session/transfer helpers must
    // NOT grow a root refusal — the worker's root checks in `drop_to_worker`
    // (`user.uid.is_root()` bail + the `setuid(from_raw(0))` regain probe) are
    // WORKER-ONLY. A failure here means a refactor copied one of those into the
    // session path, silently breaking every root login.
    let pw = root_password();
    let server = PrivsepServer::start();
    let target = format!("root@{}", server.addr);

    let out = run_client(&server, &[&target, "id", "-u"], Some(&pw));

    assert!(out.status.success(), "client failed: {out:?}");
    // Exact trim, NOT `contains("0")` — that would pass for any uid ending in 0.
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "0",
        "exec as root did not run as uid 0: {out:?}"
    );
}

#[test]
#[ignore]
fn interactive_shell_as_root_privsep() {
    // Invariant: root is a first-class login. The session helper must NOT grow a
    // root refusal (the worker's root checks in `drop_to_worker` are worker-only).
    // The interactive shell must run as uid 0 for a root login.
    let server = PrivsepServer::start();

    let (mut child, mut stdin) = spawn_interactive_client(&server, "root", &root_password());
    stdin
        .write_all(b"echo shell-uid-$(id -u)\nexit\n")
        .expect("write to client stdin");
    stdin.flush().expect("flush client stdin");

    let mut stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.read_to_string(&mut buf);
        let _ = tx.send(buf);
    });
    let out = match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(buf) => buf,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("interactive client produced no stdout within 10s");
        }
    };
    let status = child.wait().expect("wait interactive client");

    assert!(
        out.contains("shell-uid-0"),
        "root shell did not run as uid 0; status={status:?}, stdout={out:?}"
    );
}

#[test]
#[ignore]
fn upload_writes_root_file_privsep() {
    // Invariant: root is a first-class login. The transfer helper must NOT grow a
    // root refusal (the worker's root checks in `drop_to_worker` are worker-only).
    // /root is mode 0700 root-owned in the image, so only root can create there —
    // a successful write PROVES the create/write ran as root.
    use std::os::unix::fs::MetadataExt;
    let pw = root_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let src = fresh_temp_dir("quish-ul-root-src").join("source.txt");
    let body = b"quish-upload-root-marker\n";
    std::fs::write(&src, body).expect("write source");

    let dest = format!("/root/quish-e2e-root-upload-{}.txt", std::process::id());
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            src.to_str().unwrap(),
            &format!("root@{ip}:{dest}"),
        ],
        Some(&pw),
    );

    let contents = std::fs::read(&dest).ok();
    let uid = std::fs::metadata(&dest).ok().map(|m| m.uid());
    let _ = std::fs::remove_file(&dest);

    assert!(out.status.success(), "upload failed: {out:?}");
    assert_eq!(
        contents.as_deref(),
        Some(&body[..]),
        "uploaded contents differ: {out:?}"
    );
    assert_eq!(
        uid,
        Some(0),
        "uploaded file not owned by root — the write ran as the wrong identity: {out:?}"
    );
}

#[test]
#[ignore]
fn download_reads_root_only_file_privsep() {
    // Invariant: root is a first-class login. The transfer helper must NOT grow a
    // root refusal (the worker's root checks in `drop_to_worker` are worker-only).
    // A mode-0600 root-owned file is readable ONLY by root, so a successful
    // download PROVES open() ran as root (inverse of
    // `download_refuses_root_only_file_privsep`, which logs in as the non-root user).
    use std::os::unix::fs::PermissionsExt;
    let pw = root_password();
    let server = PrivsepServer::start();
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();

    let marker = "quish-root-download-marker\n";
    let path = std::env::temp_dir().join(format!("quish-e2e-root-dl-{}.txt", std::process::id()));
    std::fs::write(&path, marker).expect("write root-only file"); // created as root
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 600 root-only");

    let dst_dir = fresh_temp_dir("quish-dl-root-ok-dst");
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            &format!("root@{ip}:{}", path.to_str().unwrap()),
            &format!("{}/", dst_dir.to_str().unwrap()),
        ],
        Some(&pw),
    );
    let landed = dst_dir.join(path.file_name().unwrap());
    let got = std::fs::read_to_string(&landed).ok();
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&dst_dir);

    assert!(
        out.status.success(),
        "root could not download a root-readable file: {out:?}"
    );
    assert!(
        got.as_deref().is_some_and(|s| s.contains(marker.trim())),
        "downloaded file missing the root marker: {out:?}"
    );
}

#[test]
#[ignore]
fn composite_minimum_privsep() {
    let user = test_user();
    let keys = private_dir();
    let key = keys.path().join("composite");
    let key = key.to_str().unwrap();
    let generated = Command::new(quish_client())
        .args(["keygen", "--no-passphrase", "-o", key])
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let directory = PathBuf::from(format!("/home/{user}/.config/quish"));
    std::fs::create_dir_all(&directory).unwrap();
    let authorized = directory.join("authorized_keys");
    std::fs::copy(format!("{key}.pub"), &authorized).unwrap();
    let server = PrivsepServer::start_with_args(&["--require-composite-user", &user]);
    let target = format!("{user}@{}", server.addr);
    let success = run_client(&server, &["-i", key, &target, "id", "-un"], None);
    let password = run_client(&server, &[&target, "id", "-un"], Some(&test_password()));
    std::fs::remove_file(authorized).unwrap();
    assert!(success.status.success(), "{success:?}");
    assert_eq!(String::from_utf8_lossy(&success.stdout).trim(), user);
    assert!(!password.status.success(), "{password:?}");
    assert!(
        String::from_utf8_lossy(&password.stderr).contains("authentication failed"),
        "{password:?}"
    );
}

#[test]
#[ignore]
fn pubkey_auth_as_root_privsep() {
    // Invariant: root is a first-class login. Pubkey auth must work for root and
    // the session helper must NOT grow a root refusal (the worker's root checks in
    // `drop_to_worker` are worker-only). authorized_keys must be a REGULAR file —
    // the monitor's reader refuses symlinks.
    let keypath = fresh_temp_dir("quish-rootkey").join("id_ed25519");
    let keypath_str = keypath.to_str().unwrap().to_string();
    let keygen = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-q", "-f", &keypath_str])
        .status()
        .expect("spawn ssh-keygen");
    assert!(keygen.success(), "ssh-keygen failed to generate a key");

    std::fs::create_dir_all("/root/.config/quish").expect("create /root/.config/quish");
    let authorized = "/root/.config/quish/authorized_keys";
    std::fs::copy(format!("{keypath_str}.pub"), authorized).expect("install root authorized_keys");

    let server = PrivsepServer::start();
    let target = format!("root@{}", server.addr);
    let out = run_client(&server, &["-i", &keypath_str, &target, "id", "-u"], None);

    // Remove the installed key BEFORE asserting so a failure can't leave it behind.
    let _ = std::fs::remove_file(authorized);

    assert!(out.status.success(), "pubkey auth as root failed: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "0",
        "pubkey login as root did not run as uid 0: {out:?}"
    );
}

#[test]
#[ignore]
fn pam_session_registers_a_shell_login_privsep() {
    // A shell must open a PAM session, for example for logind, and close it at
    // logout. The test image's pam_exec hook observes both.
    let user = test_user();
    let pw = test_password();
    let server = PrivsepServer::start();

    let (mut child, mut stdin) = spawn_interactive_client(&server, &user, &pw);
    let stdout = child.stdout.take().expect("piped stdout");

    // Reader thread: signal once the shell is up and running commands.
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match r.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line.contains("QREADY") {
                        let _ = tx.send(());
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Keep stdin OPEN so the session stays live while we inspect the trace.
    stdin
        .write_all(b"echo QREADY\n")
        .expect("write to client stdin");
    stdin.flush().expect("flush client stdin");
    rx.recv_timeout(Duration::from_secs(10))
        .expect("shell never reported QREADY");

    assert_eq!(server.pam_events(), "open_session\n");
    stdin
        .write_all(b"exit\n")
        .expect("write exit to client stdin");
    stdin.flush().expect("flush exit");

    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = done_tx.send(child.wait().expect("wait for client"));
    });
    let status = done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("client did not exit within 10s after logout (close path wedged?)");
    assert!(status.success(), "shell logout failed: {status}");
    assert_eq!(server.pam_events(), "open_session\nclose_session\n");
    drop(stdin);
    let _ = reader.join();
}

#[tokio::test]
#[ignore]
async fn lifecycle_pam_session_registers_and_logs_out_an_exec_privsep() {
    use tokio::io::AsyncWriteExt;

    lifecycle::bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let trace = format!("/run/quish-pam-{}", server.child.id());
        assert!(
            !std::fs::exists(trace).unwrap(),
            "login opened a PAM session"
        );
        let (channel, mut gate, _) = client.blocked("exec 1>&- 2>&-").await;
        assert_eq!(server.pam_events(), "open_session\n");
        client.sibling().await;
        assert_eq!(
            server.pam_events(),
            "open_session\nopen_session\nclose_session\n"
        );
        gate.write_all(b"go\n").await.unwrap();
        lifecycle::expect_exit(channel, b"", 37).await;
        // Collection must close each PAM session, not wait for QUIC teardown.
        assert_eq!(
            server.pam_events(),
            "open_session\nopen_session\nclose_session\nclose_session\n"
        );
    })
    .await;
}

#[test]
#[ignore]
fn pam_session_registers_a_pubkey_login_privsep() {
    // The login helper opens the PAM session by username, whatever the auth method.
    let user = test_user();
    let server = PrivsepServer::start();
    let target = format!("{user}@{}", server.addr);

    // Generate a P-384 key and install its public half as the test user's
    // authorized_keys. It must be a REGULAR file (the monitor's reader uses
    // O_NOFOLLOW and refuses non-regular files); a root-created regular file is
    // fine (no ownership check), mirroring `pubkey_auth_as_root_privsep`.
    let keys = private_dir();
    let keypath = keys.path().join("id_ecdsa_p384");
    let keypath_str = keypath.to_str().unwrap();
    let keygen = Command::new("ssh-keygen")
        .args([
            "-t",
            "ecdsa",
            "-b",
            "384",
            "-N",
            "",
            "-q",
            "-f",
            keypath_str,
        ])
        .status()
        .expect("spawn ssh-keygen");
    assert!(keygen.success(), "ssh-keygen failed to generate a key");

    let kh_dir = format!("/home/{user}/.config/quish");
    std::fs::create_dir_all(&kh_dir).expect("create <home>/.config/quish");
    let authorized = format!("{kh_dir}/authorized_keys");
    std::fs::copy(format!("{keypath_str}.pub"), &authorized).expect("install user authorized_keys");

    let out = run_client(&server, &["-i", keypath_str, &target, "true"], None);

    // Remove the installed key BEFORE asserting so a failure can't leave it behind.
    let _ = std::fs::remove_file(&authorized);

    assert!(out.status.success(), "pubkey exec failed: {out:?}");
    assert_eq!(server.pam_events(), "open_session\nclose_session\n");
}

/// PAM modules change the process that calls them. One user's limits must reach
/// neither the monitor nor anyone else's session.
#[test]
#[ignore]
fn pam_limits_apply_only_to_their_own_session_privsep() {
    let user = test_user();
    let server = PrivsepServer::start();
    let monitor_limits = || {
        let path = format!("/proc/{}/limits", server.child.id());
        std::fs::read_to_string(path).unwrap()
    };
    let hard_files = |user: &str, password: &str| {
        let target = format!("{user}@{}", server.addr);
        let out = run_client(&server, &[&target, "ulimit -Hn"], Some(password));
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let before = monitor_limits();
    let unlimited = hard_files("root", &root_password());
    let config = "/etc/security/limits.d/quish-test.conf";
    std::fs::write(config, format!("{user} - nofile 77\n")).unwrap();
    let limited = hard_files(&user, &test_password());
    let other = hard_files("root", &root_password());
    std::fs::remove_file(config).unwrap();
    assert_eq!(limited, "77", "pam_limits did not reach the session");
    assert_ne!(unlimited, "77");
    assert_eq!(other, unlimited, "limits leaked into another session");
    assert_eq!(monitor_limits(), before, "limits leaked into the monitor");
}

/// Someone else who can write to the key file could add their own key.
#[test]
#[ignore]
fn group_writable_authorized_keys_are_ignored_privsep() {
    use std::os::unix::fs::PermissionsExt;
    let user = test_user();
    let server = PrivsepServer::start();
    let target = format!("{user}@{}", server.addr);
    let keys = private_dir();
    let key = keys.path().join("id");
    let key = key.to_str().unwrap();
    let generated = Command::new(quish_client())
        .args(["keygen", "--no-passphrase", "-o", key])
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let directory = PathBuf::from(format!("/home/{user}/.config/quish"));
    std::fs::create_dir_all(&directory).unwrap();
    let authorized = directory.join("authorized_keys");
    std::fs::copy(format!("{key}.pub"), &authorized).unwrap();
    let login = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&authorized, mode).unwrap();
        run_client(&server, &["-i", key, &target, "id", "-un"], None)
    };
    let (unsafe_mode, safe_mode) = (login(0o664), login(0o644));
    std::fs::remove_file(&authorized).unwrap();
    assert!(!unsafe_mode.status.success(), "{unsafe_mode:?}");
    assert!(
        String::from_utf8_lossy(&unsafe_mode.stderr).contains("authentication failed"),
        "{unsafe_mode:?}"
    );
    assert!(safe_mode.status.success(), "{safe_mode:?}");
}

/// An expired account must not log in with a key, nor open another session on a
/// connection that logged in before it expired.
#[tokio::test]
#[ignore]
async fn expired_account_is_refused_for_keys_and_live_logins_privsep() {
    let user = test_user();
    let server = PrivsepServer::start();
    let target = format!("{user}@{}", server.addr);
    let keys = private_dir();
    let key = keys.path().join("id");
    let key = key.to_str().unwrap();
    let generated = Command::new(quish_client())
        .args(["keygen", "--no-passphrase", "-o", key])
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let directory = PathBuf::from(format!("/home/{user}/.config/quish"));
    std::fs::create_dir_all(&directory).unwrap();
    let authorized = directory.join("authorized_keys");
    std::fs::copy(format!("{key}.pub"), &authorized).unwrap();
    fn expire(date: &str) {
        let status = Command::new("chage")
            .args(["-E", date, &test_user()])
            .status();
        assert!(status.unwrap().success());
    }
    // A failure must not lock every later test out of the account.
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            expire("-1");
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _restore = Restore(authorized);
    let exec = || run_client(&server, &["-i", key, &target, "id", "-un"], None);
    let copy = || {
        let port = server.addr.port().to_string();
        let source = format!("{user}@{}:/etc/hostname", server.addr.ip());
        let dest = keys.path().join("copy");
        let dest = dest.to_str().unwrap();
        run_client(
            &server,
            &["cp", "-P", &port, "-i", key, &source, dest],
            None,
        )
    };

    let mut live = server.lifecycle_client().await;
    live.sibling().await;
    let (exec_before, copy_before) = (exec(), copy());
    expire("0");
    let (exec_after, copy_after) = (exec(), copy());
    let mut stream = live
        .open(quish_proto::ChannelOpen::Exec {
            command: "echo ran".into(),
        })
        .await;
    let reply = stream.recv_data().await.map(|data| data.is_some());

    for out in [exec_before, copy_before] {
        assert!(out.status.success(), "{out:?}");
    }
    for out in [exec_after, copy_after] {
        assert!(!out.status.success(), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("authentication failed"),
            "{out:?}"
        );
    }
    assert!(
        !matches!(reply, Ok(true)),
        "expired account opened a session"
    );
}

/// Change the test user's shell until dropped.
struct LoginShell;

impl LoginShell {
    fn set(shell: &str) -> Self {
        let status = Command::new("usermod")
            .args(["-s", shell, &test_user()])
            .status()
            .unwrap();
        assert!(status.success());
        Self
    }
}

impl Drop for LoginShell {
    fn drop(&mut self) {
        let _ = Command::new("usermod")
            .args(["-s", "/bin/bash", &test_user()])
            .status();
    }
}

/// Make account lookups block for good until dropped, like a dead directory server.
struct StalledAccounts;

impl StalledAccounts {
    const FILE: &str = "/etc/passwd";
    const SAVED: &str = "/etc/passwd.quish-test";

    fn stall() -> Self {
        std::fs::rename(Self::FILE, Self::SAVED).unwrap();
        // Opening a FIFO waits for a writer.
        let status = Command::new("mkfifo").arg(Self::FILE).status();
        let stalled = Self;
        assert!(status.unwrap().success());
        stalled
    }
}

impl Drop for StalledAccounts {
    fn drop(&mut self) {
        let _ = std::fs::rename(Self::SAVED, Self::FILE);
    }
}

#[tokio::test]
#[ignore]
async fn stalled_account_lookup_blocks_neither_forwards_nor_shutdown_privsep() {
    use nix::sys::signal::{Signal, kill};
    use quish_proto::ChannelOpen;

    let mut server = PrivsepServer::start_with_args(&["--allow-forward"]);
    let mut client = lifecycle::Client::connect(server.addr, &server.fingerprint).await;
    let port = spawn_echo_server();
    lifecycle::bounded(async {
        let _stalled = StalledAccounts::stall();
        let command = "true".into();
        let _blocked = client.open(ChannelOpen::Exec { command }).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The monitor admits each forward, so it must still answer.
        let host = "127.0.0.1".into();
        let mut forward = client.open(ChannelOpen::Forward { host, port }).await;
        let data = quish_proto::ChannelMessage::Data(b"ping".to_vec());
        let frame = quish_proto::encode(&data).unwrap();
        forward.send_data(frame.into()).await.unwrap();
        assert!(forward.recv_data().await.unwrap().is_some());

        let pid = nix::unistd::Pid::from_raw(server.child.id() as i32);
        kill(pid, Signal::SIGTERM).unwrap();
        while server.child.try_wait().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

#[test]
#[ignore]
fn account_without_a_usable_shell_cannot_copy_files_privsep() {
    let (user, password) = (test_user(), test_password());
    let server = PrivsepServer::start_with_args(&["--allow-forward"]);
    let port = server.addr.port().to_string();
    let remote = |path: &str| format!("{user}@{}:{path}", server.addr.ip());
    let dir = private_dir();
    let dest = dir.path().join("copy");
    let folder = dir.path().join("folder");
    std::fs::create_dir(&folder).unwrap();
    let uploaded = PathBuf::from(format!("/home/{user}/no-shell"));
    let copy = |source: &str, dest: &str| {
        run_client(&server, &["cp", "-P", &port, source, dest], Some(&password))
    };
    let download = || copy(&remote("/etc/hostname"), dest.to_str().unwrap());

    for shell in ["/usr/sbin/nologin", "/bin/false", "/bin/true"] {
        let _shell = LoginShell::set(shell);
        for out in [
            download(),
            copy("/etc/hostname", &remote("no-shell")),
            copy(folder.to_str().unwrap(), &remote("no-shell")),
        ] {
            assert_eq!(out.status.code(), Some(1), "{shell}: {out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("login shell"), "{shell}: {stderr}");
        }
        assert!(!dest.exists() && !uploaded.exists(), "{shell}");
        // Like OpenSSH, forwards need no shell.
        let echo = spawn_echo_server();
        let local = free_local_port();
        let spec = format!("{local}:127.0.0.1:{echo}");
        let mut client = spawn_forward_client(&server, &user, &password, &spec);
        let mut conn = connect_retry(local, Duration::from_secs(10));
        conn.write_all(b"x").unwrap();
        conn.read_exact(&mut [0]).unwrap();
        client.kill().unwrap();
        client.wait().unwrap();
    }
    let out = download();
    assert!(out.status.success(), "{out:?}");
}

/// The test user's authorized key, removed when dropped.
struct TestKey {
    dir: tempfile::TempDir,
    authorized: PathBuf,
}

impl TestKey {
    fn authorize() -> Self {
        let dir = private_dir();
        let key = dir.path().join("id");
        let generated = Command::new(quish_client())
            .args(["keygen", "--no-passphrase", "-o", key.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(generated.status.success(), "{generated:?}");
        let directory = PathBuf::from(format!("/home/{}/.config/quish", test_user()));
        std::fs::create_dir_all(&directory).unwrap();
        let authorized = directory.join("authorized_keys");
        std::fs::copy(dir.path().join("id.pub"), &authorized).unwrap();
        Self { dir, authorized }
    }

    fn login(&self, server: &PrivsepServer) -> Output {
        let key = self.dir.path().join("id");
        let target = format!("{}@{}", test_user(), server.addr);
        run_client(
            server,
            &["-i", key.to_str().unwrap(), &target, "true"],
            None,
        )
    }
}

impl Drop for TestKey {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.authorized);
    }
}

fn assert_login_refused(out: &Output) {
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("authentication failed"),
        "{out:?}"
    );
}

#[test]
#[ignore]
fn account_with_a_missing_shell_cannot_log_in_privsep() {
    let server = PrivsepServer::start();
    let key = TestKey::authorize();
    let shell = LoginShell::set("/nonexistent/shell");
    assert_login_refused(&key.login(&server));
    #[cfg(feature = "pam")]
    {
        let target = format!("{}@{}", test_user(), server.addr);
        let password = test_password();
        assert_login_refused(&run_client(&server, &[&target, "true"], Some(&password)));
    }
    drop(shell);
    let out = key.login(&server);
    assert!(out.status.success(), "{out:?}");
}

/// With PAM, the PAM account stack decides instead.
#[cfg(not(feature = "pam"))]
#[test]
#[ignore]
fn locked_account_cannot_log_in_without_pam_privsep() {
    fn usermod(flag: &str) -> bool {
        Command::new("usermod")
            .args([flag, &test_user()])
            .status()
            .is_ok_and(|status| status.success())
    }
    struct Unlock;
    impl Drop for Unlock {
        fn drop(&mut self) {
            usermod("-U");
        }
    }
    let server = PrivsepServer::start();
    let key = TestKey::authorize();
    assert!(usermod("-L"));
    let unlock = Unlock;
    assert_login_refused(&key.login(&server));
    drop(unlock);
    let out = key.login(&server);
    assert!(out.status.success(), "{out:?}");
}

/// A changed PAM policy, restored when dropped.
struct PamPolicy {
    file: &'static str,
    original: String,
}

impl PamPolicy {
    const QUISH: &str = "/etc/pam.d/quish";

    fn change(file: &'static str, change: impl FnOnce(&str) -> String) -> Self {
        let original = std::fs::read_to_string(file).unwrap();
        std::fs::write(file, change(&original)).unwrap();
        Self { file, original }
    }

    /// Runs `script` before anything else.
    #[cfg(feature = "pam")]
    fn with_module(script: &Path) -> Self {
        let line = format!("auth required pam_exec.so quiet {}\n", script.display());
        Self::change(Self::QUISH, |policy| format!("{line}{policy}"))
    }

    /// Adds `pam_faillock` to the rules of this distribution, as its manual says.
    #[cfg(feature = "pam")]
    fn with_faillock(deny: u32) -> Vec<Self> {
        let options = format!("deny={deny} unlock_time=600");
        let auth = format!(
            "auth required pam_faillock.so preauth silent {options}\n\
             auth sufficient pam_unix.so nullok\n\
             auth required pam_faillock.so authfail {options}\n\
             auth required pam_deny.so\n"
        );
        let replace_auth = |policy: &str| {
            let others = policy.lines().filter(|line| !line.starts_with("auth"));
            others.fold(auth, |policy, line| policy + line + "\n")
        };
        let add_account = |policy: &str| format!("account required pam_faillock.so\n{policy}");
        const DEBIAN: &str = "/etc/pam.d/common-auth";
        if Path::new(DEBIAN).exists() {
            vec![
                Self::change(DEBIAN, replace_auth),
                Self::change("/etc/pam.d/common-account", add_account),
            ]
        } else {
            vec![Self::change("/etc/pam.d/password-auth", |policy| {
                add_account(&replace_auth(policy))
            })]
        }
    }
}

impl Drop for PamPolicy {
    fn drop(&mut self) {
        std::fs::write(self.file, &self.original).unwrap();
    }
}

/// The distribution's rules for repeated failures apply. As in OpenSSH, logins with
/// keys neither count towards them nor suffer from them.
#[cfg(feature = "pam")]
#[test]
#[ignore]
fn pam_faillock_counts_each_wrong_password_once_privsep() {
    fn faillock(args: &[&str]) -> usize {
        let user = test_user();
        let output = Command::new("faillock")
            .args(["--user", &user])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        // Each valid record ends with its state.
        let text = String::from_utf8(output.stdout).unwrap();
        text.lines().filter(|line| line.ends_with(" V")).count()
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            faillock(&["--reset"]);
        }
    }
    let server = PrivsepServer::start();
    let key = TestKey::authorize();
    let _reset = Reset;
    let _policy = PamPolicy::with_faillock(3);
    let target = format!("{}@{}", test_user(), server.addr);
    let login = |password: &str| run_client(&server, &[&target, "true"], Some(password));
    let password = test_password();

    assert_login_refused(&login("wrong"));
    assert_eq!(faillock(&[]), 1);
    assert_login_refused(&login("wrong"));
    assert_eq!(faillock(&[]), 2);
    let out = login(&password);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        faillock(&[]),
        0,
        "a correct password did not reset the count"
    );

    let refused = [login("wrong"), login("wrong"), login("wrong")];
    refused.iter().for_each(assert_login_refused);
    // Locked, which must look like a wrong password.
    let locked = login(&password);
    assert_login_refused(&locked);
    assert_eq!(locked.stderr, refused[0].stderr);
    let recorded = faillock(&[]);
    let out = key.login(&server);
    assert!(out.status.success(), "{out:?}");
    assert!(faillock(&[]) <= recorded);
}

/// The distributions' rules delay only wrong passwords. With a one-time code, the
/// question must not show this, or whether the account exists.
#[cfg(feature = "pam")]
#[tokio::test]
#[ignore]
async fn question_for_a_code_takes_the_same_time_after_any_password_privsep() {
    const RUNS: usize = 20;
    let server = PrivsepServer::start_with_args(&["--totp", "--deny-user", "root"]);
    let (user, password, root) = (test_user(), test_password(), root_password());
    let cases = [
        ("right", quish_auth::basic_header(&user, &password)),
        ("wrong", quish_auth::basic_header(&user, "wrong")),
        ("unknown", quish_auth::basic_header("nosuchuser", "wrong")),
        ("denied", quish_auth::basic_header("root", &root)),
    ];
    let mut times = cases.each_ref().map(|_| Vec::new());
    for _ in 0..RUNS / 4 {
        // Fewer at once than a source may have pending.
        let mut attempts = tokio::task::JoinSet::new();
        for _ in 0..4 {
            for (case, (_, header)) in cases.iter().enumerate() {
                let client = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
                let request = client.login_request(header.clone());
                attempts.spawn(async move {
                    let started = Instant::now();
                    let response = client.exchange(request).await;
                    let elapsed = started.elapsed();
                    assert_eq!(response.status, http::StatusCode::UNAUTHORIZED);
                    let question = response.headers.contains_key(quish_proto::HEADER_CHALLENGE);
                    assert!(question, "case {case}");
                    client.close();
                    (case, elapsed)
                });
            }
        }
        while let Some(attempt) = attempts.join_next().await {
            let (case, elapsed) = attempt.unwrap();
            times[case].push(elapsed);
        }
        // Let the handshake rate recover.
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    for ((name, _), times) in cases.iter().zip(&mut times) {
        times.sort();
        let (first, last) = (times[0], times[RUNS - 1]);
        println!(
            "{name}: {first:?} to {last:?}, median {:?}",
            times[RUNS / 2]
        );
        let expected = Duration::from_secs(4);
        assert!(first >= expected, "{name}");
        assert!(last < expected + Duration::from_millis(250), "{name}");
    }
}

/// PAM runs outside the monitor, so a faulty module refuses only its own login.
#[cfg(feature = "pam")]
#[test]
#[ignore]
fn crashing_or_hanging_pam_module_refuses_only_its_own_login_privsep() {
    use std::os::unix::fs::PermissionsExt;

    let (user, password) = (test_user(), test_password());
    let server = PrivsepServer::start();
    let key = TestKey::authorize();
    let target = format!("{user}@{}", server.addr);
    let login = || {
        let started = Instant::now();
        let output = run_client(&server, &[&target, "true"], Some(&password));
        (output, started.elapsed())
    };
    let (mut shell, mut input) = spawn_interactive_client(&server, &user, &password);

    let dir = private_dir();
    let module = dir.path().join("module");
    let install = |script: &str| {
        std::fs::write(&module, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    let marks = dir.path().join("marks");
    install("kill -SEGV $PPID; sleep 60");
    let policy = PamPolicy::with_module(&module);
    assert_login_refused(&login().0);

    // The helper is the parent of this program. Nobody else can see the password.
    let marks = marks.display();
    install(&format!(
        "tr '\\0' ' ' </proc/$PPID/cmdline >{marks}; tr '\\0' ' ' </proc/$PPID/environ >>{marks}\n\
         exec sleep 60"
    ));
    thread::scope(|scope| {
        let hanging = scope.spawn(login);
        thread::sleep(Duration::from_secs(1));
        let started = Instant::now();
        let out = key.login(&server);
        assert!(out.status.success(), "{out:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        let (out, elapsed) = hanging.join().unwrap();
        assert_login_refused(&out);
        let limit = Duration::from_secs(25);
        assert!(
            elapsed >= limit && elapsed < limit + Duration::from_secs(4),
            "{elapsed:?}"
        );
    });
    let visible = std::fs::read_to_string(dir.path().join("marks")).unwrap();
    assert!(visible.contains("--internal-check-login"), "{visible}");
    assert!(!visible.contains(&password), "{visible}");
    drop(policy);

    let (out, _) = login();
    assert!(out.status.success(), "{out:?}");
    let mut timings: Vec<_> = (0..10).map(|_| login().1).collect();
    timings.sort();
    println!("password login: median {:?}", timings[timings.len() / 2]);
    input.write_all(b"exit 7\n").unwrap();
    assert_eq!(shell.wait().unwrap().code(), Some(7));
}

#[test]
#[ignore]
fn empty_password_is_refused_even_if_pam_allows_it_privsep() {
    struct RestorePassword;
    impl Drop for RestorePassword {
        fn drop(&mut self) {
            let command = format!("echo '{}:{}' | chpasswd", test_user(), test_password());
            let _ = Command::new("sh").args(["-c", &command]).status();
        }
    }
    let server = PrivsepServer::start();
    let restore = RestorePassword;
    // Current distributions allow them, for local logins.
    let rules = ["/etc/pam.d/common-auth", "/etc/pam.d/password-auth"];
    let rules = rules.map(|file| std::fs::read_to_string(file).unwrap_or_default());
    assert!(rules.concat().contains("nullok"));
    let status = Command::new("passwd")
        .args(["-d", &test_user()])
        .status()
        .unwrap();
    assert!(status.success());
    let target = format!("{}@{}", test_user(), server.addr);
    assert_login_refused(&run_client(&server, &[&target, "true"], Some("")));
    drop(restore);
    let out = run_client(&server, &[&target, "true"], Some(&test_password()));
    assert!(out.status.success(), "{out:?}");
}

#[test]
#[ignore]
fn etc_nologin_admits_only_root_privsep() {
    struct Maintenance;
    impl Drop for Maintenance {
        fn drop(&mut self) {
            let _ = std::fs::remove_file("/etc/nologin");
        }
    }
    let server = PrivsepServer::start();
    let key = TestKey::authorize();
    let login = |user: &str, password: &str| {
        let target = format!("{user}@{}", server.addr);
        run_client(&server, &[&target, "true"], Some(password))
    };
    let (user, password) = (test_user(), test_password());

    std::fs::write("/etc/nologin", "down for maintenance\n").unwrap();
    let maintenance = Maintenance;
    assert_login_refused(&login(&user, &password));
    assert_login_refused(&key.login(&server));
    let root = login("root", &root_password());
    assert!(root.status.success(), "{root:?}");
    drop(maintenance);
    let out = login(&user, &password);
    assert!(out.status.success(), "{out:?}");
}

/// A failed session stage is how modules enforce limits such as `maxlogins`.
/// File transfers open no session and stay available.
#[test]
#[ignore]
fn failed_pam_session_refuses_commands_privsep() {
    let (user, password) = (test_user(), test_password());
    let server = PrivsepServer::start();
    let target = format!("{user}@{}", server.addr);
    let exec = || run_client(&server, &[&target, "echo ran"], Some(&password));

    let policy = PamPolicy::change(PamPolicy::QUISH, |policy| {
        format!("{policy}session required pam_deny.so\n")
    });
    let refused = exec();
    let dir = private_dir();
    let dest = dir.path().join("copy");
    let port = server.addr.port().to_string();
    let source = format!("{user}@{}:/etc/hostname", server.addr.ip());
    let copy = run_client(
        &server,
        &["cp", "-P", &port, &source, dest.to_str().unwrap()],
        Some(&password),
    );
    drop(policy);
    let restored = exec();

    assert!(!refused.status.success(), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");
    assert!(copy.status.success(), "{copy:?}");
    assert!(restored.status.success(), "{restored:?}");
}

/// The login helper outlives a killed monitor just long enough to end its
/// session and close PAM.
#[tokio::test]
#[ignore]
async fn lifecycle_monitor_loss_ends_session_and_closes_pam() {
    lifecycle::bounded(async {
        let mut server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let (_channel, _gate, pid) = client.blocked("trap \"\" HUP TERM").await;
        assert_eq!(server.pam_events(), "open_session\n");
        // The trace is named after the helper's parent, now PID 1.
        let orphan = "/run/quish-pam-1";
        let _ = std::fs::remove_file(orphan);
        server.child.kill().unwrap();
        server.child.wait().unwrap();
        lifecycle::reaped(pid).await;
        while std::fs::read_to_string(orphan).unwrap_or_default() != "close_session\n" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}
