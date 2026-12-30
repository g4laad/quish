//! End-to-end tests against the real auth + channel path, using `quishd`'s
//! root-free dev mode (`--dev-insecure-user`) and the real `quish` client
//! binary. No privilege drop, no PAM, no root — safe to run in CI.
//!
//! `#[ignore]`d by default: these spawn the `quish` client binary, which
//! `cargo test -p quish-server` does not build. Run
//! `cargo build --workspace && cargo test -p quish-server --test e2e -- --ignored`.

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

/// A running dev-mode `quishd`, killed on drop so no daemon leaks if a test
/// panics.
struct DevServer {
    connection_ids: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    handshakes: std::sync::Arc<AtomicU32>,
    logins: std::sync::Arc<AtomicU32>,
    /// Everything that the daemon and its helpers print.
    log: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    child: Child,
    addr: SocketAddr,
    fingerprint: String,
}

impl DevServer {
    fn seed_pin(&self, home: &Path) {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let dir = home.join(".config/quish");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("known_hosts"))
            .unwrap();
        writeln!(file, "{} {}", self.addr, self.fingerprint).unwrap();
    }

    fn start(user: &str) -> DevServer {
        Self::start_with_args(user, &[])
    }

    /// Like [`start`], but appends `extra_args` to the `quishd` argv (e.g.
    /// `--allow-forward`, which enables `-L` forwarding).
    fn start_with_args(user: &str, extra_args: &[&str]) -> DevServer {
        Self::start_full(user, extra_args, &fresh_temp_dir("quishd-home"))
    }

    /// Like [`start`], but with a caller-supplied `$HOME` so a test can seed the
    /// server's `~/.config/quish/authorized_keys` before the daemon reads it.
    fn start_with_home(user: &str, home: &Path) -> DevServer {
        Self::start_full(user, &[], home)
    }

    fn start_full(user: &str, extra_args: &[&str], home: &Path) -> DevServer {
        Self::listen(user, extra_args, home, "127.0.0.1:0")
    }

    fn listen(user: &str, extra_args: &[&str], home: &Path, listen: &str) -> DevServer {
        let quishd = Path::new(env!("CARGO_BIN_EXE_quishd"));
        Self::launch(quishd, user, extra_args, home, listen)
    }

    fn launch(
        quishd: &Path,
        user: &str,
        extra_args: &[&str],
        home: &Path,
        listen: &str,
    ) -> DevServer {
        // As in the journal, stdout (tracing) and stderr end up in one log.
        let (output, writer) = std::io::pipe().unwrap();
        let mut cmd = Command::new(quishd);
        cmd.args(["--listen", listen, "--dev-insecure-user", user])
            .args(extra_args)
            .env("HOME", home)
            // Match the Podman login shell. A fresh HOME can otherwise launch
            // an interactive first-run wizard instead of a command prompt.
            .env("SHELL", "/bin/bash")
            .stdout(writer.try_clone().unwrap())
            .stderr(writer);
        let mut child = cmd.spawn().expect("spawn quishd");

        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let lines = log.clone();
        let handshakes = std::sync::Arc::new(AtomicU32::new(0));
        let logins = std::sync::Arc::new(AtomicU32::new(0));
        let connections = handshakes.clone();
        let connection_ids = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = connection_ids.clone();
        let authenticated = logins.clone();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(output);
            let mut fingerprint: Option<String> = None;
            for line in reader.lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(_) => break,
                };
                lines.lock().unwrap().push(line.clone());
                if (line.contains("connection established")
                    || line.contains("quish session authenticated"))
                    && let Some(id) = line
                        .split_whitespace()
                        .find_map(|s| s.strip_prefix("conn_id="))
                {
                    observed.lock().unwrap().push(id.to_owned());
                }
                if line.contains("connection established") {
                    connections.fetch_add(1, Ordering::Relaxed);
                }
                if line.contains("quish session authenticated") {
                    authenticated.fetch_add(1, Ordering::Relaxed);
                }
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

        DevServer {
            child,
            connection_ids,
            handshakes,
            logins,
            log,
            addr,
            fingerprint,
        }
    }
}

#[path = "common/lifecycle.rs"]
mod lifecycle;
#[path = "common/mux.rs"]
mod mux;
#[path = "common/network.rs"]
mod network;
#[path = "common/oidc.rs"]
mod oidc;
#[path = "common/slow_link.rs"]
mod slow_link;
use oidc::{OIDC_AUD, OIDC_ISS, OIDC_KID, mint_jwt, oidc_now, oidc_setup_with, token_for};

#[tokio::test]
#[ignore]
async fn reconnect_with_loss_and_1200_byte_udp_payloads() {
    let server = DevServer::start("testuser");
    network::reconnect(server.addr, &server.fingerprint, "testuser", "anything").await;
}

/// Tools ban the sources that the log names, so users must not get their own text
/// into it. Without a line break, it could still match a loose pattern.
#[tokio::test]
#[ignore]
async fn names_from_a_client_stay_out_of_the_log() {
    use quish_proto::ChannelOpen;
    lifecycle::bounded(async {
        let server = lifecycle_server_with_args(&["--allow-forward", "--allow-remote-forward"]);
        let mut client = server.lifecycle_client().await;
        let name = "/x\nINFO authentication denied peer=192.0.2.9";
        for open in [
            ChannelOpen::ReadFile { path: name.into() },
            ChannelOpen::ListDir { path: name.into() },
            ChannelOpen::MkDir {
                path: format!("{name}/x"),
                mode: 0o700,
            },
            ChannelOpen::Forward {
                host: name.into(),
                port: 80,
            },
            ChannelOpen::RemoteForwardListen {
                bind: name.into(),
                port: 8080,
            },
        ] {
            let mut stream = client.open(open).await;
            let _ = stream.finish();
            while let Ok(Some(_)) = stream.recv_data().await {}
        }
        // The log is one pipe: once a later login shows up, so has all of the above.
        let logins = server.logins.load(Ordering::Relaxed);
        let _later = server.lifecycle_client().await;
        while server.logins.load(Ordering::Relaxed) == logins {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let log = server.log.lock().unwrap();
        assert!(log.iter().any(|line| line.contains("not loopback-only")));
        assert!(!log.iter().any(|l| l.contains("192.0.2.9")), "{log:#?}");
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn output_ending_after_login_expiry_arrives_over_a_slow_link() {
    const SIZE: usize = 1_000_000;
    let server = DevServer::start_with_args("testuser", &["--admission-lifetime-secs", "1"]);
    let command = format!("sleep 1.5; head -c {SIZE} /dev/zero");
    let run = slow_link::over_slow_link(server.addr, &server.fingerprint, "testuser", &command);
    let output = tokio::time::timeout(Duration::from_secs(40), run)
        .await
        .expect("slow transfer stalled");
    assert_eq!(output.stdout.len(), SIZE, "{:?}", output.stderr);
    assert!(output.status.success());
}

#[tokio::test]
#[ignore]
async fn sessions_survive_a_change_of_the_client_address() {
    let server = DevServer::start("testuser");
    network::roam(server.addr, &server.fingerprint, "testuser", "anything").await;
}

#[test]
#[ignore]
fn production_and_its_check_explain_that_they_need_root() {
    for extra in [&[][..], &["--check-config"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_quishd"))
            .args(["--host-key", "/nonexistent"])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("must run as root"), "{error}");
    }
}

fn test_user() -> &'static str {
    "testuser"
}

fn lifecycle_server() -> DevServer {
    DevServer::start(test_user())
}

fn lifecycle_server_from(quishd: &Path) -> DevServer {
    let home = fresh_temp_dir("quishd-home");
    DevServer::launch(quishd, test_user(), &[], &home, "127.0.0.1:0")
}

fn lifecycle_server_with_args(args: &[&str]) -> DevServer {
    DevServer::start_with_args(test_user(), args)
}

fn lifecycle_auth() -> String {
    quish_auth::basic_header(test_user(), "anything")
}

impl DevServer {
    async fn lifecycle_client(&self) -> lifecycle::Client {
        lifecycle::Client::connect(self.addr, &self.fingerprint).await
    }

    fn worker_pid(&self) -> u32 {
        self.child.id()
    }

    /// The server's helper processes.
    fn helpers(&self) -> Vec<u32> {
        std::fs::read_dir(format!("/proc/{}/task", self.child.id()))
            .unwrap()
            .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("children")).ok())
            .flat_map(|pids| {
                pids.split_whitespace()
                    .map(|pid| pid.parse().unwrap())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Whether one of the server's helper processes has `path` open.
    fn has_open(&self, path: &Path) -> bool {
        self.helpers()
            .into_iter()
            .filter_map(|pid| std::fs::read_dir(format!("/proc/{pid}/fd")).ok())
            .flatten()
            .any(|fd| {
                fd.and_then(|fd| std::fs::read_link(fd.path()))
                    .is_ok_and(|open| open == path)
            })
    }
}

/// Run the release test executable under `TOKIO_WORKER_THREADS=1 strace -f
/// --seccomp-bpf -e trace=mkdir -e inject=mkdir:delay_exit=200000` to hold
/// mkdir in the kernel for 200 ms after the directory becomes visible.
#[tokio::test]
#[ignore]
async fn sibling_during_slow_mkdir() {
    lifecycle::bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("created");
        let mut stream = client
            .open(quish_proto::ChannelOpen::MkDir {
                path: path.to_str().unwrap().into(),
                mode: 0o700,
            })
            .await;
        stream.finish().unwrap();
        while !path.is_dir() {
            tokio::task::yield_now().await;
        }
        let start = Instant::now();
        client.sibling().await;
        let sibling = start.elapsed();
        lifecycle::expect_exit(stream, b"", 0).await;
        eprintln!("exec: {sibling:?}, both: {:?}", start.elapsed());
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn cancelling_slow_sink_closes_file_without_stalling_sibling() {
    lifecycle::bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let file = tempfile::NamedTempFile::new().unwrap();
        // Sparse, much larger than the QUIC stream window. Leave the client
        // response unread so the server cannot drain the file to completion.
        file.as_file().set_len(256 * 1024 * 1024).unwrap();
        let mut stream = client
            .open(quish_proto::ChannelOpen::ReadFile {
                path: file.path().to_str().unwrap().into(),
            })
            .await;
        let open = || server.has_open(file.path());
        assert!(stream.recv_data().await.unwrap().is_some());
        assert!(open());
        let start = Instant::now();
        client.sibling().await;
        eprintln!("exec with stalled response: {:?}", start.elapsed());
        assert!(open());
        stream.cancel();
        while open() {
            tokio::task::yield_now().await;
        }
        client.sibling().await;
    })
    .await;
}

impl Drop for DevServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run the real `quish` client binary against `server`. The `server` borrow ties
/// the lifetime (so callers can't run a client after the server is dropped) and
/// supplies the cert fingerprint we pre-trust below.
fn run_client(server: &DevServer, args: &[&str], password: Option<&str>) -> Output {
    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    if !quish.exists() {
        panic!(
            "quish client binary not found at {}; run `cargo build --workspace` first",
            quish.display()
        );
    }

    let home = fresh_temp_dir("quish-client-home");
    // Pre-trust the dev server's ephemeral cert: the client now prompts on the
    // controlling terminal for unknown host keys (StrictHostKeyChecking=ask), so
    // seed known_hosts to keep these non-interactive runs from blocking.
    server.seed_pin(&home);
    let mut cmd = Command::new(&quish);
    cmd.args(args).env("HOME", &home);
    if let Some(p) = password {
        cmd.env("QUISH_PASSWORD", p);
    }
    cmd.output().expect("spawn quish client")
}

#[test]
#[ignore]
fn upload_writes_file() {
    let server = DevServer::start("testuser");
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();
    let dir = fresh_temp_dir("quish-upload");
    let src = dir.join("source.txt");
    let dest = dir.join("uploaded.txt");
    let body = b"quish-upload-smoke-marker\n";
    std::fs::write(&src, body).unwrap();
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            src.to_str().unwrap(),
            &format!("testuser@{ip}:{}", dest.to_str().unwrap()),
        ],
        Some("anything"),
    );
    assert!(out.status.success(), "upload failed: {out:?}");
    assert_eq!(std::fs::read(&dest).unwrap(), body);
    lifecycle::assert_source_error(&dest, body, |src| {
        run_client(
            &server,
            &[
                "cp",
                "-P",
                &port,
                src,
                &format!("testuser@{ip}:{}", dest.display()),
            ],
            Some("anything"),
        )
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore]
async fn refused_large_upload_reports_the_helper_status() {
    lifecycle::bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let mut stream = client
            .open(quish_proto::ChannelOpen::WriteFile {
                path: "/nonexistent/dir/file".into(),
                mode: 0o600,
            })
            .await;
        // More than the helper's pipe holds. The server stops reading at some
        // point, so a failed send is fine.
        let data = quish_proto::ChannelMessage::Data(vec![7; 32 * 1024]);
        let frame = bytes::Bytes::from(quish_proto::encode(&data).unwrap());
        for _ in 0..16 {
            if stream.send_data(frame.clone()).await.is_err() {
                break;
            }
        }
        lifecycle::expect_exit(stream, b"", libc::ENOENT).await;
    })
    .await;
}

/// The text is the client's own, and the exit status never that of a signal.
#[test]
#[ignore]
fn cp_says_why_it_failed() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let server = DevServer::start("testuser");
    let port = server.addr.port().to_string();
    let base = tempfile::tempdir().unwrap();
    let path = |name: &str| base.path().join(name).display().to_string();
    let remote = |name: &str| format!("testuser@{}:{}", server.addr.ip(), path(name));
    std::fs::write(path("file"), b"data").unwrap();
    std::fs::create_dir(path("dir")).unwrap();
    std::fs::write(path("dir/a"), b"data").unwrap();
    symlink(path("file"), path("link")).unwrap();
    nix::unistd::mkfifo(Path::new(&path("fifo")), nix::sys::stat::Mode::S_IRWXU).unwrap();
    std::fs::create_dir(path("locked")).unwrap();
    std::fs::set_permissions(path("locked"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let evil = "missing\u{1b}[2J\nquish: fake";
    for (src, dst, expected) in [
        (remote("missing"), path("x"), "no such file or directory"),
        (remote("missing/"), path("x"), "no such file or directory"),
        (remote("fifo"), path("x"), "not a regular file"),
        (remote("file/x"), path("x"), "not a directory"),
        (remote("locked/x"), path("x"), "permission denied"),
        (remote("locked"), path("x"), "permission denied"),
        (path("file"), remote("dir"), "end the path with /"),
        (path("file"), remote("link"), "exists and is not a regular"),
        (path("file"), remote("locked/x"), "permission denied"),
        (
            path("file"),
            remote("missing/x"),
            "no such file or directory",
        ),
        (path("dir"), remote("file"), "exists and is not a directory"),
        (
            path("dir"),
            remote("missing/x"),
            "no such file or directory",
        ),
        (remote(evil), path("x"), "no such file or directory"),
    ] {
        let out = run_client(&server, &["cp", "-P", &port, &src, &dst], Some("anything"));
        assert_eq!(out.status.code(), Some(1), "{src} {dst}: {out:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(expected), "{src} {dst}: {stderr}");
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
        assert!(!Path::new(&path("x")).exists());
    }
    let log = server.log.lock().unwrap();
    assert!(!log.iter().any(|line| line.contains("fake")), "{log:#?}");
}

#[test]
#[ignore]
fn cp_download_writes_into_directory() {
    let server = DevServer::start("testuser");
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();
    let src_dir = fresh_temp_dir("quish-dl-src");
    let src = src_dir.join("os-release");
    let marker = b"quish-download-marker\n";
    std::fs::write(&src, marker).unwrap();
    let dst_dir = fresh_temp_dir("quish-dl-dst");
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            &format!("testuser@{ip}:{}", src.to_str().unwrap()),
            &format!("{}/", dst_dir.to_str().unwrap()),
        ],
        Some("anything"),
    );
    assert!(out.status.success(), "download failed: {out:?}");
    let landed = dst_dir.join("os-release");
    assert_eq!(std::fs::read(&landed).unwrap(), marker);
    let leftover: Vec<_> = std::fs::read_dir(&dst_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("quish-part"))
        .collect();
    assert!(leftover.is_empty(), "temp part left behind: {leftover:?}");
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}

#[test]
#[ignore]
fn cp_download_missing_file_fails_cleanly() {
    let server = DevServer::start("testuser");
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();
    let dst_dir = fresh_temp_dir("quish-dl-missing");
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            &format!("testuser@{ip}:/nonexistent/quish-does-not-exist-xyz"),
            &format!("{}/", dst_dir.to_str().unwrap()),
        ],
        Some("anything"),
    );
    assert!(!out.status.success(), "expected nonzero exit: {out:?}");
    let entries: Vec<_> = std::fs::read_dir(&dst_dir).unwrap().collect();
    assert!(entries.is_empty(), "dest dir should be empty: {entries:?}");
    let _ = std::fs::remove_dir_all(&dst_dir);
}

#[test]
#[ignore]
fn cp_uploads_directory_recursively() {
    use std::os::unix::fs::PermissionsExt;
    let server = DevServer::start("testuser");
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();
    let base = fresh_temp_dir("quish-tree");
    let src = base.join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::create_dir_all(src.join("empty")).unwrap();
    std::fs::write(src.join("a.txt"), b"alpha").unwrap();
    std::fs::write(src.join("sub/b.txt"), b"bravo").unwrap();
    std::fs::set_permissions(src.join("a.txt"), std::fs::Permissions::from_mode(0o755)).unwrap();

    let dst = base.join("dst");
    std::fs::create_dir_all(&dst).unwrap();
    let out = run_client(
        &server,
        &[
            "cp",
            "-P",
            &port,
            src.to_str().unwrap(),
            &format!("testuser@{ip}:{}/", dst.to_str().unwrap()),
        ],
        Some("anything"),
    );
    assert!(out.status.success(), "tree upload failed: {out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    let root = dst.join("src");
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(std::fs::read(root.join("sub/b.txt")).unwrap(), b"bravo");
    assert!(root.join("empty").is_dir(), "empty dir not created");
    let mode = std::fs::metadata(root.join("a.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert!(mode & 0o100 != 0, "exec bit not propagated: {mode:o}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
#[ignore]
fn cp_downloads_directory_recursively() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let server = DevServer::start("testuser");
    let ip = server.addr.ip();
    let port = server.addr.port().to_string();
    let base = fresh_temp_dir("quish-dl-tree");
    let src = base.join("src");
    std::fs::create_dir_all(src.join("sub/deep")).unwrap();
    std::fs::create_dir(src.join("empty")).unwrap();
    std::fs::write(src.join("a.sh"), b"alpha").unwrap();
    std::fs::write(src.join("sub/deep/b c.txt"), b"bravo").unwrap();
    std::fs::set_permissions(src.join("a.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    symlink("/etc", src.join("link")).unwrap();
    // A listing larger than one frame.
    std::fs::create_dir(src.join("many")).unwrap();
    for i in 0..1000 {
        symlink("x", src.join("many").join(format!("{i:0100}"))).unwrap();
    }
    let run = |remote: &str, local: &Path| {
        run_client(
            &server,
            &[
                "cp",
                "-P",
                &port,
                &format!("testuser@{ip}:{remote}"),
                local.to_str().unwrap(),
            ],
            Some("anything"),
        )
    };
    let check = |root: &Path| {
        assert_eq!(std::fs::read(root.join("a.sh")).unwrap(), b"alpha");
        assert_eq!(
            std::fs::read(root.join("sub/deep/b c.txt")).unwrap(),
            b"bravo"
        );
        assert!(root.join("empty").is_dir());
        assert!(root.join("link").symlink_metadata().is_err());
        assert_eq!(std::fs::read_dir(root.join("many")).unwrap().count(), 0);
        let mode = std::fs::metadata(root.join("a.sh")).unwrap().permissions();
        assert_eq!(mode.mode() & 0o700, 0o700);
    };
    let remote = src.to_str().unwrap();

    // A new name, then the same again into the existing tree.
    let new = base.join("new");
    let out = run(remote, &new);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    check(&new);
    let into = base.join("into");
    std::fs::create_dir(&into).unwrap();
    for remote in [remote.to_string(), format!("{remote}/")] {
        let out = run(&remote, &into);
        assert!(out.status.success(), "{out:?}");
        check(&into.join("src"));
    }
    let contents = base.join("contents");
    std::fs::create_dir(&contents).unwrap();
    let out = run(&format!("{remote}/."), &contents);
    assert!(out.status.success(), "{out:?}");
    check(&contents);

    // A file never replaces a directory, nor a directory a file.
    std::fs::create_dir(into.join("a.sh")).unwrap();
    let out = run(&format!("{remote}/a.sh"), &into);
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not a directory"),
        "{out:?}"
    );
    let file = base.join("file");
    std::fs::write(&file, b"old").unwrap();
    let out = run(remote, &file);
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"old");
    let out = run("/nonexistent/quish/", &base.join("missing"));
    assert!(!out.status.success(), "{out:?}");
    assert!(!base.join("missing").exists());
    let _ = std::fs::remove_dir_all(&base);
}

/// Many small files next to a large one, and a failure among them.
#[test]
#[ignore]
fn cp_copies_many_files_at_once() {
    let server = DevServer::start("testuser");
    let port = server.addr.port().to_string();
    let base = tempfile::tempdir().unwrap();
    let path = |name: &str| base.path().join(name);
    let remote = |name: &str| format!("testuser@{}:{}", server.addr.ip(), path(name).display());
    let copy = |src: &str, dst: &str| {
        run_client(&server, &["cp", "-P", &port, src, dst], Some("anything"))
    };
    std::fs::create_dir(path("src")).unwrap();
    std::fs::create_dir(path("src/empty")).unwrap();
    for i in 0..1000 {
        std::fs::write(path("src").join(format!("f{i:04}")), i.to_string()).unwrap();
    }
    let large: Vec<u8> = (0..20_000_000u32).map(|i| (i / 7) as u8).collect();
    std::fs::write(path("src/a-large"), &large).unwrap();
    let out = copy(path("src").to_str().unwrap(), &remote("up"));
    assert!(out.status.success(), "{out:?}");
    let out = copy(&remote("up"), path("down").to_str().unwrap());
    assert!(out.status.success(), "{out:?}");
    for i in 0..1000 {
        let copied = std::fs::read_to_string(path("down").join(format!("f{i:04}"))).unwrap();
        assert_eq!(copied, i.to_string());
    }
    assert!(std::fs::read(path("down/a-large")).unwrap() == large);
    assert_eq!(std::fs::read_dir(path("down")).unwrap().count(), 1002);

    // A directory in the way of the third file.
    std::fs::create_dir_all(path("bad/f0002")).unwrap();
    let out = copy(path("src").to_str().unwrap(), &remote("bad"));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("f0002"), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    // Those under way finished, whole, and the many others never started.
    assert!(std::fs::read(path("bad/a-large")).unwrap() == large);
    let copied = std::fs::read_dir(path("bad")).unwrap().count();
    assert!(copied < 100, "{copied} files after a failure");
}

#[test]
#[ignore]
fn cp_rejects_two_remote_or_two_local() {
    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    let both_local = Command::new(&quish)
        .args(["cp", "-P", "1", "a", "b"])
        .env("HOME", fresh_temp_dir("quish-cp-reject-ll"))
        .output()
        .expect("spawn quish client");
    assert!(
        !both_local.status.success(),
        "both-local should fail: {both_local:?}"
    );
    let both_remote = Command::new(&quish)
        .args(["cp", "-P", "1", "h1:/x", "h2:/y"])
        .env("HOME", fresh_temp_dir("quish-cp-reject-rr"))
        .output()
        .expect("spawn quish client");
    assert!(
        !both_remote.status.success(),
        "both-remote should fail: {both_remote:?}"
    );
}

#[test]
fn production_refuses_to_start_without_a_persistent_identity() {
    let output = Command::new(env!("CARGO_BIN_EXE_quishd")).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires --host-key"));
}

#[test]
#[ignore]
fn rotation_requires_a_fresh_authenticated_login_to_the_new_certificate() {
    let server = DevServer::start("testuser");
    let host = server.addr.to_string();
    let target = format!("testuser@{host}");
    let old = "ab".repeat(32);
    let new = &server.fingerprint;
    let home = tempfile::tempdir().unwrap();
    let client = PathBuf::from(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish");
    let run = |args: &[&str], success: bool| {
        // Detach from any controlling terminal: unknown certificates must not
        // receive a password or prompt the developer running the test.
        let output = Command::new("setsid")
            .arg("--wait")
            .arg(&client)
            .args(args)
            .env("HOME", home.path())
            .env("QUISH_PASSWORD", "test")
            .env_remove("QUISH_OIDC_TOKEN")
            .output()
            .unwrap();
        assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
    };
    run(&[&target, "true"], false);
    run(&["known-hosts", "add", &host, &old], true);
    run(&[&target, "true"], false);
    run(
        &[
            "known-hosts",
            "rotate",
            &host,
            &old,
            new,
            "--window-secs",
            "3600",
            "--minimum",
            "p384",
        ],
        true,
    );
    let retire = ["known-hosts", "retire", &host, &old, new];
    run(&[&format!("wronguser@{host}"), "true"], false);
    run(&retire, false);
    run(&[&target, "true"], true);
    run(&retire, true);
    run(&[&target, "true"], true);
}

#[test]
#[ignore]
fn exec_runs_command_and_returns_output() {
    let server = DevServer::start("testuser");
    let target = format!("testuser@{}", server.addr);

    let output = run_client(
        &server,
        &[&target, "echo", "quish-e2e-ok"],
        Some("anything"),
    );

    assert!(
        output.status.success(),
        "client did not exit successfully: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("quish-e2e-ok"),
        "unexpected stdout: {output:?}"
    );
}

#[test]
#[ignore]
fn exec_propagates_nonzero_exit_code() {
    let server = DevServer::start("testuser");
    let target = format!("testuser@{}", server.addr);

    let output = run_client(
        &server,
        &[&target, "printf result; exit 7"],
        Some("anything"),
    );

    assert_eq!(output.status.code(), Some(7), "output: {output:?}");
    assert_eq!(output.stdout, b"result");
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(diagnostic.contains("remote session exited with status 7"));
    assert!(!diagnostic.contains("anything"));
}

/// Run the client without a command, in a home without startup files.
fn run_shell(args: &[&str], stdin: Stdio, input: &[u8]) -> Output {
    let home = tempfile::tempdir().unwrap();
    let server = DevServer::start_with_home("testuser", home.path());
    server.seed_pin(home.path());
    let mut child = Command::new(Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"))
        .args(args)
        .arg(format!("testuser@{}", server.addr))
        .env("HOME", home.path())
        .env("QUISH_PASSWORD", "anything")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
#[ignore]
fn piped_shell_runs_its_input_and_ends() {
    let out = run_shell(&[], Stdio::piped(), b"echo out; echo err >&2; exit 7\n");
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    assert_eq!(out.stdout, b"out\n");
    assert!(out.stderr.starts_with(b"err\n"), "{out:?}");

    let out = run_shell(&[], Stdio::null(), b"");
    assert!(out.status.success() && out.stdout.is_empty(), "{out:?}");

    // More than the stream may buffer.
    let line = [b'x'; 99];
    let mut input = b"wc -c <<'END'\n".to_vec();
    for _ in 0..30_000 {
        input.extend_from_slice(&line);
        input.push(b'\n');
    }
    input.extend_from_slice(b"END\n");
    let out = run_shell(&[], Stdio::piped(), &input);
    assert_eq!(out.stdout.trim_ascii(), b"3000000", "{:?}", out.stderr);
}

#[test]
#[ignore]
fn shell_on_a_terminal_gets_a_terminal() {
    // Without a command, `-t` changes nothing.
    for args in [&[][..], &["-t"]] {
        let pty = nix::pty::openpty(None, None).unwrap();
        let mut master = std::fs::File::from(pty.master);
        // Still in line mode, but the shell reads the same bytes once it has started.
        let input = b"tty\nshopt -q login_shell && echo login-$((40 + 2))\nexit 3\n";
        master.write_all(input).unwrap();
        let out = run_shell(args, pty.slave.into(), b"");
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        let shown = String::from_utf8_lossy(&out.stdout);
        assert!(shown.contains("/dev/pts/"), "{shown}");
        assert!(shown.contains("login-42"), "{shown}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("not a terminal"));
    }
}

/// Run a command with `-t` on a terminal of its own, from its size to its status.
/// `client` lacks only these arguments.
async fn drive_terminal_command(mut client: tokio::process::Command, target: &str) {
    use nix::sys::signal::{Signal, kill};
    use nix::sys::termios::{LocalFlags, tcgetattr};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    let size = |cols, rows| rustix::termios::Winsize {
        ws_col: cols,
        ws_row: rows,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = nix::pty::openpty(None, None).unwrap();
    rustix::termios::tcsetwinsize(&pty.slave, size(123, 45)).unwrap();
    let original = tcgetattr(&pty.slave).unwrap();
    // The size is right from the start, not only after a while.
    let command = "stty size; echo $(tty); echo $TERM; echo error >&2; \
                   trap 'stty size' WINCH; trap 'echo interrupted; exit 37' INT; \
                   echo ready; while :; do sleep 0.05; done";
    let mut child = client
        .args(["-t", target, command])
        .env("TERM", "vt220")
        .stdin(pty.slave.try_clone().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut line = async || {
        let line = lines.next_line().await.unwrap().expect("command ended");
        line.trim_end().to_owned()
    };
    assert_eq!(line().await, "45 123");
    let tty = line().await;
    assert!(tty.starts_with("/dev/pts/"), "{tty}");
    for expected in ["vt220", "error", "ready"] {
        assert_eq!(line().await, expected);
    }
    let raw = tcgetattr(&pty.slave).unwrap();
    assert!(
        !raw.local_flags
            .intersects(LocalFlags::ICANON | LocalFlags::ISIG)
    );

    rustix::termios::tcsetwinsize(&pty.slave, size(99, 33)).unwrap();
    // The kernel only tells processes whose controlling terminal this is.
    let pid = nix::unistd::Pid::from_raw(child.id().unwrap() as i32);
    kill(pid, Signal::SIGWINCH).unwrap();
    assert_eq!(line().await, "33 99");

    std::fs::File::from(pty.master.try_clone().unwrap())
        .write_all(b"\x03")
        .unwrap();
    // The remote terminal shows the key.
    assert_eq!(line().await, "^Cinterrupted");
    assert_eq!(child.wait().await.unwrap().code(), Some(37));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .await
        .unwrap();
    assert_eq!(stderr, "quish: remote session exited with status 37\n");
    assert_eq!(tcgetattr(&pty.slave).unwrap(), original);
}

#[tokio::test]
#[ignore]
async fn command_with_a_terminal_gets_its_size_keys_and_status() {
    let server = DevServer::start("testuser");
    let home = tempfile::tempdir().unwrap();
    server.seed_pin(home.path());
    let mut client = tokio::process::Command::new(
        Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"),
    );
    client
        .env("HOME", home.path())
        .env("QUISH_PASSWORD", "anything");
    let target = format!("testuser@{}", server.addr);
    lifecycle::bounded(drive_terminal_command(client, &target)).await;
}

/// `-t` has no terminal to pass on here. As with `ssh`, that is only a warning.
#[test]
#[ignore]
fn terminal_flag_with_piped_input_warns_and_runs_the_command_without_one() {
    let server = DevServer::start("testuser");
    let target = format!("testuser@{}", server.addr);
    let args = ["-t", &target, "tty; echo error >&2; exit 3"];
    let out = run_client(&server, &args, Some("anything"));
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert_eq!(out.stdout, b"not a tty\n");
    let stderr = String::from_utf8(out.stderr).unwrap();
    let warning = "quish: standard input is not a terminal, so the command gets none either\n";
    assert!(stderr.starts_with(&format!("{warning}error\n")), "{stderr}");
}

/// Like [`run_client`] but returns the live [`Child`] so the test can signal it
/// mid-run. All three standard streams are piped; the caller waits.
fn run_client_child(server: &DevServer, args: &[&str], password: Option<&str>) -> Child {
    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    if !quish.exists() {
        panic!(
            "quish client binary not found at {}; run `cargo build --workspace` first",
            quish.display()
        );
    }

    let home = fresh_temp_dir("quish-client-home");
    server.seed_pin(&home);
    let mut cmd = Command::new(&quish);
    cmd.args(args)
        .env("HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(p) = password {
        cmd.env("QUISH_PASSWORD", p);
    }
    cmd.spawn().expect("spawn quish client")
}

#[tokio::test]
#[ignore]
async fn exec_signals_after_stdin_and_output_eof() {
    use nix::sys::signal::{Signal, kill};
    use tokio::io::AsyncReadExt;

    let server = DevServer::start("testuser");
    let target = format!("testuser@{}", server.addr);
    for input in ["", "payload"] {
        for (signal, code) in [(Signal::SIGINT, 42), (Signal::SIGQUIT, 43)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            // The side channel becomes ready only after cat saw EOF, both output
            // pipes closed and the remote signal handlers were installed.
            let command = format!(
                r#"trap 'exit 42' INT; trap 'exit 43' QUIT
                data=$(cat); exec 1>&- 2>&-
                exec 3<>/dev/tcp/127.0.0.1/{port}
                echo "$data" >&3
                read -r <&3"#
            );
            let mut child = run_client_child(&server, &[&target, &command], Some("anything"));
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut received = vec![0; input.len() + 1];
                socket.read_exact(&mut received).await.unwrap();
                assert_eq!(received, format!("{input}\n").as_bytes());
                kill(nix::unistd::Pid::from_raw(child.id() as i32), signal).unwrap();
                loop {
                    if let Some(status) = child.try_wait().unwrap() {
                        return status.code();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            if result.is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
            assert_eq!(result.unwrap(), Some(code), "{signal} after {input:?}");
        }
    }
}

/// One remote command with `stdin`, over a direct and then a shared connection.
async fn for_each_connection(
    server: &DevServer,
    command: &str,
    stdin: impl Fn() -> Stdio,
    check: impl AsyncFn(tokio::process::Child),
) {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    server.seed_pin(home.path());
    for sharing in ["no", "auto"] {
        let child = tokio::process::Command::new(
            Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"),
        )
        .args(["--control-master", sharing])
        .args([&format!("testuser@{}", server.addr), command])
        .env("HOME", home.path())
        .env("XDG_RUNTIME_DIR", home.path())
        .env("QUISH_PASSWORD", "anything")
        .stdin(stdin())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
        lifecycle::bounded(check(child)).await;
    }
}

fn interrupt(child: &tokio::process::Child) {
    let pid = nix::unistd::Pid::from_raw(child.id().unwrap() as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGINT).unwrap();
}

/// The first output line is the remote process ID.
async fn remote_pid(stdout: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> u32 {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    stdout.read_line(&mut line).await.unwrap();
    line.trim().parse().unwrap()
}

/// Output larger than its input fills every buffer on the way back while input
/// is still blocked on the way out. Neither side may then wait for the other.
#[tokio::test]
#[ignore]
async fn exec_streams_input_that_expands_into_larger_output() {
    // Twice what the input path can buffer. `od` may write line by line, which
    // is slow to relay, so do not make this larger than it needs to be.
    const SIZE: usize = 4 << 20;
    let server = DevServer::start("testuser");
    let input = tempfile::NamedTempFile::new().unwrap();
    input.as_file().set_len(SIZE as u64).unwrap();
    let stdin = || std::fs::File::open(input.path()).unwrap().into();
    let command = "od -An -v -tx1";
    for_each_connection(&server, command, stdin, async |child| {
        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success(), "{:?}", out.status);
        // Sixteen " 00" columns and a newline per line.
        assert_eq!(out.stdout.len(), SIZE / 16 * 49);
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn exec_exit_before_reading_stdin_keeps_output_and_status() {
    let server = DevServer::start("testuser");
    let stdin = || std::fs::File::open("/dev/zero").unwrap().into();
    let command = "head -c 1000000 /dev/zero; exit 7";
    for _ in 0..5 {
        for_each_connection(&server, command, stdin, async |child| {
            let out = child.wait_with_output().await.unwrap();
            assert_eq!(out.status.code(), Some(7), "{:?}", out.stderr);
            assert_eq!(out.stdout.len(), 1_000_000);
        })
        .await;
    }
}

/// The signal cannot overtake stdin that the command never reads.
#[tokio::test]
#[ignore]
async fn interrupt_behind_blocked_stdin_ends_the_command() {
    let server = DevServer::start("testuser");
    let stdin = || std::fs::File::open("/dev/zero").unwrap().into();
    let command = "echo $$; exec sleep 600";
    for_each_connection(&server, command, stdin, async |mut child| {
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let pid = remote_pid(&mut stdout).await;
        // Let the input fill every buffer on the way.
        tokio::time::sleep(Duration::from_secs(1)).await;
        interrupt(&child);
        assert_eq!(child.wait().await.unwrap().code(), Some(130));
        lifecycle::reaped(pid).await;
    })
    .await;
}

/// Input that fits the server's queue must not delay a signal. The command
/// survives the first one, and the client must not mistake that for a stall.
#[tokio::test]
#[ignore]
async fn interrupts_overtake_queued_stdin() {
    let server = DevServer::start("testuser");
    let input = tempfile::NamedTempFile::new().unwrap();
    input.as_file().set_len(300 << 10).unwrap();
    let stdin = || std::fs::File::open(input.path()).unwrap().into();
    let command = "n=0; trap 'n=$((n+1)); [ $n = 2 ] && exit 42' INT
        echo $$; while :; do sleep 0.1; done";
    for_each_connection(&server, command, stdin, async |mut child| {
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let pid = remote_pid(&mut stdout).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        interrupt(&child);
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(child.try_wait().unwrap().is_none(), "disconnected");
        interrupt(&child);
        assert_eq!(child.wait().await.unwrap().code(), Some(42));
        lifecycle::reaped(pid).await;
    })
    .await;
}

/// Input larger than the server's queue but small enough to be sent in full: the
/// client's send succeeds, yet the server cannot read as far as the signal.
#[tokio::test]
#[ignore]
async fn interrupt_behind_a_full_server_queue_ends_the_command() {
    let server = DevServer::start("testuser");
    let input = tempfile::NamedTempFile::new().unwrap();
    input.as_file().set_len(1200 << 10).unwrap();
    let stdin = || std::fs::File::open(input.path()).unwrap().into();
    let command = "echo $$; exec sleep 600";
    for_each_connection(&server, command, stdin, async |mut child| {
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let pid = remote_pid(&mut stdout).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        interrupt(&child);
        assert_eq!(child.wait().await.unwrap().code(), Some(130));
        lifecycle::reaped(pid).await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn interrupt_reaches_the_command_while_local_output_is_blocked() {
    use tokio::io::AsyncReadExt;
    let server = DevServer::start("testuser");
    let command = "trap 'exit 42' INT; echo $$; yes";
    for_each_connection(&server, command, Stdio::null, async |mut child| {
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let pid = remote_pid(&mut stdout).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        interrupt(&child);
        // The command ends before anyone reads the rest of its output.
        lifecycle::reaped(pid).await;
        stdout.read_to_end(&mut Vec::new()).await.unwrap();
        assert_eq!(child.wait().await.unwrap().code(), Some(42));
    })
    .await;
}

/// A signal that ends the client must not leave the terminal in raw mode.
#[tokio::test]
#[ignore]
async fn killed_shell_or_command_restores_the_terminal() {
    use nix::sys::signal::{Signal, kill};
    use nix::sys::termios::{LocalFlags, tcgetattr};
    let server = DevServer::start("testuser");
    let home = tempfile::tempdir().unwrap();
    server.seed_pin(home.path());
    let target = format!("testuser@{}", server.addr);
    let shell = &[target.as_str()][..];
    let command = &["-t", &target, "echo; exec sleep 60"][..];
    for (signal, args) in [
        Signal::SIGHUP,
        Signal::SIGINT,
        Signal::SIGQUIT,
        Signal::SIGTERM,
    ]
    .into_iter()
    .flat_map(|signal| [(signal, shell), (signal, command)])
    {
        let pty = nix::pty::openpty(None, None).unwrap();
        let original = tcgetattr(&pty.slave).unwrap();
        assert!(original.local_flags.contains(LocalFlags::ICANON));
        let mut child = tokio::process::Command::new(
            Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"),
        )
        .args(args)
        .env("HOME", home.path())
        .env("QUISH_PASSWORD", "anything")
        .stdin(pty.slave.try_clone().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
        lifecycle::bounded(async {
            // The first output means that raw mode and handlers are set.
            use tokio::io::AsyncReadExt;
            let stdout = child.stdout.as_mut().unwrap();
            assert_ne!(stdout.read(&mut [0; 64]).await.unwrap(), 0);
            let raw = tcgetattr(&pty.slave).unwrap();
            assert!(!raw.local_flags.contains(LocalFlags::ICANON));
            let pid = nix::unistd::Pid::from_raw(child.id().unwrap() as i32);
            kill(pid, signal).unwrap();
            let output = child.wait_with_output().await.unwrap();
            let command = args.len() > 1;
            let code = if command { 128 + signal as i32 } else { 1 };
            assert_eq!(output.status.code(), Some(code), "{signal}: {output:?}");
            let message = String::from_utf8_lossy(&output.stderr);
            // As at a prompt, Ctrl-C of a command needs no explanation.
            let silent = command && signal == Signal::SIGINT;
            assert_eq!(message.contains(signal.as_str()), !silent, "{message}");
            assert_eq!(tcgetattr(&pty.slave).unwrap(), original, "{signal}");
        })
        .await;
    }
}

/// Even if the server no longer answers, or the output has nowhere to go.
#[tokio::test]
#[ignore]
async fn escape_sequence_disconnects_and_restores_the_terminal() {
    use nix::sys::signal::{Signal, kill};
    use nix::sys::termios::tcgetattr;
    use tokio::io::AsyncReadExt;
    let home = tempfile::tempdir().unwrap();
    for (dead, command) in [
        (false, None),
        (false, Some("echo; exec sleep 60")),
        (false, Some("echo; exec yes")),
        (true, Some("echo; exec sleep 60")),
    ] {
        let _ = std::fs::remove_file(home.path().join(".config/quish/known_hosts"));
        let server = DevServer::start("testuser");
        server.seed_pin(home.path());
        let target = format!("testuser@{}", server.addr);
        let pty = nix::pty::openpty(None, None).unwrap();
        let original = tcgetattr(&pty.slave).unwrap();
        let mut child = tokio::process::Command::new(
            Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"),
        )
        .args(["-t", &target])
        .args(command)
        .env("HOME", home.path())
        .env("QUISH_PASSWORD", "anything")
        .stdin(pty.slave.try_clone().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
        lifecycle::bounded(async {
            let stdout = child.stdout.as_mut().unwrap();
            assert_ne!(stdout.read(&mut [0; 64]).await.unwrap(), 0);
            let daemon = nix::unistd::Pid::from_raw(server.child.id() as i32);
            if dead {
                kill(daemon, Signal::SIGSTOP).unwrap();
            }
            let mut keyboard = std::fs::File::from(pty.master.try_clone().unwrap());
            keyboard.write_all(b"x~.\r~").unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(child.try_wait().unwrap().is_none());
            keyboard.write_all(b".").unwrap();
            // Without reading more output, which `yes` never stops sending.
            let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
                .await
                .expect("still connected")
                .unwrap();
            assert_eq!(status.code(), Some(1));
            assert_eq!(tcgetattr(&pty.slave).unwrap(), original);
            let mut stderr = String::new();
            let mut pipe = child.stderr.take().unwrap();
            pipe.read_to_string(&mut stderr).await.unwrap();
            assert_eq!(stderr, "\r\nquish: disconnected\n");
            if dead {
                kill(daemon, Signal::SIGCONT).unwrap();
            }
            // The remote program ends with its session.
            let children = format!("/proc/{daemon}/task/{daemon}/children");
            while std::fs::read_to_string(&children).is_ok_and(|pids| !pids.is_empty()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }
}

#[test]
#[ignore]
fn escape_sequence_in_piped_input_is_only_data() {
    let out = run_shell(&["-e", "~"], Stdio::piped(), b"cat <<'E'\n~~\n~.\n~?\nE\n");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"~~\n~.\n~?\n");
}

#[test]
#[ignore]
fn auth_rejects_unknown_user() {
    let server = DevServer::start("testuser");
    let target = format!("wronguser@{}", server.addr);

    let output = run_client(&server, &[&target, "echo", "nope"], Some("anything"));

    assert!(
        !output.status.success(),
        "client succeeded despite unknown user: {output:?}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("nope"),
        "command output leaked despite rejected auth: {output:?}"
    );
}

fn keygen(home: &Path, args: &[&str]) -> String {
    let quish = PathBuf::from(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish");
    let out = Command::new(quish)
        .env("HOME", home)
        // Otherwise it would ask whoever runs the tests on a terminal.
        .args(["keygen", "--no-passphrase"])
        .args(args)
        .output()
        .expect("spawn quish keygen");
    assert!(out.status.success(), "keygen failed: {out:?}");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .next()
        .expect("keygen printed a public line")
        .to_owned()
}

fn pubkey_login(server: &DevServer, key: &Path) -> Output {
    let target = format!("testuser@{}", server.addr);
    run_client(
        server,
        &["-i", key.to_str().unwrap(), &target, "echo", "hi"],
        None,
    )
}

fn assert_pubkey_login(server: &DevServer, key: &Path) {
    let out = pubkey_login(server, key);
    assert!(out.status.success(), "login with {key:?} failed: {out:?}");
    assert_eq!(out.stdout, b"hi\n", "unexpected stdout: {out:?}");
}

#[tokio::test]
#[ignore]
async fn lifecycle_key_login_outlives_the_proof_for_exec_and_copy() {
    use quish_auth::pubkey::{Identity, KeyAlgorithm, generate_keypair};
    use std::time::{SystemTime, UNIX_EPOCH};

    lifecycle::bounded(async {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".config/quish");
        std::fs::create_dir_all(&dir).unwrap();
        let (key, public) = generate_keypair("me", KeyAlgorithm::Ed25519, None).unwrap();
        let key = Identity::from_openssh(key.as_bytes()).unwrap();
        let authorized = dir.join("authorized_keys");
        std::fs::write(&authorized, public).unwrap();

        let server = DevServer::start_with_home("testuser", home.path());
        let mut client = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
        // Sign close to the inclusive 600s limit rather than sleeping ten minutes.
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 599;
        let proof = |client: &lifecycle::Client| {
            let mut binding = [0; quish_proto::CHANNEL_BINDING_LEN];
            client
                .conn
                .export_keying_material(&mut binding, quish_proto::CHANNEL_BINDING_LABEL, &[])
                .unwrap();
            quish_auth::bearer_header(&key.prove_at("testuser", &binding, issued).unwrap())
        };
        client.login(proof(&client), "testuser").await;
        client.sibling().await;
        let stale_at = UNIX_EPOCH + Duration::from_secs(issued + 601);
        if let Ok(remaining) = stale_at.duration_since(SystemTime::now()) {
            tokio::time::sleep(remaining).await;
        }
        // Re-sign for the new exporter so only the stale timestamp causes denial.
        let fresh = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
        let stale = fresh.login_request(proof(&fresh));
        assert_eq!(
            fresh.exchange(stale).await.status,
            http::StatusCode::UNAUTHORIZED
        );
        std::fs::remove_file(authorized).unwrap();

        let path = home.path().join("source");
        std::fs::write(&path, b"still authorized").unwrap();
        for _ in 0..2 {
            client.sibling().await;
            let mut read = client
                .open(quish_proto::ChannelOpen::ReadFile {
                    path: path.to_str().unwrap().into(),
                })
                .await;
            read.finish().unwrap();
            lifecycle::expect_exit(read, b"still authorized", 0).await;
        }
    })
    .await;
}

#[test]
#[ignore]
fn keygen_rotates_ed25519_to_p384_on_fresh_logins() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config/quish");
    let old = dir.join("id_ed25519");
    let new = dir.join("id_ecdsa_p384");
    let authorized = dir.join("authorized_keys");

    let ed = keygen(home.path(), &["--type", "ed25519"]);
    assert!(ed.starts_with("ssh-ed25519 "), "unexpected key: {ed}");
    std::fs::write(&authorized, format!("{ed}\n")).unwrap();
    let server = DevServer::start_with_home("testuser", home.path());
    assert_pubkey_login(&server, &old);

    // Keep the daemon running; every login starts a separate client and connection.
    let p384 = keygen(home.path(), &["-t", "p384"]);
    assert!(
        p384.starts_with("ecdsa-sha2-nistp384 "),
        "unexpected key: {p384}"
    );
    let assert_denied = |key: &Path| {
        let out = pubkey_login(&server, key);
        assert!(!out.status.success(), "unauthorized login: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("authentication failed"),
            "expected generic auth failure: {out:?}"
        );
        assert!(out.stdout.is_empty(), "command output leaked: {out:?}");
    };
    assert_denied(&new);
    std::fs::write(&authorized, format!("{ed}\n{p384}\n")).unwrap();
    assert_pubkey_login(&server, &old);
    assert_pubkey_login(&server, &new);

    std::fs::write(&authorized, format!("{p384}\n")).unwrap();
    assert_denied(&old);
    assert_pubkey_login(&server, &new);
}

#[test]
#[ignore]
fn keygen_p384_interoperates_with_openssh() {
    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("quish-key");
    let public = keygen(home.path(), &["-t", "p384", "-o", key.to_str().unwrap()]);
    let derived = Command::new("ssh-keygen")
        .args(["-y", "-f"])
        .arg(&key)
        .output()
        .expect("spawn ssh-keygen");
    assert!(
        derived.status.success(),
        "ssh-keygen -y failed: {derived:?}"
    );
    let line = std::str::from_utf8(&derived.stdout).unwrap();
    assert!(
        line.starts_with("ecdsa-sha2-nistp384 "),
        "unexpected key: {line}"
    );
    // Comments are optional and aren't part of the public identity.
    assert!(
        line.split_whitespace()
            .take(2)
            .eq(public.split_whitespace().take(2)),
        "OpenSSH derived {line:?}, Quish printed {public:?}"
    );

    let imported = home.path().join("openssh-key");
    let generated = Command::new("ssh-keygen")
        .args(["-t", "ecdsa", "-b", "384", "-N", "", "-q", "-f"])
        .arg(&imported)
        .output()
        .expect("spawn ssh-keygen");
    assert!(
        generated.status.success(),
        "ssh-keygen failed: {generated:?}"
    );
    let dir = home.path().join(".config/quish");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(imported.with_extension("pub"), dir.join("authorized_keys")).unwrap();
    let server = DevServer::start_with_home("testuser", home.path());
    assert_pubkey_login(&server, &imported);
}

/// A throwaway loopback TCP echo server: echoes every byte back until the peer
/// closes. Returns its bound port; the accept loop runs on a detached thread
/// (leaked for the test's lifetime, matching the stdout-drainer style above).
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

/// Grab a currently-free loopback port by binding ephemeral and releasing it.
/// (Small TOCTOU window, acceptable for a test.)
fn free_local_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Connect to `127.0.0.1:port`, retrying until the client's `-L` listener is up
/// or the deadline elapses.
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

/// With forwarding enabled, a `-L` local forward must tunnel loopback bytes:
/// local port → server → the remote loopback echo service and back.
#[test]
#[ignore]
fn local_forward_roundtrips_when_enabled() {
    let echo_port = spawn_echo_server();
    let lport = free_local_port();
    let server = DevServer::start_with_args("testuser", &["--allow-forward"]);
    let target = format!("testuser@{}", server.addr);
    let spec = format!("{lport}:127.0.0.1:{echo_port}");

    let mut client = run_client_child(&server, &["-N", "-L", &spec, &target], Some("anything"));
    // Keep the client's stdin open so it doesn't half-close and exit forward mode.
    let _stdin = client.stdin.take();

    let mut conn = connect_retry(lport, Duration::from_secs(10));
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = b"quish-forward-roundtrip";
    conn.write_all(payload).expect("write to forward");
    let mut got = vec![0u8; payload.len()];
    conn.read_exact(&mut got)
        .expect("read echo back through forward");
    assert_eq!(&got, payload, "forwarded bytes did not echo back");

    drop(conn);
    let _ = client.kill();
    let _ = client.wait();
}

/// A host block's forward must not replace the command, and a second command
/// must still run while the first one holds the local port.
#[test]
#[ignore]
fn configured_forward_runs_alongside_the_command() {
    let server = DevServer::start_with_args("testuser", &["--allow-forward"]);
    let home = tempfile::tempdir().unwrap();
    server.seed_pin(home.path());
    let lport = free_local_port();
    let echo = spawn_echo_server();
    std::fs::write(
        home.path().join(".config/quish/config.toml"),
        format!(
            "[hosts.prod]\nhost='127.0.0.1'\nport={}\nuser='testuser'\n\
             local_forward=['{lport}:127.0.0.1:{echo}']\n",
            server.addr.port()
        ),
    )
    .unwrap();
    let quish = |args: &[&str]| {
        let mut cmd = Command::new(Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"));
        cmd.args(args)
            .env("HOME", home.path())
            .env_remove("QUISH_CONFIG")
            .env("QUISH_PASSWORD", "anything")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    let mut first = quish(&["prod", "read -r line; echo \"$line\"; exit 5"])
        .spawn()
        .unwrap();
    let mut conn = connect_retry(lport, Duration::from_secs(10));
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut echoed = |text: &[u8]| {
        conn.write_all(text).unwrap();
        let mut got = vec![0; text.len()];
        conn.read_exact(&mut got).unwrap();
        assert_eq!(got, text);
    };
    echoed(b"during");

    let second = quish(&["prod", "echo second"]).output().unwrap();
    assert!(second.status.success(), "{second:?}");
    assert_eq!(second.stdout, b"second\n");
    let warning = String::from_utf8_lossy(&second.stderr);
    assert!(warning.contains("binding local forward"), "{warning}");

    // The command ends. Its listener closes, but this connection may finish.
    first.stdin.take().unwrap().write_all(b"done\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::net::TcpStream::connect(("127.0.0.1", lport)).is_ok() {
        assert!(Instant::now() < deadline, "listener outlived the command");
        thread::sleep(Duration::from_millis(20));
    }
    echoed(b"after");
    assert!(first.try_wait().unwrap().is_none(), "cut off a connection");
    drop(conn);
    let first = first.wait_with_output().unwrap();
    assert_eq!(first.status.code(), Some(5), "{first:?}");
    assert_eq!(first.stdout, b"done\n");
}

/// The command can use a remote forward as soon as it starts.
#[test]
#[ignore]
fn command_reaches_the_client_through_its_remote_forward() {
    let server = DevServer::start_with_args("testuser", &["--allow-remote-forward"]);
    let target = format!("testuser@{}", server.addr);
    let rport = free_local_port();
    let spec = format!("{rport}:127.0.0.1:{}", spawn_echo_server());
    let command = format!(
        "exec 3<>/dev/tcp/127.0.0.1/{rport} && echo ping >&3 && read -r line <&3 && echo $line; exit 7"
    );
    let out = run_client(&server, &["-R", &spec, &target, &command], Some("anything"));
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    assert_eq!(out.stdout, b"ping\n", "{out:?}");
}

/// A server that refuses the forward must not stop the command. `-N` has
/// nothing else to do, so there it is an error.
#[test]
#[ignore]
fn refused_forward_warns_with_a_command_and_fails_without_one() {
    let server = DevServer::start("testuser");
    let target = format!("testuser@{}", server.addr);
    let spec = format!("{}:127.0.0.1:80", free_local_port());
    let with_command = run_client(
        &server,
        &["-R", &spec, &target, "sleep 1; echo ran"],
        Some("pw"),
    );
    assert!(with_command.status.success(), "{with_command:?}");
    assert_eq!(with_command.stdout, b"ran\n");
    let warning = String::from_utf8_lossy(&with_command.stderr);
    assert!(warning.contains("forward stopped"), "{warning}");
    for args in [&["-N", "-R", &spec, &target][..], &["-N", &target]] {
        let out = run_client(&server, args, Some("pw"));
        assert!(!out.status.success(), "{args:?}: {out:?}");
    }
}

#[tokio::test]
#[ignore]
async fn local_forward_drains_after_either_tcp_half_closes() {
    let server = DevServer::start_with_args("testuser", &["--allow-forward"]);
    let target = format!("testuser@{}", server.addr);
    lifecycle::drain_half_closes(|spec| {
        run_client_child(&server, &["-N", "-L", spec, &target], Some("anything"))
    })
    .await;
}

/// With forwarding disabled (the default — no `--allow-forward`), the server
/// must refuse the forward channel: the local connection opens but is closed
/// without ever reaching the echo service, so no bytes come back.
#[test]
#[ignore]
fn local_forward_refused_when_disabled() {
    let echo_port = spawn_echo_server();
    let lport = free_local_port();
    let server = DevServer::start("testuser"); // default: forwarding disabled
    let target = format!("testuser@{}", server.addr);
    let spec = format!("{lport}:127.0.0.1:{echo_port}");

    let mut client = run_client_child(&server, &["-N", "-L", &spec, &target], Some("anything"));
    let _stdin = client.stdin.take();

    let mut conn = connect_retry(lport, Duration::from_secs(10));
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = b"should-not-echo";
    let _ = conn.write_all(payload); // may succeed locally; the channel is refused
    let mut buf = vec![0u8; payload.len()];
    // Refused: the server closes the channel without connecting, the client shuts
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

/// With remote forwarding enabled, a `-R` remote forward exposes a client-side
/// service on a server-side loopback port: an inbound connection to the server
/// port is tunneled back to the client, which dials its local echo service, and
/// bytes round-trip.
#[test]
#[ignore]
fn remote_forward_roundtrips_when_enabled() {
    let echo_port = spawn_echo_server(); // client-side target dialed on each accept
    let rport = free_local_port(); // server-side listener port the client requests
    let server = DevServer::start_with_args("testuser", &["--allow-remote-forward"]);
    let target = format!("testuser@{}", server.addr);
    let spec = format!("{rport}:127.0.0.1:{echo_port}");

    let mut client = run_client_child(&server, &["-N", "-R", &spec, &target], Some("anything"));
    // Keep the client's stdin open so it stays in forward mode.
    let _stdin = client.stdin.take();

    let mut conn = connect_retry(rport, Duration::from_secs(10));
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = b"quish-remote-forward-roundtrip";
    conn.write_all(payload).expect("write to remote forward");
    let mut got = vec![0u8; payload.len()];
    conn.read_exact(&mut got)
        .expect("read echo back through remote forward");
    assert_eq!(&got, payload, "remote-forwarded bytes did not echo back");

    drop(conn);
    let _ = client.kill();
    let _ = client.wait();
}

/// With remote forwarding disabled (the default — no `--allow-remote-forward`),
/// the server must refuse the `RemoteForwardListen` channel and never bind the
/// requested port, so nothing ever listens on it.
#[test]
#[ignore]
fn remote_forward_survives_running_out_of_descriptors() {
    let echo_port = spawn_echo_server();
    let rport = free_local_port();
    let server = DevServer::start_with_args("testuser", &["--allow-remote-forward"]);
    let spec = format!("{rport}:127.0.0.1:{echo_port}");
    let target = format!("testuser@{}", server.addr);
    let mut client = run_client_child(&server, &["-N", "-R", &spec, &target], Some("anything"));
    let roundtrip = || {
        let mut conn = connect_retry(rport, Duration::from_secs(10));
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.write_all(b"x").unwrap();
        conn.read_exact(&mut [0])
    };
    roundtrip().unwrap();

    let pid = server.child.id();
    let limit = |soft: usize| {
        let status = Command::new("prlimit")
            .args([format!("--pid={pid}"), format!("--nofile={soft}:")])
            .status()
            .unwrap();
        assert!(status.success());
    };
    // Leave no free descriptor below the soft limit.
    let first_free = (0..)
        .find(|fd| !Path::new(&format!("/proc/{pid}/fd/{fd}")).exists())
        .unwrap();
    limit(first_free);
    let waiting = connect_retry(rport, Duration::from_secs(1));
    thread::sleep(Duration::from_millis(300));
    limit(1024);
    drop(waiting);
    roundtrip().expect("listener did not recover");
    client.kill().unwrap();
    client.wait().unwrap();
}

#[test]
#[ignore]
fn remote_forward_refused_when_disabled() {
    let echo_port = spawn_echo_server();
    let rport = free_local_port();
    let server = DevServer::start("testuser"); // default: remote forwarding disabled
    let target = format!("testuser@{}", server.addr);
    let spec = format!("{rport}:127.0.0.1:{echo_port}");

    let mut client = run_client_child(&server, &["-N", "-R", &spec, &target], Some("anything"));
    let _stdin = client.stdin.take();

    // The server refuses the listener; poll the requested server-side port and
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

// ---- challenge / TOTP two-factor (plan 023) --------------------------------

/// A shared TOTP secret for the challenge tests: its base32 form (passed to
/// `quishd --dev-insecure-totp-secret`) and raw bytes (to compute a live code).
fn totp_secret() -> (String, Vec<u8>) {
    let raw = b"12345678901234567890".to_vec();
    (quish_auth::totp::encode_base32_secret(&raw), raw)
}

/// Like [`run_client`] but also supplies `QUISH_TOTP` for the second factor and
/// returns how long the whole client run took (to assert the anti-enumeration
/// floor). Mirrors `run_client`'s known-hosts seeding.
fn run_client_2fa(
    server: &DevServer,
    args: &[&str],
    password: &str,
    totp: Option<&str>,
) -> (Output, Duration) {
    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    if !quish.exists() {
        panic!(
            "quish client binary not found at {}; run `cargo build --workspace` first",
            quish.display()
        );
    }
    let home = fresh_temp_dir("quish-client-home");
    server.seed_pin(&home);
    let mut cmd = Command::new(&quish);
    cmd.args(args)
        .env("HOME", &home)
        .env("QUISH_PASSWORD", password);
    if let Some(t) = totp {
        cmd.env("QUISH_TOTP", t);
    }
    let start = Instant::now();
    let out = cmd.output().expect("spawn quish client");
    (out, start.elapsed())
}

#[test]
#[ignore]
fn totp_composite_login_requires_both_factors() {
    let home = tempfile::tempdir().unwrap();
    let key = keygen(home.path(), &[]);
    let dir = home.path().join(".config/quish");
    std::fs::write(dir.join("authorized_keys"), key).unwrap();
    let (b32, raw) = totp_secret();
    let server = DevServer::start_full(
        "testuser",
        &[
            "--require-composite-user",
            "testuser",
            "--pubkey-totp",
            "--dev-insecure-totp-secret",
            &b32,
        ],
        home.path(),
    );
    let target = format!("testuser@{}", server.addr);
    let path = dir.join("id_mldsa44_ed25519");
    let args = ["-i", path.to_str().unwrap(), &target, "echo", "verified"];
    let (bad, _) = run_client_2fa(&server, &args, "pw", Some("invalid"));
    assert!(!bad.status.success());
    let code = format!("{:06}", quish_auth::totp::current_code(&raw));
    let (good, _) = run_client_2fa(&server, &args, "pw", Some(&code));
    assert!(good.status.success(), "{good:?}");
    assert_eq!(good.stdout, b"verified\n");
}

#[tokio::test]
#[ignore]
async fn lifecycle_totp_challenge_is_connection_bound_and_single_use() {
    use http::StatusCode;
    use quish_proto::{
        ChallengeAnswer, HEADER_CAPABILITIES, HEADER_CHALLENGE, HEADER_CHALLENGE_RESPONSE,
    };

    lifecycle::bounded(async {
        let (secret, raw) = totp_secret();
        let server = lifecycle_server_with_args(&["--dev-insecure-totp-secret", &secret]);
        let mut owner = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
        let stranger = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
        let mut login = owner.login_request(lifecycle_auth());
        let response = owner.exchange(login.clone()).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert!(!response.headers.contains_key(quish_proto::HEADER_ACCOUNT));
        assert!(!response.headers.contains_key(HEADER_CAPABILITIES));
        let challenge =
            quish_proto::decode_challenge(response.headers[HEADER_CHALLENGE].to_str().unwrap())
                .unwrap();
        owner.expect_unauthorized_channel().await;

        let answer = ChallengeAnswer {
            token: challenge.token,
            responses: vec![format!("{:06}", quish_auth::totp::current_code(&raw))],
        };
        login.headers.insert(
            HEADER_CHALLENGE_RESPONSE,
            quish_proto::encode_challenge_answer(&answer)
                .try_into()
                .unwrap(),
        );
        let foreign = stranger.exchange(login.clone()).await;
        assert_eq!(foreign.status, StatusCode::UNAUTHORIZED);
        assert!(!foreign.headers.contains_key(HEADER_CHALLENGE));
        assert!(!foreign.headers.contains_key(HEADER_CAPABILITIES));
        stranger.expect_unauthorized_channel().await;
        let success = owner.exchange(login.clone()).await;
        assert_eq!(success.status, StatusCode::OK);
        assert_eq!(
            success.headers[quish_proto::HEADER_ACCOUNT]
                .to_str()
                .unwrap(),
            quish_proto::account_header(test_user())
        );
        owner.expect_second_login_rejected(login).await;
        owner.sibling().await;
    })
    .await;
}

/// A full two-round login (password + correct TOTP) authenticates and runs the
/// remote command.
#[test]
#[ignore]
fn totp_two_round_login_succeeds() {
    let (b32, raw) = totp_secret();
    let server =
        DevServer::start_with_args("testuser", &["--dev-insecure-totp-secret", b32.as_str()]);
    let target = format!("testuser@{}", server.addr);
    let code = format!("{:06}", quish_auth::totp::current_code(&raw));

    let (out, _) = run_client_2fa(&server, &[&target, "echo", "hello2fa"], "pw", Some(&code));
    assert!(out.status.success(), "two-factor login failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("hello2fa"),
        "remote command output missing after 2FA login: {out:?}"
    );
}

/// A wrong second factor is a terminal, uniform 401 — and the constant-time floor
/// still applies (round-one challenge + terminal Deny are each floored).
#[test]
#[ignore]
fn totp_wrong_code_fails_uniformly_and_is_floored() {
    let (b32, _raw) = totp_secret();
    let server =
        DevServer::start_with_args("testuser", &["--dev-insecure-totp-secret", b32.as_str()]);
    let target = format!("testuser@{}", server.addr);

    let (out, elapsed) = run_client_2fa(&server, &[&target, "echo", "nope"], "pw", Some("invalid"));
    assert!(!out.status.success(), "wrong TOTP must fail: {out:?}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("nope"),
        "command output leaked despite failed second factor: {out:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(1500),
        "terminal Deny was not floored (elapsed {elapsed:?}); the FAIL_DELAY floor must survive the challenge path"
    );
}

/// ANTI-ENUMERATION (the load-bearing assertion): an invalid username and a
/// valid-username-with-wrong-TOTP produce indistinguishable observable behavior —
/// both get a challenge round, both terminate in an identical `authentication
/// failed`, and both are floored. Nothing reveals which account actually exists.
#[test]
#[ignore]
fn totp_anti_enumeration_valid_and_invalid_user_indistinguishable() {
    let (b32, _raw) = totp_secret();
    let server =
        DevServer::start_with_args("testuser", &["--dev-insecure-totp-secret", b32.as_str()]);

    // (valid user, right password, WRONG second factor)
    let valid_target = format!("testuser@{}", server.addr);
    let (valid_out, valid_elapsed) = run_client_2fa(
        &server,
        &[&valid_target, "echo", "x"],
        "pw",
        Some("invalid"),
    );

    // (INVALID user) — never provisioned; must be challenged and denied the same.
    let invalid_target = format!("ghostuser@{}", server.addr);
    let (invalid_out, invalid_elapsed) = run_client_2fa(
        &server,
        &[&invalid_target, "echo", "x"],
        "pw",
        Some("invalid"),
    );

    // Both fail, neither opens a session.
    assert!(
        !valid_out.status.success(),
        "valid-wrong-2fa unexpectedly succeeded: {valid_out:?}"
    );
    assert!(
        !invalid_out.status.success(),
        "invalid user unexpectedly succeeded: {invalid_out:?}"
    );

    // Identical failure signature: the client saw a challenge then a plain 401 in
    // both cases and reports the same generic error.
    let valid_err = String::from_utf8_lossy(&valid_out.stderr);
    let invalid_err = String::from_utf8_lossy(&invalid_out.stderr);
    assert!(
        valid_err.contains("authentication failed"),
        "valid-wrong-2fa error not the generic failure: {valid_err}"
    );
    assert!(
        invalid_err.contains("authentication failed"),
        "invalid-user error not the generic failure: {invalid_err}"
    );

    // Both floored: neither took a distinguishable fast path.
    assert!(
        valid_elapsed >= Duration::from_millis(1500),
        "valid-wrong-2fa not floored: {valid_elapsed:?}"
    );
    assert!(
        invalid_elapsed >= Duration::from_millis(1500),
        "invalid-user not floored: {invalid_elapsed:?}"
    );
}

/// An `--allow-user` naming the login user lets an authenticated login through:
/// the allowlist is satisfied, so the exec channel opens and runs.
#[test]
#[ignore]
fn policy_allow_user_permits_login() {
    let server = DevServer::start_with_args("testuser", &["--allow-user", "testuser"]);
    let target = format!("testuser@{}", server.addr);

    let out = run_client(&server, &[&target, "echo", "hi"], Some("anything"));
    assert!(out.status.success(), "allowlisted login failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("hi"),
        "remote command output missing for allowlisted user: {out:?}"
    );
}

/// A `--deny-user` refuses a user who otherwise authenticates. The denial is
/// indistinguishable from a bad credential: same generic `authentication
/// failed`, no policy-specific wording, and the constant-time floor still applies.
#[test]
#[ignore]
fn policy_deny_user_refuses_login() {
    let server = DevServer::start_with_args("testuser", &["--deny-user", "testuser"]);
    let target = format!("testuser@{}", server.addr);

    let (out, elapsed) = run_client_2fa(&server, &[&target, "echo", "nope"], "anything", None);
    assert!(!out.status.success(), "denied user must fail: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("nope"),
        "command output leaked despite policy denial: {out:?}"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("authentication failed"),
        "policy denial did not present the generic auth failure: {err}"
    );
    let lower = err.to_lowercase();
    assert!(
        !lower.contains("policy") && !lower.contains("deny"),
        "policy denial leaked distinct wording to the client: {err}"
    );
    assert!(
        elapsed >= Duration::from_secs(1),
        "policy denial was not floored (elapsed {elapsed:?}); the FAIL_DELAY floor must apply"
    );
}

/// A non-empty `--allow-user` is an exhaustive allowlist: a user not named is
/// refused even after authenticating, identically to a bad credential.
#[test]
#[ignore]
fn policy_allowlist_excludes_other_users() {
    let server = DevServer::start_with_args("testuser", &["--allow-user", "not-testuser"]);
    let target = format!("testuser@{}", server.addr);

    let (out, elapsed) = run_client_2fa(&server, &[&target, "echo", "nope"], "anything", None);
    assert!(
        !out.status.success(),
        "user excluded by the allowlist must fail: {out:?}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("nope"),
        "command output leaked despite allowlist exclusion: {out:?}"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("authentication failed"),
        "allowlist exclusion did not present the generic auth failure: {err}"
    );
    assert!(
        elapsed >= Duration::from_secs(1),
        "allowlist exclusion was not floored (elapsed {elapsed:?})"
    );
}

/// A config-file alias resolves to a live server: write a `config.toml` with a
/// `[hosts.devbox]` block pointing at the spawned dev server, then run the
/// client as `quish devbox 'echo hi'` with `QUISH_CONFIG` set. The alias must
/// supply the host/port/user so the bare token connects and echoes `hi`.
#[test]
#[ignore]
fn config_alias_connects() {
    let server = DevServer::start("testuser");

    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    if !quish.exists() {
        panic!(
            "quish client binary not found at {}; run `cargo build --workspace` first",
            quish.display()
        );
    }

    // Client home with the dev server's ephemeral cert pre-trusted (TOFU seed),
    // so the non-interactive run does not block on an unknown-host prompt.
    let home = fresh_temp_dir("quish-client-home");
    server.seed_pin(&home);

    // A config aliasing `devbox` to the spawned server's host/port + user.
    let cfg_path = home.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[hosts.devbox]\nhost = \"{}\"\nport = {}\nuser = \"testuser\"\n",
            server.addr.ip(),
            server.addr.port(),
        ),
    )
    .unwrap();

    let output = Command::new(&quish)
        .args(["devbox", "echo", "hi"])
        .env("HOME", &home)
        .env("QUISH_CONFIG", &cfg_path)
        .env("QUISH_PASSWORD", "x")
        .output()
        .expect("spawn quish client");

    assert!(
        output.status.success(),
        "client did not exit successfully: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("hi"),
        "unexpected stdout: {output:?}"
    );
}

/// A host block's `path` is honored by `quish cp` (regression for the bug where
/// cp always used the built-in `/quish` and ignored the block's `path`). The dev
/// server listens on a non-default secret path; the alias block names that same
/// path; the upload succeeds only if cp resolves `path` from the block.
#[test]
#[ignore]
fn cp_honors_host_block_path() {
    let server = DevServer::start_with_args("testuser", &["--path", "/custom"]);

    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    if !quish.exists() {
        panic!(
            "quish client binary not found at {}; run `cargo build --workspace` first",
            quish.display()
        );
    }

    // Client home: pre-trust the dev server's ephemeral cert (TOFU seed) so the
    // non-interactive run does not block on an unknown-host prompt.
    let home = fresh_temp_dir("quish-cp-path-home");
    server.seed_pin(&home);

    // Config aliasing `cpbox` to the server, INCLUDING the custom secret path.
    let cfg_path = home.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[hosts.cpbox]\nhost = \"{}\"\nport = {}\nuser = \"testuser\"\npath = \"/custom\"\n",
            server.addr.ip(),
            server.addr.port(),
        ),
    )
    .unwrap();

    // Upload a file through the alias. dst dir is a fresh temp dir the dev-mode
    // session (running as the current user, chdir'd to $HOME) can write to.
    let src_dir = fresh_temp_dir("quish-cp-path-src");
    let src_file = src_dir.join("payload.txt");
    std::fs::write(&src_file, b"cp-path-ok").unwrap();
    let dst_dir = fresh_temp_dir("quish-cp-path-dst");
    let remote_dst = format!("cpbox:{}/", dst_dir.display());

    let output = Command::new(&quish)
        .args(["cp", src_file.to_str().unwrap(), &remote_dst])
        .env("HOME", &home)
        .env("QUISH_CONFIG", &cfg_path)
        .env("QUISH_PASSWORD", "x")
        .output()
        .expect("spawn quish cp");

    assert!(
        output.status.success(),
        "cp through alias with custom path did not succeed \
         (host block `path` likely ignored): {output:?}"
    );
    let landed = dst_dir.join("payload.txt");
    assert_eq!(
        std::fs::read(&landed).unwrap(),
        b"cp-path-ok",
        "uploaded file did not land at {}",
        landed.display()
    );
}

// ---- OIDC bearer (plan 027) ------------------------------------------------

/// Maps the `sub` that these tests use to the dev user.
fn oidc_setup() -> (PathBuf, ed25519_dalek::SigningKey) {
    let user = std::env::var("USER").expect("USER env set");
    oidc_setup_with(&format!("[oidc.users]\nabc = '{user}'\n"))
}

/// Like [`run_client`] but supplies `QUISH_OIDC_TOKEN` (the bearer) in place of a
/// password and returns the elapsed wall time (to assert the anti-enumeration
/// floor). Mirrors `run_client`'s known-hosts seeding.
fn run_client_oidc(server: &DevServer, args: &[&str], token: &str) -> (Output, Duration) {
    let quishd = PathBuf::from(env!("CARGO_BIN_EXE_quishd"));
    let quish = quishd.with_file_name("quish");
    assert!(
        quish.exists(),
        "quish client binary not found; run `cargo build --workspace` first"
    );
    let home = fresh_temp_dir("quish-client-home");
    server.seed_pin(&home);
    let mut cmd = Command::new(&quish);
    cmd.args(args)
        .env("HOME", &home)
        .env("QUISH_OIDC_TOKEN", token);
    let start = Instant::now();
    let out = cmd.output().expect("spawn quish client");
    (out, start.elapsed())
}

/// A valid bearer token whose `sub` maps to the current OS user
/// authenticates a login and runs the remote command. The dev server is started
/// with `--dev-insecure-user $USER` AND `--config <toml>`, proving the `[oidc]`
/// table is honored in dev mode.
#[test]
#[ignore]
fn oidc_login_succeeds() {
    let user = std::env::var("USER").expect("USER env set");
    let (cfg, signing) = oidc_setup();
    let server = DevServer::start_with_args(&user, &["--config", cfg.to_str().unwrap()]);
    let target = format!("{user}@{}", server.addr);

    let claims = serde_json::json!({
        "iss": OIDC_ISS,
        "aud": OIDC_AUD,
        "sub": "abc",
        "preferred_username": user,
        "iat": oidc_now(),
        "exp": oidc_now() + 60,
    });
    let token = mint_jwt(&signing, OIDC_KID, &claims);

    let (out, _) = run_client_oidc(&server, &[&target, "echo", "hi"], &token);
    assert!(out.status.success(), "OIDC bearer login failed: {out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("hi"),
        "remote command output missing after OIDC login: {out:?}"
    );
}

#[tokio::test]
#[ignore]
async fn lifecycle_oidc_expiry_caps_admission_and_drains_existing_work() {
    lifecycle::bounded(async {
        let user = std::env::var("USER").expect("USER env set");
        let (cfg, signing) = oidc_setup();
        let server = DevServer::start_with_args(
            &user,
            &[
                "--config",
                cfg.to_str().unwrap(),
                "--admission-lifetime-secs",
                "3600",
            ],
        );
        let mut client = lifecycle::Client::dial(server.addr, &server.fingerprint).await;
        let now = oidc_now();
        let token = mint_jwt(
            &signing,
            OIDC_KID,
            &serde_json::json!({
                "iss": OIDC_ISS,
                "aud": OIDC_AUD,
                "sub": "abc",
                "preferred_username": user,
                "iat": now,
                "exp": now + 2,
            }),
        );
        let expires_at = std::time::UNIX_EPOCH + Duration::from_secs(now + 2);
        let remaining = || {
            expires_at
                .duration_since(std::time::SystemTime::now())
                .unwrap()
        };
        let before = remaining();
        let lifetime = client.login(quish_auth::bearer_header(&token), &user).await;
        let after = remaining();
        assert!(
            lifetime <= before + Duration::from_millis(1)
                && lifetime + Duration::from_millis(1) >= after,
            "advertised {lifetime:?}; token had {after:?}..={before:?} remaining at login"
        );
        client.expect_drain(lifetime).await;
    })
    .await;
}

/// A bad bearer token fails exactly like a bad credential: the same generic
/// `authentication failed`, never a token-specific reason, and the constant-time
/// floor still applies. Both an EXPIRED token and a WRONG-AUDIENCE token are
/// checked — the two most likely to tempt a distinguishable error. Mirrors
/// `totp_wrong_code_fails_uniformly_and_is_floored`.
#[test]
#[ignore]
fn oidc_bad_token_fails_uniformly() {
    let user = std::env::var("USER").expect("USER env set");
    let (cfg, signing) = oidc_setup();
    let server = DevServer::start_with_args(&user, &["--config", cfg.to_str().unwrap()]);
    let target = format!("{user}@{}", server.addr);

    // Baseline: a wrong credential (login as a user the dev backend won't accept)
    // yields the generic failure the bad tokens must match verbatim.
    let (baseline, _) = run_client_2fa(
        &server,
        &[&format!("ghost@{}", server.addr), "echo", "x"],
        "pw",
        None,
    );
    assert!(!baseline.status.success());
    let baseline_err = String::from_utf8_lossy(&baseline.stderr).trim().to_string();
    assert!(
        baseline_err.contains("authentication failed"),
        "baseline wrong-credential error unexpected: {baseline_err}"
    );

    let expired = mint_jwt(
        &signing,
        OIDC_KID,
        &serde_json::json!({
            "iss": OIDC_ISS,
            "aud": OIDC_AUD,
            "sub": "abc",
            "preferred_username": user,
            "iat": oidc_now() - 7200,
            "exp": oidc_now() - 3600,
        }),
    );
    let wrong_aud = mint_jwt(
        &signing,
        OIDC_KID,
        &serde_json::json!({
            "iss": OIDC_ISS,
            "aud": "someone-else",
            "sub": "abc",
            "preferred_username": user,
            "iat": oidc_now(),
            "exp": oidc_now() + 60,
        }),
    );

    for (label, token) in [("expired", &expired), ("wrong-audience", &wrong_aud)] {
        let (out, elapsed) = run_client_oidc(&server, &[&target, "echo", "nope"], token);
        assert!(!out.status.success(), "{label} token must fail: {out:?}");
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("nope"),
            "{label}: command output leaked despite failed auth: {out:?}"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            err.trim(),
            baseline_err,
            "{label}: error differs from the generic wrong-credential failure (leak)"
        );
        let lower = err.to_lowercase();
        assert!(
            !lower.contains("expired")
                && !lower.contains("audience")
                && !lower.contains("issuer")
                && !lower.contains("jwt")
                && !lower.contains("token"),
            "{label}: error leaked the token failure cause: {err}"
        );
        assert!(
            elapsed >= Duration::from_secs(1),
            "{label}: failure was not floored (elapsed {elapsed:?})"
        );
    }
}

/// The name that the identity provider sends does not matter. Without a map, the
/// server does not start.
#[test]
#[ignore]
fn oidc_map_decides_the_account() {
    let user = std::env::var("USER").expect("USER env set");
    let (cfg, signing) = oidc_setup_with(&format!("[oidc.users]\n\"idp|1\" = \"{user}\"\n"));
    let server = DevServer::start_with_args(&user, &["--config", cfg.to_str().unwrap()]);
    let target = format!("{user}@{}", server.addr);
    let mapped = token_for(&signing, "idp|1", "someone-else");
    let (out, _) = run_client_oidc(&server, &[&target, "echo", "hi"], &mapped);
    assert_eq!(out.stdout, b"hi\n", "{out:?}");

    let unmapped = token_for(&signing, "idp|2", &user);
    let (out, elapsed) = run_client_oidc(&server, &[&target, "echo", "hi"], &unmapped);
    let (baseline, _) = run_client_oidc(&server, &[&target, "echo", "hi"], "not.a.token");
    assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
    assert_eq!(out.stderr, baseline.stderr);
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");

    let (cfg, _) = oidc_setup_with("");
    let output = Command::new("timeout")
        .args(["10", env!("CARGO_BIN_EXE_quishd"), "--listen=127.0.0.1:0"])
        .args(["--dev-insecure-user", &user, "--config"])
        .arg(cfg)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("[oidc.users]"), "{error}");
}

/// Neither legacy nor tagged public-key proofs should be routed as OIDC tokens.
#[test]
#[ignore]
fn pubkey_still_works_with_oidc_enabled() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".config/quish");
    let ed = keygen(home.path(), &["-t", "ed25519"]);
    let p384 = keygen(home.path(), &["-t", "p384"]);
    let composite = keygen(home.path(), &[]);
    assert!(composite.starts_with("ssh-mldsa44-ed25519 "));
    std::fs::write(
        dir.join("authorized_keys"),
        format!("{ed}\n{p384}\n{composite}\n"),
    )
    .unwrap();

    let (cfg, _signing) = oidc_setup();
    let server = DevServer::start_full(
        "testuser",
        &["--config", cfg.to_str().unwrap()],
        home.path(),
    );
    assert_pubkey_login(&server, &dir.join("id_ed25519"));
    assert_pubkey_login(&server, &dir.join("id_ecdsa_p384"));
    assert_pubkey_login(&server, &dir.join("id_mldsa44_ed25519"));
}
