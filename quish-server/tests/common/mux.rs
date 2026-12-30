use super::*;
use std::os::unix::fs::PermissionsExt;

#[path = "identity.rs"]
mod identity;
#[path = "jump.rs"]
mod jump;
#[path = "mux_descriptors.rs"]
mod mux_descriptors;

fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    home
}
fn client(home: &Path) -> Command {
    let mut cmd = Command::new(Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"));
    cmd.env("HOME", home)
        .env("XDG_RUNTIME_DIR", home)
        .env("TOKIO_WORKER_THREADS", "2")
        .env_remove("QUISH_CONFIG")
        .env_remove("QUISH_OIDC_TOKEN")
        .env_remove("QUISH_TOTP")
        // The agent of whoever runs the tests.
        .env_remove("SSH_AUTH_SOCK")
        .env("QUISH_PASSWORD", "starter")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}
fn ok(cmd: &mut Command) -> String {
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
#[ignore]
fn cold_race_warm_copy_and_pin_revocation() {
    let home = private_home();
    let home = home.path();
    let (secret, raw) = totp_secret();
    let server = DevServer::start_with_args("testuser", &["--dev-insecure-totp-secret", &secret]);
    server.seed_pin(home);
    let dir = home.join(".config/quish");
    std::fs::write(dir.join("config.toml"), format!("[defaults]\ncontrol_master='auto'\n[hosts.work]\nhost='127.0.0.1'\nport={}\nuser='testuser'\ncontrol_persist='30s'\n",server.addr.port())).unwrap();
    let code = format!("{:06}", quish_auth::totp::current_code(&raw));
    let children: Vec<_> = (0..20)
        .map(|_| {
            client(home)
                .env("QUISH_TOTP", &code)
                .args(["work", "echo shared"])
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"shared\n");
    }
    let status = ok(client(home).args(["control", "check", "work"]));
    let id = status.split_whitespace().next().unwrap();
    assert_eq!(id.len(), 64);
    assert!(!status.contains("testuser"));
    let target = format!("testuser@{}", server.addr);
    assert_eq!(
        ok(client(home)
            .env("QUISH_PASSWORD", "new")
            .env("QUISH_TOTP", "invalid")
            .args(["--control-master", "require", &target, "echo reused"])),
        "reused\n"
    );
    let src = home.join("src");
    let dst = home.join("dst");
    std::fs::write(&src, b"test upload").unwrap();
    ok(client(home)
        .args(["cp", "--control-master", "require"])
        .arg(src)
        .arg(format!("work:{}", dst.display())));
    assert_eq!(std::fs::read(dst).unwrap(), b"test upload");
    for changed in [
        format!("{} {}\n", server.addr, "a".repeat(64)),
        String::new(),
    ] {
        std::fs::write(dir.join("known_hosts"), changed).unwrap();
        let out = client(home)
            .args(["work", "echo forbidden"])
            .output()
            .unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
    }
    assert!(ok(client(home).args(["control", "list"])).starts_with(id));
    ok(client(home).args(["control", "exit", "--id", id]));
    assert_eq!(server.handshakes.load(Ordering::Relaxed), 1);
    let ids = server.connection_ids.lock().unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1]);
    assert_eq!(server.logins.load(Ordering::Relaxed), 1);
}

fn foreground(home: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::from(client(home));
    cmd.env_remove("RUST_LOG").kill_on_drop(true);
    cmd
}

fn signal(child: &tokio::process::Child, sig: nix::sys::signal::Signal) {
    let pid = nix::unistd::Pid::from_raw(child.id().unwrap() as i32);
    nix::sys::signal::kill(pid, sig).unwrap();
}

async fn forward(
    home: &Path,
    flag: &str,
) -> (
    tokio::process::Child,
    tokio::net::TcpStream,
    tokio::net::TcpStream,
) {
    let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free_local_port();
    let spec = format!("{port}:{}", service.local_addr().unwrap());
    let child = foreground(home)
        .args(["-N", flag, &spec, "work"])
        .spawn()
        .unwrap();
    let caller = connect_retry(port, Duration::from_secs(5));
    caller.set_nonblocking(true).unwrap();
    let caller = tokio::net::TcpStream::from_std(caller).unwrap();
    let (peer, _) = service.accept().await.unwrap();
    (child, caller, peer)
}

fn master_pid(home: &Path, target: &str) -> nix::unistd::Pid {
    let status = ok(client(home).args(["control", "check", target]));
    let pid = status
        .split_whitespace()
        .find_map(|s| s.strip_prefix("pid="))
        .unwrap();
    nix::unistd::Pid::from_raw(pid.parse().unwrap())
}

async fn wait_for_unlink(home: &Path) {
    use std::os::unix::fs::FileTypeExt;
    while std::fs::read_dir(home.join("quish"))
        .unwrap()
        .any(|e| e.unwrap().file_type().unwrap().is_socket())
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A shared login must explain a failure as fully as a direct one. A changed
/// host key above all: it can mean an interception.
#[test]
#[ignore]
fn shared_startup_reports_the_same_error_as_a_direct_login() {
    let home = private_home();
    let home = home.path();
    let server = DevServer::start("testuser");
    server.seed_pin(home);
    let failure = |user: &str, sharing| {
        let target = format!("{user}@{}", server.addr);
        let args = ["--control-master", sharing, &target, "true"];
        let output = client(home).args(args).output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let direct = failure("stranger", "no");
    assert!(direct.contains("authentication failed"), "{direct}");
    assert_eq!(failure("stranger", "auto"), direct);

    let known_hosts = home.join(".config/quish/known_hosts");
    let pins = std::fs::read_to_string(&known_hosts).unwrap();
    std::fs::write(
        &known_hosts,
        pins.replace(&server.fingerprint, &"0".repeat(64)),
    )
    .unwrap();
    let direct = failure("testuser", "no");
    assert!(direct.contains("host key mismatch"), "{direct}");
    assert_eq!(failure("testuser", "auto"), direct);
}

#[tokio::test]
#[ignore]
async fn idle_forward_survives_persist_and_stop_serializes_attachment() {
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = DevServer::start("testuser");
        server.seed_pin(home);
        let target = format!("testuser@{}", server.addr);
        let port = free_local_port();
        let mut listener = foreground(home)
            .args([
                "--control-master",
                "auto",
                "--control-persist",
                "1s",
                "-N",
                "-L",
                &format!("{port}:127.0.0.1:80"),
                &target,
            ])
            .spawn()
            .unwrap();
        drop(connect_retry(port, Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(ok(client(home).args(["control", "check", &target])).contains("active=1 idle=-"));
        let mut stop = foreground(home);
        stop.args(["control", "stop", &target]);
        let mut attach = foreground(home);
        attach.args(["--control-master", "require", &target, "echo admitted"]);
        let (stopped, raced) = tokio::join!(stop.output(), attach.output());
        let raced = raced.unwrap();
        assert!(stopped.unwrap().status.success());
        if raced.status.success() {
            assert_eq!(raced.stdout, b"admitted\n");
        } else {
            assert!(raced.stdout.is_empty());
        }
        let denied = attach.output().await.unwrap();
        assert!(!denied.status.success() && denied.stdout.is_empty());
        let status = client(home)
            .args(["control", "check", &target])
            .output()
            .unwrap();
        assert!(!status.status.success());
        assert!(String::from_utf8_lossy(&status.stdout).contains("draining=true"));
        assert!(listener.try_wait().unwrap().is_none());
        listener.kill().await.unwrap();
        wait_for_unlink(home).await;
        ok(client(home).args([
            "--control-master",
            "auto",
            "--control-persist",
            "1s",
            &target,
            "true",
        ]));
        assert!(ok(client(home).args(["control", "check", &target])).contains("active=0"));
        wait_for_unlink(home).await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn crashed_master_does_not_replay_and_auto_recovers_stale_socket() {
    use tokio::io::AsyncBufReadExt;
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = DevServer::start("testuser");
        server.seed_pin(home);
        let target = format!("testuser@{}", server.addr);
        let marker = home.join("effects");
        let mut cmd = foreground(home)
            .args([
                "--control-master",
                "auto",
                &target,
                &format!(
                    "echo once >> {}; echo ready; exec sleep 1",
                    marker.display()
                ),
            ])
            .spawn()
            .unwrap();
        let mut output = tokio::io::BufReader::new(cmd.stdout.take().unwrap()).lines();
        assert_eq!(output.next_line().await.unwrap().as_deref(), Some("ready"));
        nix::sys::signal::kill(master_pid(home, &target), nix::sys::signal::Signal::SIGKILL)
            .unwrap();
        assert!(!cmd.wait().await.unwrap().success());
        assert!(
            !client(home)
                .args(["--control-master", "require", &target, "true"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(
            ok(client(home).args(["--control-master", "auto", &target, "echo fresh"])),
            "fresh\n"
        );
        wait_for_unlink(home).await;
        assert_eq!(std::fs::read(marker).unwrap(), b"once\n");
        assert_eq!(server.logins.load(Ordering::Relaxed), 2);
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn silent_network_loss_releases_forward_and_restart_needs_new_trust() {
    // The client gives up on a silent server after two minutes.
    tokio::time::timeout(Duration::from_secs(165), async {
        let home = private_home();
        let home = home.path();
        let server = DevServer::start("testuser");
        server.seed_pin(home);
        let addr = server.addr.to_string();
        let target = format!("testuser@{addr}");
        let port = free_local_port();
        let mut listener = foreground(home)
            .args([
                "--control-master",
                "auto",
                "--control-persist",
                "1h",
                "-N",
                "-L",
                &format!("{port}:127.0.0.1:80"),
                &target,
            ])
            .spawn()
            .unwrap();
        drop(connect_retry(port, Duration::from_secs(5)));
        // Blackhole both data and keep-alive responses, without a QUIC close.
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(server.child.id() as i32),
            nix::sys::signal::Signal::SIGSTOP,
        )
        .unwrap();
        assert!(!listener.wait().await.unwrap().success());
        wait_for_unlink(home).await;
        drop(TcpListener::bind(("127.0.0.1", port)).unwrap());
        drop(server);
        let restarted = DevServer::listen("testuser", &[], home, &addr);
        let args = ["--control-master", "auto", &target, "echo fresh"];
        assert!(!client(home).args(args).output().unwrap().status.success());
        assert_eq!(restarted.logins.load(Ordering::Relaxed), 0);
        std::fs::remove_file(home.join(".config/quish/known_hosts")).unwrap();
        restarted.seed_pin(home);
        assert_eq!(ok(client(home).args(args)), "fresh\n");
        wait_for_unlink(home).await;
    })
    .await
    .unwrap();
}

fn persistent_forward_server(home: &Path) -> DevServer {
    let server = lifecycle_server_with_args(&["--allow-forward", "--allow-remote-forward"]);
    server.seed_pin(home);
    std::fs::write(
        home.join(".config/quish/config.toml"),
        format!(
            "[hosts.work]\nhost='127.0.0.1'\nport={}\nuser='testuser'\ncontrol_master='auto'\ncontrol_persist='30s'\n",
            server.addr.port()
        ),
    )
    .unwrap();
    ok(client(home).args(["work", "true"]));
    server
}

fn worker_sockets(server: &DevServer) -> usize {
    std::fs::read_dir(format!("/proc/{}/fd", server.worker_pid()))
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| {
            target
                .as_os_str()
                .as_encoded_bytes()
                .starts_with(b"socket:[")
        })
        .count()
}

#[tokio::test]
#[ignore]
async fn foreground_death_releases_half_closed_forward_on_persistent_master() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = persistent_forward_server(home);
        let baseline = worker_sockets(&server);
        let (mut owner, mut caller, mut silent) = forward(home, "-L").await;
        caller.shutdown().await.unwrap();
        assert_eq!(silent.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(worker_sockets(&server), baseline + 1);
        owner.kill().await.unwrap();
        // Keep the destination's write half open: cleanup cannot depend on
        // another byte arriving from that peer, or on closing the login.
        while worker_sockets(&server) != baseline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            ok(client(home).args(["--control-master", "require", "work", "echo alive"])),
            "alive\n"
        );
        ok(client(home).args(["control", "exit", "work"]));
        drop(silent);
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn foreground_death_releases_backpressured_forwards_on_persistent_master() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = persistent_forward_server(home);
        let baseline = worker_sockets(&server);
        for flag in ["-L", "-R"] {
            let (mut owner, caller, service) = forward(home, flag).await;
            let (mut source, mut sink, sockets) = if flag == "-L" {
                (caller, service, 1)
            } else {
                // The worker owns both the listener and its accepted socket.
                (service, caller, 2)
            };
            if flag == "-R" {
                // Even when the destination sends EOF first, its read half
                // can still stall the request indefinitely.
                sink.shutdown().await.unwrap();
                assert_eq!(source.read(&mut [0]).await.unwrap(), 0);
            }

            // Fill the entire path, including the bounded server queue, without
            // assuming a particular kernel socket buffer or QUIC window size.
            let chunk = [0; 8192];
            let stall = Duration::from_secs(1);
            while let Ok(n) = tokio::time::timeout(stall, source.write(&chunk)).await {
                assert_ne!(n.unwrap(), 0);
            }
            assert_eq!(sink.peek(&mut [0]).await.unwrap(), 1);
            if flag == "-L" {
                // Backpressure alone must not cancel a healthy reverse path.
                sink.write_all(b"x").await.unwrap();
                assert_eq!(source.read_u8().await.unwrap(), b'x');
            }
            assert_eq!(worker_sockets(&server), baseline + sockets);
            owner.kill().await.unwrap();
            // Neither draining the sink nor closing the login can help cleanup.
            while worker_sockets(&server) != baseline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        assert_eq!(
            ok(client(home).args(["--control-master", "require", "work", "echo alive"])),
            "alive\n"
        );
        ok(client(home).args(["control", "exit", "work"]));
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn foreground_death_reaps_exec_with_backpressured_stdin() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = lifecycle_server();
        server.seed_pin(home);
        let target = format!("testuser@{}", server.addr);
        let mut owner = foreground(home)
            .args([
                "--control-master",
                "auto",
                "--control-persist",
                "30s",
                &target,
                "echo $$; exec sleep 60",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = tokio::io::BufReader::new(owner.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).await.unwrap();
        let pid = line.trim().parse().unwrap();
        // Fill the remote pipe and the bounded frame queue, then keep the
        // writer alive until the foreground dies. No remote output can help.
        let mut stdin = owner.stdin.take().unwrap();
        let chunk = [0; 8192];
        for _ in 0..128 {
            stdin.write_all(&chunk).await.unwrap();
        }
        let sibling =
            || ok(client(home).args(["--control-master", "require", &target, "echo alive"]));
        assert_eq!(sibling(), "alive\n");
        owner.kill().await.unwrap();
        lifecycle::reaped(pid).await;
        assert_eq!(sibling(), "alive\n");
        ok(client(home).args(["control", "exit", &target]));
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn foreground_death_after_stdin_eof_reaps_a_silent_piped_shell() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = lifecycle_server();
        server.seed_pin(home);
        let target = format!("testuser@{}", server.addr);
        let gate = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = gate.local_addr().unwrap().port();
        let mut owner = foreground(home)
            .args([
                "--control-master",
                "auto",
                "--control-persist",
                "30s",
                &target,
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let command = format!("exec 3<>/dev/tcp/127.0.0.1/{port}; echo $$ >&3; exec sleep 60\n");
        owner
            .stdin
            .take()
            .unwrap()
            .write_all(command.as_bytes())
            .await
            .unwrap();
        let (gate, _) = gate.accept().await.unwrap();
        let mut line = String::new();
        tokio::io::BufReader::new(gate)
            .read_line(&mut line)
            .await
            .unwrap();
        let pid = line.trim().parse().unwrap();
        let sibling =
            || ok(client(home).args(["--control-master", "require", &target, "echo alive"]));
        assert_eq!(sibling(), "alive\n");
        owner.kill().await.unwrap();
        lifecycle::reaped(pid).await;
        assert_eq!(sibling(), "alive\n");
        ok(client(home).args(["control", "exit", &target]));
    })
    .await;
}
async fn exec_after_eof(home: &Path) {
    use nix::sys::signal::Signal;
    use tokio::io::AsyncWriteExt;

    // The gate opens only after cat consumed EOF and both output pipes
    // closed. Signals still travel on this invocation's request stream.
    let gate = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = gate.local_addr().unwrap().port();
    let script = format!(
        "trap 'exit 37' INT; trap 'exit 38' QUIT; cat; printf diagnostic >&2; \
         exec 1>&- 2>&-; exec 3<>/dev/tcp/127.0.0.1/{port}; read -r <&3"
    );
    for (sig, code) in [(Signal::SIGINT, 37), (Signal::SIGQUIT, 38)] {
        let mut exec = foreground(home)
            .args(["work", &script])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = exec.stdin.take().unwrap();
        stdin.write_all(b"payload").await.unwrap();
        drop(stdin);
        let (_gate, _) = gate.accept().await.unwrap();
        signal(&exec, sig);
        let out = exec.wait_with_output().await.unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        assert_eq!(out.stdout, b"payload");
        assert_eq!(
            out.stderr,
            format!("diagnosticquish: remote session exited with status {code}\n").as_bytes()
        );
    }
}

/// A folder copy uses free places of a shared login, but not those that others need.
#[tokio::test]
#[ignore]
async fn folder_copies_share_a_login_with_other_copies_and_a_forward() {
    use std::fs;
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = persistent_forward_server(home);
        for dir in ["one", "two"] {
            fs::create_dir_all(home.join(dir).join("sub")).unwrap();
            for i in 0..150 {
                let name = format!("{dir}/{}{i}", if i % 3 == 0 { "sub/" } else { "" });
                fs::write(home.join(&name), &name).unwrap();
            }
        }
        let target = format!("testuser@{}", server.addr);
        ok(client(home).args(["work", "true"]));
        let (mut forwarding, _caller, _peer) = forward(home, "-L").await;
        let path = |name: &str| home.join(name).display().to_string();
        let mut copies = Vec::new();
        let mut copy = |src: String, dst: String| {
            copies.push(foreground(home).arg("cp").args([src, dst]).spawn().unwrap());
        };
        copy(path("one"), format!("work:{}", path("up")));
        copy(format!("work:{}", path("two")), path("down"));
        for i in 0..9 {
            let name = format!("one/{}", i * 3 + 1);
            copy(path(&name), format!("work:{}", path(&format!("single{i}"))));
        }
        for copy in copies {
            let output = copy.wait_with_output().await.unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        for (from, to) in [("one", "up"), ("two", "down")] {
            for i in 0..150 {
                let name = format!("{}{i}", if i % 3 == 0 { "sub/" } else { "" });
                let copied = fs::read_to_string(home.join(to).join(&name)).unwrap();
                assert_eq!(copied, format!("{from}/{name}"));
            }
        }
        assert!(forwarding.try_wait().unwrap().is_none());
        forwarding.kill().await.unwrap();
        assert_eq!(server.logins.load(Ordering::Relaxed), 1, "{target}");
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn shared_pty_exec_and_forwards_survive_a_stalled_copy() {
    use nix::sys::signal::Signal;
    use nix::sys::termios::{LocalFlags, tcgetattr};
    use std::fs;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    use tokio::time::sleep;

    let home = private_home();
    let home = home.path();
    let server = lifecycle_server_with_args(&["--allow-forward", "--allow-remote-forward"]);
    server.seed_pin(home);
    fs::write(
        home.join(".config/quish/config.toml"),
        format!(
            "[hosts.work]\nhost='127.0.0.1'\nport={}\nuser='testuser'\ncontrol_master='require'\n",
            server.addr.port()
        ),
    )
    .unwrap();

    lifecycle::bounded(async {
        // Keep only close-on-exec descriptors: neither the master nor sibling
        // CLIs should inherit the test's terminal.
        let (mut keyboard, tty) = {
            let pair = nix::pty::openpty(None, None).unwrap();
            let master = fs::File::from(pair.master.try_clone().unwrap());
            (master, pair.slave.try_clone().unwrap())
        };
        let original = tcgetattr(&tty).unwrap();
        let mut shell = foreground(home)
            .args(["--control-master", "auto", "work"])
            .stdin(tty.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut lines = tokio::io::BufReader::new(shell.stdout.take().unwrap()).lines();
        // The echoed command cannot contain its own success marker.
        writeln!(keyboard, "test -t 0 && printf 'pty-%s\\n' ready").unwrap();
        loop {
            let line = lines.next_line().await.unwrap().expect("shell exited");
            if line.contains("pty-ready") {
                break;
            }
        }
        let raw = tcgetattr(&tty).unwrap();
        let cooked = LocalFlags::ICANON | LocalFlags::ECHO;
        assert!(original.local_flags.contains(cooked));
        assert!(!raw.local_flags.intersects(cooked));

        // Stop the actual receiver only after bytes have reached its staging
        // file. The sparse source is larger than the channel's flow window.
        let source = home.join("large");
        fs::File::create(&source)
            .unwrap()
            .set_len(256 << 20)
            .unwrap();
        let downloads = home.join("downloads");
        fs::create_dir(&downloads).unwrap();
        let dest = downloads.join("result");
        let mut copy = foreground(home)
            .arg("cp")
            .arg(format!("work:{}", source.display()))
            .arg(&dest)
            .spawn()
            .unwrap();
        while !fs::read_dir(&downloads)
            .unwrap()
            .any(|e| e.unwrap().metadata().unwrap().len() > 0)
        {
            assert!(copy.try_wait().unwrap().is_none());
            sleep(Duration::from_millis(5)).await;
        }
        signal(&copy, Signal::SIGSTOP);

        let (mut local, caller, peer) = forward(home, "-L").await;
        let (mut remote, inbound, service) = forward(home, "-R").await;
        let local_port = caller.peer_addr().unwrap().port();
        let remote_addr = inbound.peer_addr().unwrap();
        let check = foreground(home)
            .args(["control", "check", "work"])
            .output()
            .await
            .unwrap();
        assert!(check.status.success(), "{check:?}");
        assert!(
            String::from_utf8_lossy(&check.stdout).contains(" active=4 "),
            "{check:?}"
        );

        // A later bind failure must also unwind the earlier successful bind.
        let free = free_local_port();
        let failed = foreground(home)
            .args(["-N", "-L", &format!("{free}:127.0.0.1:80")])
            .args(["-L", &format!("{local_port}:127.0.0.1:80"), "work"])
            .output()
            .await
            .unwrap();
        assert!(!failed.status.success(), "{failed:?}");
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains("binding local forward"),
            "{failed:?}"
        );
        drop(TcpListener::bind(("127.0.0.1", free)).unwrap());

        exec_after_eof(home).await;
        drive_terminal_command(foreground(home), "work").await;

        let source_open = || server.has_open(&source);
        assert!(source_open(), "download did not stay backpressured");
        copy.kill().await.unwrap();
        while source_open() {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(!dest.exists(), "cancelled download published partial data");

        // Both existing bridges survive cancellation, including the direction
        // that is still writable after the other side sends FIN.
        for (mut first, mut second) in [(caller, peer), (service, inbound)] {
            first.write_all(b"request").await.unwrap();
            first.shutdown().await.unwrap();
            let mut buf = Vec::new();
            second.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"request");
            second.write_all(b"reply after EOF").await.unwrap();
            second.shutdown().await.unwrap();
            buf.clear();
            first.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"reply after EOF");
        }
        remote.kill().await.unwrap();
        while tokio::net::TcpStream::connect(remote_addr).await.is_ok() {
            sleep(Duration::from_millis(10)).await;
        }
        local.kill().await.unwrap();

        let src = home.join("src");
        let dst = home.join("dst");
        fs::write(&src, b"replacement").unwrap();
        fs::write(&dst, b"original").unwrap();
        let old = fs::File::open(&dst).unwrap();
        let upload = foreground(home)
            .arg("cp")
            .arg(src)
            .arg(format!("work:{}", dst.display()))
            .output()
            .await
            .unwrap();
        assert!(upload.status.success(), "{upload:?}");
        assert_eq!(fs::read(&dst).unwrap(), b"replacement");
        assert_eq!(std::io::read_to_string(old).unwrap(), "original");

        // Another session on the same login leaves without ending this one.
        let pair = nix::pty::openpty(None, None).unwrap();
        let mut other = foreground(home)
            .args(["-t", "work", "echo; exec sleep 60"])
            .stdin(pair.slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let output = other.stdout.as_mut().unwrap();
        assert_ne!(output.read(&mut [0; 8]).await.unwrap(), 0);
        fs::File::from(pair.master).write_all(b"~.").unwrap();
        let output = other.wait_with_output().await.unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("control exit"), "{stderr}");
        assert!(stderr.contains("disconnected"), "{stderr}");

        writeln!(keyboard, "exit 23").unwrap();
        assert_eq!(shell.wait().await.unwrap().code(), Some(23));
        assert_eq!(tcgetattr(&tty).unwrap(), original);
    })
    .await;
    assert_eq!(server.handshakes.load(Ordering::Relaxed), 1);
    assert_eq!(server.logins.load(Ordering::Relaxed), 1);
}

#[test]
#[ignore]
fn replaced_key_cannot_attach_or_hide_old_master_from_control() {
    let home = private_home();
    let home = home.path();
    let public = keygen(home, &["-t", "ed25519"]);
    let dir = home.join(".config/quish");
    std::fs::write(dir.join("authorized_keys"), public).unwrap();
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let target = format!("testuser@{}", server.addr);
    let key = dir.join("id_ed25519");
    let login = |mode: &str| {
        client(home)
            .args(["--control-master", mode, "--control-persist", "30s", "-i"])
            .arg(&key)
            .args([&target, "echo authorized"])
            .output()
            .unwrap()
    };
    let first = login("auto");
    assert!(first.status.success(), "{first:?}");
    let (replacement, _) = quish_auth::pubkey::generate_keypair(
        "replacement",
        quish_auth::pubkey::KeyAlgorithm::Ed25519,
        None,
    )
    .unwrap();
    std::fs::write(&key, replacement.as_bytes()).unwrap();
    assert!(!login("require").status.success());
    let list = ok(client(home).args(["control", "list"]));
    ok(client(home).args([
        "control",
        "exit",
        "--id",
        list.split_whitespace().next().unwrap(),
    ]));
}

#[test]
#[ignore]
fn starter_death_aborts_unpublished_login() {
    let home = private_home();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let target = format!("testuser@{}", udp.local_addr().unwrap());
    let mut starter = client(home.path())
        .args(["--control-master", "auto", &target, "true"])
        .spawn()
        .unwrap();
    udp.recv(&mut [0; 1500]).unwrap();
    starter.kill().unwrap();
    starter.wait().unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while std::fs::read_dir(home.path().join("quish"))
        .unwrap()
        .any(|e| e.unwrap().file_type().unwrap().is_socket())
    {
        assert!(Instant::now() < until, "unpublished socket survived parent");
        thread::sleep(Duration::from_millis(20));
    }
    use std::os::unix::fs::FileTypeExt;
}

/// Whoever gets the token can reuse it, so a key given with `-i` must keep it at
/// home, for direct and shared logins and for copies.
#[test]
#[ignore]
fn identity_flag_beats_the_oidc_token() {
    let home = private_home();
    let home = home.path();
    let dir = home.join(".config/quish");
    let good = keygen(home, &["-t", "ed25519"]);
    std::fs::write(dir.join("authorized_keys"), good + "\n").unwrap();
    keygen(home, &["-t", "p384"]);
    let [good, bad] = ["id_ed25519", "id_ecdsa_p384"].map(|key| dir.join(key));
    let (cfg, signing) = oidc_setup_with("[oidc.users]\n'idp|1' = 'testuser'\n");
    let server = DevServer::start_full("testuser", &["--config", cfg.to_str().unwrap()], home);
    server.seed_pin(home);
    let token = token_for(&signing, "idp|1", "testuser");
    let target = format!("testuser@{}", server.addr);
    let run = |token: &str, args: &[&str]| {
        client(home)
            .env("QUISH_OIDC_TOKEN", token)
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    };
    let [good, bad] = [&good, &bad].map(|key| key.to_str().unwrap());
    let port = server.addr.port().to_string();
    let copied = format!("testuser@127.0.0.1:{}/copied", home.display());
    let copy = |key| ["cp", "-i", key, "-P", &port, cfg.to_str().unwrap(), &copied];

    assert!(run("not.a.token", &["-i", good, &target, "true"]));
    assert!(run("not.a.token", &copy(good)));
    // A valid token must not rescue a refused key.
    assert!(!run(&token, &["-i", bad, &target, "true"]));
    assert!(!run(&token, &copy(bad)));

    let config = format!("[defaults]\nidentity = '{bad}'\n");
    std::fs::write(dir.join("config.toml"), config).unwrap();
    assert!(run(&token, &[&target, "true"]));

    let shared = ["--control-master", "auto", "--control-persist", "30s"];
    assert!(run(
        &token,
        &[&shared[..], &["-i", good, &target, "true"]].concat()
    ));
    assert!(run(&token, &["control", "check", "-i", good, &target]));
    let reuse = ["--control-master", "require", "-i", good, &target, "true"];
    assert!(run(&token, &reuse));
    assert!(run(&token, &["control", "exit", "-i", good, &target]));
}

#[test]
#[ignore]
fn oidc_requires_profile_and_matching_authenticated_account() {
    let home = private_home();
    let user = std::env::var("USER").unwrap();
    let (cfg, signing) = oidc_setup();
    let server = DevServer::start_with_args(&user, &["--config", cfg.to_str().unwrap()]);
    server.seed_pin(home.path());
    let token = mint_jwt(
        &signing,
        OIDC_KID,
        &serde_json::json!({"iss":OIDC_ISS,"aud":OIDC_AUD,"sub":"abc","preferred_username":user,"iat":oidc_now(),"exp":oidc_now()+60}),
    );
    let login = |account: &str, mode: &str, profile: &[&str]| {
        client(home.path())
            .env("QUISH_OIDC_TOKEN", &token)
            .args(["--control-master", mode, "--control-persist", "30s"])
            .args(profile)
            .arg(format!("{account}@{}", server.addr))
            .arg("echo hello")
            .output()
            .unwrap()
    };
    assert!(!login(&user, "require", &[]).status.success());
    assert!(!home.path().join("quish").exists());
    assert!(login(&user, "auto", &[]).status.success());
    assert!(!home.path().join("quish").exists());
    let profile = ["--oidc-profile", "work"];
    assert!(!login("different", "auto", &profile).status.success());
    assert_eq!(ok(client(home.path()).args(["control", "list"])), "");
    let out = login(&user, "auto", &profile);
    assert!(out.status.success(), "{out:?}");
    assert!(
        !login(&user, "require", &["--oidc-profile", "other"])
            .status
            .success()
    );
    let list = ok(client(home.path()).args(["control", "list"]));
    ok(client(home.path()).args([
        "control",
        "exit",
        "--id",
        list.split_whitespace().next().unwrap(),
    ]));
}
