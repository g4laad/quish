//! Jumps through a bastion to another server.

use super::*;
use quish_proto::{ChannelMessage, ChannelOpen, JumpError, PacketDecoder, push_packet};

/// A bastion and a target behind it, and a client that has a key for both.
struct Net {
    home: tempfile::TempDir,
    bastion: DevServer,
    target: DevServer,
    /// The homes with the `authorized_keys` of both.
    servers: [tempfile::TempDir; 2],
}

fn private_config(home: &Path) -> PathBuf {
    let dir = home.join(".config/quish");
    std::fs::create_dir_all(&dir).unwrap();
    for dir in [&home.join(".config"), &dir] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

/// The client reads no file that others could have changed.
fn write(path: &Path, text: String) -> std::io::Result<()> {
    std::fs::write(path, text)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

impl Net {
    fn new(allow: &str, bastion: &[&str], target: &[&str]) -> Self {
        let home = private_home();
        let key = home.path().join("key");
        ok(client(home.path())
            .args(["keygen", "-t", "ed25519", "--no-passphrase", "-o"])
            .arg(&key));
        let authorized = || {
            let home = private_home();
            let dir = private_config(home.path());
            let keys = std::fs::read_to_string(key.with_extension("pub")).unwrap();
            write(&dir.join("authorized_keys"), keys).unwrap();
            home
        };
        let homes = [authorized(), authorized()];
        let target = DevServer::listen("testuser", target, homes[1].path(), "127.0.0.2:0");
        let config = home.path().join("server.toml");
        let allow = allow.replace("PORT", &target.addr.port().to_string());
        std::fs::write(&config, format!("allow_jump_to = {allow}\n")).unwrap();
        let args = [&["--config", config.to_str().unwrap()], bastion].concat();
        let bastion = DevServer::start_full("testuser", &args, homes[0].path());
        let net = Self {
            home,
            bastion,
            target,
            servers: homes,
        };
        net.configure("");
        net
    }

    /// The target has another address, so that messages tell the two apart.
    fn configure(&self, bastion: &str) {
        let dir = private_config(self.home.path());
        let [near, far] = [&self.bastion, &self.target].map(|server| server.addr.port());
        let pins = format!(
            "127.0.0.1:{near} {0}\nlocalhost:{near} {0}\n127.0.0.2:{far} {1}\n",
            self.bastion.fingerprint, self.target.fingerprint
        );
        write(&dir.join("known_hosts"), pins).unwrap();
        let key = self.home.path().join("key").display().to_string();
        let host = |name: &str, host: &str, port, extra: &str| {
            format!("[hosts.{name}]\nhost='{host}'\nport={port}\nuser='testuser'\n{extra}\n")
        };
        let config = [
            host(
                "bastion",
                "127.0.0.1",
                near,
                &format!("identity='{key}'\n{bastion}"),
            ),
            host(
                "web",
                "127.0.0.2",
                far,
                &format!("identity='{key}'\njump='bastion'"),
            ),
        ];
        write(&dir.join("config.toml"), config.concat()).unwrap();
    }

    fn client(&self, args: &[&str]) -> Command {
        let mut cmd = client(self.home.path());
        cmd.args(args).env_remove("QUISH_PASSWORD");
        cmd
    }

    fn fails(&self, args: &[&str]) -> String {
        let output = self.client(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn logins(&self) -> [u32; 2] {
        [&self.bastion, &self.target].map(|server| server.logins.load(Ordering::Relaxed))
    }
}

#[tokio::test]
#[ignore]
async fn everything_works_through_a_jump_host() {
    lifecycle::bounded(async {
        let net = Net::new("['127.0.0.2:PORT']", &[], &["--allow-forward"]);
        let home = net.home.path();
        assert_eq!(ok(&mut net.client(&["web", "echo $((40 + 2))"])), "42\n");
        let spec = format!("127.0.0.2:{}", net.target.addr.port());
        let key = home.join("key").display().to_string();
        let args = [
            "-J",
            "bastion",
            "-i",
            &key,
            &format!("testuser@{spec}"),
            "echo flag",
        ];
        assert_eq!(ok(&mut net.client(&args)), "flag\n");
        let output = net.client(&["web", "exit 7"]).output().unwrap();
        assert_eq!(output.status.code(), Some(7), "{output:?}");
        assert_eq!(net.logins(), [3, 3]);

        let folder = home.join("folder");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        let large: Vec<u8> = (0..5_000_000u32).map(|i| (i / 3) as u8).collect();
        std::fs::write(folder.join("large"), &large).unwrap();
        for i in 0..50 {
            std::fs::write(folder.join(format!("sub/{i}")), i.to_string()).unwrap();
        }
        let path = |name: &str| home.join(name).display().to_string();
        let up = format!("web:{}", path("up"));
        ok(&mut net.client(&["cp", &path("folder"), &up]));
        ok(&mut net.client(&["cp", &up, &path("down")]));
        assert!(std::fs::read(home.join("down/large")).unwrap() == large);
        assert_eq!(std::fs::read(home.join("down/sub/49")).unwrap(), b"49");

        let (mut child, mut caller, mut peer) = forward_through(home, "web").await;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        caller.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        signal(&child, nix::sys::signal::Signal::SIGTERM);
        child.wait().await.unwrap();
        // The bastion keeps nothing for a client that has left.
        while !net.bastion.helpers().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

#[test]
#[ignore]
fn jump_refusals_say_why_and_reach_nobody() {
    let net = Net::new(
        "['127.0.0.2:PORT', 'no-such-name.invalid:1', '255.255.255.255:9']",
        &[],
        &[],
    );
    let port = net.target.addr.port();
    let through = |target: &str| net.fails(&["-J", "bastion", target, "true"]);
    let handshakes = || net.target.handshakes.load(Ordering::Relaxed);
    for target in [
        format!("testuser@127.0.0.1:{port}"),
        "testuser@127.0.0.2:1".into(),
        format!("testuser@localhost:{port}"),
        "testuser@evil\u{1b}[2J:1".into(),
    ] {
        let error = through(&target);
        assert!(error.contains("allow_jump_to"), "{target}: {error}");
        assert!(!error.contains('\u{1b}'), "{error:?}");
    }
    let error = through("testuser@no-such-name.invalid:1");
    assert!(error.contains("finds no address"), "{error}");
    let error = through("testuser@255.255.255.255:9");
    assert!(error.contains("no route"), "{error}");
    assert_eq!(handshakes(), 0);

    let error = net.fails(&["-J", "bastion,web", "web", "true"]);
    assert!(error.contains("only one jump host"), "{error}");
    let error = net.fails(&["-J", "web", "web", "true"]);
    assert!(error.contains("only one is supported"), "{error}");
    let error = net.fails(&["--control-master", "require", "web", "true"]);
    assert!(error.contains("cannot be shared"), "{error}");
    let logins = net.logins();
    assert_eq!(
        ok(&mut net.client(&["-J", "none", "web", "echo direct"])),
        "direct\n"
    );
    assert_eq!(net.logins(), [logins[0], logins[1] + 1]);

    // Whoever answers in the target's place does not have its certificate.
    let pins = net.home.path().join(".config/quish/known_hosts");
    let text = std::fs::read_to_string(&pins).unwrap();
    std::fs::write(
        &pins,
        text.replace(&net.target.fingerprint, &"0".repeat(64)),
    )
    .unwrap();
    let error = net.fails(&["web", "true"]);
    assert!(error.contains("host key mismatch"), "{error}");
    assert!(
        !error.contains("jump host 127"),
        "blames the bastion: {error}"
    );
    std::fs::write(
        &pins,
        text.replace(&net.bastion.fingerprint, &"0".repeat(64)),
    )
    .unwrap();
    let error = net.fails(&["web", "true"]);
    assert!(error.contains("jump host 127.0.0.1"), "{error}");
    assert_eq!(net.logins(), [logins[0] + 1, logins[1] + 1]);
}

/// Where `localhost` is IPv6 first, nobody listens on the first address.
#[test]
#[ignore]
fn jump_host_resolves_the_name_and_tries_every_address() {
    let net = Net::new("['LocalHost:*']", &[], &[]);
    let target = format!("testuser@localhost:{}", net.bastion.addr.port());
    let key = net.home.path().join("key").display().to_string();
    let args = ["-J", "bastion", "-i", &key, &target, "echo in"];
    assert_eq!(ok(&mut net.client(&args)), "in\n");
    assert_eq!(net.logins(), [2, 0]);
}

#[test]
#[ignore]
fn jumps_are_off_by_default() {
    let net = Net::new("[]", &[], &[]);
    let error = net.fails(&["web", "true"]);
    assert!(error.contains("allow_jump_to"), "{error}");
    assert_eq!(net.target.handshakes.load(Ordering::Relaxed), 0);
}

#[test]
#[ignore]
fn question_for_a_passphrase_names_the_login() {
    let net = Net::new("['*']", &[], &[]);
    let key = net.home.path().join("key");
    std::fs::remove_file(&key).unwrap();
    let public = identity::encrypted_key(&key, quish_auth::pubkey::KeyAlgorithm::Ed25519);
    for home in &net.servers {
        let path = home.path().join(".config/quish/authorized_keys");
        write(&path, public.clone()).unwrap();
    }
    let mut session = identity::Session::start(net.home.path(), &["web", "echo in"]);
    let passphrase = format!("{}\n", identity::PASSPHRASE);
    session.reply("127.0.0.1: Passphrase for ", &passphrase);
    session.reply("127.0.0.2: Passphrase for ", &passphrase);
    let output = session.finish();
    assert_eq!(output.stdout, b"in\n", "{output:?}");
}

/// The bastion must never get a password that is meant for the target.
#[test]
#[ignore]
fn each_login_asks_for_itself_and_the_environment_is_for_the_target() {
    let (secret, raw) = totp_secret();
    let totp = ["--dev-insecure-totp-secret", &secret];
    // A server accepts each code once.
    let start = || {
        let net = Net::new("['*']", &totp, &totp);
        let config = net.home.path().join(".config/quish/config.toml");
        let text = std::fs::read_to_string(&config).unwrap();
        let without_keys = text.lines().filter(|line| !line.starts_with("identity"));
        write(
            &config,
            without_keys.map(|line| line.to_owned() + "\n").collect(),
        )
        .unwrap();
        net
    };
    let code = || format!("{:06}\n", quish_auth::totp::current_code(&raw));
    let password = |cmd: &mut Command| {
        cmd.env("QUISH_PASSWORD", "for the target");
    };

    let net = start();
    // Without a terminal, only the target could log in.
    let mut cmd = identity::without_terminal(net.home.path(), &[], &["web", "true"]);
    password(&mut cmd);
    let output = cmd.env("QUISH_TOTP", "000000").output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("jump host 127.0.0.1"), "{error}");
    assert_eq!(net.logins(), [0, 0]);

    let mut session = identity::Session::start(net.home.path(), &["web", "echo in"]);
    session.reply("127.0.0.1: testuser's password: ", "near\n");
    session.reply("127.0.0.1: ", &code());
    session.reply("127.0.0.2: testuser's password: ", "far\n");
    session.reply("127.0.0.2: ", &code());
    let output = session.finish();
    assert_eq!(output.stdout, b"in\n", "{output:?}");

    let net = start();
    let mut session = identity::Session::start_with(net.home.path(), &["web", "echo in"], password);
    session.reply("127.0.0.1: testuser's password: ", "near\n");
    session.reply("127.0.0.1: ", &code());
    session.reply("127.0.0.2: ", &code());
    let output = session.finish();
    assert_eq!(output.stdout, b"in\n", "{output:?}");
}

#[tokio::test]
#[ignore]
async fn jump_outlives_the_bastions_login_but_not_its_helper() {
    use tokio::io::AsyncReadExt;
    lifecycle::bounded(async {
        let net = Net::new("['*']", &["--admission-lifetime-secs", "1"], &[]);
        let output = foreground(net.home.path())
            .args(["web", "echo start; sleep 3; echo end"])
            .output()
            .await
            .unwrap();
        assert_eq!(output.stdout, b"start\nend\n", "{output:?}");

        let mut session = foreground(net.home.path())
            .args(["web", "echo start; exec sleep 60"])
            .spawn()
            .unwrap();
        let stdout = session.stdout.as_mut().unwrap();
        assert_ne!(stdout.read(&mut [0; 8]).await.unwrap(), 0);
        let helpers = net.bastion.helpers();
        assert!(!helpers.is_empty());
        for pid in helpers {
            let pid = nix::unistd::Pid::from_raw(pid as i32);
            nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL).unwrap();
        }
        let started = Instant::now();
        let output = session.wait_with_output().await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("through the jump host"), "{error}");
    })
    .await;
}

#[test]
#[ignore]
fn login_to_the_bastion_can_be_shared() {
    let net = Net::new("['*']", &[], &[]);
    net.configure("control_master='auto'\ncontrol_persist='30s'");
    for i in 1..=3 {
        assert_eq!(ok(&mut net.client(&["web", "echo in"])), "in\n");
        assert_eq!(net.logins(), [1, i]);
    }
    let path = net.home.path().join("copied");
    let source = net.home.path().join("key.pub");
    let remote = format!("web:{}", path.display());
    ok(&mut net.client(&["cp", source.to_str().unwrap(), &remote]));
    assert_eq!(std::fs::read(path).unwrap(), std::fs::read(source).unwrap());
    assert_eq!(net.logins(), [1, 4]);
    ok(&mut net.client(&["control", "exit", "bastion"]));
}

#[tokio::test]
#[ignore]
async fn jump_survives_a_change_of_the_client_address() {
    let net = Net::new("['*']", &[], &[]);
    let setup = async |relay: SocketAddr| {
        net.configure("");
        let dir = net.home.path().join(".config/quish");
        let config = std::fs::read_to_string(dir.join("config.toml")).unwrap();
        let near = net.bastion.addr.port().to_string();
        let config = config.replace(&near, &relay.port().to_string());
        write(&dir.join("config.toml"), config).unwrap();
        let pins = std::fs::read_to_string(dir.join("known_hosts")).unwrap();
        let pins = pins.replace(&near, &relay.port().to_string());
        write(&dir.join("known_hosts"), pins).unwrap();
        (net.home.path(), "web".to_owned())
    };
    network::roam_with(net.bastion.addr, "anything", setup).await;
}

/// Each gets a service of its own: a full one drops packets of others, too.
fn udp_echo() -> u16 {
    let echo = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok((len, peer)) = echo.recv_from(&mut buf) {
            let _ = echo.send_to(&buf[..len], peer);
        }
    });
    port
}

/// The helper trusts nothing that the client sends, and one channel cannot harm others.
#[tokio::test]
#[ignore]
async fn hostile_jump_input_ends_only_that_channel() {
    lifecycle::bounded(async {
        let net = Net::new("['*']", &[], &[]);
        let [flooded, port] = [udp_echo(), udp_echo()];
        let mut client = net.bastion.lifecycle_client().await;
        let open = |port| ChannelOpen::Jump {
            host: "127.0.0.1".into(),
            port,
        };
        let frame = |bytes: Vec<u8>| {
            bytes::Bytes::from(quish_proto::encode(&ChannelMessage::Data(bytes)).unwrap())
        };
        let mut unknown = Vec::new();
        push_packet(&mut unknown, 1, b"x");
        for bytes in [unknown, vec![0, 0xff, 0xff]] {
            let mut stream = client.open(open(port)).await;
            stream.send_data(frame(bytes)).await.unwrap();
            lifecycle::expect_exit(stream, &[1], 1).await;
        }

        // Without reading, the client gets no more than the buffers on the way hold.
        let mut flood = client.open(open(flooded)).await;
        let mut packets = Vec::new();
        while packets.len() < 40_000 {
            push_packet(&mut packets, 0, &[7; 1200]);
        }
        let packets = frame(packets);
        for _ in 0..500 {
            flood.send_data(packets.clone()).await.unwrap();
        }
        // It goes on while others work.
        let flooding = async {
            loop {
                flood.send_data(packets.clone()).await.unwrap();
            }
        };
        let others = async {
            client.sibling().await;

            let mut stream = client.open(open(port)).await;
            let mut packet = Vec::new();
            push_packet(&mut packet, 0, b"hello");
            stream.send_data(frame(packet)).await.unwrap();
            let mut decoder = quish_proto::FrameDecoder::default();
            let mut received = Vec::new();
            while received.len() < 1 + 3 + 5 {
                decoder.feed(stream.recv_data().await.unwrap().unwrap());
                while let Some(body) = decoder.next_frame().unwrap() {
                    let ChannelMessage::Data(data) = quish_proto::decode(&body).unwrap() else {
                        panic!("jump ended");
                    };
                    received.extend(data);
                }
            }
            let mut decoder = PacketDecoder::default();
            decoder.feed(&received[1..]);
            let (address, payload) = decoder.next_packet().unwrap().unwrap();
            assert_eq!((address, &payload[..]), (0, &b"hello"[..]));
            stream.finish().unwrap();
            lifecycle::expect_exit(stream, b"", 0).await;
        };
        tokio::select! {
            never = flooding => never,
            () = others => {}
        }

        // Refused by the settings, without a helper.
        let net = Net::new("[]", &[], &[]);
        let mut client = net.bastion.lifecycle_client().await;
        let stream = client.open(open(port)).await;
        lifecycle::expect_exit(stream, b"", JumpError::NotAllowed as i32).await;
    })
    .await;
}

async fn forward_through(
    home: &Path,
    target: &str,
) -> (
    tokio::process::Child,
    tokio::net::TcpStream,
    tokio::net::TcpStream,
) {
    let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free_local_port();
    let spec = format!("{port}:{}", service.local_addr().unwrap());
    let child = foreground(home)
        .args(["-N", "-L", &spec, target])
        .spawn()
        .unwrap();
    let caller = connect_retry(port, Duration::from_secs(5));
    caller.set_nonblocking(true).unwrap();
    let caller = tokio::net::TcpStream::from_std(caller).unwrap();
    let (peer, _) = service.accept().await.unwrap();
    (child, caller, peer)
}
