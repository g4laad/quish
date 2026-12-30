//! Keys with a passphrase or in an SSH agent, on real terminals.

use super::*;
use nix::sys::termios::{LocalFlags, Termios, tcgetattr};
use quish_auth::pubkey::{Identity, KeyAlgorithm, generate_keypair};
use std::os::fd::OwnedFd;

pub(super) const PASSPHRASE: &str = "open sesame";

/// A client whose controlling terminal is a new PTY.
pub(super) struct Session {
    child: Child,
    keyboard: std::fs::File,
    screen: mpsc::Receiver<Vec<u8>>,
    seen: String,
    tty: OwnedFd,
    original: Termios,
}

impl Session {
    pub(super) fn start(home: &Path, args: &[&str]) -> Self {
        Self::start_with(home, args, |_| {})
    }

    pub(super) fn start_with(home: &Path, args: &[&str], change: impl Fn(&mut Command)) -> Self {
        let pty = nix::pty::openpty(None, None).unwrap();
        let original = tcgetattr(&pty.slave).unwrap();
        let mut cmd = without_terminal(home, &["--ctty"], args);
        change(&mut cmd);
        let child = cmd.stdin(pty.slave.try_clone().unwrap()).spawn().unwrap();
        let keyboard = std::fs::File::from(pty.master);
        let mut output = keyboard.try_clone().unwrap();
        let (tx, screen) = mpsc::channel();
        thread::spawn(move || {
            let mut chunk = [0; 1024];
            while let Ok(n) = output.read(&mut chunk) {
                if tx.send(chunk[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            keyboard,
            screen,
            seen: String::new(),
            tty: pty.slave,
            original,
        }
    }

    /// Wait for a question, then answer it.
    pub(super) fn reply(&mut self, question: &str, answer: &str) {
        while !self.seen.contains(question) {
            let chunk = self.screen.recv_timeout(Duration::from_secs(20));
            let chunk = chunk.unwrap_or_else(|_| panic!("no {question:?} in {:?}", self.seen));
            self.seen.push_str(&String::from_utf8_lossy(&chunk));
        }
        self.seen.clear();
        let hidden = tcgetattr(&self.tty).unwrap().local_flags;
        assert!(!hidden.contains(LocalFlags::ECHO), "{question}");
        // Nobody answers at once. The client starts to wait for signals meanwhile.
        thread::sleep(Duration::from_millis(100));
        self.keyboard.write_all(answer.as_bytes()).unwrap();
    }

    /// The terminal must be as it was before, and show no further question.
    pub(super) fn finish(mut self) -> Output {
        let output = self.child.wait_with_output().unwrap();
        assert_eq!(tcgetattr(&self.tty).unwrap(), self.original);
        for chunk in self.screen.try_iter() {
            self.seen.push_str(&String::from_utf8_lossy(&chunk));
        }
        assert_eq!(self.seen.trim(), "", "{output:?}");
        output
    }
}

/// `setsid` detaches the client from the terminal of whoever runs the tests.
pub(super) fn without_terminal(home: &Path, options: &[&str], args: &[&str]) -> Command {
    let quish = client(home);
    let mut cmd = Command::new("setsid");
    cmd.args(options)
        .arg("--wait")
        .arg(quish.get_program())
        .args(args)
        .env_clear()
        .envs(quish.get_envs().filter_map(|(k, v)| Some((k, v?))))
        .env_remove("QUISH_PASSWORD")
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("USER", "testuser")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn stderr(output: &Output) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(&output.stderr)
}

/// Write an encrypted key to `path` and return its public line.
pub(super) fn encrypted_key(path: &Path, algorithm: KeyAlgorithm) -> String {
    use std::os::unix::fs::OpenOptionsExt;
    let (pem, public) = generate_keypair("me", algorithm, Some(PASSPHRASE)).unwrap();
    let mut file = std::fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(pem.as_bytes()).unwrap();
    public
}

fn ssh_keygen(args: &[&str], path: &Path) -> Output {
    let mut cmd = Command::new("ssh-keygen");
    cmd.args(args).arg("-f").arg(path).output().unwrap()
}

#[test]
#[ignore]
fn keygen_asks_twice_and_again_if_the_entries_differ() {
    let home = private_home();
    let key = home.path().join("key");
    let args = ["keygen", "-t", "p384", "-o", key.to_str().unwrap()];
    let mut session = Session::start(home.path(), &args);
    session.reply("Passphrase", "one\n");
    session.reply("again", "two\n");
    session.reply("Passphrase", &format!("{PASSPHRASE}\n"));
    session.reply("again", &format!("{PASSPHRASE}\n"));
    let output = session.finish();
    assert!(output.status.success(), "{output:?}");
    assert!(stderr(&output).contains("differ"), "{output:?}");
    let identity = Identity::from_openssh(&std::fs::read(&key).unwrap()).unwrap();
    assert!(identity.is_locked());
    assert!(identity.unlock(PASSPHRASE).unwrap().is_some());
}

#[test]
#[ignore]
fn keygen_encrypts_nothing_without_a_passphrase_or_terminal() {
    let home = private_home();
    let locked = |key: &Path| {
        let identity = Identity::from_openssh(&std::fs::read(key).unwrap()).unwrap();
        identity.is_locked()
    };
    let key = home.path().join("empty");
    let mut session = Session::start(home.path(), &["keygen", "-o", key.to_str().unwrap()]);
    session.reply("Passphrase", "\n");
    session.reply("again", "\n");
    assert!(session.finish().status.success());
    assert!(!locked(&key));

    let key = home.path().join("never");
    let args = ["keygen", "--no-passphrase", "-o", key.to_str().unwrap()];
    let output = Session::start(home.path(), &args).finish();
    assert!(output.status.success() && output.stderr.is_empty());
    assert!(!locked(&key));

    let key = home.path().join("script");
    let args = ["keygen", "-o", key.to_str().unwrap()];
    let output = without_terminal(home.path(), &[], &args).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(stderr(&output).contains("not encrypted"), "{output:?}");
    assert!(!locked(&key));
}

#[test]
#[ignore]
fn keygen_leaves_nothing_behind_after_ctrl_c() {
    for questions in [&["Passphrase"][..], &["Passphrase", "again"]] {
        let home = private_home();
        let mut session = Session::start(home.path(), &["keygen"]);
        let (last, first) = questions.split_last().unwrap();
        for question in first {
            session.reply(question, "one\n");
        }
        session.reply(last, "\x03");
        let output = session.finish();
        assert_eq!(output.status.code(), Some(130), "{output:?}");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }
}

#[test]
#[ignore]
fn keygen_and_openssh_read_each_others_encrypted_keys() {
    let dir = private_home();
    let supported = ok(Command::new("ssh").args(["-Q", "key"]));
    for (algorithm, name, args) in [
        (KeyAlgorithm::Ed25519, "ssh-ed25519", &["-t", "ed25519"][..]),
        (
            KeyAlgorithm::P384,
            "ecdsa-sha2-nistp384",
            &["-t", "ecdsa", "-b", "384"],
        ),
        (
            KeyAlgorithm::MlDsa44Ed25519,
            "ssh-mldsa44-ed25519",
            &["-t", "mldsa44-ed25519"],
        ),
    ] {
        if !supported.lines().any(|line| line == name) {
            eprintln!("this OpenSSH does not support {name}");
            continue;
        }
        let ours = dir.path().join(format!("{name}-quish"));
        let public = encrypted_key(&ours, algorithm);
        let derived = ssh_keygen(&["-y", "-P", PASSPHRASE], &ours);
        assert!(derived.status.success(), "{derived:?}");
        let derived = String::from_utf8(derived.stdout).unwrap();
        let blob = |line: &str| line.split_whitespace().nth(1).unwrap().to_owned();
        assert_eq!(blob(&derived), blob(&public));
        assert!(!ssh_keygen(&["-y", "-P", "wrong"], &ours).status.success());

        let theirs = dir.path().join(format!("{name}-openssh"));
        let made = ssh_keygen(&[args, &["-q", "-N", PASSPHRASE]].concat(), &theirs);
        assert!(made.status.success(), "{made:?}");
        let identity = Identity::from_openssh(&std::fs::read(&theirs).unwrap()).unwrap();
        assert!(identity.is_locked());
        assert!(identity.unlock("wrong").unwrap().is_none());
        assert!(identity.unlock(PASSPHRASE).unwrap().is_some());
    }
}

#[test]
#[ignore]
fn encrypted_identity_logs_in_directly_for_copies_and_shared() {
    let home = private_home();
    let home = home.path();
    let dir = home.join(".config/quish");
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let key = dir.join("key");
    let public = encrypted_key(&key, KeyAlgorithm::Ed25519);
    std::fs::write(dir.join("authorized_keys"), public).unwrap();
    let key = key.to_str().unwrap();
    let target = format!("testuser@{}", server.addr);
    let passphrase = format!("{PASSPHRASE}\n");
    let ask = "Passphrase for ";

    let direct = ["-i", key, &target, "echo in"];
    let mut session = Session::start(home, &direct);
    session.reply(ask, "wrong\n");
    session.reply(ask, "\n");
    session.reply(ask, &passphrase);
    let output = session.finish();
    assert_eq!(output.stdout, b"in\n", "{output:?}");

    let logins = server.logins.load(Ordering::Relaxed);
    let shared = ["--control-master", "auto", "--control-persist", "30s"];
    let shared = [&shared[..], &direct].concat();
    for args in [&direct[..], &shared] {
        let mut session = Session::start(home, args);
        for _ in 0..3 {
            session.reply(ask, "wrong\n");
        }
        let output = session.finish();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(stderr(&output).contains("wrong passphrase"), "{output:?}");

        let output = without_terminal(home, &[], args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(stderr(&output).contains("is encrypted"), "{output:?}");
        assert!(stderr(&output).contains("no terminal"), "{output:?}");
    }
    assert_eq!(server.logins.load(Ordering::Relaxed), logins);

    let port = server.addr.port().to_string();
    let copied = home.join("copied");
    let remote = format!("testuser@127.0.0.1:{}", copied.display());
    let source = dir.join("known_hosts");
    let copy = [
        "cp",
        "-i",
        key,
        "-P",
        &port,
        source.to_str().unwrap(),
        &remote,
    ];
    let mut session = Session::start(home, &copy);
    session.reply(ask, &passphrase);
    let output = session.finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read(&copied).unwrap(),
        std::fs::read(&source).unwrap()
    );

    let mut session = Session::start(home, &shared);
    session.reply(ask, &passphrase);
    let output = session.finish();
    assert_eq!(output.stdout, b"in\n", "{output:?}");
    // The running login needs no passphrase, so neither do its users.
    let logins = server.logins.load(Ordering::Relaxed);
    let output = Session::start(home, &shared).finish();
    assert_eq!(output.stdout, b"in\n", "{output:?}");
    assert_eq!(server.logins.load(Ordering::Relaxed), logins);
    ok(client(home).args(["control", "exit", "-i", key, &target]));
}

/// The server does not wait for a slow typist. Neither login may then be lost,
/// and the passphrase must not be asked for twice.
#[test]
#[ignore]
fn slowly_unlocked_identity_logs_in_on_a_new_connection() {
    let home = private_home();
    let home = home.path();
    let dir = home.join(".config/quish");
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let key = dir.join("key");
    let public = encrypted_key(&key, KeyAlgorithm::Ed25519);
    std::fs::write(dir.join("authorized_keys"), public).unwrap();
    let target = format!("testuser@{}", server.addr);
    let sessions = ["no", "auto"].map(|sharing| {
        let key = key.to_str().unwrap();
        let args = ["--control-master", sharing, "-i", key, &target, "echo in"];
        Session::start(home, &args)
    });
    // Longer than the client's `LOGIN_WINDOW`.
    thread::sleep(Duration::from_secs(21));
    for mut session in sessions {
        session.reply("Passphrase for ", &format!("{PASSPHRASE}\n"));
        let output = session.finish();
        assert_eq!(output.stdout, b"in\n", "{output:?}");
    }
    // The first connection of each ended without a request.
    let log = server.log.lock().unwrap();
    let ended = log.iter().filter(|line| line.contains("HTTP/3 handshake"));
    assert_eq!(ended.count(), 2, "{log:#?}");
    assert_eq!(server.logins.load(Ordering::Relaxed), 2);
}

/// A throwaway `ssh-agent`.
struct Agent {
    child: Child,
    socket: PathBuf,
}

impl Agent {
    /// `askpass` decides about keys that need a confirmation.
    pub(super) fn start(home: &Path, askpass: &Path) -> Self {
        let socket = home.join("agent");
        let child = Command::new("ssh-agent")
            .args(["-D", "-a"])
            .arg(&socket)
            .env("SSH_ASKPASS", askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        while !socket.exists() {
            thread::sleep(Duration::from_millis(5));
        }
        Self { child, socket }
    }

    fn add(&self, args: &[&str], key: &Path) {
        let mut cmd = Command::new("ssh-add");
        ok(cmd.args(args).arg(key).env("SSH_AUTH_SOCK", &self.socket));
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Write an encrypted key and its `.pub` file to `path`, and an unencrypted copy to
/// load into an agent.
fn agent_key(path: &Path, algorithm: KeyAlgorithm) -> (PathBuf, String) {
    let public = encrypted_key(path, algorithm);
    std::fs::write(path.with_extension("pub"), &public).unwrap();
    let open = path.with_extension("open");
    std::fs::copy(path, &open).unwrap();
    let changed = ssh_keygen(&["-p", "-q", "-P", PASSPHRASE, "-N", ""], &open);
    assert!(changed.status.success(), "{changed:?}");
    (open, public)
}

#[test]
#[ignore]
fn agent_signs_for_encrypted_and_public_files() {
    let home = private_home();
    let home = home.path();
    let dir = home.join(".config/quish");
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let agent = Agent::start(home, Path::new("/bin/false"));
    let port = server.addr.port().to_string();
    let target = format!("testuser@{}", server.addr);
    let source = dir.join("known_hosts");
    // Without a terminal, any question would fail.
    let run = |args: &[&str]| {
        let mut cmd = without_terminal(home, &[], args);
        ok(cmd.env("SSH_AUTH_SOCK", &agent.socket))
    };
    for (name, algorithm) in [
        ("ed25519", KeyAlgorithm::Ed25519),
        ("p384", KeyAlgorithm::P384),
    ] {
        let private = dir.join(name);
        let (open, public) = agent_key(&private, algorithm);
        std::fs::write(dir.join("authorized_keys"), public).unwrap();
        agent.add(&["-q"], &open);
        for key in [&private, &private.with_extension("pub")] {
            let key = key.to_str().unwrap();
            assert_eq!(run(&["-i", key, &target, "echo in"]), "in\n");

            let copied = home.join("copied");
            let remote = format!("testuser@127.0.0.1:{}", copied.display());
            run(&[
                "cp",
                "-i",
                key,
                "-P",
                &port,
                source.to_str().unwrap(),
                &remote,
            ]);
            std::fs::remove_file(copied).unwrap();

            let shared = ["--control-master", "auto", "--control-persist", "30s"];
            let shared = [&shared[..], &["-i", key, &target, "echo in"]].concat();
            assert_eq!(run(&shared), "in\n");
            let logins = server.logins.load(Ordering::Relaxed);
            // A running login needs neither the agent nor the passphrase.
            assert_eq!(ok(&mut without_terminal(home, &[], &shared)), "in\n");
            assert_eq!(server.logins.load(Ordering::Relaxed), logins);
            run(&["control", "exit", "-i", key, &target]);
        }
    }
}

#[test]
#[ignore]
fn agent_without_the_key_leaves_the_passphrase_but_a_refusal_ends_the_login() {
    let home = private_home();
    let home = home.path();
    let dir = home.join(".config/quish");
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let key = dir.join("key");
    let (open, public) = agent_key(&key, KeyAlgorithm::Ed25519);
    std::fs::write(dir.join("authorized_keys"), public).unwrap();
    let public = key.with_extension("pub");
    let target = format!("testuser@{}", server.addr);
    let login = |sharing, key: &Path| {
        [
            "--control-master",
            sharing,
            "-i",
            key.to_str().unwrap(),
            &target,
            "echo in",
        ]
        .map(str::to_owned)
    };
    let agent = Agent::start(home, Path::new("/bin/false"));
    let start = |args: &[String]| {
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        Session::start_with(home, &args, |cmd| {
            cmd.env("SSH_AUTH_SOCK", &agent.socket);
        })
    };
    let fails = |args: &[String], reasons: &[&str]| {
        let output = start(args).finish();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        for reason in reasons {
            assert!(stderr(&output).contains(reason), "{reason}: {output:?}");
        }
    };
    for sharing in ["no", "auto"] {
        let mut session = start(&login(sharing, &key));
        session.reply("Passphrase for ", &format!("{PASSPHRASE}\n"));
        let output = session.finish();
        assert_eq!(output.stdout, b"in\n", "{output:?}");
        fails(
            &login(sharing, &public),
            &["only a public key", "does not hold", "ssh-add"],
        );
    }
    let no_agent = login("no", &public);
    let no_agent: Vec<_> = no_agent.iter().map(String::as_str).collect();
    let output = Session::start(home, &no_agent).finish();
    assert!(stderr(&output).contains("SSH_AUTH_SOCK"), "{output:?}");

    let logins = server.logins.load(Ordering::Relaxed);
    agent.add(&["-q", "-c"], &open);
    for sharing in ["no", "auto"] {
        for key in [&key, &public] {
            fails(&login(sharing, key), &["refused to sign"]);
        }
    }
    assert_eq!(server.logins.load(Ordering::Relaxed), logins);
}

#[test]
#[ignore]
fn agent_waiting_for_a_confirmation_can_be_interrupted() {
    use std::os::unix::fs::PermissionsExt;
    let home = private_home();
    let home = home.path();
    let dir = home.join(".config/quish");
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let key = dir.join("key");
    let (open, public) = agent_key(&key, KeyAlgorithm::Ed25519);
    std::fs::write(dir.join("authorized_keys"), public).unwrap();
    let askpass = home.join("askpass");
    let asking = home.join("asking");
    let script = format!("#!/bin/sh\necho $$ > {}\nexec sleep 60\n", asking.display());
    std::fs::write(&askpass, script).unwrap();
    std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
    let agent = Agent::start(home, &askpass);
    agent.add(&["-q", "-c"], &open);
    let target = format!("testuser@{}", server.addr);
    for sharing in ["no", "auto"] {
        let key = key.to_str().unwrap();
        let args = ["--control-master", sharing, "-i", key, &target, "true"];
        let mut session = Session::start_with(home, &args, |cmd| {
            cmd.env("SSH_AUTH_SOCK", &agent.socket);
        });
        let until = Instant::now() + Duration::from_secs(20);
        let question = loop {
            let pid = std::fs::read_to_string(&asking).unwrap_or_default();
            if let Ok(pid) = pid.trim().parse() {
                break nix::unistd::Pid::from_raw(pid);
            }
            assert!(Instant::now() < until, "the agent never asked");
            thread::sleep(Duration::from_millis(10));
        };
        session.keyboard.write_all(b"\x03").unwrap();
        let status = session.child.wait().unwrap();
        nix::sys::signal::kill(question, nix::sys::signal::Signal::SIGTERM).unwrap();
        assert_eq!(status.code(), Some(130), "{sharing}");
        std::fs::remove_file(&asking).unwrap();
    }
    assert_eq!(server.logins.load(Ordering::Relaxed), 0);
}

/// Every refused key costs a delay and counts towards the server's limit.
#[test]
#[ignore]
fn agent_with_other_keys_causes_one_login_attempt() {
    let home = private_home();
    let home = home.path();
    let dir = home.join(".config/quish");
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let agent = Agent::start(home, Path::new("/bin/false"));
    for i in 0..10 {
        let key = home.join(format!("other-{i}"));
        let made = ssh_keygen(&["-q", "-t", "ed25519", "-N", ""], &key);
        assert!(made.status.success(), "{made:?}");
        agent.add(&["-q"], &key);
    }
    let key = dir.join("key");
    let (open, public) = agent_key(&key, KeyAlgorithm::Ed25519);
    agent.add(&["-q"], &open);
    let target = format!("testuser@{}", server.addr);
    let login = || {
        let args = ["-i", key.to_str().unwrap(), &target, "echo in"];
        let mut cmd = without_terminal(home, &[], &args);
        cmd.env("SSH_AUTH_SOCK", &agent.socket).output().unwrap()
    };
    let count = |message: &str| {
        let log = server.log.lock().unwrap();
        log.iter().filter(|line| line.contains(message)).count()
    };
    assert!(stderr(&login()).contains("authentication failed"));
    assert_eq!(count("authentication denied"), 1);
    std::fs::write(dir.join("authorized_keys"), public).unwrap();
    assert_eq!(login().stdout, b"in\n");
    assert_eq!(count("authentication denied"), 1);
}
