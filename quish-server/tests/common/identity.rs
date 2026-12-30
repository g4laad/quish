//! Keys with a passphrase, on real terminals.

use super::*;
use nix::sys::termios::{LocalFlags, Termios, tcgetattr};
use quish_auth::pubkey::{Identity, KeyAlgorithm, generate_keypair};
use std::os::fd::OwnedFd;

const PASSPHRASE: &str = "open sesame";

/// A client whose controlling terminal is a new PTY.
struct Session {
    child: Child,
    keyboard: std::fs::File,
    screen: mpsc::Receiver<Vec<u8>>,
    seen: String,
    tty: OwnedFd,
    original: Termios,
}

impl Session {
    fn start(home: &Path, args: &[&str]) -> Self {
        let pty = nix::pty::openpty(None, None).unwrap();
        let original = tcgetattr(&pty.slave).unwrap();
        let child = without_terminal(home, &["--ctty"], args)
            .stdin(pty.slave.try_clone().unwrap())
            .spawn()
            .unwrap();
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
    fn reply(&mut self, question: &str, answer: &str) {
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
    fn finish(mut self) -> Output {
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
fn without_terminal(home: &Path, options: &[&str], args: &[&str]) -> Command {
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
fn encrypted_key(path: &Path, algorithm: KeyAlgorithm) -> String {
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
