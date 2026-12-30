//! What the real client shows on a terminal before a session starts.

mod common;

use std::{
    fs::File,
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use common::{Server, accept_login, challenge, channel, private_home, serve};
use quish_webtransport::Connection;

use rustix::{
    pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
    termios::{LocalModes, tcgetattr},
};

const DEADLINE: Duration = Duration::from_secs(20);

/// A server that answers every login with one question.
fn server(question: &'static str) -> Server {
    serve(move |_, incoming| async move {
        let http = Connection::new(incoming.await?).await?;
        while challenge(&http, question).await.is_ok() {}
        Ok(())
    })
}

/// A new terminal: the end that a person uses, and the one for programs.
fn terminal() -> (File, File) {
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&controller).unwrap();
    unlockpt(&controller).unwrap();
    let name = ptsname(&controller, Vec::new()).unwrap();
    let terminal = File::options()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOCTTY.bits() as i32)
        .open(std::ffi::OsStr::from_bytes(name.as_bytes()))
        .unwrap();
    (controller.into(), terminal)
}

/// Type each answer once its question appears. Return the exit code and what was
/// on the screen at the last question.
fn converse(home: &Path, args: &[&str], answers: &[(&str, &[u8])]) -> (Option<i32>, String) {
    let (mut controller, terminal) = terminal();
    let mut child = Command::new("setsid")
        .arg("--ctty")
        .arg(env!("CARGO_BIN_EXE_quish"))
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", home)
        .stdin(Stdio::from(terminal.try_clone().unwrap()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut output = controller.try_clone().unwrap();
    let (tx, screen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0; 1024];
        while let Ok(n @ 1..) = output.read(&mut buf) {
            if tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let end = Instant::now() + DEADLINE;
    let mut seen = String::new();
    for (question, answer) in answers {
        while !seen.contains(question) {
            let Ok(text) = screen.recv_timeout(end.saturating_duration_since(Instant::now()))
            else {
                let _ = child.kill();
                panic!("{args:?}: no {question:?} in {seen:?}");
            };
            seen.push_str(&String::from_utf8_lossy(&text));
        }
        // Nobody answers at once. The server's next step arrives meanwhile.
        std::thread::sleep(Duration::from_millis(100));
        controller.write_all(answer).unwrap();
    }
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > end {
            let _ = child.kill();
            panic!("{args:?} did not exit: {seen:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let modes = tcgetattr(&terminal).unwrap().local_modes;
    assert!(modes.contains(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG));
    (status.code(), seen)
}

const APPROVE: (&str, &[u8]) = ("(yes/no/fingerprint)? ", b"yes\n");

#[test]
fn ctrl_c_at_a_prompt_ends_every_mode_with_130() {
    let server = server("code: ");
    let home = private_home();
    let target = format!("u@{}", server.addr);
    let port = server.addr.port().to_string();
    for args in [
        &[target.as_str(), "true"][..],
        &["--control-master", "auto", &target, "true"],
        &["cp", "-P", &port, "/dev/null", "u@127.0.0.1:x"],
    ] {
        let (code, _) = converse(home.path(), args, &[(APPROVE.0, b"\x03")]);
        assert_eq!(code, Some(130), "{args:?}");
        assert!(!home.path().join(".config/quish/known_hosts").exists());
    }
    // Approving the host leads to the password. The terminal must echo again.
    let interrupt = ("password: ", &b"half\x03"[..]);
    let (code, _) = converse(home.path(), &[&target, "true"], &[APPROVE, interrupt]);
    assert_eq!(code, Some(130));
    for mode in ["no", "auto"] {
        let args = ["--control-master", mode, &target, "true"];
        assert_eq!(converse(home.path(), &args, &[interrupt]).0, Some(130));
    }
    let args = ["cp", "-P", &port, "/dev/null", "u@127.0.0.1:x"];
    assert_eq!(converse(home.path(), &args, &[interrupt]).0, Some(130));
}

/// Running the command without a terminal instead could show a password.
#[test]
fn a_server_without_terminals_for_commands_never_gets_the_command() {
    let opened = Arc::new(AtomicBool::new(false));
    let seen = opened.clone();
    let server = serve(move |_, incoming| {
        let opened = seen.clone();
        async move {
            let http = Connection::new(incoming.await?).await?;
            // Like version 0.4, it announces no capabilities.
            let _session = accept_login(&http).await?;
            let _channel = channel(&http).await?;
            opened.store(true, Ordering::Relaxed);
            Ok(())
        }
    });
    let home = private_home();
    server.pin(home.path());
    let target = format!("u@{}", server.addr);
    for mode in ["no", "auto"] {
        let (_controller, terminal) = terminal();
        let output = Command::new(env!("CARGO_BIN_EXE_quish"))
            .args(["--control-master", mode, "-t", &target, "true"])
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_RUNTIME_DIR", home.path())
            .env("QUISH_PASSWORD", "x")
            .stdin(terminal)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            "quish: the server cannot give commands a terminal; \
             it needs quishd 0.5.0 or newer\n"
        );
    }
    assert!(!opened.load(Ordering::Relaxed));
}

/// The server gives up on every connection that waits for a password. The client
/// must log in on another one, without asking twice.
#[test]
fn password_typed_after_the_server_closed_the_connection_still_logs_in() {
    let server = serve(|number, incoming| async move {
        let connection = incoming.await?;
        if number % 2 == 0 {
            connection.close(0x100u32.into(), b"");
            return Ok(());
        }
        let http = Connection::new(connection).await?;
        challenge(&http, "code: ").await?;
        challenge(&http, "asked again: ").await
    });
    let home = private_home();
    server.pin(home.path());
    let target = format!("u@{}", server.addr);
    let slow = ("password: ", &b"x\n"[..]);
    for mode in ["no", "auto"] {
        let args = ["--control-master", mode, &target, "true"];
        let (code, screen) = converse(home.path(), &args, &[slow, ("code: ", b"\x03")]);
        assert_eq!(code, Some(130), "{screen:?}");
        assert_eq!(screen.matches("password: ").count(), 1, "{screen:?}");
    }
}

#[test]
fn server_question_cannot_control_the_terminal() {
    let server = server("\x1b]0;owned\x07\u{9b}2J code: ");
    let home = private_home();
    let target = format!("u@{}", server.addr);
    let answers = [APPROVE, ("password: ", b"x\n"), ("code: ", b"\x03")];
    for mode in ["no", "auto"] {
        let args = ["--control-master", mode, &target, "true"];
        let answers = if mode == "no" {
            &answers[..]
        } else {
            &answers[1..]
        };
        let (code, screen) = converse(home.path(), &args, answers);
        assert_eq!(code, Some(130));
        assert!(
            screen.contains("\\u{1b}]0;owned\\u{7}\\u{9b}2J code: "),
            "{screen:?}"
        );
        let controls = |c: char| c.is_control() && !matches!(c, '\r' | '\n');
        assert!(!screen.contains(controls), "{screen:?}");
    }
}
