//! What the real client shows on a terminal before a session starts.

use std::{
    fs::File,
    io::{Read, Write},
    net::SocketAddr,
    os::unix::ffi::OsStrExt,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use rustix::{
    pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
    termios::{LocalModes, tcgetattr},
};

const DEADLINE: Duration = Duration::from_secs(20);

/// A server that answers every login with one question.
fn server(question: &'static str) -> (tokio::runtime::Runtime, SocketAddr) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let context = runtime.enter();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let identity = rustls::sign::CertifiedKey::from_der(
        vec![cert.cert.der().clone()],
        key.into(),
        &quish_tls::PROVIDER,
    )
    .unwrap();
    let tls =
        quinn::crypto::rustls::QuicServerConfig::try_from(quish_tls::server(identity).unwrap())
            .unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(tls)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    runtime.spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                // The client gives up at any point of this exchange.
                let _ = challenge(incoming, question).await;
            });
        }
    });
    drop(context);
    (runtime, addr)
}

async fn challenge(incoming: quinn::Incoming, question: &str) -> anyhow::Result<()> {
    let connection = h3_quinn::Connection::new(incoming.await?);
    let mut requests = h3::server::builder()
        .enable_extended_connect(true)
        .build::<_, bytes::Bytes>(connection)
        .await?;
    while let Some(request) = requests.accept().await? {
        let (_, mut stream) = request.resolve_request().await?;
        // Dropping an unread request would reset the client's side of it.
        while stream.recv_data().await?.is_some() {}
        let challenge = quish_proto::Challenge {
            token: "token".into(),
            prompts: vec![quish_proto::Prompt {
                message: question.into(),
                echo: false,
            }],
        };
        let response = http::Response::builder()
            .status(http::StatusCode::UNAUTHORIZED)
            .header(
                quish_proto::HEADER_CHALLENGE,
                quish_proto::encode_challenge(&challenge),
            )
            .body(())?;
        stream.send_response(response).await?;
        stream.finish().await?;
    }
    Ok(())
}

/// Type each answer once its question appears. Return the exit code and what was
/// on the screen at the last question.
fn converse(home: &Path, args: &[&str], answers: &[(&str, &[u8])]) -> (Option<i32>, String) {
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&controller).unwrap();
    unlockpt(&controller).unwrap();
    let name = ptsname(&controller, Vec::new()).unwrap();
    let mut controller = File::from(controller);
    let terminal = File::options()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOCTTY.bits() as i32)
        .open(std::ffi::OsStr::from_bytes(name.as_bytes()))
        .unwrap();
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

fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    home
}

const APPROVE: (&str, &[u8]) = ("(yes/no/fingerprint)? ", b"yes\n");

#[test]
fn ctrl_c_at_a_prompt_ends_every_mode_with_130() {
    let (_runtime, addr) = server("code: ");
    let home = private_home();
    let target = format!("u@{addr}");
    let port = addr.port().to_string();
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

#[test]
fn server_question_cannot_control_the_terminal() {
    let (_runtime, addr) = server("\x1b]0;owned\x07\u{9b}2J code: ");
    let home = private_home();
    let target = format!("u@{addr}");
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
