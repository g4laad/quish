//! How the real client leaves when a signal ends it in the middle of its work.

mod common;

use std::{
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use common::{Server, accept_login, channel, private_home, refuse_login, serve};
use quish_proto::ChannelMessage;
use quish_webtransport::Connection;
use rustix::process::{Pid, Signal, kill_process};

const DEADLINE: Duration = Duration::from_secs(10);

/// Sends the start of a file or of some output, then nothing more. Reports how
/// each connection ends.
fn stalling_server() -> (Server, mpsc::Receiver<quinn::ConnectionError>) {
    let (tx, closed) = mpsc::channel();
    let server = serve(move |_, incoming| {
        let tx = tx.clone();
        async move {
            let connection = incoming.await?;
            let http = Connection::new(connection.clone()).await?;
            // The client can leave before it has its data, or even its channel.
            // Dropping the session on an error would close the connection here.
            let _session = accept_login(&http).await;
            let mut stream = channel(&http).await;
            if let Ok(stream) = &mut stream {
                let data = quish_proto::encode(&ChannelMessage::Data(b"partial".to_vec()))?;
                let _ = stream.send.send(data.into()).await;
            }
            tx.send(connection.closed().await)?;
            Ok(())
        }
    });
    (server, closed)
}

fn quish(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_quish"));
    command
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", home)
        .env("QUISH_PASSWORD", "x")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn send(child: &Child, signal: Signal) {
    kill_process(Pid::from_child(child), signal).unwrap();
}

fn wait(mut child: Child) -> Option<i32> {
    let end = Instant::now() + DEADLINE;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            child.kill().unwrap();
            panic!("still running");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let output = child.wait_with_output().unwrap();
    println!("{}", String::from_utf8_lossy(&output.stderr));
    output.status.code()
}

fn expect_clean_close(closed: &mpsc::Receiver<quinn::ConnectionError>) {
    let reason = closed.recv_timeout(DEADLINE).expect("connection left open");
    let quinn::ConnectionError::ApplicationClosed(close) = &reason else {
        panic!("{reason:?}");
    };
    assert_eq!(close.error_code, quinn::VarInt::from_u32(0x100));
}

fn wait_for_entries(dir: &Path, count: usize) {
    let end = Instant::now() + DEADLINE;
    while dir.read_dir().unwrap().count() != count {
        assert!(Instant::now() < end, "expected {count} entries");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn ended_download_removes_its_staging_file_and_closes_the_connection() {
    let (server, closed) = stalling_server();
    let home = private_home();
    server.pin(home.path());
    let port = server.addr.port().to_string();
    for (signal, code) in [(Signal::HUP, 129), (Signal::INT, 130), (Signal::TERM, 143)] {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("out");
        let child = quish(home.path(), &["cp", "-P", &port, "u@127.0.0.1:file"])
            .arg(&destination)
            .spawn()
            .unwrap();
        wait_for_entries(dir.path(), 1);
        send(&child, signal);
        assert_eq!(wait(child), Some(code));
        wait_for_entries(dir.path(), 0);
        expect_clean_close(&closed);
    }
}

#[test]
fn ended_command_closes_the_connection() {
    let (server, closed) = stalling_server();
    let home = private_home();
    server.pin(home.path());
    let target = format!("u@{}", server.addr);
    for (signal, code) in [(Signal::HUP, 129), (Signal::TERM, 143)] {
        let mut child = quish(home.path(), &[&target, "sleep"]).spawn().unwrap();
        let mut output = [0; 7];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut output)
            .unwrap();
        assert_eq!(&output, b"partial");
        send(&child, signal);
        assert_eq!(wait(child), Some(code));
        expect_clean_close(&closed);
    }
}

/// Otherwise the server keeps each dead connection until its idle timeout, and
/// they count towards the limit for the client's address.
#[test]
fn every_exit_tells_the_server_that_the_connection_is_over() {
    let (tx, closed) = mpsc::channel();
    let server = serve(move |number, incoming| {
        let tx = tx.clone();
        async move {
            let connection = incoming.await?;
            let http = Connection::new(connection.clone()).await?;
            // The client can leave as soon as it has its answer.
            if number % 2 == 0 {
                let _session = accept_login(&http).await?;
                let mut stream = channel(&http).await?;
                let status = quish_proto::encode(&ChannelMessage::ExitStatus(0))?;
                stream.send.send(status.into()).await?;
                let _ = stream.send.finish();
                tx.send(connection.closed().await)?;
            } else {
                let _ = refuse_login(&http).await;
                tx.send(connection.closed().await)?;
            }
            Ok(())
        }
    });
    let home = private_home();
    server.pin(home.path());
    let target = format!("u@{}", server.addr);
    // Losing the close is a race with the end of the process.
    for number in 0..40 {
        let child = quish(home.path(), &[&target, "true"]).spawn().unwrap();
        assert_eq!(wait(child), Some(number % 2));
        expect_clean_close(&closed);
    }
}

/// Nobody reads the output any more, as in `quish host cmd 2>&1 | less` with the
/// pager suspended.
#[test]
fn full_output_pipe_does_not_keep_the_client_running() {
    let server = serve(|_, incoming| async move {
        let http = Connection::new(incoming.await?).await?;
        let _session = accept_login(&http).await?;
        let mut stream = channel(&http).await?;
        let data = quish_proto::encode(&ChannelMessage::Data(vec![0; 32 * 1024]))?;
        loop {
            stream.send.send(data.clone().into()).await?;
        }
    });
    let home = private_home();
    server.pin(home.path());
    let target = format!("u@{}", server.addr);
    let (mut output, pipe) = std::io::pipe().unwrap();
    let child = quish(home.path(), &[&target, "yes"])
        .stdout(pipe.try_clone().unwrap())
        .stderr(pipe)
        .spawn()
        .unwrap();
    output.read_exact(&mut [0]).unwrap();
    // Let the client fill the pipe and block.
    std::thread::sleep(Duration::from_millis(300));
    send(&child, Signal::TERM);
    assert_eq!(wait(child), Some(143));
}

#[test]
fn nohup_still_protects_a_copy() {
    let (server, _closed) = stalling_server();
    let home = private_home();
    server.pin(home.path());
    let dir = tempfile::tempdir().unwrap();
    let port = server.addr.port().to_string();
    let child = Command::new("sh")
        .args(["-c", "trap '' HUP; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_quish"))
        .args(["cp", "-P", &port, "u@127.0.0.1:file"])
        .arg(dir.path().join("out"))
        .env("HOME", home.path())
        .env("QUISH_PASSWORD", "x")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_entries(dir.path(), 1);
    send(&child, Signal::HUP);
    send(&child, Signal::TERM);
    assert_eq!(wait(child), Some(143));
}
