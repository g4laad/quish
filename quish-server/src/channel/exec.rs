//! Exec channels keep accepting signals after negotiated stdin EOF.
use super::{
    FrameReader, Frames, Output, Resources, SendHalf, Session, descriptor, drain_output,
    with_terminal, write_bytes,
};
use crate::ipc::Request;
use crate::registered_fd::RegisteredFd;
use anyhow::{Context, Result};
use quish_proto::ChannelMessage;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use tokio::sync::mpsc;

pub(super) async fn run(
    resources: Resources<'_>,
    send: &mut SendHalf,
    reader: FrameReader,
    command: String,
    stdin_eof: bool,
) -> Result<i32> {
    let (session, [stdin, stdout, stderr]) = match resources {
        Resources::Local => local(command)?,
        Resources::Monitor { client, grant } => {
            client.spawn(Request::SpawnExec { grant, command }).await?
        }
    };
    let stream = tokio::sync::Mutex::new(send);
    with_terminal(reader, &stream, |frames| async {
        let input = pump_input(
            frames,
            descriptor(stdin)?,
            session.signals.clone(),
            stdin_eof,
        );
        let output = drain_output(
            Output::Terminal(&stream),
            descriptor(stdout)?,
            Some(descriptor(stderr)?),
            false,
        );
        session.complete(input, output).await
    })
    .await
}

fn local(command: String) -> Result<(Session, [OwnedFd; 3])> {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    let mut child = std::process::Command::new(shell)
        .arg("-c")
        .arg(command)
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning exec")?;
    let session = Session::local(child.id());
    let pipes = [
        child.stdin.take().context("piped stdin")?.into(),
        child.stdout.take().context("piped stdout")?.into(),
        child.stderr.take().context("piped stderr")?.into(),
    ];
    Ok((session, pipes))
}

async fn pump_input(
    mut frames: Frames,
    fd: RegisteredFd,
    signals: mpsc::Sender<quish_proto::Signal>,
    stdin_eof: bool,
) -> Result<()> {
    let mut fd = Some(fd);
    let mut writable = true;
    while let Some(msg) = frames.recv().await? {
        match msg {
            ChannelMessage::StdinEof => {
                anyhow::ensure!(stdin_eof, "unnegotiated stdin EOF");
                fd = None;
            }
            ChannelMessage::Data(bytes) => {
                let fd = fd.as_ref().context("data after stdin EOF")?;
                if !writable {
                    continue;
                }
                if let Err(e) = write_bytes(fd, &bytes).await {
                    // Closing stdin doesn't stop the child receiving signals.
                    if e.kind() != io::ErrorKind::BrokenPipe {
                        return Err(e.into());
                    }
                    writable = false;
                }
            }
            ChannelMessage::Signal(s) => {
                let _ = signals.send(s).await;
            }
            _ => {}
        }
    }
    Ok(())
}
