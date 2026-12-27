//! Exec channels keep accepting signals after negotiated stdin EOF.
use super::{
    FrameReader, Frames, Output, Resources, SendHalf, descriptor, drain_output, with_terminal,
    write_bytes,
};
use crate::ipc::Request;
use crate::registered_fd::RegisteredFd;
use anyhow::{Context, Result};
use quish_proto::ChannelMessage;
use std::io;

pub(super) async fn run(
    resources: Resources<'_>,
    send: &mut SendHalf,
    reader: FrameReader,
    command: String,
    stdin_eof: bool,
) -> Result<i32> {
    let request = Request::SpawnExec {
        grant: resources.grant,
        command,
    };
    let (session, [stdin, stdout, stderr]) = resources.spawn(request).await?;
    let stream = tokio::sync::Mutex::new(send);
    let signals = Some(session.signals.clone());
    with_terminal(reader, &stream, signals, |frames| async {
        let input = pump_input(frames, descriptor(stdin)?, stdin_eof);
        let output = drain_output(
            Output::Terminal(&stream),
            descriptor(stdout)?,
            Some(descriptor(stderr)?),
        );
        session.complete(input, output).await
    })
    .await
}

async fn pump_input(mut frames: Frames, fd: RegisteredFd, stdin_eof: bool) -> Result<()> {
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
            _ => {}
        }
    }
    Ok(())
}
