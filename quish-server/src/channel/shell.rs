//! Interactive shell. stderr is merged into the terminal output.
use super::{FrameReader, Frames, Output, Resources, descriptor, with_terminal, write_bytes};
use crate::ipc::Request;
use crate::registered_fd::RegisteredFd;
use anyhow::Result;
use quish_proto::ChannelMessage;
use quish_webtransport::SendStream;
use std::fs::File;
use std::io;

pub(super) async fn run(
    resources: Resources<'_>,
    send: &mut SendStream,
    reader: FrameReader,
    term: String,
    cols: u16,
    rows: u16,
) -> Result<i32> {
    let request = Request::SpawnShell {
        grant: resources.grant,
        term,
    };
    let (session, [master]) = resources.spawn(request).await?;
    let input = descriptor(master)?;
    resize(input.get_ref(), cols, rows)?;
    let output = descriptor(input.get_ref().try_clone()?.into())?;
    let stream = tokio::sync::Mutex::new(send);
    with_terminal(reader, &stream, None, |frames| async {
        session
            .complete_program(
                pump_input(frames, input),
                Output::Terminal(&stream),
                output,
                None,
            )
            .await
    })
    .await
}

async fn pump_input(mut frames: Frames, master: RegisteredFd) -> Result<()> {
    while let Some(msg) = frames.recv().await? {
        match msg {
            ChannelMessage::Data(bytes) => {
                if let Err(e) = write_bytes(&master, &bytes).await {
                    if pty_closed(&e) {
                        break;
                    }
                    return Err(e.into());
                }
            }
            ChannelMessage::Resize { cols, rows } => resize(master.get_ref(), cols, rows)?,
            ChannelMessage::StdinEof => anyhow::bail!("stdin EOF on a terminal"),
            _ => {}
        }
    }
    Ok(())
}

fn resize(file: &File, cols: u16, rows: u16) -> io::Result<()> {
    let size = rustix::termios::Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::io::retry_on_intr(|| rustix::termios::tcsetwinsize(file, size))?;
    Ok(())
}

pub(super) fn pty_closed(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EIO)
}
