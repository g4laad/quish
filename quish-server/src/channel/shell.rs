//! Interactive shell: both adapters merge stderr into PTY output.
use super::{
    FrameReader, Frames, Output, Resources, SendHalf, Session, descriptor, drain_chunks,
    drain_output, flush_writer, read_loop, with_terminal, write_bytes,
};
use crate::ipc::Request;
use crate::registered_fd::RegisteredFd;
use anyhow::{Context, Result};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use quish_proto::ChannelMessage;
use std::fs::File;
use std::io::{self, Write};
use tokio::sync::mpsc;

pub(super) async fn run(
    resources: Resources<'_>,
    send: &mut SendHalf,
    reader: FrameReader,
    term: String,
    cols: u16,
    rows: u16,
) -> Result<i32> {
    match resources {
        Resources::Local => local(send, reader, term, cols, rows).await,
        Resources::Monitor { client, grant } => {
            let (session, [master]) = client.spawn(Request::SpawnShell { grant, term }).await?;
            let input = descriptor(master)?;
            resize(input.get_ref(), cols, rows)?;
            let output = descriptor(input.get_ref().try_clone()?.into())?;
            let stream = tokio::sync::Mutex::new(send);
            with_terminal(reader, &stream, None, |frames| async {
                session
                    .complete(
                        Input::Master(input).pump(frames),
                        drain_output(Output::Terminal(&stream), output, None, true),
                    )
                    .await
            })
            .await
        }
    }
}

enum Input {
    Master(RegisteredFd),
    Portable {
        master: Box<dyn MasterPty + Send>,
        writer: mpsc::Sender<Vec<u8>>,
    },
}

impl Input {
    async fn pump(mut self, mut frames: Frames) -> Result<()> {
        while let Some(msg) = frames.recv().await? {
            match msg {
                ChannelMessage::Data(bytes) => match &mut self {
                    Self::Master(fd) => {
                        if let Err(e) = write_bytes(fd, &bytes).await {
                            if pty_closed(&e) {
                                break;
                            }
                            return Err(e.into());
                        }
                    }
                    Self::Portable { writer, .. } => {
                        if writer.send(bytes).await.is_err() {
                            break;
                        }
                    }
                },
                ChannelMessage::Resize { cols, rows } => match &self {
                    Self::Master(fd) => resize(fd.get_ref(), cols, rows)?,
                    Self::Portable { master, .. } => master.resize(PtySize {
                        rows,
                        cols,
                        ..Default::default()
                    })?,
                },
                ChannelMessage::StdinEof => anyhow::bail!("unnegotiated stdin EOF"),
                _ => {}
            }
        }
        Ok(())
    }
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

async fn local(
    send: &mut SendHalf,
    reader: FrameReader,
    term: String,
    cols: u16,
    rows: u16,
) -> Result<i32> {
    let size = PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    };
    let pair = native_pty_system().openpty(size).context("openpty")?;

    let mut cmd = CommandBuilder::new_default_prog();
    cmd.env("TERM", if term.is_empty() { "xterm" } else { &term });
    let child = pair.slave.spawn_command(cmd).context("spawning shell")?;
    let session = Session::local(child.process_id().context("missing PTY child pid")?);
    drop(pair.slave); // parent doesn't hold the slave side

    // PTY output → mpsc (blocking read thread; portable-pty is std::io).
    let pty_out = pair.master.try_clone_reader().context("pty reader")?;
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(64);
    // portable-pty maps Linux EIO on slave close to EOF in its reader.
    let output = tokio::task::spawn_blocking(move || read_loop(pty_out, out_tx));

    let mut pty_in = pair.master.take_writer().context("pty writer")?;
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
    let writer = tokio::task::spawn_blocking(move || -> io::Result<()> {
        while let Some(bytes) = in_rx.blocking_recv() {
            pty_in.write_all(&bytes)?;
            flush_writer(&mut pty_in)?;
        }
        Ok(())
    });

    let stream = tokio::sync::Mutex::new(send);
    with_terminal(reader, &stream, None, |frames| async {
        let input = Input::Portable {
            master: pair.master,
            writer: in_tx,
        }
        .pump(frames);
        let drain = async {
            drain_chunks(Output::Terminal(&stream), out_rx).await?;
            output.await??;
            Ok(())
        };
        let write = async {
            match writer.await? {
                Err(e) if pty_closed(&e) => Ok(()),
                result => result.map_err(anyhow::Error::from),
            }
        };
        let (code, ()) = tokio::try_join!(session.complete(input, drain), write)?;
        Ok(code)
    })
    .await
}
