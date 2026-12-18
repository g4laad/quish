//! Client channel pump: forward local stdin ⇄ remote channel frames, with raw
//! terminal mode + resize for interactive shells.
//!
//! Cancel-safety: neither channel frame reads nor `std::io::stdin` reads are
//! `select!`ed directly — each has a dedicated reader feeding an mpsc the pump
//! selects over (both mpsc `recv` and `Signal::recv` are cancel-safe).

use std::io::Read;

use anyhow::{Context, Result, bail};
use quish_proto::{ChannelMessage, ChannelOpen};
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};
use tokio::io::{stderr, stdout};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use quish_client::{ChannelReader, Connection};

/// Current terminal size, or `(80, 24)` if stdin isn't a tty.
pub fn winsize() -> (u16, u16) {
    match tcgetwinsize(rustix::stdio::stdin()) {
        Ok(ws) if ws.ws_col > 0 && ws.ws_row > 0 => (ws.ws_col, ws.ws_row),
        _ => (80, 24),
    }
}

/// RAII raw-mode guard for stdin; restores the original settings on drop. A
/// no-op when stdin isn't a tty (e.g. piped input).
pub struct RawMode {
    original: Option<Termios>,
}

impl RawMode {
    pub fn enable() -> Self {
        let fd = rustix::stdio::stdin();
        let Ok(original) = tcgetattr(fd) else {
            return Self { original: None };
        };
        let mut raw = original.clone();
        raw.make_raw();
        if tcsetattr(fd, OptionalActions::Now, &raw).is_err() {
            return Self { original: None };
        }
        Self {
            original: Some(original),
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if let Some(original) = &self.original {
            let _ = tcsetattr(rustix::stdio::stdin(), OptionalActions::Now, original);
        }
    }
}

/// Send the opening frame, then pump the channel through `ExitStatus` and
/// clean FIN. Only shell channels enable raw mode and SIGWINCH resize.
pub async fn run_channel(conn: &impl Connection, open: ChannelOpen) -> Result<i32> {
    let (mut writer, recv, caps) = conn.open_channel(&open).await?;
    let interactive = matches!(open, ChannelOpen::Shell { .. });
    let _raw = interactive.then(RawMode::enable);

    // Dropping the set aborts the receive task on local errors or cancellation.
    let mut readers = tokio::task::JoinSet::new();
    let (tx, mut frames) = mpsc::channel(64);
    readers.spawn(read_output(recv, tx));
    let mut stdin_rx = spawn_stdin(std::io::stdin());
    let mut stdin_open = true;
    let mut winch = if interactive {
        Some(signal(SignalKind::window_change()).context("SIGWINCH handler")?)
    } else {
        None
    };
    let mut sigint = (!interactive)
        .then(|| signal(SignalKind::interrupt()).context("SIGINT handler"))
        .transpose()?;
    let mut sigquit = (!interactive)
        .then(|| signal(SignalKind::quit()).context("SIGQUIT handler"))
        .transpose()?;
    let mut out = stdout();
    let mut err = stderr();
    loop {
        tokio::select! {
            msg = recv_output(&mut frames) => match msg? {
                ChannelMessage::Data(d) => crate::write_chunk(&mut out, &d).await.context("writing stdout")?,
                ChannelMessage::DataErr(d) => crate::write_chunk(&mut err, &d).await.context("writing stderr")?,
                // Status + response FIN ends the session. Cancel any open stdin
                // rather than requiring the exited peer to accept another FIN.
                ChannelMessage::ExitStatus(code) => return Ok(code),
                _ => bail!("unexpected terminal message"),
            },
            chunk = stdin_rx.recv(), if stdin_open => match chunk
                .context("stdin reader stopped before EOF")?.context("reading stdin")? {
                Some(bytes) => writer.send(&ChannelMessage::Data(bytes)).await?,
                None => {
                    stdin_open = false;
                    if caps.exec_stdin_eof {
                        writer.send(&ChannelMessage::StdinEof).await?;
                    } else if !interactive {
                        writer.finish().await?;
                    }
                    // PTYs have no directional EOF. Keep the request live for
                    // resize and RESET even after redirected stdin runs out.
                }
            },
            _ = recv_sig(&mut winch), if !writer.finished() => {
                let (cols, rows) = winsize();
                writer.send(&ChannelMessage::Resize { cols, rows }).await?;
            },
            _ = recv_sig(&mut sigint), if !writer.finished() => {
                writer.send(&ChannelMessage::Signal(quish_proto::Signal::Int)).await?;
            }
            _ = recv_sig(&mut sigquit), if !writer.finished() => {
                writer.send(&ChannelMessage::Signal(quish_proto::Signal::Quit)).await?;
            }
        }
    }
}

async fn recv_sig(sig: &mut Option<tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Send EOF explicitly; a lost reader thread is not a successful read.
fn spawn_stdin(
    mut stdin: impl Read + Send + 'static,
) -> mpsc::Receiver<std::io::Result<Option<Vec<u8>>>> {
    let (tx, rx) = mpsc::channel(64);
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            let chunk =
                crate::read_chunk(&mut stdin, &mut buf).map(|data| data.map(<[u8]>::to_vec));
            let done = !matches!(chunk, Ok(Some(_)));
            if tx.blocking_send(chunk).is_err() || done {
                break;
            }
        }
    });
    rx
}

async fn recv_output(
    frames: &mut mpsc::Receiver<Result<ChannelMessage>>,
) -> Result<ChannelMessage> {
    frames
        .recv()
        .await
        .context("channel reader stopped before completion")?
}

/// Only a validated status (including FIN) can complete the channel.
async fn read_output(mut reader: ChannelReader, tx: mpsc::Sender<Result<ChannelMessage>>) {
    loop {
        let msg = crate::validate_output(reader.next().await, reader.next()).await;
        let done = matches!(msg, Err(_) | Ok(ChannelMessage::ExitStatus(_)));
        if tx.send(msg).await.is_err() || done {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, ErrorKind};

    #[tokio::test]
    async fn interrupted_input_retries_but_later_error_is_not_eof() {
        struct Input(u8);

        impl Read for Input {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(ErrorKind::Interrupted.into()),
                    2 => {
                        buf[0] = b'x';
                        Ok(1)
                    }
                    _ => Err(ErrorKind::PermissionDenied.into()),
                }
            }
        }

        let mut input = spawn_stdin(Input(0));
        assert_eq!(input.recv().await.unwrap().unwrap(), Some(vec![b'x']));
        assert_eq!(
            input.recv().await.unwrap().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn cancelled_reader_after_output_is_not_remote_exit() {
        let (tx, mut frames) = mpsc::channel(1);
        let reader = tokio::spawn(async move {
            tx.send(Ok(ChannelMessage::Data(vec![1]))).await.unwrap();
            tx.closed().await;
        });
        assert_eq!(
            recv_output(&mut frames).await.unwrap(),
            ChannelMessage::Data(vec![1])
        );
        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());
        assert!(recv_output(&mut frames).await.is_err());
    }
}
