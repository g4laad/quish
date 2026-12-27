//! Client channel pump: forward local stdin ⇄ remote channel frames, with raw
//! terminal mode + resize for interactive shells.
//!
//! Cancel-safety: neither channel frame reads nor `std::io::stdin` reads are
//! `select!`ed directly — each has a dedicated reader feeding an mpsc the pump
//! selects over (both mpsc `recv` and `Signal::recv` are cancel-safe). A frame
//! send is not cancel-safe either: it stays pinned until it completes or we hang up.

use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use quish_proto::{ChannelMessage, ChannelOpen, Signal};
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};
use tokio::io::{stderr, stdout};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

use quish_client::{ChannelReader, ChannelWriter, Connection};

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

/// How long an interrupt may wait behind blocked stdin data before we hang up.
const SIGNAL_GRACE: Duration = Duration::from_secs(1);
/// How long to hold back stdin after a sent interrupt. Covers `SIGNAL_GRACE` and
/// at least one of the server's half-second stall reports after it.
const SIGNAL_WATCH: Duration = Duration::from_secs(2);

/// Send the opening frame, then pump the channel through `ExitStatus` and
/// clean FIN. Only shell channels enable raw mode and SIGWINCH resize.
///
/// Input and output run side by side. The remote command may stop reading until
/// we drain its output, and our own output may block while a signal is due.
pub async fn run_channel(conn: &impl Connection, open: ChannelOpen) -> Result<i32> {
    let (writer, recv, caps) = conn.open_channel(&open).await?;
    let interactive = matches!(open, ChannelOpen::Shell { .. });
    let _raw = interactive.then(RawMode::enable);

    // Dropping the set aborts the receive task on local errors or cancellation.
    let mut readers = tokio::task::JoinSet::new();
    let (tx, frames) = mpsc::channel(64);
    readers.spawn(read_output(recv, tx));
    let stalled = Notify::new();
    let input = Input {
        writer,
        stalled: &stalled,
        stdin: Some(spawn_stdin(std::io::stdin())),
        winch: interactive
            .then(|| signal(SignalKind::window_change()).context("SIGWINCH handler"))
            .transpose()?,
        interrupts: (!interactive).then(Interrupts::new).transpose()?,
        stdin_eof: caps.exec_stdin_eof,
    };
    tokio::select! {
        biased;
        // Status + response FIN ends the session. Cancel any open stdin rather
        // than requiring the exited peer to accept another FIN.
        code = write_output(frames, &stalled) => code,
        code = input.pump() => code,
        // Dying by default would skip `RawMode`'s drop and leave the terminal
        // unusable. In raw mode even Ctrl-C arrives as input, not as a signal.
        signal = killed(), if interactive => Err(signal?),
    }
}

/// Wait for a signal that asks us to exit, and describe it as an error.
pub async fn killed() -> Result<anyhow::Error> {
    let mut signals = [
        (SignalKind::hangup(), "SIGHUP"),
        (SignalKind::interrupt(), "SIGINT"),
        (SignalKind::quit(), "SIGQUIT"),
        (SignalKind::terminate(), "SIGTERM"),
    ]
    .into_iter()
    .map(|(kind, name)| {
        Ok((
            signal(kind).with_context(|| format!("{name} handler"))?,
            name,
        ))
    })
    .collect::<Result<Vec<_>>>()?;
    let name = std::future::poll_fn(|cx| {
        signals
            .iter_mut()
            .find_map(|(signal, name)| signal.poll_recv(cx).is_ready().then_some(*name))
            .map_or(std::task::Poll::Pending, std::task::Poll::Ready)
    })
    .await;
    Ok(anyhow::anyhow!("ended by {name}"))
}

async fn write_output(
    mut frames: mpsc::Receiver<Result<ChannelMessage>>,
    stalled: &Notify,
) -> Result<i32> {
    let mut out = stdout();
    let mut err = stderr();
    loop {
        match recv_output(&mut frames).await? {
            // The server's input queue is full and the command is not reading.
            ChannelMessage::Data(d) if d.is_empty() => stalled.notify_waiters(),
            ChannelMessage::Data(d) => crate::write_chunk(&mut out, &d)
                .await
                .context("writing stdout")?,
            ChannelMessage::DataErr(d) => crate::write_chunk(&mut err, &d)
                .await
                .context("writing stderr")?,
            ChannelMessage::ExitStatus(code) => return Ok(code),
            _ => bail!("unexpected terminal message"),
        }
    }
}

/// Ctrl-C and Ctrl-\ outside raw mode, where the terminal turns them into signals.
struct Interrupts {
    int: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
}

impl Interrupts {
    fn new() -> Result<Self> {
        Ok(Self {
            int: signal(SignalKind::interrupt()).context("SIGINT handler")?,
            quit: signal(SignalKind::quit()).context("SIGQUIT handler")?,
        })
    }
}

/// Never resolves without handlers, so a shell keeps the bytes in its stream.
async fn interrupt(interrupts: &mut Option<Interrupts>) -> Signal {
    match interrupts {
        Some(interrupts) => tokio::select! {
            _ = interrupts.int.recv() => Signal::Int,
            _ = interrupts.quit.recv() => Signal::Quit,
        },
        None => std::future::pending().await,
    }
}

async fn resized(winch: &mut Option<tokio::signal::unix::Signal>) {
    match winch {
        Some(winch) => {
            winch.recv().await;
        }
        None => std::future::pending().await,
    }
}

type Stdin = mpsc::Receiver<std::io::Result<Option<Vec<u8>>>>;

async fn read_stdin(stdin: &mut Option<Stdin>) -> Result<Option<Vec<u8>>> {
    match stdin {
        Some(stdin) => stdin
            .recv()
            .await
            .context("stdin reader stopped before EOF")?
            .context("reading stdin"),
        None => std::future::pending().await,
    }
}

struct Input<'a> {
    writer: ChannelWriter,
    stalled: &'a Notify,
    stdin: Option<Stdin>,
    winch: Option<tokio::signal::unix::Signal>,
    interrupts: Option<Interrupts>,
    stdin_eof: bool,
}

impl Input<'_> {
    /// Forward input until the output side finishes the session. Resolves only
    /// on a local error, or with the exit code of an interrupt that the remote
    /// can no longer receive.
    async fn pump(mut self) -> Result<i32> {
        // An interrupt and when to give up on delivering it.
        let mut queued: Option<(Signal, Instant)> = None;
        // The last interrupt sent. Without new stdin behind it, the server can
        // only stay stalled if it has not read that far.
        let mut watched: Option<(Signal, Instant)> = None;
        loop {
            let sending = queued.take();
            let message = if let Some((signal, _)) = sending {
                ChannelMessage::Signal(signal)
            } else {
                tokio::select! {
                    biased;
                    signal = interrupt(&mut self.interrupts) => {
                        queued = Some((signal, Instant::now() + SIGNAL_GRACE));
                        continue;
                    }
                    () = resized(&mut self.winch) => {
                        let (cols, rows) = winsize();
                        ChannelMessage::Resize { cols, rows }
                    }
                    () = stuck(watched, self.stalled) => {
                        return Ok(hang_up(watched.map_or(Signal::Int, |(signal, _)| signal)));
                    }
                    () = expired(watched.map(|(signal, sent)| (signal, sent + SIGNAL_WATCH))) => {
                        watched = None;
                        continue;
                    }
                    chunk = read_stdin(&mut self.stdin), if watched.is_none() => match chunk? {
                        Some(bytes) => ChannelMessage::Data(bytes),
                        None => {
                            self.stdin = None;
                            if self.stdin_eof {
                                ChannelMessage::StdinEof
                            } else if self.interrupts.is_some() {
                                // Ends the only path for signals too.
                                let _ = self.writer.finish().await;
                                break;
                            } else {
                                // PTYs have no directional EOF. Keep the request live
                                // for resize and RESET after redirected stdin ends.
                                continue;
                            }
                        }
                    },
                }
            };
            // A cancelled send can leave a partial frame: finish it or hang up.
            let send = self.writer.send(&message);
            tokio::pin!(send);
            let sent = loop {
                let due = sending.or(queued);
                tokio::select! {
                    biased;
                    sent = &mut send => break sent,
                    signal = interrupt(&mut self.interrupts) => {
                        queued.get_or_insert((signal, Instant::now() + SIGNAL_GRACE));
                    }
                    () = expired(due) => {
                        return Ok(hang_up(due.map_or(Signal::Int, |(signal, _)| signal)));
                    }
                }
            };
            if sent.is_err() {
                // A command can exit without reading all its input. Its output
                // and status are still on the way, and so is any real failure.
                queued = sending.or(queued);
                break;
            }
            if let Some((signal, _)) = sending {
                watched.get_or_insert((signal, Instant::now()));
            }
        }
        self.writer.cancel();
        self.stdin = None;
        let signal = match queued {
            Some((signal, _)) => {
                expired(queued).await;
                signal
            }
            None => interrupt(&mut self.interrupts).await,
        };
        Ok(hang_up(signal))
    }
}

async fn expired(due: Option<(Signal, Instant)>) {
    match due {
        Some((_, at)) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn stuck(watched: Option<(Signal, Instant)>, stalled: &Notify) {
    expired(watched.map(|(signal, sent)| (signal, sent + SIGNAL_GRACE))).await;
    stalled.notified().await;
}

/// Dropping the channel resets it, and the server then ends the command.
fn hang_up(signal: Signal) -> i32 {
    eprintln!("quish: cannot deliver the signal; disconnecting");
    128 + match signal {
        Signal::Int => 2,
        Signal::Quit => 3,
        Signal::Term => 15,
    }
}

/// Send EOF explicitly; a lost reader thread is not a successful read.
fn spawn_stdin(mut stdin: impl Read + Send + 'static) -> Stdin {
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
