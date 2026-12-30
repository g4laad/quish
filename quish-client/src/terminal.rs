//! Client channel pump: forward local stdin ⇄ remote channel frames, with raw
//! terminal mode + resize if the channel has a terminal.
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
use tokio::io::{AsyncWrite, stderr, stdout};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::Instant;

use crate::escape::{Escape, Filter};
use crate::signals::{self, interruptible};
use quish_client::{ChannelReader, ChannelWriter, Connection};

/// Make text that may quote the server safe to show. It must not move the
/// cursor, change the terminal or reorder what surrounds it. Command output is
/// different: that belongs to the user and stays as is.
pub fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        let unsafe_control = c.is_control() && !matches!(c, '\n' | '\t');
        let reorders = matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if unsafe_control || reorders {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    shown
}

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

/// The user typed `~.`.
#[derive(Debug)]
pub(crate) struct Disconnected;

impl std::fmt::Display for Disconnected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("disconnected")
    }
}

/// Send the opening frame, then pump the channel through `ExitStatus` and
/// clean FIN. Only channels with a terminal enable raw mode, SIGWINCH resize and
/// `escape`.
///
/// Input and output run side by side. The remote command may stop reading until
/// we drain its output, and our own output may block while a signal is due.
pub(crate) async fn run_channel(
    conn: &impl Connection,
    open: ChannelOpen,
    escape: Escape,
) -> Result<i32> {
    let (writer, recv) = interruptible(conn.open_channel(&open)).await?;
    let on_terminal = open.has_terminal();
    if !on_terminal {
        // These go to the remote command, even if we were started ignoring them.
        signals::catch(signals::INT)?;
        signals::catch(signals::QUIT)?;
    }
    let _raw = on_terminal.then(RawMode::enable);

    // Dropping the set aborts the receive task on local errors or cancellation.
    let mut readers = tokio::task::JoinSet::new();
    let (tx, frames) = mpsc::channel(64);
    readers.spawn(read_output(recv, tx));
    let stalled = Notify::new();
    // Input without a terminal may be binary data.
    let filter = Filter::new(if on_terminal { escape } else { Escape::Off });
    let (leave, left) = oneshot::channel();
    let input = Input {
        writer,
        stalled: &stalled,
        stdin: Some(spawn_stdin(std::io::stdin(), filter, leave)),
        winch: on_terminal
            .then(|| signal(SignalKind::window_change()).context("SIGWINCH handler"))
            .transpose()?,
        interrupts: !on_terminal,
    };
    tokio::select! {
        biased;
        // Before the input, which has ended by then.
        Ok(_input) = left => {
            // The cursor is somewhere in the output.
            show(format_args!("\r\n"));
            Err(anyhow::Error::msg(Disconnected))
        }
        code = write_output(frames, &stalled, stdout(), stderr()) => code,
        code = input.pump() => code,
        // Dying by default would skip `RawMode`'s drop and leave the terminal
        // unusable. In raw mode even Ctrl-C arrives as input, not as a signal.
        ended = signals::ended_by(&signals::ALL), if on_terminal => {
            let ended = ended?;
            match open {
                ChannelOpen::Shell { .. } => bail!("{ended}"),
                // As without a terminal, the status names the signal.
                _ => Err(anyhow::Error::msg(ended)),
            }
        }
        // Dying by default would leave the command running until the server
        // misses us. `Input` forwards the other signals.
        ended = signals::ended_by(&[signals::HUP, signals::TERM]), if !on_terminal => {
            Err(anyhow::Error::msg(ended?))
        }
    }
}

/// Tell the user something, if anyone is still there to read it.
pub fn notice(text: std::fmt::Arguments<'_>) {
    show(format_args!("quish: {text}\n"));
}

/// Write to stderr. A full pipe must not keep us from exiting, and stderr often
/// shares one with stdout.
fn show(text: std::fmt::Arguments<'_>) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::io::Write;

    // Enough for a reader that is only slow.
    let wait = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let stderr = std::io::stderr();
    let mut fds = [PollFd::new(&stderr, PollFlags::OUT)];
    if poll(&mut fds, Some(&wait)).is_ok_and(|ready| ready > 0) {
        let _ = stderr.lock().write_fmt(text);
    }
}

/// Write what has already arrived in one go, up to about this much. Each write to
/// the terminal or a pipe crosses to a blocking thread and back, which for a
/// command printing short lines costs far more than the data.
const OUTPUT_BATCH: usize = 64 * 1024;

type Frames = mpsc::Receiver<Result<ChannelMessage>>;

async fn write_output(
    mut frames: Frames,
    stalled: &Notify,
    mut out: impl AsyncWrite + Unpin,
    mut err: impl AsyncWrite + Unpin,
) -> Result<i32> {
    let mut next = None;
    loop {
        let message = match next.take() {
            Some(message) => message?,
            None => recv_output(&mut frames).await?,
        };
        match message {
            // The server's input queue is full and the command is not reading.
            ChannelMessage::Data(d) if d.is_empty() => stalled.notify_waiters(),
            ChannelMessage::Data(mut d) => {
                next = gather(&mut d, &mut frames, |message| match message {
                    ChannelMessage::Data(more) if !more.is_empty() => Ok(more),
                    other => Err(other),
                });
                crate::write_chunk(&mut out, &d)
                    .await
                    .context("writing stdout")?;
            }
            ChannelMessage::DataErr(mut d) => {
                next = gather(&mut d, &mut frames, |message| match message {
                    ChannelMessage::DataErr(more) => Ok(more),
                    other => Err(other),
                });
                crate::write_chunk(&mut err, &d)
                    .await
                    .context("writing stderr")?;
            }
            ChannelMessage::ExitStatus(code) => return Ok(code),
            _ => bail!("unexpected terminal message"),
        }
    }
}

/// Append queued data of the same stream without waiting for more. Stop at the
/// first other message and return it, so stdout and stderr keep their order.
fn gather(
    data: &mut Vec<u8>,
    frames: &mut Frames,
    same: impl Fn(ChannelMessage) -> Result<Vec<u8>, ChannelMessage>,
) -> Option<Result<ChannelMessage>> {
    while data.len() < OUTPUT_BATCH {
        match frames.try_recv().ok()?.map(&same) {
            Ok(Ok(more)) => data.extend_from_slice(&more),
            Ok(Err(other)) => return Some(Ok(other)),
            Err(error) => return Some(Err(error)),
        }
    }
    None
}

/// Ctrl-C and Ctrl-\ outside raw mode, where the terminal turns them into signals.
/// Never resolves in raw mode, which keeps the bytes in the input.
async fn interrupt(enabled: bool) -> Signal {
    if !enabled {
        return std::future::pending().await;
    }
    match signals::next(&[signals::INT, signals::QUIT]).await {
        signals::QUIT => Signal::Quit,
        _ => Signal::Int,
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

type Chunk = std::io::Result<Option<Vec<u8>>>;
type Stdin = mpsc::Receiver<Chunk>;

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
    interrupts: bool,
}

impl Input<'_> {
    /// Forward input until the output side finishes the session. Resolves only
    /// on a local error or an interrupt that the remote can no longer receive.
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
                    signal = interrupt(self.interrupts) => {
                        queued = Some((signal, Instant::now() + SIGNAL_GRACE));
                        continue;
                    }
                    () = resized(&mut self.winch) => {
                        let (cols, rows) = winsize();
                        ChannelMessage::Resize { cols, rows }
                    }
                    () = stuck(watched, self.stalled) => {
                        return Err(hang_up(watched.map_or(Signal::Int, |(signal, _)| signal)));
                    }
                    () = expired(watched.map(|(signal, sent)| (signal, sent + SIGNAL_WATCH))) => {
                        watched = None;
                        continue;
                    }
                    chunk = read_stdin(&mut self.stdin), if watched.is_none() => match chunk? {
                        Some(bytes) => ChannelMessage::Data(bytes),
                        None => {
                            self.stdin = None;
                            // PTYs have no directional EOF. Keep the stream open
                            // for resize and RESET after redirected stdin ends.
                            if !self.interrupts {
                                continue;
                            }
                            ChannelMessage::StdinEof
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
                    signal = interrupt(self.interrupts) => {
                        queued.get_or_insert((signal, Instant::now() + SIGNAL_GRACE));
                    }
                    () = expired(due) => {
                        return Err(hang_up(due.map_or(Signal::Int, |(signal, _)| signal)));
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
            None => interrupt(self.interrupts).await,
        };
        Err(hang_up(signal))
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
fn hang_up(signal: Signal) -> anyhow::Error {
    notice(format_args!("cannot deliver the signal; disconnecting"));
    anyhow::Error::msg(match signal {
        Signal::Int => signals::INT,
        Signal::Quit => signals::QUIT,
        Signal::Term => signals::TERM,
    })
}

/// Send EOF explicitly; a lost reader thread is not a successful read.
///
/// Look for escape sequences here and not where the input is sent: that can be
/// stuck, which is when the user needs `leave`. That gets the sender: closing the
/// input would look like a lost reader to whoever polls it first.
fn spawn_stdin(
    mut stdin: impl Read + Send + 'static,
    mut filter: Filter,
    leave: oneshot::Sender<mpsc::Sender<Chunk>>,
) -> Stdin {
    let (tx, rx) = mpsc::channel(64);
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            let chunk = match crate::read_chunk(&mut stdin, &mut buf) {
                Ok(Some(data)) => {
                    let typed = filter.feed(data);
                    if typed.help {
                        show(format_args!("{}", filter.help()));
                    }
                    if typed.disconnect {
                        let _ = leave.send(tx);
                        return;
                    }
                    if typed.data.is_empty() {
                        continue;
                    }
                    Ok(Some(typed.data))
                }
                Ok(None) => {
                    if let Some(held) = filter.finish()
                        && tx.blocking_send(Ok(Some(vec![held]))).is_err()
                    {
                        break;
                    }
                    Ok(None)
                }
                Err(error) => Err(error),
            };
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

    #[test]
    fn disconnecting_does_not_look_like_a_lost_reader() {
        let (leave, left) = oneshot::channel();
        let escape = Filter::new(Escape::Char(b'~'));
        let mut input = spawn_stdin(io::Cursor::new(b"~."), escape, leave);
        let _input = left.blocking_recv().unwrap();
        assert_eq!(
            input.try_recv().unwrap_err(),
            mpsc::error::TryRecvError::Empty
        );
    }

    #[test]
    fn printable_escapes_controls_and_keeps_text() {
        let text = "Straße 東京 👩‍💻\n\tcode: ";
        assert_eq!(printable(text), text);
        assert_eq!(
            printable("a\x1b[2J\x07\r\x7f\u{9b}31m\u{202e}b\u{2066}"),
            "a\\u{1b}[2J\\u{7}\\r\\u{7f}\\u{9b}31m\\u{202e}b\\u{2066}"
        );
    }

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

        let filter = Filter::new(Escape::default());
        let mut input = spawn_stdin(Input(0), filter, oneshot::channel().0);
        assert_eq!(input.recv().await.unwrap().unwrap(), Some(vec![b'x']));
        assert_eq!(
            input.recv().await.unwrap().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn queued_output_is_batched_without_reordering_streams() {
        use std::pin::Pin;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll};

        type Writes = Arc<Mutex<Vec<(&'static str, Vec<u8>)>>>;
        struct Recorder(&'static str, Writes);
        impl AsyncWrite for Recorder {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.1.lock().unwrap().push((self.0, data.to_vec()));
                Poll::Ready(Ok(data.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let out = |text: &str| Ok(ChannelMessage::Data(text.into()));
        let err = |text: &str| Ok(ChannelMessage::DataErr(text.into()));
        let run = async |messages: Vec<Result<ChannelMessage>>| {
            let (tx, frames) = mpsc::channel(64);
            for message in messages {
                tx.send(message).await.unwrap();
            }
            let writes = Writes::default();
            let recorder = |name| Recorder(name, writes.clone());
            let result =
                write_output(frames, &Notify::new(), recorder("out"), recorder("err")).await;
            let writes = std::mem::take(&mut *writes.lock().unwrap());
            (result, writes)
        };

        let messages = vec![
            out("a"),
            out("b"),
            err("c"),
            err("d"),
            out("e"),
            out(""), // a stall report, not output
            out("f"),
            Ok(ChannelMessage::ExitStatus(3)),
        ];
        let (result, writes) = run(messages).await;
        assert_eq!(result.unwrap(), 3);
        let expected: [(&str, &[u8]); 4] =
            [("out", b"ab"), ("err", b"cd"), ("out", b"e"), ("out", b"f")];
        assert!(writes.iter().map(|(n, d)| (*n, d.as_slice())).eq(expected));

        // Output that arrived before a failure is still delivered.
        let (result, writes) = run(vec![out("a"), out("b"), Err(anyhow::anyhow!("lost"))]).await;
        assert_eq!(result.unwrap_err().to_string(), "lost");
        assert_eq!(writes, [("out", b"ab".to_vec())]);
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
