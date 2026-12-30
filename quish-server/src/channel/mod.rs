//! Channel sessions: shared dispatch, frame supervision and descriptor pumps.
//!
//! On each WebTransport stream of a logged-in session, the client sends one
//! [`ChannelOpen`] frame; this module reads it and runs the requested channel,
//! exchanging [`ChannelMessage`] frames in both directions until the process
//! exits (final `ExitStatus` frame) or a side hangs up.
//!
//! Cancel-safety: reading a frame is not cancel-safe, so it is never `select!`ed
//! directly. A dedicated task ([`read_frames`]) owns the recv half and
//! feeds decoded frames into an mpsc the main loop selects over.

mod exec;
mod forward;
mod jump;
mod shell;
mod transfer;

use crate::ipc::Request;
use crate::registered_fd::RegisteredFd;
use crate::transport::Backend;
use anyhow::{Context, Result};
use bytes::Bytes;
pub(crate) use forward::ForwardManager;
use quish_proto::{ChannelMessage, ChannelOpen, DataFrame, FrameDecoder, ResetCode, Signal};
use quish_webtransport::{RecvStream, SendStream, Stream};
pub(crate) use shell::resize;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use tokio::io::Interest;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::warn;

/// Max byte length of a client-supplied command and term forwarded to the monitor.
/// Kept well below ipc::IPC_CAP so the wrapped Request (enum tag + conn_id +
/// length varints) can never overflow the monitor's recv buffer — an overflow
/// would truncate the SEQPACKET message and fail decode.
const MAX_SPAWN_ARG_LEN: usize = 60 * 1024;

/// Whether the length of client-supplied spawn args (command/term) is within cap.
fn spawn_arg_ok(len: usize) -> bool {
    len <= MAX_SPAWN_ARG_LEN
}

/// Where sessions come from: the monitor, or this process in dev mode.
struct Resources<'a> {
    backend: &'a Backend,
    grant: crate::ipc::Grant,
}

impl Resources<'_> {
    async fn spawn<const N: usize>(&self, request: Request) -> Result<(Session, [OwnedFd; N])> {
        let jump_targets = match self.backend {
            Backend::Privsep { client } => return client.spawn(request).await,
            Backend::Dev { jump_targets, .. } => jump_targets,
        };
        // Otherwise the monitor checks this.
        if let Request::SpawnJump { host, port, .. } = &request
            && jump_targets.matching(host, *port).is_none()
        {
            anyhow::bail!(crate::worker::NotAllowed);
        }
        let (child, fds, output) = crate::monitor::spawn_local(request)?;
        let session = Session::local(child.id(), output);
        let fds = fds
            .try_into()
            .map_err(|_| anyhow::anyhow!("wrong session fd count"))?;
        Ok((session, fds))
    }
}

/// Tell the client that its operation never started.
fn expired(mut send: SendStream) -> Result<()> {
    send.reset(ResetCode::Expired.into());
    Ok(())
}

pub(crate) async fn serve(
    stream: Stream,
    backend: &Backend,
    grant: crate::ipc::Grant,
    forwards: &ForwardManager,
    deadline: crate::transport::Deadline,
) -> Result<()> {
    use crate::transport::Admission;
    let conn_id = grant.conn_id;
    let client = match backend {
        Backend::Dev { .. } => None,
        Backend::Privsep { client } => Some(client),
    };
    let resources = Resources { backend, grant };
    let Stream { send, recv, .. } = stream;
    let mut reader = FrameReader::new(recv);

    // An open stream is not a reservation to start work after admission expires.
    let body = {
        let read = reader.next_frame();
        tokio::pin!(read);
        // A wall-clock check must never restart a partially consumed frame.
        loop {
            match tokio::time::timeout(deadline.next_check(), &mut read).await {
                Ok(result) => break result?,
                Err(_) if deadline.expired() => return expired(send),
                Err(_) => continue,
            }
        }
    };
    let Some(body) = body else {
        return Ok(());
    };
    let open = quish_proto::decode::<ChannelOpen>(&body).context("decoding ChannelOpen")?;
    if deadline.expired() {
        return expired(send);
    }
    let arg_len = match &open {
        ChannelOpen::Shell { term, .. } => term.len(),
        ChannelOpen::Exec { command } => command.len(),
        // Both travel in one request.
        ChannelOpen::ExecTerminal { command, term, .. } => command.len() + term.len(),
        ChannelOpen::Forward { host, .. } => host.len(),
        ChannelOpen::RemoteForwardListen { bind, .. } => bind.len(),
        ChannelOpen::Jump { host, .. } => host.len(),
        ChannelOpen::RemoteForwardData { .. } => 0,
        ChannelOpen::ReadFile { path }
        | ChannelOpen::ListDir { path }
        | ChannelOpen::WriteFile { path, .. }
        | ChannelOpen::MkDir { path, .. } => path.len(),
    };
    if !spawn_arg_ok(arg_len) {
        warn!(%conn_id, len = arg_len, "rejecting over-length channel argument");
        return Ok(());
    }
    if matches!(
        open,
        ChannelOpen::Forward { .. }
            | ChannelOpen::RemoteForwardListen { .. }
            | ChannelOpen::RemoteForwardData { .. }
    ) && let Some(client) = client
    {
        match client.admit(grant).await? {
            Admission::Denied => anyhow::bail!("forward admission denied"),
            Admission::Expired => return expired(send),
            Admission::Allowed if deadline.expired() => return expired(send),
            Admission::Allowed => {}
        }
    }
    let mut send = send;
    let code = match open {
        ChannelOpen::Shell { term, cols, rows } => {
            let request = Request::SpawnShell {
                grant,
                command: None,
                term,
                cols,
                rows,
            };
            shell::run(resources, &mut send, reader, request).await
        }
        ChannelOpen::ExecTerminal {
            command,
            term,
            cols,
            rows,
        } => {
            let request = Request::SpawnShell {
                grant,
                command: Some(command),
                term,
                cols,
                rows,
            };
            shell::run(resources, &mut send, reader, request).await
        }
        ChannelOpen::Exec { command } => exec::run(resources, &mut send, reader, command).await,
        ChannelOpen::Forward { host, port } => {
            return forwards.connect(send, reader, host, port).await;
        }
        ChannelOpen::RemoteForwardListen { bind, port } => {
            return forwards.listen(send, reader, conn_id, bind, port).await;
        }
        ChannelOpen::RemoteForwardData { conn_ref } => {
            return forwards.pair(send, reader, conn_id, conn_ref).await;
        }
        ChannelOpen::ReadFile { path } => {
            let request = Request::SpawnTransfer { grant, path };
            transfer::download(resources, &mut send, reader, request).await
        }
        ChannelOpen::ListDir { path } => {
            let request = Request::SpawnList { grant, path };
            transfer::download(resources, &mut send, reader, request).await
        }
        ChannelOpen::WriteFile { path, mode } => {
            transfer::upload(resources, reader, path, mode).await
        }
        ChannelOpen::MkDir { path, mode } => transfer::mkdir(resources, reader, path, mode).await,
        ChannelOpen::Jump { host, port } => {
            jump::run(resources, &mut send, reader, host, port).await
        }
    };
    let code = match code {
        Err(err) if err.is::<crate::worker::Expired>() => return expired(send),
        result => result?,
    };
    send_msg(&mut send, &ChannelMessage::ExitStatus(code)).await?;
    send.finish().map_err(Into::into)
}

/// Dropping the last signal sender cancels the independent supervisor. Keeping
/// it here (not in the input pump) makes a clean stream FIN just stdin EOF.
pub(crate) struct Session {
    pub signals: mpsc::Sender<Signal>,
    pub collect: Option<oneshot::Sender<()>>,
    pub exit: tokio::task::JoinHandle<Result<i32>>,
}

impl Session {
    fn local(pid: u32, output: Option<OwnedFd>) -> Self {
        let (signals, rx) = mpsc::channel(8);
        let pid = nix::unistd::Pid::from_raw(pid as i32);
        let exit =
            tokio::spawn(
                async move { Ok(crate::monitor::supervise_child(pid, rx, output).await?) },
            );
        Self {
            signals,
            collect: None,
            exit,
        }
    }

    async fn complete(
        self,
        input: impl Future<Output = Result<()>>,
        drain: impl Future<Output = Result<()>>,
    ) -> Result<i32> {
        let collect = async {
            let drained = async {
                drain.await?;
                if let Some(ready) = self.collect {
                    ready
                        .send(())
                        .map_err(|_| anyhow::anyhow!("session supervisor stopped"))?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let ((), code) = tokio::try_join!(drained, async { self.exit.await? })?;
            Ok(code)
        };
        tokio::pin!(collect);
        tokio::select! {
            biased;
            result = input => { result?; collect.await }
            result = &mut collect => result,
        }
    }

    /// Like [`Self::complete`], but don't wait for the output to close after the
    /// shell or command exits: a job left running can hold it open for good.
    async fn complete_program(
        mut self,
        input: impl Future<Output = Result<()>>,
        output: Output<'_, '_>,
        stdout: RegisteredFd,
        stderr: Option<RegisteredFd>,
    ) -> Result<i32> {
        if let Some(ready) = self.collect.take() {
            let _ = ready.send(());
        }
        let (exited, exit) = oneshot::channel();
        let collect = async {
            let ((), code) =
                tokio::try_join!(drain_program(output, stdout, stderr, exit), async {
                    let code = self.exit.await??;
                    let _ = exited.send(());
                    Ok(code)
                })?;
            Ok(code)
        };
        // On cancellation, close the output before the input: the supervisor
        // tells a lost connection from the program's own exit by its output.
        tokio::pin!(input);
        tokio::pin!(collect);
        tokio::select! {
            biased;
            result = &mut input => { result?; collect.await }
            result = &mut collect => result,
        }
    }
}

// Pipes and PTYs are epollable on Linux. Owning them in the pump future means
// even a blocked write releases its descriptor immediately on cancellation.
fn descriptor(fd: OwnedFd) -> Result<RegisteredFd> {
    rustix::io::ioctl_fionbio(&fd, true)?;
    Ok(RegisteredFd::new(fd)?)
}

async fn write_bytes(fd: &RegisteredFd, mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        match fd
            .async_io(Interest::WRITABLE, |mut f| f.write(bytes))
            .await
        {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn read_output(fd: Option<&RegisteredFd>, buf: &mut [u8]) -> std::io::Result<usize> {
    let Some(fd) = fd else {
        return std::future::pending().await;
    };
    loop {
        match fd.async_io(Interest::READABLE, |mut f| f.read(buf)).await {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

enum Output<'a, 'b> {
    File(&'a mut SendStream),
    Terminal(&'a Mutex<&'b mut SendStream>),
}

impl Output<'_, '_> {
    async fn write(&mut self, frame: Bytes) -> Result<()> {
        match self {
            Self::File(send) => send_frame(send, frame).await,
            Self::Terminal(send) => send_frame(*send.lock().await, frame).await,
        }
    }
}

/// Relay a program's output until it closes. After `exit`, send only what the
/// kernel still holds, even if a job left running keeps writing.
async fn drain_program(
    mut send: Output<'_, '_>,
    stdout: RegisteredFd,
    stderr: Option<RegisteredFd>,
    mut exit: oneshot::Receiver<()>,
) -> Result<()> {
    let mut stdout = Some(stdout);
    let mut stderr = stderr;
    // Keep the buffers out of the nested session/select futures; moving
    // those futures can exhaust a runtime worker's stack in debug builds.
    let mut out = vec![0; 8192];
    let mut err = vec![0; if stderr.is_some() { 8192 } else { 0 }];
    while stdout.is_some() || stderr.is_some() {
        tokio::select! {
            n = read_output(stdout.as_ref(), &mut out) => match n {
                Ok(0) => stdout = None,
                Err(e) if shell::pty_closed(&e) => stdout = None,
                Err(e) => return Err(e.into()),
                Ok(n) => send.write(DataFrame::Data(&out[..n]).encode()?).await?,
            },
            n = read_output(stderr.as_ref(), &mut err) => match n? {
                0 => stderr = None,
                n => send.write(DataFrame::DataErr(&err[..n]).encode()?).await?,
            },
            _ = &mut exit => break,
        }
    }
    if let Some(stdout) = stdout {
        drain_remainder(&mut send, &stdout, &mut out, |data| {
            DataFrame::Data(data).encode()
        })
        .await?;
    }
    if let Some(stderr) = stderr {
        drain_remainder(&mut send, &stderr, &mut err, |data| {
            DataFrame::DataErr(data).encode()
        })
        .await?;
    }
    Ok(())
}

async fn drain_remainder(
    send: &mut Output<'_, '_>,
    fd: &RegisteredFd,
    buf: &mut [u8],
    encode: impl Fn(&[u8]) -> Result<Bytes, quish_proto::CodecError>,
) -> Result<()> {
    /// The most that an unprivileged user can make a pipe hold. A terminal holds
    /// less than 128 KiB.
    const REMAINDER: usize = 1024 * 1024;
    let mut left = REMAINDER;
    while left > 0 {
        // An empty terminal read makes the kernel deliver pending writes first,
        // so WouldBlock means that nothing written before the exit remains.
        match fd.get_ref().read(buf) {
            Ok(0) => break,
            Ok(n) => {
                send.write(encode(&buf[..n])?).await?;
                left = left.saturating_sub(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || shell::pty_closed(&e) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Relay a file helper's output until it closes.
async fn drain_file(mut send: Output<'_, '_>, file: RegisteredFd) -> Result<()> {
    let mut buf = vec![0; 8192];
    loop {
        match read_output(Some(&file), &mut buf).await? {
            0 => return Ok(()),
            n => send.write(DataFrame::Data(&buf[..n]).encode()?).await?,
        }
    }
}

/// Encode + send one frame (any serializable frame type — [`ChannelMessage`] on
/// data channels, [`quish_proto::AcceptedSignal`] on a remote-forward control
/// channel).
async fn send_msg<T: serde::Serialize>(send: &mut SendStream, msg: &T) -> Result<()> {
    send_frame(send, Bytes::from(quish_proto::encode(msg)?)).await
}

async fn send_frame(send: &mut SendStream, frame: Bytes) -> Result<()> {
    send.send(frame).await.context("sending frame")
}

/// Owns the recv half, collecting its bytes into complete frame bodies.
struct FrameReader {
    recv: RecvStream,
    decoder: FrameDecoder,
}

impl FrameReader {
    fn new(recv: RecvStream) -> Self {
        Self {
            recv,
            decoder: FrameDecoder::default(),
        }
    }

    /// Next complete frame body, or `None` at clean end of stream.
    async fn next_frame(&mut self) -> Result<Option<Bytes>> {
        loop {
            if let Some(body) = self.decoder.next_frame()? {
                return Ok(Some(body));
            }
            match self.recv.recv().await.context("receiving frame")? {
                Some(chunk) => self.decoder.feed(chunk),
                None => {
                    self.decoder.finish()?;
                    return Ok(None);
                }
            }
        }
    }
}

/// Only the supervisor can send `None` (validated FIN). Losing the sender
/// without it means cancellation, including for a blocking upload writer.
struct Frames(mpsc::Receiver<Option<ChannelMessage>>);

impl Frames {
    async fn recv(&mut self) -> Result<Option<ChannelMessage>> {
        self.0
            .recv()
            .await
            .context("channel reader stopped before FIN")
    }
}

async fn with_frames<T, O>(reader: FrameReader, run: impl FnOnce(Frames) -> T) -> Result<O>
where
    T: Future<Output = Result<O>>,
{
    supervise_frames(|tx| read_frames(reader, tx, None, None), run).await
}

// A full queue prevents the reader from observing RESET_STREAM. A write shows
// STOP_SENDING, so signal the response pump to send
// an empty Data frame while input stays blocked. Never time out a healthy peer.
async fn with_stall_signal<T, O>(
    reader: FrameReader,
    signals: Option<mpsc::Sender<Signal>>,
    run: impl FnOnce(Frames, Arc<Notify>) -> T,
) -> Result<O>
where
    T: Future<Output = Result<O>>,
{
    let blocked = Arc::new(Notify::new());
    let reader_signal = blocked.clone();
    supervise_frames(
        |tx| read_frames(reader, tx, Some(reader_signal), signals),
        |frames| run(frames, blocked),
    )
    .await
}

/// With `signals`, interrupts skip the input queue: a command that ignores its
/// stdin must still receive them. While that queue is full they stay unread, and
/// the empty Data frames tell the client so.
async fn with_terminal<T: Future<Output = Result<i32>>>(
    reader: FrameReader,
    output: &Mutex<&mut SendStream>,
    signals: Option<mpsc::Sender<Signal>>,
    run: impl FnOnce(Frames) -> T,
) -> Result<i32> {
    with_stall_signal(reader, signals, |frames, blocked| async move {
        let probe = async {
            loop {
                blocked.notified().await;
                if let Ok(mut stream) = output.try_lock() {
                    send_frame(&mut stream, DataFrame::Data(&[]).encode()?).await?;
                }
            }
        };
        let session = async {
            let code = run(frames).await?;
            // Finish any probe before the caller writes ExitStatus.
            drop(output.lock().await);
            Ok(code)
        };
        tokio::select! {
            result = session => result,
            result = probe => result,
        }
    })
    .await
}

/// A reader error cancels even a pump blocked sending output. Only a successful
/// join can authorize an upload to finish. Dropping the scope aborts the task.
async fn supervise_frames<R, T, O>(
    start: impl FnOnce(mpsc::Sender<Option<ChannelMessage>>) -> R,
    run: impl FnOnce(Frames) -> T,
) -> Result<O>
where
    R: Future<Output = Result<()>> + Send + 'static,
    T: Future<Output = Result<O>>,
{
    let (tx, rx) = mpsc::channel(64);
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(start(tx.clone()));
    let reader = async {
        let joined = tasks.join_next().await.context("missing channel reader")?;
        joined??;
        // A shell may have already exited without consuming all its input.
        let _ = tx.send(None).await;
        Ok::<_, anyhow::Error>(())
    };
    let operation = run(Frames(rx));
    tokio::pin!(operation);
    tokio::select! {
        biased;
        result = reader => {
            result?;
            operation.await
        }
        result = &mut operation => result,
    }
}

async fn read_frames(
    mut reader: FrameReader,
    tx: mpsc::Sender<Option<ChannelMessage>>,
    blocked: Option<Arc<Notify>>,
    signals: Option<mpsc::Sender<Signal>>,
) -> Result<()> {
    while let Some(body) = reader.next_frame().await? {
        let msg = quish_proto::decode::<ChannelMessage>(&body)?;
        if let (ChannelMessage::Signal(signal), Some(signals)) = (&msg, &signals) {
            let _ = signals.send(*signal).await;
            continue;
        }
        let send = tx.send(Some(msg));
        tokio::pin!(send);
        let sent = if let Some(signal) = &blocked
            && tx.capacity() == 0
        {
            let interval = std::time::Duration::from_millis(500);
            loop {
                match tokio::time::timeout(interval, &mut send).await {
                    Ok(result) => break result,
                    Err(_) => signal.notify_one(),
                }
            }
        } else {
            send.await
        };
        if sent.is_err() {
            break;
        }
    }
    Ok(())
}

/// Like `write_all`, retry interruption without swallowing other failures.
pub(crate) fn flush_writer(writer: &mut impl Write) -> io::Result<()> {
    loop {
        match writer.flush() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[tokio::test]
    async fn reader_panic_after_delivery_cannot_finish_upload() {
        let (received, delivered) = oneshot::channel();
        let result = supervise_frames(
            |tx| async move {
                tx.send(Some(ChannelMessage::Data(b"abc".to_vec()))).await?;
                delivered.await?;
                panic!("injected channel reader failure");
            },
            |mut frames| async move {
                assert_eq!(
                    frames.recv().await?,
                    Some(ChannelMessage::Data(b"abc".to_vec()))
                );
                received.send(()).unwrap();
                assert!(frames.recv().await?.is_none());
                Ok(())
            },
        )
        .await;
        assert!(
            result
                .unwrap_err()
                .downcast::<tokio::task::JoinError>()
                .unwrap()
                .is_panic()
        );
    }

    #[tokio::test]
    async fn supervisor_failure_interrupts_blocked_drain() {
        let (signals, _signals_rx) = mpsc::channel(1);
        let session = Session {
            signals,
            collect: None,
            exit: tokio::spawn(async { anyhow::bail!("lost session") }),
        };
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            session.complete(std::future::pending(), std::future::pending()),
        )
        .await
        .expect("session stalled after supervisor failure")
        .unwrap_err();
        assert_eq!(err.to_string(), "lost session");
    }

    #[test]
    fn spawn_arg_boundary() {
        assert!(spawn_arg_ok(MAX_SPAWN_ARG_LEN));
        assert!(!spawn_arg_ok(MAX_SPAWN_ARG_LEN + 1));
        const { assert!(MAX_SPAWN_ARG_LEN < crate::ipc::IPC_CAP) };
    }
}
