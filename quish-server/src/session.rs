//! Channel sessions: interactive PTY shell + one-shot exec.
//!
//! After the authed Extended CONNECT gets its 200, the client sends one
//! [`ChannelOpen`] frame; this module reads it and runs the requested channel,
//! tunnelling [`ChannelMessage`] frames over H3 DATA both directions until the
//! process exits (final `ExitStatus` frame) or a side hangs up.
//!
//! Cancel-safety: H3 `recv_data` is not cancel-safe, so it is never `select!`ed
//! directly. A dedicated task ([`read_frames`]) owns the recv half and
//! feeds decoded frames into an mpsc the main loop selects over.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use quish_proto::{ChannelMessage, ChannelOpen};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest, unix::AsyncFd};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tracing::{info, warn};

pub(crate) type FullStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
pub(crate) type SendHalf = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
pub(crate) type RecvHalf = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

/// Read the opening frame and dispatch to the requested channel type (dev mode:
/// spawns the process locally via portable-pty).
pub async fn serve(stream: FullStream, allow_forward: bool) -> Result<()> {
    let (send, recv) = stream.split();
    let mut reader = FrameReader::new(recv);

    let Some(body) = reader.next_frame().await? else {
        // Client opened the channel then said nothing; nothing to do.
        return Ok(());
    };
    match quish_proto::decode::<ChannelOpen>(&body).context("decoding ChannelOpen")? {
        ChannelOpen::Shell { term, cols, rows } => {
            info!(%cols, %rows, "shell channel");
            shell(send, reader, term, cols, rows).await
        }
        ChannelOpen::Exec { command } => {
            // do not log the command body — it may contain secrets
            info!("exec channel");
            exec(send, reader, command).await
        }
        ChannelOpen::Forward { host, port } => {
            info!(%port, "forward channel");
            serve_forward(send, reader, host, port, allow_forward).await
        }
        ChannelOpen::RemoteForwardListen { bind, port } => {
            info!(%port, "remote-forward listen channel");
            // Dev mode is a single insecure-by-design process with no conn_id;
            // park sockets under a sentinel connection (0). The privsep worker
            // (worker.rs) supplies the real conn_id that scopes conn_refs.
            serve_remote_forward_listen(send, reader, 0, bind, port, allow_remote_forward()).await
        }
        ChannelOpen::RemoteForwardData { conn_ref } => {
            info!(%conn_ref, "remote-forward data channel");
            serve_remote_forward_data(send, reader, 0, conn_ref).await
        }
        ChannelOpen::ReadFile { path } => {
            info!("readfile channel");
            with_frames(reader, |_frames| transfer(send, path)).await
        }
        ChannelOpen::WriteFile { path, mode } => {
            info!("writefile channel");
            with_frames(reader, |frames| transfer_write(send, frames, path, mode)).await
        }
        ChannelOpen::MkDir { path, mode } => {
            info!("mkdir channel");
            with_frames(reader, |_frames| mkdir(send, path, mode)).await
        }
    }
}

/// Dev-mode download: open `path`, refuse non-regular files, and stream the
/// bytes as `Data` frames + a terminal `ExitStatus` (nonzero on failure). Dev
/// mode is a single process with no privilege drop, so the file is read as
/// whoever runs `quishd` — the privsep worker (worker.rs) is the path that
/// enforces the real per-user identity boundary.
async fn transfer(mut send: SendHalf, path: String) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
    let reader = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        read_loop(file, tx);
        Ok(())
    });

    while let Some(chunk) = rx.recv().await {
        if !send_msg(&mut send, &ChannelMessage::Data(chunk)).await? {
            return Ok(());
        }
    }
    let code = i32::from(reader.await?.is_err());
    send_msg(&mut send, &ChannelMessage::ExitStatus(code)).await?;
    send.finish().await.map_err(Into::into)
}

/// Dev-mode upload: create/open `path` (mode applied), refuse non-regular
/// files, write received `Data` frames into it, then send a terminal
/// `ExitStatus` (nonzero on failure). Dev mode is a single process with no
/// privilege drop — the privsep worker (worker.rs) enforces the real per-user
/// identity boundary.
async fn transfer_write(
    mut send: SendHalf,
    mut frames: mpsc::Receiver<ChannelMessage>,
    path: String,
    mode: u32,
) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
    let writer = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let file = std::fs::OpenOptions::new()
            .custom_flags(libc::O_NONBLOCK)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        write_loop(file, in_rx);
        Ok(())
    });

    while let Some(msg) = frames.recv().await {
        if let ChannelMessage::Data(d) = msg
            && in_tx.send(d).await.is_err()
        {
            break;
        }
    }
    drop(in_tx);

    let code = i32::from(writer.await?.is_err());
    send_msg(&mut send, &ChannelMessage::ExitStatus(code)).await?;
    send.finish().await.map_err(Into::into)
}

/// Dev-mode mkdir: create `path` with `mode` (an existing directory is
/// success), then send the terminal `ExitStatus`. Dev mode is a single
/// process with no privilege drop — the privsep helper (privdrop.rs)
/// enforces the real per-user identity boundary.
async fn mkdir(mut send: SendHalf, path: String, mode: u32) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let code = match std::fs::DirBuilder::new().mode(mode).create(&path) {
        Ok(()) => 0,
        Err(e)
            if e.kind() == std::io::ErrorKind::AlreadyExists
                && std::fs::metadata(&path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false) =>
        {
            0
        }
        Err(_) => 1,
    };
    send_msg(&mut send, &ChannelMessage::ExitStatus(code)).await?;
    send.finish().await.map_err(Into::into)
}

/// Interactive shell on a PTY. stdout+stderr merge on the tty (correct terminal
/// behaviour); resize is honoured; the shell's exit code is the final frame.
async fn shell(
    mut send: SendHalf,
    reader: FrameReader,
    term: String,
    cols: u16,
    rows: u16,
) -> Result<()> {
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
    std::thread::spawn(move || read_loop(pty_out, out_tx));

    // stdin mpsc → PTY writer (blocking write thread). Dropping in_tx closes the
    // shell's stdin (EOF) — that's how a client hangup ends e.g. `cat`.
    let pty_in = pair.master.take_writer().context("pty writer")?;
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || write_loop(pty_in, in_rx));

    with_frames(reader, |mut frames| async move {
        let mut out_rx = out_rx;
        let input = async move {
            while let Some(msg) = frames.recv().await {
                match msg {
                    ChannelMessage::Data(bytes) => {
                        let _ = in_tx.send(bytes).await;
                    }
                    ChannelMessage::Resize { cols, rows } => {
                        pair.master.resize(PtySize { rows, cols, ..size })?;
                    }
                    _ => {}
                }
            }
            Ok(())
        };
        let drain = async {
            while let Some(bytes) = out_rx.recv().await {
                send_output(&mut send, ChannelMessage::Data(bytes)).await?;
            }
            Ok(())
        };
        let code = session.complete(input, drain).await?;
        finish_session(send, code).await
    })
    .await
}

async fn exec(send: SendHalf, reader: FrameReader, command: String) -> Result<()> {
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
    let io = SessionIo::Exec([
        child.stdin.take().context("piped stdin")?.into(),
        child.stdout.take().context("piped stdout")?.into(),
        child.stderr.take().context("piped stderr")?.into(),
    ]);
    session.run(send, reader, io).await
}

/// Dropping the last signal sender cancels the independent supervisor. Keeping
/// it here (not in the input pump) makes a clean request FIN just stdin EOF.
pub(crate) struct Session {
    pub signals: mpsc::Sender<quish_proto::Signal>,
    pub collect: Option<oneshot::Sender<()>>,
    pub exit: tokio::task::JoinHandle<Result<i32>>,
}

pub(crate) enum SessionIo {
    Shell {
        master: OwnedFd,
        cols: u16,
        rows: u16,
    },
    Exec([OwnedFd; 3]),
    Read(OwnedFd),
    Write(OwnedFd),
    Mkdir,
}

impl Session {
    fn local(pid: u32) -> Self {
        let (signals, rx) = mpsc::channel(8);
        let pid = nix::unistd::Pid::from_raw(pid as i32);
        let exit = tokio::spawn(async move { Ok(crate::monitor::supervise_child(pid, rx).await?) });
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
            drain.await?;
            if let Some(ready) = self.collect {
                let _ = ready.send(());
            }
            self.exit.await?
        };
        tokio::pin!(collect);
        tokio::select! {
            result = input => { result?; collect.await }
            result = &mut collect => result,
        }
    }

    pub(crate) async fn run(
        self,
        mut send: SendHalf,
        reader: FrameReader,
        io: SessionIo,
    ) -> Result<()> {
        with_frames(reader, |mut frames| async move {
            let code = match io {
                SessionIo::Exec([stdin, stdout, stderr]) => {
                    let signals = self.signals.clone();
                    let input = pump_input(frames, descriptor(stdin)?, Some(signals));
                    let output = drain_output(
                        &mut send,
                        descriptor(stdout)?,
                        Some(descriptor(stderr)?),
                        false,
                    );
                    self.complete(input, output).await?
                }
                SessionIo::Shell { master, cols, rows } => {
                    let input = descriptor(master)?;
                    resize(input.get_ref(), cols, rows);
                    let output = descriptor(input.get_ref().try_clone()?.into())?;
                    self.complete(
                        pump_input(frames, input, None),
                        drain_output(&mut send, output, None, true),
                    )
                    .await?
                }
                SessionIo::Read(stdout) => {
                    self.complete(
                        discard_input(frames),
                        drain_output(&mut send, descriptor(stdout)?, None, false),
                    )
                    .await?
                }
                SessionIo::Write(stdin) => {
                    let upload = async move {
                        let fd = descriptor(stdin)?;
                        while let Some(msg) = frames.recv().await {
                            if let ChannelMessage::Data(bytes) = msg {
                                write_bytes(&fd, &bytes).await?;
                            }
                        }
                        Ok(())
                    };
                    self.complete(std::future::pending(), upload).await?
                }
                SessionIo::Mkdir => {
                    self.complete(discard_input(frames), std::future::ready(Ok(())))
                        .await?
                }
            };
            finish_session(send, code).await
        })
        .await
    }
}

async fn discard_input(mut frames: mpsc::Receiver<ChannelMessage>) -> Result<()> {
    while frames.recv().await.is_some() {}
    Ok(())
}

async fn finish_session(mut send: SendHalf, code: i32) -> Result<()> {
    send_output(&mut send, ChannelMessage::ExitStatus(code)).await?;
    send.finish().await.map_err(Into::into)
}

async fn send_output(send: &mut SendHalf, msg: ChannelMessage) -> Result<()> {
    anyhow::ensure!(send_msg(send, &msg).await?, "session stream closed");
    Ok(())
}

// Pipes and PTYs are epollable on Linux. Owning them in the pump future means
// even a blocked write releases its descriptor immediately on cancellation.
fn descriptor(fd: OwnedFd) -> Result<AsyncFd<File>> {
    rustix::io::ioctl_fionbio(&fd, true)?;
    Ok(AsyncFd::new(File::from(fd))?)
}

fn resize(file: &File, cols: u16, rows: u16) {
    let size = rustix::termios::Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let _ = rustix::termios::tcsetwinsize(file, size);
}

async fn write_bytes(fd: &AsyncFd<File>, mut bytes: &[u8]) -> std::io::Result<()> {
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

async fn pump_input(
    mut frames: mpsc::Receiver<ChannelMessage>,
    fd: AsyncFd<File>,
    signals: Option<mpsc::Sender<quish_proto::Signal>>,
) -> Result<()> {
    let mut writable = true;
    while let Some(msg) = frames.recv().await {
        match msg {
            ChannelMessage::Data(bytes) if writable => {
                if let Err(e) = write_bytes(&fd, &bytes).await {
                    // A command may deliberately close stdin but still accept signals.
                    if e.kind() != std::io::ErrorKind::BrokenPipe
                        && e.raw_os_error() != Some(libc::EIO)
                    {
                        return Err(e.into());
                    }
                    writable = false;
                }
            }
            ChannelMessage::Resize { cols, rows } if signals.is_none() => {
                resize(fd.get_ref(), cols, rows)
            }
            ChannelMessage::Signal(s) => {
                if let Some(tx) = &signals {
                    let _ = tx.send(s).await;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn read_output(fd: Option<&AsyncFd<File>>, buf: &mut [u8]) -> std::io::Result<usize> {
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

async fn drain_output(
    send: &mut SendHalf,
    stdout: AsyncFd<File>,
    mut stderr: Option<AsyncFd<File>>,
    pty: bool,
) -> Result<()> {
    let mut stdout = Some(stdout);
    let mut out = [0; 8192];
    let mut err = [0; 8192];
    while stdout.is_some() || stderr.is_some() {
        tokio::select! {
            n = read_output(stdout.as_ref(), &mut out) => match n {
                Ok(0) => stdout = None,
                Err(e) if pty && e.raw_os_error() == Some(libc::EIO) => stdout = None,
                Err(e) => return Err(e.into()),
                Ok(n) => send_output(send, ChannelMessage::Data(out[..n].to_vec())).await?,
            },
            n = read_output(stderr.as_ref(), &mut err) => match n? {
                0 => stderr = None,
                n => send_output(send, ChannelMessage::DataErr(err[..n].to_vec())).await?,
            },
        }
    }
    Ok(())
}

/// Encode + send one frame (any serializable frame type — [`ChannelMessage`] on
/// data channels, [`quish_proto::AcceptedSignal`] on a remote-forward control
/// channel). `Ok(false)` means the client hung up gracefully (H3_NO_ERROR) — the
/// caller should stop, not treat it as an error.
pub(crate) async fn send_msg<T: serde::Serialize>(send: &mut SendHalf, msg: &T) -> Result<bool> {
    match send.send_data(Bytes::from(quish_proto::encode(msg)?)).await {
        Ok(()) => Ok(true),
        Err(e) if e.is_h3_no_error() => Ok(false),
        Err(e) => Err(anyhow::anyhow!("sending frame: {e}")),
    }
}

/// Serve a `Forward` channel: enforce the loopback-only egress policy, then
/// bridge the H3 channel to a server-side TCP connection. The channel is closed
/// WITHOUT connecting when forwarding is disabled or the destination resolves to
/// any non-loopback address — the security check runs strictly before
/// `TcpStream::connect`, and we connect only to an address already verified
/// loopback (so a DNS rebind cannot slip a non-loopback address through).
pub(crate) async fn serve_forward(
    mut send: SendHalf,
    reader: FrameReader,
    host: String,
    port: u16,
    allow_forward: bool,
) -> Result<()> {
    if !allow_forward {
        warn!(%port, "forward channel refused: forwarding disabled");
        return send.finish().await.map_err(Into::into);
    }
    // Resolve, then require EVERY returned address to be loopback.
    let addrs: Vec<std::net::SocketAddr> =
        match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(it) => it.collect(),
            Err(e) => {
                warn!(%host, %port, error = %e, "forward channel refused: resolve failed");
                return send.finish().await.map_err(Into::into);
            }
        };
    if addrs.is_empty() || !addrs.iter().all(|a| a.ip().is_loopback()) {
        warn!(%host, %port, "forward channel refused: destination not loopback-only");
        return send.finish().await.map_err(Into::into);
    }
    // Connect only to an address we have already checked is loopback.
    let target = addrs[0];
    let tcp = match TcpStream::connect(target).await {
        Ok(s) => s,
        Err(e) => {
            warn!(%target, error = %e, "forward channel: connect failed");
            return send.finish().await.map_err(Into::into);
        }
    };
    info!(%target, "forward channel connected");
    pump_forward(&mut send, reader, tcp).await
}

/// Symmetric byte pump for a forward channel: client channel frames ⇄ the
/// server-side TCP stream, both directions carried as `ChannelMessage::Data`
/// (per the Decision record — no stderr/resize/exit). Ends when either side EOFs.
async fn pump_forward(send: &mut SendHalf, reader: FrameReader, tcp: TcpStream) -> Result<()> {
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let mut frames = spawn_frame_reader(reader);

    // Service output → mpsc (dedicated reader task, matching the pump shape used
    // by the shell/exec channels).
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (mut frames_done, mut out_done) = (false, false);
    loop {
        tokio::select! {
            msg = frames.recv(), if !frames_done => match msg {
                // client → server bytes: write to the forwarded service.
                Some(ChannelMessage::Data(d)) => {
                    if tcp_write.write_all(&d).await.is_err() {
                        frames_done = true;
                    }
                }
                Some(_) => {} // forward channels carry only Data
                None => {
                    frames_done = true;
                    let _ = tcp_write.shutdown().await; // EOF the service's input
                }
            },
            out = out_rx.recv(), if !out_done => match out {
                // service → client bytes: frame as Data.
                Some(bytes) => {
                    if !send_msg(send, &ChannelMessage::Data(bytes)).await? {
                        break; // client hung up
                    }
                }
                None => out_done = true, // service closed its output
            },
        }
        if frames_done && out_done {
            break;
        }
    }
    up.abort();
    send.finish().await.map_err(Into::into)
}

/// Owns the recv half, spooling H3 DATA into complete frame bodies.
pub(crate) struct FrameReader {
    recv: RecvHalf,
    buf: BytesMut,
}

impl FrameReader {
    pub(crate) fn new(recv: RecvHalf) -> Self {
        Self {
            recv,
            buf: BytesMut::new(),
        }
    }

    /// Next complete frame body, or `None` at clean end of stream.
    pub(crate) async fn next_frame(&mut self) -> Result<Option<Bytes>> {
        loop {
            if let Some(body) = quish_proto::take_frame(&mut self.buf)? {
                return Ok(Some(body));
            }
            match self.recv.recv_data().await {
                Ok(Some(chunk)) => self.buf.put(chunk),
                Ok(None) => return Ok(None),
                Err(e) => return Err(anyhow::anyhow!("recv frame: {e}")),
            }
        }
    }
}

/// A reader error cancels even a pump blocked sending output. Clean FIN only
/// closes the input queue. Dropping the scope aborts any outstanding read.
async fn with_frames<T>(
    reader: FrameReader,
    run: impl FnOnce(mpsc::Receiver<ChannelMessage>) -> T,
) -> Result<()>
where
    T: Future<Output = Result<()>>,
{
    let (tx, rx) = mpsc::channel(64);
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(read_frames(reader, tx));
    let operation = run(rx);
    tokio::pin!(operation);
    tokio::select! {
        biased;
        result = tasks.join_next() => {
            let joined = result.context("missing channel reader")?;
            joined??;
            operation.await
        }
        result = &mut operation => result,
    }
}

async fn read_frames(mut reader: FrameReader, tx: mpsc::Sender<ChannelMessage>) -> Result<()> {
    while let Some(body) = reader.next_frame().await? {
        let msg = quish_proto::decode::<ChannelMessage>(&body)?;
        if tx.send(msg).await.is_err() {
            break;
        }
    }
    Ok(())
}

fn spawn_frame_reader(reader: FrameReader) -> mpsc::Receiver<ChannelMessage> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(read_frames(reader, tx));
    rx
}

/// Blocking reader → mpsc: forwards 8 KiB chunks until EOF/error, stopping early
/// if the receiver is dropped. Runs on a dedicated `std::thread` (blocking I/O).
fn read_loop<R: std::io::Read>(mut reader: R, tx: mpsc::Sender<Vec<u8>>) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.blocking_send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        }
    }
}

/// Blocking mpsc → writer: drains the channel until the sender is dropped (EOF)
/// or a write fails. Runs on a dedicated `std::thread`.
fn write_loop<W: std::io::Write>(mut writer: W, mut rx: mpsc::Receiver<Vec<u8>>) {
    while let Some(bytes) = rx.blocking_recv() {
        if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
            break;
        }
    }
}

// ---- remote (`-R`) forwarding -------------------------------------------

/// Whether remote (`-R`) TCP forwarding is enabled. Process-global, set once at
/// startup: `worker::run` from `QUISH_ALLOW_REMOTE_FORWARD`, `run_dev` from the
/// merged config. Read at each `RemoteForwardListen` open. A process-global
/// (rather than a threaded parameter) because the shared transport dispatch
/// signatures are fixed; this mirrors how the worker reads its gate from env.
static ALLOW_REMOTE_FORWARD: AtomicBool = AtomicBool::new(false);

/// Set the process-wide remote-forward gate (startup only).
pub(crate) fn set_allow_remote_forward(enabled: bool) {
    ALLOW_REMOTE_FORWARD.store(enabled, Ordering::Relaxed);
}

/// Whether remote (`-R`) forwarding is enabled for this process.
pub(crate) fn allow_remote_forward() -> bool {
    ALLOW_REMOTE_FORWARD.load(Ordering::Relaxed)
}

/// How long an accepted-but-unpaired inbound connection stays parked before it
/// is dropped (bounds a client that never opens the matching data channel).
const PARK_TIMEOUT: Duration = Duration::from_secs(30);

/// Ceiling on inbound connections parked at once across all listeners (bounds
/// memory against an accept flood on an idle client).
const MAX_PARKED: usize = 128;

/// An accepted inbound connection awaiting its paired data channel. `conn_id`
/// binds it to the control channel's connection so another connection cannot
/// claim it by guessing a `conn_ref`.
struct ParkedConn {
    conn_id: u64,
    tcp: TcpStream,
}

/// Inbound sockets accepted on remote-forward listeners, keyed by a globally
/// unique `conn_ref`, awaiting their client-opened data channel. Held only for
/// brief map ops (never across the byte pump), so a `tokio::sync::Mutex` guard
/// is never parked across the forward's `.await`s.
static PARKED: LazyLock<Mutex<HashMap<u64, ParkedConn>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_CONN_REF: AtomicU64 = AtomicU64::new(1);

/// Park an accepted inbound socket, returning its `conn_ref`, or `None` when the
/// park table is full (the caller drops the socket). A timeout task evicts the
/// entry if the client never opens its data channel, so a parked socket cannot
/// leak indefinitely.
async fn park_conn(conn_id: u64, tcp: TcpStream) -> Option<u64> {
    let conn_ref = NEXT_CONN_REF.fetch_add(1, Ordering::Relaxed);
    {
        let mut parked = PARKED.lock().await;
        if parked.len() >= MAX_PARKED {
            return None;
        }
        parked.insert(conn_ref, ParkedConn { conn_id, tcp });
    }
    tokio::spawn(async move {
        tokio::time::sleep(PARK_TIMEOUT).await;
        if PARKED.lock().await.remove(&conn_ref).is_some() {
            warn!(%conn_ref, "remote-forward parked connection expired unpaired");
        }
    });
    Some(conn_ref)
}

/// Reclaim a parked inbound socket for `conn_ref`, but only if it belongs to
/// `conn_id` (a different connection cannot hijack a pending socket). `None` if
/// unknown, expired, or owned by another connection.
async fn take_conn(conn_id: u64, conn_ref: u64) -> Option<TcpStream> {
    let mut parked = PARKED.lock().await;
    match parked.get(&conn_ref) {
        Some(p) if p.conn_id == conn_id => parked.remove(&conn_ref).map(|p| p.tcp),
        _ => None,
    }
}

/// Whether a remote-forward bind request passes the gate's bind policy: the port
/// must be unprivileged (>= 1024) and every resolved address must be loopback.
/// Pure, so the policy is unit-testable without DNS or a real bind.
pub(crate) fn remote_bind_allowed(port: u16, addrs: &[SocketAddr]) -> bool {
    port >= 1024 && !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_loopback())
}

/// Serve a `RemoteForwardListen` control channel: enforce the gate, bind a
/// loopback listener at `bind:port`, and for each inbound accept park the socket
/// and signal the client with `Accepted { conn_ref }`. The channel stays open
/// for the listener's lifetime and ends when the client closes it (recv EOF) or
/// the listener errors. No stream is ever server-initiated: the server only
/// sends `Accepted` down this already-open, client-opened channel.
pub(crate) async fn serve_remote_forward_listen(
    mut send: SendHalf,
    reader: FrameReader,
    conn_id: u64,
    bind: String,
    port: u16,
    allow_remote_forward: bool,
) -> Result<()> {
    if !allow_remote_forward {
        warn!(%port, "remote-forward listen refused: remote forwarding disabled");
        return send.finish().await.map_err(Into::into);
    }
    // Resolve, then require the gate policy (loopback-only, unprivileged port).
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((bind.as_str(), port)).await {
        Ok(it) => it.collect(),
        Err(e) => {
            warn!(%bind, %port, error = %e, "remote-forward listen refused: resolve failed");
            return send.finish().await.map_err(Into::into);
        }
    };
    if !remote_bind_allowed(port, &addrs) {
        warn!(%bind, %port, "remote-forward listen refused: non-loopback bind or privileged port");
        return send.finish().await.map_err(Into::into);
    }
    // Bind only an address already verified loopback + unprivileged.
    let listener = match TcpListener::bind(addrs[0]).await {
        Ok(l) => l,
        Err(e) => {
            warn!(addr = %addrs[0], error = %e, "remote-forward listen refused: bind failed");
            return send.finish().await.map_err(Into::into);
        }
    };
    info!(addr = %addrs[0], "remote-forward listener bound");

    // The control channel carries no client→server frames; the reader is watched
    // only for the client hanging up (recv EOF), which stops the listener.
    let mut frames = spawn_frame_reader(reader);
    loop {
        tokio::select! {
            accept = listener.accept() => match accept {
                Ok((tcp, peer)) => {
                    let Some(conn_ref) = park_conn(conn_id, tcp).await else {
                        warn!(%peer, "remote-forward accept dropped: park table full");
                        continue;
                    };
                    info!(%conn_ref, %peer, "remote-forward inbound accepted");
                    let sig = quish_proto::AcceptedSignal { conn_ref };
                    if !send_msg(&mut send, &sig).await? {
                        let _ = take_conn(conn_id, conn_ref).await; // client hung up
                        break;
                    }
                }
                Err(e) => {
                    warn!(error = %e, "remote-forward accept failed");
                    break;
                }
            },
            msg = frames.recv() => {
                if msg.is_none() {
                    break; // client closed the control channel
                }
                // control channel carries no client→server frames; ignore
            }
        }
    }
    send.finish().await.map_err(Into::into)
}

/// Serve a `RemoteForwardData` channel: reclaim the parked inbound socket for
/// `conn_ref` (scoped to this connection) and bridge it to the H3 channel,
/// reusing the `-L` forward pump. The channel closes without bridging when the
/// `conn_ref` is unknown, expired, or belongs to another connection.
pub(crate) async fn serve_remote_forward_data(
    mut send: SendHalf,
    reader: FrameReader,
    conn_id: u64,
    conn_ref: u64,
) -> Result<()> {
    let Some(tcp) = take_conn(conn_id, conn_ref).await else {
        warn!(%conn_ref, "remote-forward data channel: no parked socket (expired or forged)");
        return send.finish().await.map_err(Into::into);
    };
    info!(%conn_ref, "remote-forward data channel paired");
    pump_forward(&mut send, reader, tcp).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn sa(ip: IpAddr) -> SocketAddr {
        SocketAddr::new(ip, 8080)
    }

    #[test]
    fn remote_bind_allows_loopback_unprivileged() {
        assert!(remote_bind_allowed(
            8080,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
        assert!(remote_bind_allowed(
            1024,
            &[sa(IpAddr::V6(Ipv6Addr::LOCALHOST))]
        ));
    }

    #[test]
    fn remote_bind_refuses_privileged_port() {
        assert!(!remote_bind_allowed(
            1023,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
        assert!(!remote_bind_allowed(
            80,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
        assert!(!remote_bind_allowed(
            0,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
    }

    #[test]
    fn remote_bind_refuses_non_loopback() {
        assert!(!remote_bind_allowed(
            8080,
            &[sa(IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        ));
        assert!(!remote_bind_allowed(
            8080,
            &[sa(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))]
        ));
        // Any non-loopback address in the resolved set disqualifies the bind.
        assert!(!remote_bind_allowed(
            8080,
            &[
                sa(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                sa(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            ]
        ));
    }

    #[test]
    fn remote_bind_refuses_empty() {
        assert!(!remote_bind_allowed(8080, &[]));
    }
}
