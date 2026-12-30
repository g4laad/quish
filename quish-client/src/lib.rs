//! Foreground channel API. Only the authenticated owner can shut down a driver.

use anyhow::{Context, Result};
use bytes::Bytes;
use quish_proto::{Capabilities, ChannelMessage, ChannelOpen, FrameDecoder, ResetCode};
use quish_webtransport::{RecvStream, SendStream, ShortQueue, StreamError};
use tokio::{
    io::AsyncWriteExt,
    net::unix::{OwnedReadHalf, OwnedWriteHalf},
    sync::watch,
    time::Instant,
};

pub type Channel = (ChannelWriter, ChannelReader);

pub trait Connection: Sync {
    fn open_channel(&self, open: &ChannelOpen) -> impl Future<Output = Result<Channel>> + Send;
    /// Like `open_channel`, for work that can also wait until another channel of
    /// ours is done. Fails with [`NoRoom`] rather than take a place on a shared
    /// login that others may need. Nothing was sent then.
    fn open_extra(&self, open: &ChannelOpen) -> impl Future<Output = Result<Channel>> + Send {
        self.open_channel(open)
    }
    /// Transport loss cancels work. A draining session only ends admission.
    fn closed(&self) -> impl Future<Output = ()> + Send;
    fn admission(&self) -> &Admission;
    /// What the server supports. Check it before opening a channel that not every
    /// server knows: an older one just drops such a request.
    fn capabilities(&self) -> Capabilities;
}

/// A server-side expiry can precede the local deadline. Wake listeners but
/// leave already admitted channels alone.
#[derive(Clone)]
pub struct Admission {
    earliest: Instant,
    deadline: Instant,
    stopped: watch::Sender<bool>,
}

impl Admission {
    pub fn new(earliest: Instant, deadline: Instant) -> Self {
        Self::with_stop(earliest, deadline, watch::Sender::new(false))
    }

    pub fn with_stop(earliest: Instant, deadline: Instant, stopped: watch::Sender<bool>) -> Self {
        Self {
            earliest,
            deadline,
            stopped,
        }
    }

    pub fn expire(&self) {
        self.stopped.send_replace(true);
    }

    pub fn is_expired(&self) -> bool {
        *self.stopped.borrow() || Instant::now() >= self.deadline
    }

    pub fn remaining(&self) -> std::time::Duration {
        if *self.stopped.borrow() {
            std::time::Duration::ZERO
        } else {
            self.deadline.saturating_duration_since(Instant::now())
        }
    }

    pub async fn expired(&self) {
        let mut changes = self.stopped.subscribe();
        tokio::select! {
            _ = tokio::time::sleep_until(self.deadline) => {},
            _ = changes.wait_for(|stopped| *stopped) => {},
        }
    }

    pub fn error(&self, interrupted: &'static str) -> &'static str {
        if Instant::now() >= self.earliest || self.is_expired() {
            "login expired"
        } else {
            interrupted
        }
    }
}

enum Output {
    Direct(SendStream),
    Unix(Option<OwnedWriteHalf>),
}

pub struct ChannelWriter {
    output: Option<Output>,
    queue: Option<ShortQueue>,
}

impl ChannelWriter {
    pub fn direct(send: SendStream) -> Self {
        Self {
            output: Some(Output::Direct(send)),
            queue: None,
        }
    }

    /// For a channel that carries another connection. While it is open, the whole
    /// connection to the server queues little.
    pub fn keep_queue_short(&mut self) {
        if let Some(Output::Direct(send)) = &self.output {
            self.queue = Some(send.short_queue());
        }
    }

    pub fn finished(&self) -> bool {
        self.output.is_none()
    }

    pub async fn send(&mut self, frame: &impl serde::Serialize) -> Result<()> {
        self.send_frame(Bytes::from(quish_proto::encode(frame)?))
            .await
    }

    pub async fn send_data(&mut self, data: &[u8]) -> Result<()> {
        self.send_frame(quish_proto::DataFrame::Data(data).encode()?)
            .await
    }

    pub async fn send_frame(&mut self, frame: Bytes) -> Result<()> {
        match self
            .output
            .as_mut()
            .context("channel send already finished")?
        {
            Output::Direct(send) => {
                if let Some(queue) = &self.queue {
                    queue.refresh();
                }
                send.send(frame)
                    .await
                    .context("transport interrupted while sending channel frame")
            }
            Output::Unix(slot) => {
                // A cancelled write may have sent a partial frame. Close the
                // socket direction rather than appending a reset to its body.
                let mut stream = slot.take().context("interrupted local channel write")?;
                stream.write_all(&frame).await?;
                *slot = Some(stream);
                Ok(())
            }
        }
    }

    pub async fn finish(&mut self) -> Result<()> {
        match self
            .output
            .as_mut()
            .context("channel send already finished")?
        {
            Output::Direct(send) => send
                .finish()
                .context("transport interrupted while finishing channel send")?,
            Output::Unix(slot) => {
                let mut stream = slot.take().context("interrupted local channel write")?;
                stream.write_u32(local::FIN).await?;
                // Keep the socket alive until the reader also goes away.
                stream.forget();
            }
        }
        self.output = None;
        Ok(())
    }

    /// Quinn otherwise finishes on drop, which could commit a partial upload.
    pub fn cancel(&mut self) {
        match self.output.take() {
            Some(Output::Direct(mut send)) => send.reset(ResetCode::Cancelled.into()),
            Some(Output::Unix(Some(stream))) => {
                // Drop cannot wait for capacity. A short write or a full
                // socket closes the channel without ever signalling FIN.
                if matches!(
                    stream.try_write(&local::RESET.to_be_bytes()),
                    Ok(quish_proto::LEN_PREFIX)
                ) {
                    stream.forget();
                }
            }
            Some(Output::Unix(None)) | None => {}
        }
    }
}

impl Drop for ChannelWriter {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Definitive refusal before any remote work, even though the stream opened.
#[derive(Debug)]
pub struct LoginExpired;

impl std::fmt::Display for LoginExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("login expired")
    }
}

/// See [`Connection::open_extra`].
#[derive(Debug)]
pub struct NoRoom;

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no room for another channel")
    }
}

enum Input {
    Direct(RecvStream, FrameDecoder, Option<Admission>),
    Unix(OwnedReadHalf),
}

/// Dropping the reader stops just this receive direction. Keep one dedicated
/// reader per channel: frame reads are not cancellation safe.
pub struct ChannelReader(Input);

impl ChannelReader {
    pub fn direct(recv: RecvStream, admission: Admission) -> Self {
        Self(Input::Direct(
            recv,
            FrameDecoder::default(),
            Some(admission),
        ))
    }

    pub async fn next(&mut self) -> Result<Option<ChannelMessage>> {
        self.next_frame()
            .await?
            .map(|body| {
                quish_proto::decode(&body).context("protocol error: invalid channel message")
            })
            .transpose()
    }

    /// A frame body without its length prefix, or None only after clean FIN.
    pub async fn next_frame(&mut self) -> Result<Option<Bytes>> {
        match &mut self.0 {
            Input::Unix(stream) => match local::read(stream)
                .await
                .context("relay lost before FIN; outcome unknown")?
            {
                local::Frame::Data(frame) => Ok(Some(frame.slice(quish_proto::LEN_PREFIX..))),
                local::Frame::Fin => Ok(None),
                local::Frame::Expired => Err(anyhow::Error::msg(LoginExpired)),
                local::Frame::Reset => anyhow::bail!("remote channel reset; outcome unknown"),
            },
            Input::Direct(recv, decoder, admission) => loop {
                if let Some(body) = decoder
                    .next_frame()
                    .context("protocol error: invalid frame")?
                {
                    // A server that already sent output cannot later claim
                    // that the operation was never admitted.
                    *admission = None;
                    return Ok(Some(body));
                }
                match recv.recv().await {
                    Ok(Some(chunk)) => decoder.feed(chunk),
                    Ok(None) => {
                        decoder
                            .finish()
                            .context("protocol error: truncated frame")?;
                        return Ok(None);
                    }
                    Err(StreamError::Reset(Some(code))) if code == ResetCode::Expired as u32 => {
                        admission
                            .as_ref()
                            .context("admission refusal after channel output")?
                            .expire();
                        return Err(anyhow::Error::msg(LoginExpired));
                    }
                    Err(StreamError::Reset(Some(code))) if code == ResetCode::Denied as u32 => {
                        anyhow::bail!("server refused the channel; log in again");
                    }
                    Err(error) => {
                        return Err(error)
                            .context("transport interrupted while receiving channel data");
                    }
                }
            },
        }
    }
}

/// Per-channel Unix socket framing. Ordinary frames retain their quish prefix;
/// reserved lengths carry directional shutdown or a definitive admission refusal.
/// Socket EOF is never a clean FIN.
pub mod local {
    use std::{io, time::Duration};

    use anyhow::{Context, Result, ensure};
    use bytes::Bytes;
    use quish_proto::{ChannelMessage, ChannelOpen, DataFrame, LEN_PREFIX, decode, parse_len};
    use tokio::{
        io::{AsyncRead, AsyncReadExt},
        net::UnixStream,
        time::timeout,
    };

    use super::{Channel, ChannelReader, ChannelWriter, Input, Output};

    pub const FIN: u32 = 0;
    pub const RESET: u32 = u32::MAX;
    pub const EXPIRED: u32 = u32::MAX - 1;

    pub enum Frame {
        Data(Bytes),
        Fin,
        Reset,
        Expired,
    }

    pub fn channel(stream: UnixStream) -> Channel {
        let (rx, tx) = stream.into_split();
        (
            ChannelWriter {
                output: Some(Output::Unix(Some(tx))),
                queue: None,
            },
            ChannelReader(Input::Unix(rx)),
        )
    }

    /// Application EOF stops data but preserves cancellation and exec signals.
    #[derive(Default)]
    pub struct InputState {
        ended: bool,
    }

    impl InputState {
        pub fn validate(&mut self, open: &ChannelOpen, body: &[u8]) -> Result<()> {
            // Postcard tags 0 and 1 carry bytes. Only route single-byte control
            // tags to the owned decoder: an overlong data tag must not allocate.
            let allowed = match body.first() {
                Some(0 | 1) => {
                    !self.ended
                        && matches!(decode::<DataFrame<'_>>(body)?, DataFrame::Data(_))
                        && matches!(
                            open,
                            ChannelOpen::Shell { .. }
                                | ChannelOpen::Exec { .. }
                                | ChannelOpen::ExecTerminal { .. }
                                | ChannelOpen::WriteFile { .. }
                                | ChannelOpen::Forward { .. }
                                | ChannelOpen::RemoteForwardData { .. }
                                | ChannelOpen::Jump { .. }
                        )
                }
                Some(2..=127) => match (open, decode::<ChannelMessage>(body)?) {
                    (
                        ChannelOpen::Shell { .. } | ChannelOpen::ExecTerminal { .. },
                        ChannelMessage::Resize { .. },
                    )
                    | (ChannelOpen::Exec { .. }, ChannelMessage::Signal(_)) => true,
                    (ChannelOpen::Exec { .. }, ChannelMessage::StdinEof)
                    | (
                        ChannelOpen::Forward { .. } | ChannelOpen::RemoteForwardData { .. },
                        ChannelMessage::ForwardEof,
                    )
                    | (ChannelOpen::WriteFile { .. }, ChannelMessage::UploadEnd { .. }) => {
                        !std::mem::replace(&mut self.ended, true)
                    }
                    _ => false,
                },
                _ => false,
            };
            ensure!(allowed, "invalid client message for local channel");
            Ok(())
        }
    }

    /// Keep the prefix so the master can pass a complete frame on unchanged.
    /// Any read error (including timeout) is terminal for this socket.
    pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
        read_with_timeout(stream, Duration::from_secs(5)).await
    }

    async fn read_with_timeout(
        stream: &mut (impl AsyncRead + Unpin),
        deadline: Duration,
    ) -> Result<Frame> {
        // A quiet channel may stay open indefinitely. Once a frame starts,
        // trickling bytes must not extend its deadline.
        let mut prefix = [0; LEN_PREFIX];
        let n = stream.read(&mut prefix).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        timeout(deadline, async {
            stream.read_exact(&mut prefix[n..]).await?;
            match u32::from_be_bytes(prefix) {
                FIN => return Ok(Frame::Fin),
                RESET => return Ok(Frame::Reset),
                EXPIRED => return Ok(Frame::Expired),
                _ => {}
            }
            let size = parse_len(prefix)?;
            let end = LEN_PREFIX + size;
            let mut frame = Vec::with_capacity(LEN_PREFIX + size.min(8192));
            frame.extend_from_slice(&prefix);
            let mut body = stream.take(size as u64);
            while frame.len() < end {
                // Grow only after filling the previous allocation, never
                // reserving the full cap on the strength of a prefix alone.
                if frame.len() == frame.capacity() {
                    frame.reserve_exact(frame.len().min(end - frame.len()));
                }
                if body.read_buf(&mut frame).await? == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
            }
            Ok(Frame::Data(Bytes::from(frame)))
        })
        .await
        .context("incomplete local channel frame")?
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use quish_proto::{MAX_FRAME_LEN, Signal, encode};
        use tokio::io::{AsyncWriteExt, duplex};

        fn validate(open: &ChannelOpen, body: &[u8]) -> Result<()> {
            InputState::default().validate(open, body)
        }

        #[test]
        fn eof_allows_signals_but_not_more_stdin() {
            let open = ChannelOpen::Exec {
                command: "cat".into(),
            };
            let mut input = InputState::default();
            let eof = encode(&ChannelMessage::StdinEof).unwrap();
            input.validate(&open, &eof[LEN_PREFIX..]).unwrap();
            let signal = encode(&ChannelMessage::Signal(Signal::Int)).unwrap();
            input.validate(&open, &signal[LEN_PREFIX..]).unwrap();
            assert!(input.validate(&open, &eof[LEN_PREFIX..]).is_err());
            assert!(input.validate(&open, &[0, 0]).is_err());
        }

        #[test]
        fn forward_eof_is_single_use_and_ends_input() {
            for open in [
                ChannelOpen::Forward {
                    host: "localhost".into(),
                    port: 80,
                },
                ChannelOpen::RemoteForwardData { conn_ref: 1 },
            ] {
                let mut input = InputState::default();
                let eof = encode(&ChannelMessage::ForwardEof).unwrap();
                input.validate(&open, &eof[LEN_PREFIX..]).unwrap();
                assert!(input.validate(&open, &eof[LEN_PREFIX..]).is_err());
                assert!(input.validate(&open, &[0, 0]).is_err());
            }
        }

        #[tokio::test]
        async fn truncated_frames_are_not_fin() {
            let frame = DataFrame::Data(b"test").encode().unwrap();
            for end in 0..frame.len() {
                let result = read(&mut &frame[..end]).await;
                assert!(result.is_err(), "accepted {end} bytes");
            }
        }

        #[tokio::test]
        async fn oversized_prefix_fails_before_reading_body() {
            let prefix = (MAX_FRAME_LEN as u32 + 1).to_be_bytes();
            let result = read(&mut prefix.as_slice()).await;
            assert!(matches!(result, Err(e) if e.is::<quish_proto::CodecError>()));
        }

        #[tokio::test]
        async fn full_size_frame_preserves_following_shutdown() {
            let frame = DataFrame::Data(&vec![42; MAX_FRAME_LEN - 4])
                .encode()
                .unwrap();
            let fin = FIN.to_be_bytes();
            let mut stream = frame.as_ref().chain(fin.as_slice());
            assert!(matches!(read(&mut stream).await.unwrap(), Frame::Data(b) if b == frame));
            assert!(matches!(read(&mut stream).await.unwrap(), Frame::Fin));
        }

        #[tokio::test]
        async fn deadline_applies_to_partial_prefix_and_body_but_not_idle() {
            for partial in [&[0][..], &[0, 0, 0, 2, 0]] {
                let (mut tx, mut rx) = duplex(16);
                let mut pending = std::pin::pin!(read_with_timeout(&mut rx, Duration::ZERO));
                assert!(
                    timeout(Duration::from_millis(5), &mut pending)
                        .await
                        .is_err()
                );
                tx.write_all(partial).await.unwrap();
                let result = timeout(Duration::from_secs(1), pending).await.unwrap();
                assert!(matches!(result, Err(e) if e.is::<tokio::time::error::Elapsed>()));
            }
        }

        #[test]
        fn rejects_malformed_and_server_only_messages() {
            let exec = ChannelOpen::Exec {
                command: "cat".into(),
            };
            for body in [
                &[][..],
                &[8],          // unknown tag
                &[0, 2, 1],    // short data
                &[0, 0, 1],    // trailing data
                &[0x80, 0, 0], // overlong data tag
                &[4, 3],       // unknown signal
                &[6, 0],       // trailing control bytes
            ] {
                assert!(validate(&exec, body).is_err(), "accepted {body:?}");
            }
            for msg in [
                ChannelMessage::DataErr(vec![1]),
                ChannelMessage::ExitStatus(0),
            ] {
                assert!(validate(&exec, &encode(&msg).unwrap()[LEN_PREFIX..]).is_err());
            }
        }

        #[test]
        fn only_accepts_input_for_the_open_channel() {
            let exec = ChannelOpen::Exec {
                command: "cat".into(),
            };
            let shell = ChannelOpen::Shell {
                term: "xterm".into(),
                cols: 80,
                rows: 24,
            };
            let terminal = ChannelOpen::ExecTerminal {
                command: "vi".into(),
                term: "xterm".into(),
                cols: 80,
                rows: 24,
            };
            let upload = ChannelOpen::WriteFile {
                path: "out".into(),
                mode: 0o600,
            };
            let listener = ChannelOpen::RemoteForwardListen {
                bind: "127.0.0.1".into(),
                port: 8080,
            };
            for (msg, allowed) in [
                (ChannelMessage::Signal(Signal::Int), &[&exec][..]),
                (ChannelMessage::StdinEof, &[&exec]),
                (
                    ChannelMessage::Resize { cols: 90, rows: 32 },
                    &[&shell, &terminal],
                ),
                (ChannelMessage::UploadEnd { bytes: 42 }, &[&upload]),
            ] {
                let frame = encode(&msg).unwrap();
                for open in [&exec, &shell, &terminal, &upload, &listener] {
                    assert_eq!(
                        validate(open, &frame[LEN_PREFIX..]).is_ok(),
                        allowed.contains(&open)
                    );
                }
            }
            let frame = DataFrame::Data(b"abc").encode().unwrap();
            let body = &frame[LEN_PREFIX..];
            for open in [
                &exec,
                &shell,
                &terminal,
                &upload,
                &ChannelOpen::Forward {
                    host: "127.0.0.1".into(),
                    port: 8080,
                },
                &ChannelOpen::RemoteForwardData { conn_ref: 1 },
            ] {
                validate(open, body).unwrap();
            }
            assert!(validate(&listener, body).is_err());
        }
    }
}
