//! Foreground channel API. Only the authenticated owner can shut down a driver.

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use quish_proto::{Capabilities, ChannelMessage, ChannelOpen, FrameDecoder};
use tokio::{
    io::AsyncWriteExt,
    net::unix::{OwnedReadHalf, OwnedWriteHalf},
    sync::{mpsc, oneshot, watch},
    time::Instant,
};

pub type Channel = (ChannelWriter, ChannelReader, Capabilities);

pub trait Connection: Sync {
    fn open_channel(&self, open: &ChannelOpen) -> impl Future<Output = Result<Channel>> + Send;
    fn closed(&self) -> impl Future<Output = ()> + Send;
    fn admission(&self) -> &Admission;
}

/// A server-side expiry can precede the local deadline. Wake listeners but
/// leave already admitted channels alone.
#[derive(Clone)]
pub struct Admission {
    earliest: Instant,
    deadline: watch::Sender<Instant>,
}

impl Admission {
    pub fn new(earliest: Instant, deadline: Instant) -> Self {
        Self {
            earliest,
            deadline: watch::Sender::new(deadline),
        }
    }

    pub fn expire(&self) {
        self.deadline.send_replace(Instant::now());
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= *self.deadline.borrow()
    }

    pub fn remaining(&self) -> std::time::Duration {
        self.deadline
            .borrow()
            .saturating_duration_since(Instant::now())
    }

    pub async fn expired(&self) {
        let mut changes = self.deadline.subscribe();
        let deadline = *changes.borrow_and_update();
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {},
            _ = changes.changed() => {},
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

type SendHalf = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvHalf = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

// A queued FIN is explicit. Losing a queue without one means cancellation,
// never successful completion of an upload or download.
enum Output {
    Direct(Box<SendHalf>),
    Relay(mpsc::Sender<Option<Bytes>>, oneshot::Sender<()>),
    Unix(Option<OwnedWriteHalf>),
}

pub struct ChannelWriter {
    output: Option<Output>,
}

impl ChannelWriter {
    pub fn direct(send: SendHalf) -> Self {
        Self {
            output: Some(Output::Direct(Box::new(send))),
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
            Output::Direct(send) => send
                .send_data(frame)
                .await
                .context("transport interrupted while sending channel frame"),
            Output::Relay(tx, _) => tx
                .send(Some(frame))
                .await
                .context("relay interrupted while sending channel frame"),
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
                .await
                .context("transport interrupted while finishing channel send")?,
            Output::Relay(tx, _) => tx
                .send(None)
                .await
                .context("relay interrupted while finishing channel send")?,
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
            Some(Output::Direct(mut send)) => {
                send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED)
            }
            Some(Output::Relay(_, cancel)) => {
                let _ = cancel.send(());
            }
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

enum Input {
    Direct(RecvHalf, FrameDecoder),
    Relay(mpsc::Receiver<Result<Option<Bytes>>>),
    Unix(OwnedReadHalf),
}

/// Dropping the reader stops just this receive direction. Keep one dedicated
/// reader per channel: frame reads are not cancellation safe.
pub struct ChannelReader(Input);

impl ChannelReader {
    pub fn direct(recv: RecvHalf) -> Self {
        Self(Input::Direct(recv, FrameDecoder::default()))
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
            Input::Relay(rx) => rx
                .recv()
                .await
                .context("relay lost before FIN; outcome unknown")?,
            Input::Unix(stream) => match local::read(stream)
                .await
                .context("relay lost before FIN; outcome unknown")?
            {
                local::Frame::Data(frame) => Ok(Some(frame.slice(quish_proto::LEN_PREFIX..))),
                local::Frame::Fin => Ok(None),
                local::Frame::Reset => anyhow::bail!("remote channel reset; outcome unknown"),
            },
            Input::Direct(recv, decoder) => loop {
                if let Some(body) = decoder
                    .next_frame()
                    .context("protocol error: invalid frame")?
                {
                    return Ok(Some(body));
                }
                match recv
                    .recv_data()
                    .await
                    .context("transport interrupted while receiving channel data")?
                {
                    Some(chunk) => decoder.feed(chunk),
                    None => {
                        decoder
                            .finish()
                            .context("protocol error: truncated frame")?;
                        // DATA may end at trailers; wait for actual stream FIN.
                        recv.recv_trailers()
                            .await
                            .context("transport interrupted while finishing channel receive")?;
                        return Ok(None);
                    }
                }
            },
        }
    }
}

/// Per-channel Unix socket framing. Ordinary frames retain their quish prefix;
/// two lengths that cannot encode a channel message mark directional shutdown.
/// Socket EOF is never a clean FIN.
pub mod local {
    use std::{io, time::Duration};

    use anyhow::{Context, Result, ensure};
    use bytes::Bytes;
    use quish_proto::{
        Capabilities, ChannelMessage, ChannelOpen, DataFrame, LEN_PREFIX, decode, parse_len,
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt},
        net::UnixStream,
        time::timeout,
    };

    use super::{Channel, ChannelReader, ChannelWriter, Input, Output};

    pub const FIN: u32 = 0;
    pub const RESET: u32 = u32::MAX;

    pub enum Frame {
        Data(Bytes),
        Fin,
        Reset,
    }

    pub fn channel(stream: UnixStream, caps: Capabilities) -> Channel {
        let (rx, tx) = stream.into_split();
        (
            ChannelWriter {
                output: Some(Output::Unix(Some(tx))),
            },
            ChannelReader(Input::Unix(rx)),
            caps,
        )
    }

    /// Client input ends at UploadEnd or StdinEof. Exec signals remain legal.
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
                                | ChannelOpen::WriteFile { .. }
                                | ChannelOpen::Forward { .. }
                                | ChannelOpen::RemoteForwardData { .. }
                        )
                }
                Some(2..=127) => match (open, decode::<ChannelMessage>(body)?) {
                    (ChannelOpen::Shell { .. }, ChannelMessage::Resize { .. })
                    | (ChannelOpen::Exec { .. }, ChannelMessage::Signal(_)) => true,
                    (ChannelOpen::Exec { .. }, ChannelMessage::StdinEof)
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

    /// Keep the prefix so the master can pass a complete frame directly to H3.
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
                &[7],          // unknown tag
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
            let upload = ChannelOpen::WriteFile {
                path: "out".into(),
                mode: 0o600,
            };
            let listener = ChannelOpen::RemoteForwardListen {
                bind: "127.0.0.1".into(),
                port: 8080,
            };
            for (msg, allowed) in [
                (ChannelMessage::Signal(Signal::Int), &exec),
                (ChannelMessage::StdinEof, &exec),
                (ChannelMessage::Resize { cols: 90, rows: 32 }, &shell),
                (ChannelMessage::UploadEnd { bytes: 42 }, &upload),
            ] {
                let frame = encode(&msg).unwrap();
                for open in [&exec, &shell, &upload, &listener] {
                    assert_eq!(
                        validate(open, &frame[LEN_PREFIX..]).is_ok(),
                        open == allowed
                    );
                }
            }
            let frame = DataFrame::Data(b"abc").encode().unwrap();
            let body = &frame[LEN_PREFIX..];
            for open in [
                &exec,
                &shell,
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

/// Typed local handoff. The owner drives each accepted request independently;
/// only the open handshake shares a queue. No credentials or local resources
/// cross this boundary.
pub struct Relay {
    opens: mpsc::Sender<RelayRequest>,
    admission: Admission,
}

pub struct RelayRequest {
    open: ChannelOpen,
    reply: oneshot::Sender<Result<Channel>>,
}

impl Relay {
    pub fn new(admission: Admission) -> (Self, mpsc::Receiver<RelayRequest>) {
        let (opens, incoming) = mpsc::channel(16);
        (Self { opens, admission }, incoming)
    }
}

impl Connection for Relay {
    fn admission(&self) -> &Admission {
        &self.admission
    }

    async fn closed(&self) {
        self.opens.closed().await;
    }

    async fn open_channel(&self, open: &ChannelOpen) -> Result<Channel> {
        let slot = self
            .opens
            .reserve()
            .await
            .context("relay closed before channel open")?;
        ensure!(!self.admission.is_expired(), "login expired");
        let (reply, result) = oneshot::channel();
        slot.send(RelayRequest {
            open: open.clone(),
            reply,
        });
        result
            .await
            .context("relay lost during channel open; outcome unknown")?
    }
}

impl RelayRequest {
    pub async fn serve(mut self, connection: &impl Connection) -> Result<()> {
        let result = tokio::select! {
            biased;
            _ = self.reply.closed() => return Ok(()),
            result = connection.open_channel(&self.open) => result,
        };
        let (mut writer, mut reader, caps) = match result {
            Ok(channel) => channel,
            Err(error) => {
                let _ = self.reply.send(Err(error));
                return Ok(());
            }
        };
        let (tx, mut outgoing) = mpsc::channel(2);
        let (incoming, rx) = mpsc::channel(2);
        let (cancel, cancelled) = oneshot::channel();
        let channel = (
            ChannelWriter {
                output: Some(Output::Relay(tx, cancel)),
            },
            ChannelReader(Input::Relay(rx)),
            caps,
        );
        if self.reply.send(Ok(channel)).is_err() {
            return Ok(());
        }
        let up = async move {
            while let Some(frame) = outgoing.recv().await {
                match frame {
                    Some(frame) => writer.send_frame(frame).await?,
                    None => return writer.finish().await,
                }
            }
            Ok(())
        };
        // A reset can interrupt a blocked send even when its queue is full.
        // On normal FIN the cancel sender drops without signalling.
        let up = async move {
            tokio::select! {
                biased;
                Ok(()) = cancelled => Ok(()),
                result = up => result,
            }
        };
        let down = async move {
            // Cancel the whole dedicated pump, never resume a partial frame read.
            let pump = async {
                loop {
                    let frame = reader.next_frame().await;
                    let last = !matches!(frame, Ok(Some(_)));
                    if incoming.send(frame).await.is_err() || last {
                        return;
                    }
                }
            };
            tokio::select! {
                _ = incoming.closed() => {},
                _ = pump => {},
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }
}
