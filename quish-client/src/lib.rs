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
    use anyhow::Result;
    use bytes::Bytes;
    use quish_proto::{Capabilities, LEN_PREFIX, parse_len};
    use tokio::{
        io::{AsyncRead, AsyncReadExt},
        net::UnixStream,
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

    /// Keep the prefix so the master can pass a complete frame directly to H3.
    pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
        let len = match stream.read_u32().await? {
            FIN => return Ok(Frame::Fin),
            RESET => return Ok(Frame::Reset),
            len => len,
        };
        let prefix = len.to_be_bytes();
        let size = parse_len(prefix)?;
        let mut frame = vec![0; LEN_PREFIX + size];
        frame[..LEN_PREFIX].copy_from_slice(&prefix);
        stream.read_exact(&mut frame[LEN_PREFIX..]).await?;
        Ok(Frame::Data(Bytes::from(frame)))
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
