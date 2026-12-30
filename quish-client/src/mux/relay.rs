//! One authorized socket per channel. Only the open and its reply need a
//! local codec; channel traffic keeps the original length-prefixed bodies.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{
    HANDSHAKE,
    admission::{Claims, Limits, Listener},
    wire,
};

use anyhow::{Context, Result, bail, ensure};
use bytes::Buf;
use quish_client::{Admission, Channel, ChannelReader, ChannelWriter, Connection, NoRoom, local};
use quish_proto::{Capabilities, ChannelMessage, ChannelOpen, LEN_PREFIX};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::watch,
    time::timeout,
};

type Dial = Pin<Box<dyn Future<Output = Result<UnixStream>> + Send>>;

pub(crate) struct Shared {
    admission: Admission,
    capabilities: Capabilities,
    dial: Box<dyn Fn() -> Dial + Send + Sync>,
    closed: watch::Receiver<bool>,
}

/// The master's answer to a `ChannelOpen`, after `wire::Reply` let the socket in.
#[derive(Serialize, Deserialize)]
enum OpenReply {
    Opened,
    Rejected {
        expired: bool,
        message: String,
    },
    Unknown,
    /// Only for an extra channel, which is not worth the place it would take.
    NoRoom,
}

/// What the master is asked to open, and whether that can wait.
type OpenRequest = (ChannelOpen, bool);

async fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let local::Frame::Data(frame) = local::read(stream).await? else {
        bail!("unexpected shutdown during channel open");
    };
    Ok(quish_proto::decode(&frame[LEN_PREFIX..])?)
}

impl Shared {
    pub(crate) fn new(
        admission: Admission,
        capabilities: Capabilities,
        dial: impl Fn() -> Dial + Send + Sync + 'static,
        closed: watch::Receiver<bool>,
    ) -> Self {
        Self {
            admission,
            capabilities,
            dial: Box::new(dial),
            closed,
        }
    }

    async fn open(&self, open: &ChannelOpen, extra: bool) -> Result<Channel> {
        ensure!(!self.admission.is_expired(), "login expired");
        let request = quish_proto::encode(&(open, extra))?;
        let mut stream = match (self.dial)().await {
            // The master may not have cleaned up our last channel yet, so it still
            // counts. If the master is gone, our other channels say so.
            Err(error) if extra => return Err(error.context(NoRoom)),
            dialed => dialed?,
        };
        let reply = async {
            stream.write_all(&request).await?;
            receive::<OpenReply>(&mut stream).await
        }
        .await
        .context("master lost during channel open; outcome unknown")?;
        match reply {
            OpenReply::Unknown => bail!("sending ChannelOpen; outcome unknown"),
            OpenReply::Rejected { expired, message } => {
                if expired {
                    self.admission.expire();
                }
                bail!("channel open rejected: {message}");
            }
            OpenReply::NoRoom => Err(anyhow::Error::msg(NoRoom)),
            OpenReply::Opened => Ok(local::channel(stream)),
        }
    }

    async fn open_or_close(&self, open: &ChannelOpen, extra: bool) -> Result<Channel> {
        tokio::select! {
            biased;
            _ = self.closed() => bail!("master closed during channel open; outcome unknown"),
            result = self.open(open, extra) => result,
        }
    }
}

impl Connection for Shared {
    fn admission(&self) -> &Admission {
        &self.admission
    }

    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    async fn closed(&self) {
        let _ = self.closed.clone().wait_for(|closed| *closed).await;
    }

    async fn open_channel(&self, open: &ChannelOpen) -> Result<Channel> {
        self.open_or_close(open, false).await
    }

    async fn open_extra(&self, open: &ChannelOpen) -> Result<Channel> {
        self.open_or_close(open, true).await
    }
}

pub(super) async fn serve(
    mut stream: UnixStream,
    conn: &impl Connection,
    limits: &Limits,
    claims: &Claims,
    sequence: u64,
) -> Result<()> {
    wire::send(&mut stream, &wire::Reply::Ok).await?;
    let (open, extra) = timeout(HANDSHAKE, receive::<OpenRequest>(&mut stream))
        .await
        .context("incomplete local channel open")??;
    let admit = async {
        let permit = if extra {
            limits.admit_extra().context(NoRoom)?
        } else {
            limits.admit(&open).await?
        };
        if let ChannelOpen::RemoteForwardData { conn_ref } = open {
            claims.take(conn_ref)?;
        }
        let channel = conn.open_channel(&open).await?;
        Ok::<_, anyhow::Error>((permit, channel))
    };
    // The foreground waits for the reply. Until then any input, including EOF,
    // abandons the pending channel.
    let result = tokio::select! {
        biased;
        _ = stream.read_u8() => bail!("local channel interrupted during open"),
        result = admit => result,
    };
    let (_permit, (writer, reader)) = match result {
        Ok(channel) => channel,
        Err(error) => {
            // Expiry can race a send failure. Stop further admission without
            // replacing a possibly ambiguous outcome with a rejection.
            let reply = if error.is::<crate::connection::OpenOutcomeUnknown>() {
                OpenReply::Unknown
            } else if error.is::<NoRoom>() {
                OpenReply::NoRoom
            } else {
                OpenReply::Rejected {
                    expired: conn.admission().is_expired(),
                    message: error.to_string(),
                }
            };
            stream.write_all(&quish_proto::encode(&reply)?).await?;
            return Ok(());
        }
    };
    stream
        .write_all(&quish_proto::encode(&OpenReply::Opened)?)
        .await?;
    let listener =
        matches!(open, ChannelOpen::RemoteForwardListen { .. }).then(|| claims.listener(sequence));
    bridge(stream, writer, reader, &open, listener).await
}

async fn bridge(
    mut stream: UnixStream,
    mut writer: ChannelWriter,
    mut reader: ChannelReader,
    open: &ChannelOpen,
    listener: Option<Listener<'_>>,
) -> Result<()> {
    let (mut rx, mut tx) = stream.split();
    let upload_failed = AtomicBool::new(false);
    let mut confirmed = false;
    let down = async {
        loop {
            match reader.next_frame().await {
                Ok(Some(body)) => {
                    ensure!(!body.is_empty(), "empty channel message");
                    if let Some(listener) = &listener {
                        let signal = quish_proto::decode::<quish_proto::AcceptedSignal>(&body)?;
                        if !listener.accepted(signal.conn_ref)? {
                            tracing::debug!("too many waiting remote-forward connections");
                            continue;
                        }
                    }
                    if matches!(open, ChannelOpen::WriteFile { .. }) {
                        confirmed = quish_proto::decode::<ChannelMessage>(&body)?
                            == ChannelMessage::ExitStatus(0);
                    }
                    let prefix = (body.len() as u32).to_be_bytes();
                    tx.write_all_buf(&mut Buf::chain(prefix.as_slice(), body))
                        .await?;
                }
                Ok(None) => {
                    // Success and FIN cannot confirm an interrupted upload.
                    // Anything else is a refusal that the client must see.
                    if confirmed && upload_failed.load(Ordering::Relaxed) {
                        tx.write_u32(local::RESET).await?;
                        bail!("upload interrupted before FIN");
                    }
                    tx.write_u32(local::FIN).await?;
                    return Ok(());
                }
                Err(error) => {
                    let marker = if error.is::<quish_client::LoginExpired>() {
                        local::EXPIRED
                    } else {
                        local::RESET
                    };
                    tx.write_u32(marker).await?;
                    return Err(error);
                }
            }
        }
    };
    tokio::pin!(down);
    {
        let up = async {
            let mut input = local::InputState::default();
            loop {
                let frame = local::read(&mut rx).await?;
                let fin = matches!(frame, local::Frame::Fin);
                let result = match frame {
                    local::Frame::Data(frame) => {
                        input.validate(open, &frame[LEN_PREFIX..])?;
                        if writer.finished() {
                            continue;
                        }
                        writer.send_frame(frame).await
                    }
                    local::Frame::Fin if !writer.finished() => writer.finish().await,
                    local::Frame::Fin => return Ok(()),
                    local::Frame::Expired => bail!("unexpected client expiry"),
                    local::Frame::Reset => {
                        writer.cancel();
                        return Ok(());
                    }
                };
                if let Err(error) = result {
                    match open {
                        // A short-lived command can stop accepting stdin before
                        // its status and FIN reach the reader.
                        ChannelOpen::Shell { .. }
                        | ChannelOpen::Exec { .. }
                        | ChannelOpen::ExecTerminal { .. } => {}
                        // STOP_SENDING can precede the reset that reports expiry.
                        // Drain local input until the reply or client cancellation.
                        ChannelOpen::WriteFile { .. } => {
                            upload_failed.store(true, Ordering::Relaxed);
                        }
                        _ => return Err(error),
                    }
                    writer.cancel();
                }
                if fin {
                    return Ok(());
                }
            }
        };
        tokio::pin!(up);
        tokio::select! {
            result = &mut up => result?,
            result = &mut down => {
                result?;
                return up.await;
            }
        }
    }
    // A client FIN only closes its input. Keep delivering output, but stop
    // even a silent remote command when the client drops its reader too.
    let mut extra = [0];
    tokio::select! {
        result = &mut down => result,
        result = rx.read(&mut extra) => {
            ensure!(result? == 0, "unexpected input after channel shutdown");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn reset_is_not_upload_fin_and_does_not_discard_the_reply() -> Result<()> {
        let (client, master) = UnixStream::pair()?;
        let (outbound, server) = UnixStream::pair()?;
        let (mut input, mut output) = local::channel(client);
        let (writer, reader) = local::channel(outbound);
        let (mut reply, mut request) = local::channel(server);

        let exchange = async {
            input.send_data(b"partial").await?;
            input.cancel();
            assert_eq!(
                request.next().await?,
                Some(ChannelMessage::Data(b"partial".to_vec()))
            );
            assert!(request.next().await.is_err());
            reply.send(&ChannelMessage::ExitStatus(1)).await?;
            reply.finish().await?;
            assert_eq!(output.next().await?, Some(ChannelMessage::ExitStatus(1)));
            assert_eq!(output.next().await?, None);
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(2), async {
            let open = ChannelOpen::WriteFile {
                path: "dst".into(),
                mode: 0o600,
            };
            tokio::try_join!(bridge(master, writer, reader, &open, None), exchange)
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn a_burst_of_connections_does_not_end_the_remote_listener() -> Result<()> {
        let (client, master) = UnixStream::pair()?;
        let (outbound, server) = UnixStream::pair()?;
        let (_input, mut output) = local::channel(client);
        let (writer, reader) = local::channel(outbound);
        let (mut remote, _request) = local::channel(server);
        let claims = Claims::default();
        let open = ChannelOpen::RemoteForwardListen {
            bind: "127.0.0.1".into(),
            port: 8080,
        };
        // Another listener of the same command leaves room for one more.
        let busy = claims.listener(2);
        for conn_ref in 1..128 {
            assert!(busy.accepted(conn_ref)?);
        }
        let exchange = async {
            for conn_ref in [1000, 1001, 1002] {
                let signal = quish_proto::AcceptedSignal { conn_ref };
                remote.send(&signal).await?;
            }
            remote.finish().await?;
            let body = output.next_frame().await?.context("listener ended")?;
            let signal = quish_proto::decode::<quish_proto::AcceptedSignal>(&body)?;
            assert_eq!(signal.conn_ref, 1000);
            // The others are gone, but the listener ended only when asked to.
            assert!(output.next_frame().await?.is_none());
            Ok::<_, anyhow::Error>(())
        };
        let listener = Some(claims.listener(1));
        timeout(Duration::from_secs(2), async {
            tokio::select! {
                biased;
                result = exchange => result,
                result = bridge(master, writer, reader, &open, listener) => {
                    bail!("listener ended: {result:?}")
                }
            }
        })
        .await?
    }

    #[tokio::test]
    async fn lost_socket_after_status_does_not_confirm_publication() -> Result<()> {
        let (client, mut master) = UnixStream::pair()?;
        let (_, mut reader) = local::channel(client);
        master
            .write_all(&quish_proto::encode(&ChannelMessage::ExitStatus(0))?)
            .await?;
        master.shutdown().await?;
        assert_eq!(reader.next().await?, Some(ChannelMessage::ExitStatus(0)));
        assert!(reader.next().await.is_err());
        Ok(())
    }
}
