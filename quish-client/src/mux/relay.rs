//! One authorized socket per channel. Only the open and its reply need a
//! local codec; channel traffic keeps the original length-prefixed bodies.

use std::{pin::Pin, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use bytes::Buf;
use quish_client::{Admission, Channel, ChannelReader, ChannelWriter, Connection, local};
use quish_proto::{Capabilities, ChannelOpen, LEN_PREFIX};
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
    dial: Box<dyn Fn() -> Dial + Send + Sync>,
    closed: watch::Receiver<bool>,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Opened {
        upload_end: bool,
        exec_stdin_eof: bool,
    },
    Failed {
        expired: bool,
        message: String,
    },
}

async fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let local::Frame::Data(frame) = local::read(stream).await? else {
        bail!("unexpected shutdown during channel open");
    };
    Ok(quish_proto::decode(&frame[LEN_PREFIX..])?)
}

impl Shared {
    pub(crate) fn new(
        admission: Admission,
        dial: impl Fn() -> Dial + Send + Sync + 'static,
        closed: watch::Receiver<bool>,
    ) -> Self {
        Self {
            admission,
            dial: Box::new(dial),
            closed,
        }
    }

    async fn open(&self, open: &ChannelOpen) -> Result<Channel> {
        ensure!(!self.admission.is_expired(), "login expired");
        let request = quish_proto::encode(open)?;
        let mut stream = (self.dial)().await?;
        let reply = async {
            stream.write_all(&request).await?;
            receive::<Reply>(&mut stream).await
        }
        .await
        .context("master lost during channel open; outcome unknown")?;
        match reply {
            Reply::Failed { expired, message } => {
                if expired {
                    self.admission.expire();
                }
                bail!("{message}");
            }
            Reply::Opened {
                upload_end,
                exec_stdin_eof,
            } => {
                ensure!(
                    upload_end || !matches!(open, ChannelOpen::WriteFile { .. }),
                    "master did not negotiate transactional uploads"
                );
                Ok(local::channel(
                    stream,
                    Capabilities {
                        upload_end,
                        exec_stdin_eof,
                    },
                ))
            }
        }
    }
}

impl Connection for Shared {
    fn admission(&self) -> &Admission {
        &self.admission
    }

    async fn closed(&self) {
        let _ = self.closed.clone().wait_for(|closed| *closed).await;
    }

    async fn open_channel(&self, open: &ChannelOpen) -> Result<Channel> {
        tokio::select! {
            biased;
            _ = self.closed() => bail!("master closed during channel open; outcome unknown"),
            result = self.open(open) => result,
        }
    }
}

pub(crate) async fn serve(mut stream: UnixStream, conn: &impl Connection) -> Result<()> {
    let open = timeout(Duration::from_secs(5), receive::<ChannelOpen>(&mut stream))
        .await
        .context("incomplete local channel open")??;
    // The foreground must wait for capability negotiation. Until then any
    // input, including EOF, abandons the pending CONNECT.
    let result = tokio::select! {
        biased;
        _ = stream.read_u8() => bail!("local channel interrupted during open"),
        result = conn.open_channel(&open) => result,
    };
    let (writer, reader, caps) = match result {
        Ok(channel) => channel,
        Err(error) => {
            // Expiry can race a send failure. Stop further admission without
            // replacing a possibly ambiguous outcome with a rejection.
            let reply = Reply::Failed {
                expired: conn.admission().is_expired(),
                message: error.to_string(),
            };
            stream.write_all(&quish_proto::encode(&reply)?).await?;
            return Ok(());
        }
    };
    let reply = Reply::Opened {
        upload_end: caps.upload_end,
        exec_stdin_eof: caps.exec_stdin_eof,
    };
    stream.write_all(&quish_proto::encode(&reply)?).await?;
    bridge(stream, writer, reader).await
}

async fn bridge(
    mut stream: UnixStream,
    mut writer: ChannelWriter,
    mut reader: ChannelReader,
) -> Result<()> {
    let (mut rx, mut tx) = stream.split();
    let down = async move {
        loop {
            match reader.next_frame().await {
                Ok(Some(body)) => {
                    ensure!(!body.is_empty(), "empty channel message");
                    let prefix = (body.len() as u32).to_be_bytes();
                    tx.write_all_buf(&mut Buf::chain(prefix.as_slice(), body))
                        .await?;
                }
                Ok(None) => {
                    tx.write_u32(local::FIN).await?;
                    return Ok(());
                }
                Err(error) => {
                    tx.write_u32(local::RESET).await?;
                    return Err(error);
                }
            }
        }
    };
    tokio::pin!(down);
    {
        let up = async {
            loop {
                match local::read(&mut rx).await? {
                    local::Frame::Data(frame) => writer.send_frame(frame).await?,
                    local::Frame::Fin => return writer.finish().await,
                    local::Frame::Reset => {
                        writer.cancel();
                        return Ok(());
                    }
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
    use quish_proto::ChannelMessage;

    #[tokio::test]
    async fn reset_is_not_upload_fin_and_does_not_discard_the_reply() -> Result<()> {
        let (client, master) = UnixStream::pair()?;
        let (outbound, server) = UnixStream::pair()?;
        let (mut input, mut output, _) = local::channel(client, Capabilities::default());
        let (writer, reader, _) = local::channel(outbound, Capabilities::default());
        let (mut reply, mut request, _) = local::channel(server, Capabilities::default());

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
            tokio::try_join!(bridge(master, writer, reader), exchange)
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn lost_socket_after_status_does_not_confirm_publication() -> Result<()> {
        let (client, mut master) = UnixStream::pair()?;
        let (_, mut reader, _) = local::channel(client, Capabilities::default());
        master
            .write_all(&quish_proto::encode(&ChannelMessage::ExitStatus(0))?)
            .await?;
        master.shutdown().await?;
        assert_eq!(reader.next().await?, Some(ChannelMessage::ExitStatus(0)));
        assert!(reader.next().await.is_err());
        Ok(())
    }
}
