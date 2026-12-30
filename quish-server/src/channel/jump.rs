//! Jumps to other servers. A helper that runs as the user resolves the name and owns
//! the sockets. This side only passes bytes between it and the client.
use super::transfer::is_broken_pipe;
use super::{
    FrameReader, Resources, descriptor, read_output, send_frame, with_frames, write_bytes,
};
use crate::ipc::Request;
use anyhow::{Result, bail};
use quish_proto::{ChannelMessage, DataFrame, JumpError};
use quish_webtransport::SendStream;

pub(super) async fn run(
    resources: Resources<'_>,
    send: &mut SendStream,
    reader: FrameReader,
    host: String,
    port: u16,
) -> Result<i32> {
    let queue = send.short_queue();
    with_frames(reader, |mut frames| async move {
        let grant = resources.grant;
        let request = Request::SpawnJump { grant, host, port };
        let (session, [stdin, stdout]) = match resources.spawn(request).await {
            Err(error) if error.is::<crate::worker::NotAllowed>() => {
                return Ok(JumpError::NotAllowed as i32);
            }
            spawned => spawned?,
        };
        let to_target = async {
            // Closing it tells the helper that the client is done.
            let fd = descriptor(stdin)?;
            while let Some(message) = frames.recv().await? {
                let ChannelMessage::Data(data) = message else {
                    bail!("unexpected jump input");
                };
                match write_bytes(&fd, &data).await.map_err(anyhow::Error::from) {
                    // The helper gave up. Its exit status says why.
                    Err(error) if is_broken_pipe(&error) => return Ok(()),
                    result => result?,
                }
            }
            Ok(())
        };
        let to_client = async {
            let fd = descriptor(stdout)?;
            // As much as the pipe holds: the more packets in one go, the better.
            let mut buf = vec![0; 60 * 1024];
            loop {
                match read_output(Some(&fd), &mut buf).await? {
                    0 => return Ok(()),
                    n => {
                        queue.refresh();
                        send_frame(send, DataFrame::Data(&buf[..n]).encode()?).await?;
                    }
                }
            }
        };
        session.complete(to_target, to_client).await
    })
    .await
}
