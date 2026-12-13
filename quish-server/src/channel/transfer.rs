//! Filesystem access is local only in dev mode. Workers pump descriptors
//! provided by the monitor, never resolving client paths themselves.
use super::{
    FrameReader, Frames, Resources, SendHalf, descriptor, drain_chunks, drain_output, flush_writer,
    read_loop, with_frames, write_bytes,
};
use crate::ipc::Request;
use anyhow::Result;
use std::fs::File;
use std::io::{self, Write};
use tokio::sync::mpsc;

async fn no_input(mut frames: Frames) -> Result<()> {
    anyhow::ensure!(frames.recv().await?.is_none(), "unexpected channel input");
    Ok(())
}

pub(super) async fn download(
    resources: Resources<'_>,
    send: &mut SendHalf,
    reader: FrameReader,
    path: String,
) -> Result<i32> {
    with_frames(reader, |frames| async move {
        if let Resources::Monitor { client, conn_id } = resources {
            let (session, [out]) = client
                .spawn(Request::SpawnTransfer { conn_id, path })
                .await?;
            return session
                .complete(
                    no_input(frames),
                    drain_output(send, descriptor(out)?, None, false),
                )
                .await;
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
        let reader = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::os::unix::fs::OpenOptionsExt;
            let file = File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)?;
            if !file.metadata()?.file_type().is_file() {
                return Err(std::io::Error::other("not a regular file"));
            }
            read_loop(file, tx)
        });

        let drain = async {
            drain_chunks(send, rx).await?;
            Ok(i32::from(reader.await?.is_err()))
        };
        tokio::pin!(drain);
        tokio::select! {
            biased;
            result = no_input(frames) => { result?; drain.await }
            result = &mut drain => result,
        }
    })
    .await
}

pub(super) async fn upload(
    resources: Resources<'_>,
    reader: FrameReader,
    path: String,
    mode: u32,
) -> Result<i32> {
    with_frames(reader, |frames| async move {
        if let Resources::Monitor { client, conn_id } = resources {
            let (session, [stdin]) = client
                .spawn(Request::SpawnTransferWrite {
                    conn_id,
                    path,
                    mode,
                })
                .await?;
            let mut frames = frames;
            let upload = async move {
                let fd = descriptor(stdin)?;
                let mut upload = crate::upload::Input::default();
                while let Some(msg) = frames.recv().await? {
                    if let Some(data) = upload.push(msg)? {
                        write_bytes(&fd, &(data.len() as u32).to_be_bytes()).await?;
                        write_bytes(&fd, &data).await?;
                    }
                }
                write_bytes(&fd, &upload.commit()?).await?;
                Ok(())
            };
            return session.complete(std::future::pending(), upload).await;
        }
        let writer = tokio::task::spawn_blocking(move || {
            crate::publication::replace(&path, mode, |file| write_upload(file, frames))
        });
        Ok(i32::from(writer.await?.is_err()))
    })
    .await
}

pub(super) async fn mkdir(
    resources: Resources<'_>,
    reader: FrameReader,
    path: String,
    mode: u32,
) -> Result<i32> {
    with_frames(reader, |frames| async move {
        if let Resources::Monitor { client, conn_id } = resources {
            let (session, []) = client
                .spawn(Request::SpawnMkdir {
                    conn_id,
                    path,
                    mode,
                })
                .await?;
            return session
                .complete(std::future::pending(), no_input(frames))
                .await;
        }
        use std::os::unix::fs::DirBuilderExt;
        no_input(frames).await?;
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
        Ok(code)
    })
    .await
}

fn write_upload(mut writer: impl Write, mut frames: Frames) -> io::Result<()> {
    let mut upload = crate::upload::Input::default();
    while let Some(msg) = frames
        .0
        .blocking_recv()
        .ok_or(io::ErrorKind::UnexpectedEof)?
    {
        if let Some(data) = upload.push(msg)? {
            writer.write_all(&data)?;
        }
    }
    upload.finish()?;
    flush_writer(&mut writer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quish_proto::ChannelMessage;
    use std::io::Read;
    #[test]
    fn download_retries_interruption_but_preserves_file_eio_after_data() {
        struct Source(u8);

        impl Read for Source {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(io::ErrorKind::Interrupted.into()),
                    2 => {
                        buf[..3].copy_from_slice(b"abc");
                        Ok(3)
                    }
                    _ => Err(io::Error::from_raw_os_error(libc::EIO)),
                }
            }
        }

        let (tx, mut rx) = mpsc::channel(1);
        let err = read_loop(Source(0), tx).unwrap_err();
        assert_eq!(rx.try_recv().unwrap(), b"abc");
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
    }

    fn upload_input(end: Option<ChannelMessage>) -> Frames {
        let (tx, rx) = mpsc::channel(3);
        tx.try_send(Some(ChannelMessage::Data(b"abc".to_vec())))
            .unwrap();
        tx.try_send(Some(end.unwrap_or(ChannelMessage::UploadEnd { bytes: 3 })))
            .unwrap();
        tx.try_send(None).unwrap();
        Frames(rx)
    }

    #[test]
    fn upload_fails_after_partial_write() {
        let mut bytes = [0; 2];
        let err = write_upload(&mut bytes[..], upload_input(None)).unwrap_err();
        assert_eq!(&bytes, b"ab");
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn upload_flush_retries_interruption_then_reports_no_space() {
        struct Sink {
            data: Vec<u8>,
            interrupted: bool,
        }

        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Write::write(&mut self.data, buf)
            }

            fn flush(&mut self) -> io::Result<()> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            }
        }

        let mut sink = Sink {
            data: Vec::new(),
            interrupted: false,
        };
        let err = write_upload(&mut sink, upload_input(None)).unwrap_err();
        assert_eq!(sink.data, b"abc");
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
    }

    #[test]
    fn upload_rejects_non_data_after_valid_bytes() {
        let input = upload_input(Some(ChannelMessage::ExitStatus(0)));
        let err = write_upload(io::sink(), input).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn upload_cannot_finish_on_sender_loss() {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(Some(ChannelMessage::Data(b"abc".to_vec())))
            .unwrap();
        drop(tx);
        let mut bytes = Vec::new();
        let err = write_upload(&mut bytes, Frames(rx)).unwrap_err();
        assert_eq!(bytes, b"abc");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
