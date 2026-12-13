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
use tokio::sync::{Semaphore, mpsc, oneshot};

// Eight 8 KiB chunks of read-ahead per dev download. Uploads already have
// the supervised frame queue; don't add another queue in front of the file.
const DOWNLOAD_QUEUE: usize = 8;

// Limit the process's dev filesystem jobs, not just concurrent awaiters:
// cancelling an async channel cannot interrupt a syscall already in progress.
async fn local_io(work: impl FnOnce() -> io::Result<()> + Send + 'static) -> Result<i32> {
    static SLOTS: Semaphore = Semaphore::const_new(8);
    let permit = SLOTS.acquire().await?;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await?;
    Ok(i32::from(result.is_err()))
}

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
        let (tx, rx) = mpsc::channel::<Vec<u8>>(DOWNLOAD_QUEUE);
        let reader = local_io(move || {
            use std::os::unix::fs::OpenOptionsExt;
            let file = File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)?;
            if !file.metadata()?.file_type().is_file() {
                return Err(io::Error::other("not a regular file"));
            }
            read_loop(file, tx)
        });

        let drain = async {
            let (code, ()) = tokio::try_join!(reader, drain_chunks(send, rx))?;
            Ok(code)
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
        // Dropping the reader stops new input but doesn't discard frames
        // already queued, which may even include the validated FIN.
        let (cancel, _owner) = oneshot::channel::<()>();
        local_io(move || {
            crate::publication::replace(&path, mode, |file| {
                write_upload(file, frames, || cancel.is_closed())
            })
        })
        .await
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
        local_io(move || {
            let path = std::path::Path::new(&path);
            match std::fs::DirBuilder::new().mode(mode).create(path) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
                result => result,
            }
        })
        .await
    })
    .await
}

fn write_upload(
    mut writer: impl Write,
    mut frames: Frames,
    cancelled: impl Fn() -> bool,
) -> io::Result<()> {
    let mut upload = crate::upload::Input::default();
    while let Some(msg) = frames
        .0
        .blocking_recv()
        .ok_or(io::ErrorKind::UnexpectedEof)?
    {
        if cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if let Some(data) = upload.push(msg)? {
            writer.write_all(&data)?;
        }
    }
    upload.finish()?;
    flush_writer(&mut writer)?;
    if cancelled() {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use quish_proto::ChannelMessage;
    use std::io::Read;
    use std::time::{Duration, Instant};

    /// Run each queue size separately under libmemusage with `--exact`.
    /// Only the sink sleeps; the reader runs the normal blocking file pump.
    fn measure_slow_sink(depth: usize) {
        const BYTES: u64 = 4 * 1024 * 1024;
        let (tx, mut rx) = mpsc::channel(depth);
        let start = Instant::now();
        let reader = std::thread::spawn(move || read_loop(io::repeat(7).take(BYTES), tx));
        let mut bytes = 0;
        let mut peak = 0;
        let mut buffers = 0;
        while let Some(chunk) = rx.blocking_recv() {
            peak = peak.max((rx.len() + 1) * chunk.capacity());
            buffers += 1;
            bytes += chunk.len() as u64;
            std::thread::sleep(Duration::from_micros(125));
        }
        reader.join().unwrap().unwrap();
        assert_eq!(bytes, BYTES);
        eprintln!(
            "depth {depth}: {:.2} MiB/s, {buffers} payload allocations, {peak} peak queued + sink bytes",
            BYTES as f64 / (1024.0 * 1024.0) / start.elapsed().as_secs_f64()
        );
    }

    #[test]
    #[ignore]
    fn slow_sink_baseline() {
        measure_slow_sink(64);
    }

    #[test]
    #[ignore]
    fn slow_sink() {
        measure_slow_sink(DOWNLOAD_QUEUE);
    }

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

    #[tokio::test]
    async fn cancellation_during_write_discards_queued_fin_and_preserves_destination() {
        struct BlockedFile<'a> {
            file: &'a mut File,
            entered: Option<oneshot::Sender<()>>,
            resume: std::sync::mpsc::Receiver<()>,
        }

        impl Write for BlockedFile<'_> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let n = self.file.write(data)?;
                if let Some(entered) = self.entered.take() {
                    entered.send(()).unwrap();
                    self.resume.recv_timeout(Duration::from_secs(2)).unwrap();
                }
                Ok(n)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.file.flush()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dest");
        std::fs::write(&path, b"old").unwrap();
        let dest = path.clone();
        let (entered, blocked) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let (cancel, owner) = oneshot::channel::<()>();
        let task = tokio::spawn(local_io(move || {
            crate::publication::replace(dest.to_str().unwrap(), 0o600, |file| {
                let writer = BlockedFile {
                    file,
                    entered: Some(entered),
                    resume,
                };
                write_upload(writer, upload_input(None), || cancel.is_closed())
            })
        }));
        tokio::time::timeout(Duration::from_secs(2), blocked)
            .await
            .unwrap()
            .unwrap();
        drop(owner);
        release.send(()).unwrap();
        assert_eq!(task.await.unwrap().unwrap(), 1);
        assert_eq!(std::fs::read(path).unwrap(), b"old");
    }

    #[test]
    fn upload_fails_after_partial_write() {
        let mut bytes = [0; 2];
        let err = write_upload(&mut bytes[..], upload_input(None), || false).unwrap_err();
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
        let err = write_upload(&mut sink, upload_input(None), || false).unwrap_err();
        assert_eq!(sink.data, b"abc");
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
    }

    #[test]
    fn upload_rejects_non_data_after_valid_bytes() {
        let input = upload_input(Some(ChannelMessage::ExitStatus(0)));
        let err = write_upload(io::sink(), input, || false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn upload_cannot_finish_on_sender_loss() {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(Some(ChannelMessage::Data(b"abc".to_vec())))
            .unwrap();
        drop(tx);
        let mut bytes = Vec::new();
        let err = write_upload(&mut bytes, Frames(rx), || false).unwrap_err();
        assert_eq!(bytes, b"abc");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
