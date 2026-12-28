//! File transfers. The helpers do all file access as the user; this side only
//! pumps their descriptors and never resolves client paths.
use super::{
    FrameReader, Frames, Output, Resources, descriptor, drain_file, with_frames, write_bytes,
};
use crate::ipc::Request;
use anyhow::Result;
use quish_webtransport::SendStream;

fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
}

async fn no_input(mut frames: Frames) -> Result<()> {
    anyhow::ensure!(frames.recv().await?.is_none(), "unexpected channel input");
    Ok(())
}

pub(super) async fn download(
    resources: Resources<'_>,
    send: &mut SendStream,
    reader: FrameReader,
    path: String,
) -> Result<i32> {
    with_frames(reader, |frames| async move {
        let grant = resources.grant;
        let request = Request::SpawnTransfer { grant, path };
        let (session, [out]) = resources.spawn(request).await?;
        session
            .complete(
                no_input(frames),
                drain_file(Output::File(send), descriptor(out)?),
            )
            .await
    })
    .await
}

pub(super) async fn upload(
    resources: Resources<'_>,
    reader: FrameReader,
    path: String,
    mode: u32,
) -> Result<i32> {
    with_frames(reader, |mut frames| async move {
        let grant = resources.grant;
        let request = Request::SpawnTransferWrite { grant, path, mode };
        let (session, [stdin]) = resources.spawn(request).await?;
        let mut committed = false;
        let upload = async {
            let result = async {
                let fd = descriptor(stdin)?;
                let mut upload = crate::upload::Input::default();
                while let Some(msg) = frames.recv().await? {
                    if let Some(data) = upload.push(msg)? {
                        write_bytes(&fd, &(data.len() as u32).to_be_bytes()).await?;
                        write_bytes(&fd, &data).await?;
                    }
                }
                write_bytes(&fd, &upload.commit()?).await?;
                anyhow::Ok(())
            }
            .await;
            match result {
                // The helper gave up early. Report its exit status.
                Err(e) if is_broken_pipe(&e) => Ok(()),
                result => {
                    committed = result.is_ok();
                    result
                }
            }
        };
        let code = session.complete(std::future::pending(), upload).await?;
        anyhow::ensure!(
            committed || code != 0,
            "upload helper succeeded without the whole file"
        );
        Ok(code)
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
        let grant = resources.grant;
        let request = Request::SpawnMkdir { grant, path, mode };
        let (session, []) = resources.spawn(request).await?;
        session
            .complete(std::future::pending(), no_input(frames))
            .await
    })
    .await
}
