//! `quish cp` — scp-style file/folder transfer.
//!
//! Exactly one of SRC/DST is a remote `[user@]host:path` spec; the other is a
//! local path. A remote SRC downloads (into a directory or at a chosen name); a
//! local file SRC uploads; a local directory SRC uploads recursively (creating
//! remote directories as the authenticated user via `MkDir`). Each transfer op
//! opens its own channel on the one authenticated session.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use tokio::sync::mpsc;
use tokio::task::{JoinHandle, spawn_blocking};

use anyhow::{Context, Result, bail};
use quish_proto::{ChannelMessage, ChannelOpen};

use crate::{
    mux,
    signals::{Ended, interruptible},
};
use quish_client::{ChannelWriter, Connection};

mod progress;
use progress::Progress;

#[derive(clap::Args, Debug)]
pub(crate) struct CpArgs {
    #[command(flatten)]
    mux: mux::Options,
    /// Hide terminal progress and totals. Errors still go to stderr.
    #[arg(short, long)]
    quiet: bool,
    /// Source: a local path, or `[user@]host:path` (remote).
    pub(crate) src: OsString,
    /// Destination: a local path, or `[user@]host:path` (remote).
    /// A trailing '/' means "into that directory".
    pub(crate) dst: OsString,
    /// OpenSSH composite, ECDSA P-384 or Ed25519 private key (else password auth).
    #[arg(short, long)]
    pub(crate) identity: Option<std::path::PathBuf>,
    /// Server UDP port. [default: host block `port`, else 4433]
    #[arg(short = 'P', long)]
    pub(crate) port: Option<u16>,
    /// Secret HTTP/3 connect path. [default: host block `path`, else /quish]
    #[arg(long)]
    pub(crate) connect_path: Option<String>,
}

/// One side of a `quish cp` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CpSpec {
    Local(PathBuf),
    Remote {
        user: Option<String>,
        host: String,
        path: String,
    },
}

/// scp's rule: a spec is remote iff a `:` appears before the first `/`.
/// `[v6]:path` brackets an IPv6 host; `user@` may prefix the host.
fn parse_cp_spec(spec: impl AsRef<OsStr>) -> Result<CpSpec> {
    let spec = spec.as_ref();
    let Some(s) = spec.to_str() else {
        let prefix = spec
            .as_bytes()
            .split(|&b| b == b'/')
            .next()
            .unwrap_or_default();
        if prefix.contains(&b':') {
            bail!("remote spec {spec:?} must be UTF-8; choose a different remote name");
        }
        return Ok(CpSpec::Local(spec.into()));
    };
    // Candidate `user@` split: the first '@' that comes before the first ':' and
    // before the first '/'. An '@' after either is part of the host/path.
    let first_colon = s.find(':');
    let first_slash = s.find('/');
    let (user, rest) = match s.find('@') {
        Some(at) if first_colon.is_none_or(|c| at < c) && first_slash.is_none_or(|sl| at < sl) => {
            (Some(s[..at].to_string()), &s[at + 1..])
        }
        _ => (None, s),
    };

    if let Some(after_bracket) = rest.strip_prefix('[') {
        // Bracketed IPv6 host: `[host]:path`.
        let close = after_bracket
            .find(']')
            .with_context(|| format!("unterminated '[' in remote spec: {s}"))?;
        let host = &after_bracket[..close];
        if host.is_empty() {
            bail!("empty host in remote spec: {s}");
        }
        let path = after_bracket[close + 1..]
            .strip_prefix(':')
            .with_context(|| format!("expected ':' after ']' in remote spec: {s}"))?;
        return Ok(CpSpec::Remote {
            user,
            host: host.to_string(),
            path: path.to_string(),
        });
    }

    // Non-bracketed: remote iff a ':' occurs before the first '/'.
    match rest.find(':') {
        Some(colon) if !rest[..colon].contains('/') => {
            let host = &rest[..colon];
            if host.is_empty() {
                bail!("empty host in remote spec: {s}");
            }
            Ok(CpSpec::Remote {
                user,
                host: host.to_string(),
                path: rest[colon + 1..].to_string(),
            })
        }
        // No colon, or a '/' before it: the whole original spec is local.
        _ => Ok(CpSpec::Local(s.into())),
    }
}

/// Local landing path for a download: `dst` itself, or `dst/<basename of
/// remote>` when dst names an existing dir or ends with '/'. Errors when the
/// remote path has no basename (trailing '/' — directories can't download).
fn resolve_local_dst(dst: impl AsRef<Path>, dst_is_dir: bool, remote: &str) -> Result<PathBuf> {
    let dst = dst.as_ref();
    if dst_is_dir || dst.as_os_str().as_bytes().ends_with(b"/") {
        let base = remote_basename(remote).context("cannot download a directory")?;
        Ok(dst.join(base))
    } else {
        Ok(dst.to_owned())
    }
}

/// Publishing renames over the destination, which would replace a device or
/// FIFO with a file (as root, even `/dev/null`) instead of writing to it.
fn check_replaceable(dst: &Path) -> Result<()> {
    match dst.symlink_metadata() {
        Ok(meta) if meta.is_file() || meta.is_symlink() => Ok(()),
        Ok(_) => bail!("refusing to replace {dst:?}: not a regular file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("checking local destination {dst:?}")),
    }
}

/// Remote landing path for an upload: `dst` itself, or `dst/<src_name>` when
/// dst is empty, ".", "..", or ends with '/'.
pub(crate) fn resolve_remote_dst(dst: &str, src_name: &str) -> String {
    if dst.is_empty() {
        src_name.to_string()
    } else if dst.ends_with('/') {
        format!("{dst}{src_name}")
    } else if dst == "." || dst == ".." {
        format!("{dst}/{src_name}")
    } else {
        dst.to_string()
    }
}

/// The name `local` gets inside a remote directory. Like `cp -r .`, `.` keeps its
/// name and so copies its contents. Any other path without a final name (`..`)
/// must not reach the server as is: it would leave the destination directory.
fn source_name(local: &Path) -> Result<PathBuf> {
    if let Some(name) = local.file_name() {
        return Ok(name.into());
    }
    if local.components().all(|c| c == Component::CurDir) {
        return Ok(local.into());
    }
    let real = local
        .canonicalize()
        .with_context(|| format!("resolving local source {local:?}"))?;
    real.file_name()
        .map(PathBuf::from)
        .with_context(|| format!("{local:?} has no name to copy it under; name the destination"))
}

/// Last path segment of a remote (Unix-style) path, or `None` when empty (the
/// path ends with '/' or is itself empty).
fn remote_basename(remote: &str) -> Option<&str> {
    match remote.rsplit('/').next().unwrap_or("") {
        "" => None,
        base => Some(base),
    }
}

fn wire_path(path: &Path) -> Result<&str> {
    path.to_str().with_context(|| {
        format!("cannot upload {path:?}: remote names must be UTF-8; rename the entry")
    })
}

/// Resolve a cp remote spec (`user`/`host` + `--port`) through the config
/// aliases (the same merge matrix as the connect path), and compute the
/// identity chain (`-i` flag → block identity → `[defaults]` identity → none).
/// `--port` is `Option<u16>` so a missing flag lets a host block's `port` win,
/// with 4433 as the final fallback. `--connect-path` is `Option<String>` for the
/// same reason: a missing flag lets a host block's `path` win, with `/quish` as
/// the final fallback (identical to the connect path's `parse_target`).
fn resolve_cp_target(
    user: Option<String>,
    host: String,
    args: &CpArgs,
    cfg: &crate::config::ClientConfig,
) -> Result<(crate::Target, Option<std::path::PathBuf>)> {
    let raw = crate::RawTarget {
        user,
        host,
        port: args.port,
        path: args.connect_path.clone(),
    };
    let resolved = crate::resolve_target(raw, cfg)?;
    let identity = resolved.identity(args.identity.as_deref())?;
    Ok((resolved.target, identity))
}

/// Entry point from `main()`. Parses both specs, enforces exactly-one-remote
/// (before any network I/O), then downloads / uploads a file / uploads a tree.
/// Returns the process exit code (0, the first nonzero remote status, or 1 for
/// local/transport failures via `Err`).
pub(crate) async fn run_cp(args: CpArgs) -> Result<i32> {
    let mut progress = Progress::new(args.quiet);
    let result = copy(args, &mut progress).await;
    if let Err(error) = &result
        && let Some(ended) = error.downcast_ref::<Ended>()
    {
        progress.cancelled();
        return Ok(ended.status());
    }
    progress.clear();
    if matches!(result, Ok(0)) {
        progress.done();
    }
    result
}

async fn copy(args: CpArgs, progress: &mut Progress) -> Result<i32> {
    let src = parse_cp_spec(&args.src)?;
    let dst = parse_cp_spec(&args.dst)?;
    let cfg = spawn_blocking(crate::config::load).await??;

    match (src, dst) {
        (CpSpec::Remote { .. }, CpSpec::Remote { .. }) => {
            bail!("remote-to-remote copy is not supported")
        }
        (CpSpec::Local(_), CpSpec::Local(_)) => bail!("both paths are local; use cp(1)"),
        (
            CpSpec::Remote {
                user,
                host,
                path: remote,
            },
            CpSpec::Local(local),
        ) => {
            let options = args.mux.resolve(&host, &cfg);
            let (target, identity) = resolve_cp_target(user, host, &args, &cfg)?;
            let (remote, final_path) = spawn_blocking(move || -> Result<_> {
                let is_dir = local.is_dir();
                let final_path = resolve_local_dst(local, is_dir, &remote)?;
                check_replaceable(&final_path)?;
                Ok((remote, final_path))
            })
            .await??;
            mux::run(&target, identity.as_deref(), options, async |conn| {
                interruptible(download_one(conn, &remote, &final_path, progress)).await
            })
            .await
        }
        (
            CpSpec::Local(local),
            CpSpec::Remote {
                user,
                host,
                path: remote,
            },
        ) => {
            // Local source must exist before any network I/O.
            let (local, meta, remote) = spawn_blocking(move || -> Result<_> {
                let meta = local
                    .symlink_metadata()
                    .with_context(|| format!("cannot access local source {local:?}"))?;
                let into_directory = remote.is_empty()
                    || remote.ends_with('/')
                    || matches!(remote.as_str(), "." | "..");
                let remote = if into_directory {
                    resolve_remote_dst(&remote, wire_path(&source_name(&local)?)?)
                } else {
                    remote
                };
                Ok((local, meta, remote))
            })
            .await??;
            let options = args.mux.resolve(&host, &cfg);
            let (target, identity) = resolve_cp_target(user, host, &args, &cfg)?;
            mux::run(&target, identity.as_deref(), options, async |conn| {
                if meta.is_dir() {
                    let root_mode = meta.permissions().mode() & 0o777;
                    progress.start_tree();
                    interruptible(upload_tree(conn, local, &remote, root_mode, progress)).await
                } else {
                    interruptible(upload_one(conn, local, &remote, progress)).await
                }
            })
            .await
        }
    }
}

struct Entry {
    path: PathBuf,
    dir_mode: Option<u32>,
}

// Hand off a sorted directory at a time, not one blocking task per file.
// Dropping the walk discards pending siblings and schedules no more reads.
struct Walk {
    root: PathBuf,
    pending: Vec<Entry>,
}

impl Walk {
    async fn new(root: PathBuf) -> Result<Self> {
        let mut walk = Self {
            root,
            pending: Vec::new(),
        };
        walk.descend(PathBuf::new()).await?;
        Ok(walk)
    }

    async fn descend(&mut self, rel: PathBuf) -> Result<()> {
        let dir = self.root.join(&rel);
        let mut pending = std::mem::take(&mut self.pending);
        self.pending = spawn_blocking(move || -> Result<_> {
            let start = pending.len();
            let context = || format!("reading local directory {dir:?}");
            for entry in std::fs::read_dir(&dir).with_context(context)? {
                let entry = entry.with_context(context)?;
                let ty = entry
                    .file_type()
                    .with_context(|| format!("file type of {:?}", entry.path()))?;
                let dir_mode = if ty.is_dir() {
                    Some(
                        entry
                            .metadata()
                            .with_context(|| format!("metadata of {:?}", entry.path()))?
                            .permissions()
                            .mode()
                            & 0o777,
                    )
                } else if ty.is_file() {
                    None
                } else {
                    eprintln!("quish: skipping non-regular entry {:?}", entry.path());
                    continue;
                };
                let name = entry.file_name();
                let mut path = PathBuf::with_capacity(rel.as_os_str().len() + 1 + name.len());
                path.push(&rel);
                path.push(name);
                pending.push(Entry { path, dir_mode });
            }
            pending[start..].sort_unstable_by(|a, b| b.path.as_os_str().cmp(a.path.as_os_str()));
            Ok(pending)
        })
        .await??;
        Ok(())
    }
}

/// Download `remote` to `final_path` without exposing partial contents.
async fn download_one(
    conn: &impl Connection,
    remote: &str,
    final_path: &std::path::Path,
    progress: &mut Progress,
) -> Result<i32> {
    let open = ChannelOpen::ReadFile {
        path: remote.to_string(),
    };
    let (mut writer, mut reader) = conn
        .open_channel(&open)
        .await
        .with_context(|| format!("opening remote download {remote:?}"))?;
    writer
        .finish()
        .await
        .with_context(|| format!("requesting download {remote:?}"))?;

    progress.start("download", remote, None);
    let code = receive_download(
        async || {
            let message = reader.next().await?;
            if let Some(ChannelMessage::Data(data)) = &message {
                progress.advance(data.len());
            }
            Ok(message)
        },
        final_path,
    )
    .await
    .with_context(|| format!("download of {remote:?} to local file {final_path:?}"))?;
    progress.clear();
    Ok(remote_status("download", remote, code))
}

fn remote_status(operation: &str, remote: &str, code: i32) -> i32 {
    if code != 0 {
        eprintln!("quish: remote {operation} {remote:?} exited with status {code}");
    }
    code
}

// A closed queue aborts the transaction. Only validated status 0 + FIN
// authorizes publication. The blocking task owns cleanup even on cancellation.
enum Download {
    Data(Vec<u8>),
    Commit,
}

async fn receive_download(
    next: impl AsyncFnMut() -> Result<Option<ChannelMessage>>,
    final_path: &Path,
) -> Result<i32> {
    let path = final_path.to_owned();
    let (tx, rx) = mpsc::channel(2);
    let worker = spawn_blocking(move || -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent).context("staging download")?;
        if write_download(file.as_file_mut(), rx)? {
            // The destination may have changed during the transfer.
            check_replaceable(&path)?;
            file.persist(path)
                .map_err(|e| e.error)
                .context("publishing download")?;
        }
        Ok(())
    });
    let result = tokio::select! {
        result = receive_transfer(next, Some(&tx)) => result,
        _ = tx.closed() => Err(anyhow::anyhow!("download writer stopped")),
    };
    if matches!(result, Ok(0)) {
        // A failed send means the worker has its own error to report below.
        let _ = tx.send(Download::Commit).await;
    }
    drop(tx);
    worker.await??;
    result
}

fn write_download(file: &mut impl Write, mut rx: mpsc::Receiver<Download>) -> Result<bool> {
    while let Some(item) = rx.blocking_recv() {
        match item {
            Download::Data(data) => file.write_all(&data).context("writing download data")?,
            Download::Commit => loop {
                match file.flush() {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    result => return result.context("flushing download").map(|()| true),
                }
            },
        }
    }
    Ok(false)
}

/// Open a regular file without following a link or waiting for a FIFO.
fn open_source(local: &Path) -> Result<(File, std::fs::Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;

    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(local)
        .with_context(|| format!("opening local source {local:?}"))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading local metadata for {local:?}"))?;
    anyhow::ensure!(meta.is_file(), "{local:?} is not a regular file");
    Ok((file, meta))
}

/// An encoded `Data` frame and the number of file bytes in it.
type Chunk = (bytes::Bytes, usize);

/// Read until EOF, or until the upload stops. Returns the number of bytes read.
fn read_source(mut file: File, local: &Path, tx: &mpsc::Sender<Chunk>) -> Result<u64> {
    let mut buf = [0; 32 * 1024];
    let mut bytes = 0;
    while let Some(data) = crate::read_chunk(&mut file, &mut buf)
        .with_context(|| format!("reading local file {local:?}"))?
    {
        let frame = quish_proto::DataFrame::Data(data).encode()?;
        if tx.blocking_send((frame, data.len())).is_err() {
            break;
        }
        bytes += data.len() as u64;
    }
    Ok(bytes)
}

/// Send the whole file. Local failures are the outer error and end the upload at
/// once. Only a transport failure can be the other half of a pending refusal.
async fn send_source(
    writer: &mut ChannelWriter,
    mut rx: mpsc::Receiver<Chunk>,
    source: JoinHandle<Result<u64>>,
    remote: &str,
    progress: &mut Progress,
) -> Result<Result<()>> {
    while let Some((frame, len)) = rx.recv().await {
        if let Err(error) = writer
            .send_frame(frame)
            .await
            .with_context(|| format!("sending upload data for {remote:?}"))
        {
            return Ok(Err(error));
        }
        progress.advance(len);
    }
    let bytes = source.await??;
    Ok(writer
        .send(&ChannelMessage::UploadEnd { bytes })
        .await
        .with_context(|| format!("sending upload-end for {remote:?}")))
}

/// Upload the regular file `local` to `remote`, sending its mode (`& 0o777`) in
/// the `WriteFile` open and streaming its bytes as 32 KiB `Data` frames.
async fn upload_one(
    conn: &impl Connection,
    local: PathBuf,
    remote: &str,
    progress: &mut Progress,
) -> Result<i32> {
    let (file, meta, local) = spawn_blocking(move || -> Result<_> {
        let (file, meta) = open_source(&local)?;
        Ok((file, meta, local))
    })
    .await??;
    let open = ChannelOpen::WriteFile {
        path: remote.to_string(),
        mode: meta.permissions().mode() & 0o777,
    };
    let (mut writer, mut reader) = conn
        .open_channel(&open)
        .await
        .with_context(|| format!("opening remote upload {remote:?}"))?;

    let (tx, rx) = mpsc::channel(2);
    progress.start("upload", remote, Some(meta.len()));
    let source = spawn_blocking(move || read_source(file, &local, &tx));
    let refused = || {
        format!(
            "the server ended the upload of {remote:?} without a result; check the \
             destination's permissions and that the account may copy files"
        )
    };
    // Read a refusal even while upload data is blocked. Keep the same reader
    // through FIN; never restart a partial frame read.
    let response = receive_transfer(async || reader.next().await, None);
    tokio::pin!(response);
    let sent = tokio::select! {
        biased;
        result = &mut response => return match result {
            Ok(0) => bail!("upload status before request FIN"),
            Ok(code) => {
                progress.clear();
                Ok(remote_status("upload", remote, code))
            }
            Err(error) if error.is::<crate::NoStatus>() => Err(error.context(refused())),
            Err(error) => Err(error),
        },
        result = send_source(&mut writer, rx, source, remote, progress) => result?,
    };
    // Once FIN is attempted the server may publish even if its reply is lost.
    let unknown =
        || format!("upload outcome unknown for {remote:?}; check the destination before retrying");
    let sent = match sent {
        Ok(()) => {
            progress.awaiting_publication = true;
            writer.finish().await.with_context(unknown)
        }
        Err(error) => Err(error),
    };
    if sent.is_err() {
        writer.cancel();
    }
    // A refusal also stops the upload, and we may notice that first.
    let reply = match response.await {
        Err(error) if error.is::<quish_client::LoginExpired>() => {
            progress.awaiting_publication = false;
            return Err(error);
        }
        Err(error) if !progress.awaiting_publication && error.is::<crate::NoStatus>() => {
            return Err(error.context(refused()));
        }
        reply => reply,
    };
    if !matches!(reply, Ok(code) if code != 0) {
        sent?;
    }
    let code = reply.with_context(unknown)?;
    progress.awaiting_publication = false;
    progress.clear();
    Ok(remote_status("upload", remote, code))
}

/// Create the single remote directory `remote`; the client creates parents
/// first, so this never needs `mkdir -p`. The owner always gets full access:
/// a copy of a read-only directory must still accept its own entries.
async fn mkdir_one(conn: &impl Connection, remote: &str, mode: u32) -> Result<i32> {
    let open = ChannelOpen::MkDir {
        path: remote.to_string(),
        mode: mode | 0o700,
    };
    let context = || format!("remote mkdir {remote:?}");
    let (mut writer, mut reader) = conn.open_channel(&open).await.with_context(context)?;
    writer.finish().await.with_context(context)?;

    receive_transfer(async || reader.next().await, None)
        .await
        .with_context(context)
        .map(|code| remote_status("mkdir", remote, code))
}

/// A later traversal failure does not roll back earlier files.
async fn upload_tree(
    conn: &impl Connection,
    local_root: PathBuf,
    remote_root: &str,
    root_mode: u32,
    progress: &mut Progress,
) -> Result<i32> {
    let code = mkdir_one(conn, remote_root, root_mode).await?;
    if code != 0 {
        return Ok(code);
    }
    let mut walk = Walk::new(local_root).await?;
    while let Some(entry) = walk.pending.pop() {
        let rel = wire_path(&entry.path)?;
        let remote = format!("{remote_root}/{rel}");
        let code = if let Some(mode) = entry.dir_mode {
            let code = mkdir_one(conn, &remote, mode).await?;
            if code == 0 {
                walk.descend(entry.path).await?;
            }
            code
        } else {
            let code = upload_one(conn, walk.root.join(entry.path), &remote, progress).await?;
            if code == 0 {
                progress.file_done();
            }
            code
        };
        if code != 0 {
            return Ok(code);
        }
    }
    Ok(0)
}

/// Only downloads carry data. Upload and mkdir replies are status-only.
async fn receive_transfer(
    mut next: impl AsyncFnMut() -> Result<Option<ChannelMessage>>,
    file: Option<&mpsc::Sender<Download>>,
) -> Result<i32> {
    loop {
        match crate::validate_output(next().await, next()).await? {
            ChannelMessage::Data(data) => file
                .context("unexpected data in transfer status")?
                .send(Download::Data(data))
                .await
                .map_err(|_| anyhow::anyhow!("download writer stopped"))?,
            ChannelMessage::ExitStatus(code) => return Ok(code),
            _ => bail!("unexpected transfer message"),
        }
    }
}

/// Upload a file larger than the transport window, so that a server that stops
/// reading keeps the upload in flight.
#[cfg(test)]
pub(crate) async fn upload_large(conn: &impl Connection) -> Result<i32> {
    let source = tempfile::NamedTempFile::new()?;
    source.as_file().set_len(64 * 1024 * 1024)?;
    let mut progress = Progress::new(true);
    upload_one(conn, source.path().into(), "dst", &mut progress).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_a_partial_download_removes_only_its_staging_file() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        std::fs::write(&dst, b"old").unwrap();
        let mode = dst.metadata().unwrap().permissions().mode();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            {
                let mut download = std::pin::pin!(receive_download(
                    async || Ok(Some(ChannelMessage::Data(b"partial".to_vec()))),
                    &dst,
                ));
                loop {
                    tokio::select! {
                        result = &mut download => panic!("unexpected completion: {result:?}"),
                        _ = tokio::task::yield_now() => {
                            if dir.path().read_dir().unwrap().count() == 2 {
                                break;
                            }
                        }
                    }
                }
            }
            while dir.path().read_dir().unwrap().count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"old");
        assert_eq!(dst.metadata().unwrap().permissions().mode(), mode);
    }

    #[tokio::test]
    async fn missing_or_nonzero_status_leaves_the_destination_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        std::fs::write(&dst, b"old").unwrap();
        let mode = dst.metadata().unwrap().permissions().mode();
        for status in [None, Some(37)] {
            let mut frames = [
                Some(ChannelMessage::Data(b"partial".to_vec())),
                status.map(ChannelMessage::ExitStatus),
                None,
            ]
            .into_iter();
            let result = receive_download(async || Ok(frames.next().unwrap()), &dst).await;
            match status {
                None => assert!(result.is_err()),
                Some(code) => assert_eq!(result.unwrap(), code),
            }
            assert_eq!(std::fs::read(&dst).unwrap(), b"old");
            assert_eq!(dst.metadata().unwrap().permissions().mode(), mode);
            assert_eq!(dir.path().read_dir().unwrap().count(), 1);
        }
    }

    #[tokio::test]
    async fn download_never_replaces_a_special_file_that_appears_meanwhile() {
        use std::os::unix::fs::FileTypeExt;

        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        check_replaceable(&dst).unwrap();
        let mut status = Some(ChannelMessage::ExitStatus(0));
        let err = receive_download(
            async || {
                if status.is_some() {
                    std::os::unix::net::UnixListener::bind(&dst)?;
                }
                Ok(status.take())
            },
            &dst,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err:#}");
        assert!(dst.symlink_metadata().unwrap().file_type().is_socket());
        // The staging file is gone even while the error is held.
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
        assert!(check_replaceable(&dst).is_err());
        assert!(check_replaceable(Path::new("/dev/null")).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        check_replaceable(&link).unwrap();
    }

    #[tokio::test]
    async fn concurrent_downloads_publish_only_whole_files() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        std::fs::write(&dst, b"old").unwrap();
        let download = async |data: &[u8]| {
            let mut frames = [
                ChannelMessage::Data(data.to_vec()),
                ChannelMessage::Data(data.to_vec()),
                ChannelMessage::ExitStatus(0),
            ]
            .into_iter();
            receive_download(
                async || {
                    tokio::task::yield_now().await;
                    Ok(frames.next())
                },
                &dst,
            )
            .await
        };
        let (first, second) = tokio::join!(download(b"abc"), download(b"x"));
        assert_eq!(first.unwrap(), 0);
        assert_eq!(second.unwrap(), 0);
        let contents = std::fs::read(dst).unwrap();
        assert!(contents == b"abcabc" || contents == b"xx");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[tokio::test]
    async fn download_requires_status_after_data() {
        let mut data = Some(ChannelMessage::Data(b"partial".to_vec()));
        let (tx, mut rx) = mpsc::channel(1);
        let err = receive_transfer(async || Ok(data.take()), Some(&tx))
            .await
            .unwrap_err();
        assert!(matches!(rx.try_recv(), Ok(Download::Data(data)) if data == b"partial"));
        assert!(err.to_string().contains("without an exit status"));
    }

    #[tokio::test]
    async fn reset_after_success_status_fails_the_transfer() {
        let mut replies = [
            Ok(Some(ChannelMessage::ExitStatus(0))),
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()),
        ]
        .into_iter();
        let err = receive_transfer(async || replies.next().unwrap(), None)
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn download_rejects_trailing_data_after_status() {
        let mut replies = [
            ChannelMessage::ExitStatus(0),
            ChannelMessage::Data(b"extra".to_vec()),
        ]
        .into_iter();
        let (tx, mut rx) = mpsc::channel(1);
        assert!(
            receive_transfer(async || Ok(replies.next()), Some(&tx))
                .await
                .is_err()
        );
        assert!(rx.try_recv().is_err());
    }

    fn committed_download(data: &[u8]) -> mpsc::Receiver<Download> {
        let (tx, rx) = mpsc::channel(2);
        tx.try_send(Download::Data(data.to_vec())).unwrap();
        tx.try_send(Download::Commit).unwrap();
        rx
    }

    #[test]
    fn download_propagates_a_partial_write_failure() {
        let mut out = [0; 3];
        let err =
            write_download(&mut out.as_mut_slice(), committed_download(b"abcdef")).unwrap_err();
        assert_eq!(&out, b"abc");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::WriteZero
        );
    }

    #[test]
    fn download_retries_interrupted_flush_and_reports_final_error() {
        #[derive(Default)]
        struct Sink {
            data: Vec<u8>,
            interrupted: bool,
        }

        impl Write for Sink {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.data.write(data)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }

        let mut out = Sink::default();
        let err = write_download(&mut out, committed_download(b"data")).unwrap_err();
        assert_eq!(out.data, b"data");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn native_names_are_distinct_until_the_wire_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let invalid = OsStr::from_bytes(b"bad\xff");
        let literal = "bad\u{fffd}";
        std::fs::write(dir.path().join(invalid), b"native").unwrap();
        std::fs::write(dir.path().join(literal), b"literal").unwrap();
        assert_eq!(
            parse_cp_spec(invalid).unwrap(),
            CpSpec::Local(invalid.into())
        );
        assert!(parse_cp_spec(OsStr::from_bytes(b"host:bad\xff")).is_err());
        let mut walk = Walk::new(dir.path().into()).await.unwrap();
        let first = walk.pending.pop().unwrap();
        assert_eq!(wire_path(&first.path).unwrap(), literal);
        assert_eq!(
            std::fs::read(walk.root.join(first.path)).unwrap(),
            b"literal"
        );
        let second = walk.pending.pop().unwrap();
        assert!(
            wire_path(&second.path)
                .unwrap_err()
                .to_string()
                .contains("UTF-8")
        );
        assert_eq!(
            std::fs::read(walk.root.join(second.path)).unwrap(),
            b"native"
        );
    }

    #[tokio::test]
    async fn walk_is_sorted_parent_first_and_reads_subdirectories_on_demand() {
        let dir = tempfile::tempdir().unwrap();
        let mut deep = dir.path().join("a");
        for _ in 0..64 {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        for i in (0..256).rev() {
            std::fs::write(dir.path().join(format!("b{i:03}")), []).unwrap();
        }
        let mut walk = Walk::new(dir.path().into()).await.unwrap();
        std::fs::write(deep.join("late"), []).unwrap();
        let mut expected = PathBuf::from("a");
        for _ in 0..65 {
            let entry = walk.pending.pop().unwrap();
            assert_eq!(entry.path, expected);
            assert!(entry.dir_mode.is_some());
            walk.descend(entry.path).await.unwrap();
            expected.push("d");
        }
        assert_eq!(
            walk.root.join(walk.pending.pop().unwrap().path),
            deep.join("late")
        );
        for i in 0..256 {
            let entry = walk.pending.pop().unwrap();
            assert_eq!(entry.path, PathBuf::from(format!("b{i:03}")));
            assert!(entry.dir_mode.is_none());
        }
        assert!(walk.pending.is_empty());
    }

    /// Following one could upload files from outside the chosen folder, or
    /// never end.
    #[tokio::test]
    async fn walk_skips_every_kind_of_symlink() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("private"), b"private").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        for parent in [dir.path(), &sub] {
            std::fs::write(parent.join("real"), b"real").unwrap();
            symlink(outside.path().join("private"), parent.join("to-file")).unwrap();
            symlink(outside.path(), parent.join("to-dir")).unwrap();
            symlink(parent, parent.join("to-itself")).unwrap();
            symlink("missing", parent.join("dangling")).unwrap();
        }

        let mut walk = Walk::new(dir.path().into()).await.unwrap();
        let mut found = Vec::new();
        while let Some(entry) = walk.pending.pop() {
            found.push(entry.path.clone());
            if entry.dir_mode.is_some() {
                walk.descend(entry.path).await.unwrap();
            }
        }
        assert_eq!(found, ["real", "sub", "sub/real"].map(PathBuf::from));
    }

    #[tokio::test]
    async fn read_only_directories_stay_writable_while_their_contents_upload() {
        use quish_client::{Admission, Channel, local};
        use tokio::{net::UnixStream, time::Instant};

        /// Accepts every operation and records what it was asked to open.
        struct Server {
            opened: std::sync::Mutex<Vec<ChannelOpen>>,
            admission: Admission,
        }
        impl Connection for Server {
            async fn open_channel(&self, open: &ChannelOpen) -> Result<Channel> {
                self.opened.lock().unwrap().push(open.clone());
                let (client, server) = UnixStream::pair()?;
                tokio::spawn(async move {
                    let (mut writer, mut reader) = local::channel(server);
                    while reader.next().await?.is_some() {}
                    writer.send(&ChannelMessage::ExitStatus(0)).await?;
                    writer.finish().await
                });
                Ok(local::channel(client))
            }
            async fn closed(&self) {
                std::future::pending().await
            }
            fn admission(&self) -> &Admission {
                &self.admission
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let chmod = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("file"), b"data").unwrap();
        chmod(&sub.join("file"), 0o444);
        chmod(&sub, 0o555);
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let server = Server {
            opened: Default::default(),
            admission: Admission::new(deadline, deadline),
        };
        let mut progress = Progress::new(true);
        let result = upload_tree(&server, dir.path().into(), "dst", 0o555, &mut progress).await;
        chmod(&sub, 0o755);
        assert_eq!(result.unwrap(), 0);
        let directory = |path: &str| ChannelOpen::MkDir {
            path: path.into(),
            mode: 0o755,
        };
        assert_eq!(
            server.opened.into_inner().unwrap(),
            [
                directory("dst"),
                directory("dst/sub"),
                ChannelOpen::WriteFile {
                    path: "dst/sub/file".into(),
                    mode: 0o444,
                },
            ]
        );
    }

    #[test]
    fn parse_remote_no_user() {
        assert_eq!(
            parse_cp_spec("host:/a").unwrap(),
            CpSpec::Remote {
                user: None,
                host: "host".into(),
                path: "/a".into()
            }
        );
    }

    #[test]
    fn parse_remote_with_user() {
        assert_eq!(
            parse_cp_spec("alice@host:/a").unwrap(),
            CpSpec::Remote {
                user: Some("alice".into()),
                host: "host".into(),
                path: "/a".into()
            }
        );
    }

    #[test]
    fn parse_remote_ipv6() {
        assert_eq!(
            parse_cp_spec("[::1]:/a").unwrap(),
            CpSpec::Remote {
                user: None,
                host: "::1".into(),
                path: "/a".into()
            }
        );
    }

    #[test]
    fn parse_remote_empty_path() {
        assert_eq!(
            parse_cp_spec("host:").unwrap(),
            CpSpec::Remote {
                user: None,
                host: "host".into(),
                path: "".into()
            }
        );
    }

    #[test]
    fn parse_local_slash_before_colon() {
        assert_eq!(
            parse_cp_spec("./x:y").unwrap(),
            CpSpec::Local("./x:y".into())
        );
    }

    #[test]
    fn parse_local_absolute_with_colon() {
        assert_eq!(parse_cp_spec("/a:b").unwrap(), CpSpec::Local("/a:b".into()));
    }

    #[test]
    fn parse_local_plain() {
        assert_eq!(
            parse_cp_spec("plain").unwrap(),
            CpSpec::Local("plain".into())
        );
    }

    #[test]
    fn parse_empty_host_errors() {
        assert!(parse_cp_spec(":/a").is_err());
    }

    #[test]
    fn parse_bracket_without_colon_errors() {
        assert!(parse_cp_spec("[::1]/a").is_err());
    }

    #[test]
    fn resolve_local_into_existing_dir() {
        assert_eq!(
            resolve_local_dst("dir", true, "/x/y.txt").unwrap(),
            std::path::PathBuf::from("dir/y.txt")
        );
    }

    #[test]
    fn resolve_local_trailing_slash_appends_basename() {
        assert_eq!(
            resolve_local_dst("dir/", false, "/x/y.txt").unwrap(),
            std::path::PathBuf::from("dir/y.txt")
        );
    }

    #[test]
    fn resolve_local_plain_file_is_itself() {
        assert_eq!(
            resolve_local_dst("out.txt", false, "/x/y.txt").unwrap(),
            std::path::PathBuf::from("out.txt")
        );
    }

    #[test]
    fn resolve_local_remote_trailing_slash_errors() {
        assert!(resolve_local_dst("dir", true, "/x/").is_err());
    }

    #[test]
    fn resolve_remote_trailing_slash() {
        assert_eq!(resolve_remote_dst("docs/", "f"), "docs/f");
    }

    #[test]
    fn resolve_remote_empty_is_basename() {
        assert_eq!(resolve_remote_dst("", "f"), "f");
    }

    #[test]
    fn resolve_remote_dot() {
        assert_eq!(resolve_remote_dst(".", "f"), "./f");
    }

    #[test]
    fn source_without_a_name_cannot_leave_the_remote_directory() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap().join("project");
        std::fs::create_dir_all(project.join("sub")).unwrap();
        let name = |path: &Path| source_name(path).unwrap();
        assert_eq!(name(&project.join("sub/..")), Path::new("project"));
        assert_eq!(name(&project.join("sub/.")), Path::new("sub"));
        assert_eq!(name(Path::new("missing/file")), Path::new("file"));
        // The contents of the current directory, as with cp -r.
        assert_eq!(name(Path::new(".")), Path::new("."));
        for root in ["/", "/.."] {
            assert!(source_name(Path::new(root)).is_err(), "{root}");
        }
    }

    #[test]
    fn resolve_remote_exact() {
        assert_eq!(resolve_remote_dst("exact", "f"), "exact");
    }

    /// A `CpArgs` with only the resolution-relevant fields set; src/dst are
    /// unused by `resolve_cp_target` (it takes user/host separately).
    fn cp_args(port: Option<u16>, connect_path: Option<String>) -> CpArgs {
        CpArgs {
            quiet: false,
            mux: Default::default(),
            src: "x".into(),
            dst: "y".into(),
            identity: None,
            port,
            connect_path,
        }
    }

    /// A `[hosts.<alias>]` block carrying a custom secret `path`.
    fn block_with_path(host: &str, path: &str) -> crate::config::HostBlock {
        crate::config::HostBlock {
            mux: Default::default(),
            host: host.into(),
            port: None,
            user: None,
            path: Some(path.into()),
            identity: None,
            local_forward: vec![],
            remote_forward: vec![],
        }
    }

    // The regression: no --connect-path flag → a host block's `path` wins.
    #[test]
    fn cp_uses_block_path_when_flag_absent() {
        let mut cfg = crate::config::ClientConfig::default();
        cfg.hosts
            .insert("box".into(), block_with_path("host.example.com", "/custom"));
        let args = cp_args(None, None);
        let (target, _) = resolve_cp_target(None, "box".into(), &args, &cfg).unwrap();
        assert_eq!(target.host, "host.example.com");
        assert_eq!(target.path, "/custom");
    }

    // An explicit --connect-path still overrides a block's `path`.
    #[test]
    fn cp_flag_beats_block_path() {
        let mut cfg = crate::config::ClientConfig::default();
        cfg.hosts
            .insert("box".into(), block_with_path("host.example.com", "/custom"));
        let args = cp_args(None, Some("/flag".into()));
        let (target, _) = resolve_cp_target(None, "box".into(), &args, &cfg).unwrap();
        assert_eq!(target.path, "/flag");
    }

    #[test]
    fn secret_path_without_a_leading_slash_is_refused() {
        let mut cfg = crate::config::ClientConfig::default();
        cfg.hosts
            .insert("box".into(), block_with_path("host.example.com", "custom"));
        let resolve = |flag: Option<&str>| {
            let args = cp_args(None, flag.map(Into::into));
            resolve_cp_target(None, "box".into(), &args, &cfg)
        };
        for flag in [None, Some("flag"), Some("")] {
            let error = resolve(flag).err().unwrap().to_string();
            assert!(error.contains("must start with '/'"), "{error}");
        }
        assert_eq!(resolve(Some("/flag")).unwrap().0.path, "/flag");
    }

    // No flag and no block: the built-in default.
    #[test]
    fn cp_defaults_to_quish_path() {
        let cfg = crate::config::ClientConfig::default();
        let args = cp_args(None, None);
        let (target, _) =
            resolve_cp_target(None, "literal.example.com".into(), &args, &cfg).unwrap();
        assert_eq!(target.path, quish_proto::DEFAULT_PATH);
    }
}
