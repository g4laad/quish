//! `quish cp` — scp-style file/folder transfer.
//!
//! Exactly one of SRC/DST is a remote `[user@]host:path` spec; the other is a
//! local path. A remote SRC downloads (into a directory or at a chosen name); a
//! local file SRC uploads; a local directory SRC uploads recursively (creating
//! remote directories as the authenticated user via `MkDir`). Each transfer op
//! opens its own Extended CONNECT channel on the one authed connection.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;

use anyhow::{Context, Result, bail};
use quish_proto::{ChannelMessage, ChannelOpen};

#[derive(clap::Args, Debug)]
pub(crate) struct CpArgs {
    /// Source: a local path, or `[user@]host:path` (remote).
    pub(crate) src: String,
    /// Destination: a local path, or `[user@]host:path` (remote).
    /// A trailing '/' means "into that directory".
    pub(crate) dst: String,
    /// OpenSSH ed25519 private key for pubkey auth (else password auth).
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
    Local(String),
    Remote {
        user: Option<String>,
        host: String,
        path: String,
    },
}

/// scp's rule: a spec is remote iff a `:` appears before the first `/`.
/// `[v6]:path` brackets an IPv6 host; `user@` may prefix the host.
pub(crate) fn parse_cp_spec(s: &str) -> Result<CpSpec> {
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
        _ => Ok(CpSpec::Local(s.to_string())),
    }
}

/// Local landing path for a download: `dst` itself, or `dst/<basename of
/// remote>` when dst names an existing dir or ends with '/'. Errors when the
/// remote path has no basename (trailing '/' — directories can't download).
pub(crate) fn resolve_local_dst(
    dst: &str,
    dst_is_dir: bool,
    remote: &str,
) -> Result<std::path::PathBuf> {
    if dst_is_dir || dst.ends_with('/') {
        let base = remote_basename(remote).context("cannot download a directory")?;
        Ok(std::path::Path::new(dst).join(base))
    } else {
        Ok(std::path::PathBuf::from(dst))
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

/// Last path segment of a remote (Unix-style) path, or `None` when empty (the
/// path ends with '/' or is itself empty).
fn remote_basename(remote: &str) -> Option<&str> {
    match remote.rsplit('/').next().unwrap_or("") {
        "" => None,
        base => Some(base),
    }
}

/// Basename of a local source path, with any trailing '/' trimmed first (scp
/// semantics — no rsync "copy contents" rule).
fn local_basename(src: &str) -> String {
    let trimmed = src.trim_end_matches('/');
    std::path::Path::new(trimmed)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| trimmed.to_string())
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
    let resolved = crate::resolve_target(raw, cfg);
    let identity = match args.identity.clone() {
        Some(p) => Some(p),
        None => resolved
            .identity
            .map(|s| crate::config::expand_tilde(&s))
            .transpose()?,
    };
    Ok((resolved.target, identity))
}

/// Entry point from `main()`. Parses both specs, enforces exactly-one-remote
/// (before any network I/O), then downloads / uploads a file / uploads a tree.
/// Returns the process exit code (0, the first nonzero remote status, or 1 for
/// local/transport failures via `Err`).
pub(crate) async fn run_cp(args: CpArgs) -> Result<i32> {
    let src = parse_cp_spec(&args.src)?;
    let dst = parse_cp_spec(&args.dst)?;
    let cfg = crate::config::load()?;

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
            let (target, identity) = resolve_cp_target(user, host, &args, &cfg)?;
            let dst_is_dir = std::fs::metadata(&local)
                .map(|m| m.is_dir())
                .unwrap_or(false);
            let final_path = resolve_local_dst(&local, dst_is_dir, &remote)?;
            let (mut send_request, drive, authorization) =
                crate::establish(&target, identity.as_deref()).await?;
            let res = download_one(
                &mut send_request,
                &target,
                &authorization,
                &remote,
                &final_path,
            )
            .await;
            crate::finish_session(send_request, drive, res).await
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
            let meta = std::fs::metadata(&local)
                .with_context(|| format!("cannot access local source {local}"))?;
            let (target, identity) = resolve_cp_target(user, host, &args, &cfg)?;
            if meta.is_dir() {
                let root_mode = meta.permissions().mode() & 0o777;
                let src_name = local_basename(&local);
                let remote_root = resolve_remote_dst(&remote, &src_name);
                // Collect the whole walk before any network op.
                let walk = collect_walk(std::path::Path::new(&local))?;
                let (mut send_request, drive, authorization) =
                    crate::establish(&target, identity.as_deref()).await?;
                let res = upload_tree(
                    &mut send_request,
                    &target,
                    &authorization,
                    std::path::Path::new(&local),
                    &remote_root,
                    root_mode,
                    &walk,
                )
                .await;
                crate::finish_session(send_request, drive, res).await
            } else {
                let src_name = local_basename(&local);
                let remote_final = resolve_remote_dst(&remote, &src_name);
                let (mut send_request, drive, authorization) =
                    crate::establish(&target, identity.as_deref()).await?;
                let res = upload_one(
                    &mut send_request,
                    &target,
                    &authorization,
                    std::path::Path::new(&local),
                    &remote_final,
                )
                .await;
                crate::finish_session(send_request, drive, res).await
            }
        }
    }
}

/// A directory to create and a regular file to upload, both by path relative to
/// the source root (`/`-separated).
struct WalkDir {
    rel: String,
    mode: u32,
}
struct WalkFile {
    rel: String,
}

/// The recursive contents of a source directory: subdirectories (top-down,
/// name-sorted) and regular files. Non-regular entries are skipped here.
struct Walk {
    dirs: Vec<WalkDir>,
    files: Vec<WalkFile>,
}

/// Depth-first walk of `root`, entries sorted by name for a deterministic
/// order. `entry.file_type()` never follows symlinks; non-dir/non-file entries
/// (symlinks, devices, …) are skipped with a warning on stderr.
fn collect_walk(root: &std::path::Path) -> Result<Walk> {
    let mut walk = Walk {
        dirs: Vec::new(),
        files: Vec::new(),
    };
    collect_dir(root, String::new(), &mut walk)?;
    Ok(walk)
}

fn collect_dir(dir: &std::path::Path, rel: String, walk: &mut Walk) -> Result<()> {
    let mut entries = std::fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("reading directory {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let ft = entry
            .file_type()
            .with_context(|| format!("file type of {}", entry.path().display()))?;
        if ft.is_dir() {
            let mode = entry
                .metadata()
                .with_context(|| format!("metadata of {}", entry.path().display()))?
                .permissions()
                .mode()
                & 0o777;
            walk.dirs.push(WalkDir {
                rel: child_rel.clone(),
                mode,
            });
            collect_dir(&entry.path(), child_rel, walk)?;
        } else if ft.is_file() {
            walk.files.push(WalkFile { rel: child_rel });
        } else {
            eprintln!(
                "quish: skipping non-regular entry {}",
                entry.path().display()
            );
        }
    }
    Ok(())
}

/// Download `remote` to `final_path` without exposing partial contents.
async fn download_one(
    send_request: &mut crate::SendRequest,
    target: &crate::Target,
    authorization: &str,
    remote: &str,
    final_path: &std::path::Path,
) -> Result<i32> {
    let open = ChannelOpen::ReadFile {
        path: remote.to_string(),
    };
    let (send, recv, _) = crate::open_channel(send_request, target, authorization, &open).await?;
    let mut writer = crate::ChannelWriter::new(send);
    writer.send(&open).await.context("sending ReadFile open")?;
    writer.finish().await?;

    let mut reader = crate::ChannelFrameReader::new(recv);
    let code = receive_download(async || reader.next().await, final_path)
        .await
        .with_context(|| format!("download of {remote} to {}", final_path.display()))?;
    if code != 0 {
        eprintln!("quish: download of {remote} failed (status {code})");
    }
    Ok(code)
}

/// Keep the cleanup guard across awaits. Only a flushed file with status 0
/// and clean FIN may replace the destination.
async fn receive_download(
    next: impl AsyncFnMut() -> Result<Option<ChannelMessage>>,
    final_path: &std::path::Path,
) -> Result<i32> {
    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent).context("staging download")?;
    let code = receive_transfer(next, Some(file.as_file_mut())).await?;
    if code == 0 {
        file.persist(final_path)
            .map_err(|e| e.error)
            .context("publishing download")?;
    }
    Ok(code)
}

/// Upload the regular file `local` to `remote`, sending its mode (`& 0o777`) in
/// the `WriteFile` open and streaming its bytes as 32 KiB `Data` frames.
async fn upload_one(
    send_request: &mut crate::SendRequest,
    target: &crate::Target,
    authorization: &str,
    local: &std::path::Path,
    remote: &str,
) -> Result<i32> {
    let meta =
        std::fs::metadata(local).with_context(|| format!("cannot access {}", local.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", local.display());
    }
    let mode = meta.permissions().mode() & 0o777;

    let mut file =
        std::fs::File::open(local).with_context(|| format!("opening {}", local.display()))?;
    let open = ChannelOpen::WriteFile {
        path: remote.to_string(),
        mode,
    };
    let (send, recv, _) = crate::open_channel(send_request, target, authorization, &open).await?;
    let mut writer = crate::ChannelWriter::new(send);
    writer.send(&open).await.context("sending WriteFile open")?;

    let mut bytes = 0u64;
    let mut buf = vec![0u8; 32 * 1024];
    while let Some(data) = crate::read_chunk(&mut file, &mut buf)
        .with_context(|| format!("reading {}", local.display()))?
    {
        bytes += data.len() as u64;
        writer
            .send(&ChannelMessage::Data(data))
            .await
            .context("sending upload data")?;
    }
    writer
        .send(&ChannelMessage::UploadEnd { bytes })
        .await
        .context("sending upload-end")?;

    // Once FIN is attempted the server may publish even if its reply is lost.
    let unknown = || format!("upload outcome unknown for {remote}");
    writer.finish().await.with_context(unknown)?;
    let mut reader = crate::ChannelFrameReader::new(recv);
    receive_transfer(async || reader.next().await, None)
        .await
        .with_context(unknown)
}

/// Create the single remote directory `remote` (mode `& 0o777`); the client
/// creates parents first, so this never needs `mkdir -p`.
async fn mkdir_one(
    send_request: &mut crate::SendRequest,
    target: &crate::Target,
    authorization: &str,
    remote: &str,
    mode: u32,
) -> Result<i32> {
    let open = ChannelOpen::MkDir {
        path: remote.to_string(),
        mode,
    };
    let (send, recv, _) = crate::open_channel(send_request, target, authorization, &open).await?;
    let mut writer = crate::ChannelWriter::new(send);
    writer.send(&open).await.context("sending MkDir open")?;
    writer.finish().await.context("finishing mkdir send")?;

    let mut reader = crate::ChannelFrameReader::new(recv);
    receive_transfer(async || reader.next().await, None)
        .await
        .with_context(|| format!("mkdir of {remote}"))
}

/// Upload a directory tree: mkdir the remote root, then each subdir top-down,
/// then each regular file (printing its relative path to stderr). The first
/// nonzero status aborts and becomes the returned exit code.
async fn upload_tree(
    send_request: &mut crate::SendRequest,
    target: &crate::Target,
    authorization: &str,
    local_root: &std::path::Path,
    remote_root: &str,
    root_mode: u32,
    walk: &Walk,
) -> Result<i32> {
    let code = mkdir_one(send_request, target, authorization, remote_root, root_mode).await?;
    if code != 0 {
        eprintln!("quish: mkdir of {remote_root} failed (status {code})");
        return Ok(code);
    }
    for d in &walk.dirs {
        let remote = format!("{remote_root}/{}", d.rel);
        eprintln!("{}/", d.rel);
        let code = mkdir_one(send_request, target, authorization, &remote, d.mode).await?;
        if code != 0 {
            eprintln!("quish: mkdir of {remote} failed (status {code})");
            return Ok(code);
        }
    }
    for f in &walk.files {
        let local = local_root.join(&f.rel);
        let remote = format!("{remote_root}/{}", f.rel);
        eprintln!("{}", f.rel);
        let code = upload_one(send_request, target, authorization, &local, &remote).await?;
        if code != 0 {
            eprintln!("quish: upload of {remote} failed (status {code})");
            return Ok(code);
        }
    }
    Ok(0)
}

/// Only downloads carry data. Upload and mkdir replies are status-only.
async fn receive_transfer(
    mut next: impl AsyncFnMut() -> Result<Option<ChannelMessage>>,
    mut file: Option<&mut dyn Write>,
) -> Result<i32> {
    loop {
        match crate::validate_output(next().await, next()).await? {
            ChannelMessage::Data(data) => file
                .as_mut()
                .context("unexpected data in transfer status")?
                .write_all(&data)
                .context("writing download data")?,
            ChannelMessage::ExitStatus(code) => {
                if code == 0
                    && let Some(file) = file
                {
                    loop {
                        match file.flush() {
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            result => break result.context("flushing download")?,
                        }
                    }
                }
                return Ok(code);
            }
            _ => bail!("unexpected transfer message"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelling_a_partial_download_removes_only_its_staging_file() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        std::fs::write(&dst, b"old").unwrap();
        let mode = dst.metadata().unwrap().permissions().mode();
        {
            let mut chunk = Some(ChannelMessage::Data(b"partial".to_vec()));
            let mut download = std::pin::pin!(receive_download(
                async || match chunk.take() {
                    Some(data) => Ok(Some(data)),
                    None => std::future::pending().await,
                },
                &dst,
            ));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(download.as_mut().poll(&mut cx).is_pending());
            assert_eq!(dir.path().read_dir().unwrap().count(), 2);
        }
        assert_eq!(std::fs::read(&dst).unwrap(), b"old");
        assert_eq!(dst.metadata().unwrap().permissions().mode(), mode);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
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
    async fn failed_download_rename_cleans_up_while_error_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        std::fs::create_dir(&dst).unwrap();
        let mut status = Some(ChannelMessage::ExitStatus(0));
        let err = receive_download(async || Ok(status.take()), &dst)
            .await
            .unwrap_err();
        assert!(dst.is_dir());
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::IsADirectory
        );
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
        let mut out = Vec::new();
        let err = receive_transfer(async || Ok(data.take()), Some(&mut out))
            .await
            .unwrap_err();
        assert_eq!(out, b"partial");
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
        let mut out = Vec::new();
        assert!(
            receive_transfer(async || Ok(replies.next()), Some(&mut out))
                .await
                .is_err()
        );
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn download_propagates_a_partial_write_failure() {
        let mut replies = [
            ChannelMessage::Data(b"abcdef".to_vec()),
            ChannelMessage::ExitStatus(0),
        ]
        .into_iter();
        let mut out = [0; 3];
        let err = receive_transfer(async || Ok(replies.next()), Some(&mut out.as_mut_slice()))
            .await
            .unwrap_err();
        assert_eq!(&out, b"abc");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::WriteZero
        );
    }

    #[tokio::test]
    async fn download_retries_interrupted_flush_and_reports_final_error() {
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

        let mut replies = [
            ChannelMessage::Data(b"data".to_vec()),
            ChannelMessage::ExitStatus(0),
        ]
        .into_iter();
        let mut out = Sink::default();
        let err = receive_transfer(async || Ok(replies.next()), Some(&mut out))
            .await
            .unwrap_err();
        assert_eq!(out.data, b"data");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::BrokenPipe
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
    fn resolve_remote_exact() {
        assert_eq!(resolve_remote_dst("exact", "f"), "exact");
    }

    /// A `CpArgs` with only the resolution-relevant fields set; src/dst are
    /// unused by `resolve_cp_target` (it takes user/host separately).
    fn cp_args(port: Option<u16>, connect_path: Option<String>) -> CpArgs {
        CpArgs {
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
