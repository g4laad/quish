//! `quish cp` — scp-style file/folder transfer.
//!
//! Exactly one of SRC/DST is a remote `[user@]host:path` spec; the other is a
//! local path. Files and directories copy either way, into a directory or at a
//! chosen name. Directories copy recursively: `MkDir` creates remote ones and
//! `ListDir` reads them, as the authenticated user. Each transfer op opens its
//! own channel on the one authenticated session.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use tokio::sync::mpsc;
use tokio::task::{JoinHandle, spawn_blocking};

use anyhow::{Context, Result, bail};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quish_proto::{ChannelMessage, ChannelOpen, DirEntry, EntryKind, FileError, FrameDecoder};

use crate::{
    mux,
    signals::{Ended, interruptible},
    terminal,
};
use quish_client::{Channel, ChannelWriter, Connection, NoRoom};

mod progress;
use progress::{Progress, Transfer};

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
    /// OpenSSH composite, ECDSA P-384 or Ed25519 private key, or the .pub file of a
    /// key that your SSH agent holds. Wins over
    /// `QUISH_OIDC_TOKEN`, which wins over a configured identity.
    #[arg(short, long)]
    pub(crate) identity: Option<std::path::PathBuf>,
    /// Server UDP port. [default: host block `port`, else 4433]
    #[arg(short = 'P', long)]
    pub(crate) port: Option<u16>,
    /// Secret HTTP/3 connect path. [default: host block `path`, else /quish]
    #[arg(long)]
    pub(crate) connect_path: Option<String>,
    /// Go through another server, `[user@]host[:port][/path]` or an alias; `none`
    /// ignores a configured one.
    #[arg(short = 'J', long, value_name = "HOST")]
    pub(crate) jump: Option<String>,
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
/// remote>` when dst names an existing dir or ends with '/'. Like `cp -r .`, a
/// remote `.` copies its contents into `dst`.
fn resolve_local_dst(dst: impl AsRef<Path>, dst_is_dir: bool, remote: &str) -> Result<PathBuf> {
    let dst = dst.as_ref();
    if !dst_is_dir && !dst.as_os_str().as_bytes().ends_with(b"/") {
        return Ok(dst.to_owned());
    }
    match remote_basename(remote) {
        "." => Ok(dst.to_owned()),
        // Joining `..` would leave the destination directory.
        "" | ".." => {
            bail!("{remote:?} has no name to copy it under; name a destination that does not exist")
        }
        base => Ok(dst.join(base)),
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

/// Last segment of a remote (Unix-style) path, ignoring trailing slashes. Empty
/// only for the root directory and an empty path.
fn remote_basename(remote: &str) -> &str {
    let path = remote.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or(path)
}

fn wire_path(path: &Path) -> Result<&str> {
    path.to_str().with_context(|| {
        format!("cannot upload {path:?}: remote names must be UTF-8; rename the entry")
    })
}

/// Resolve a cp remote spec (`user`/`host` + `--port`) through the config
/// aliases (the same merge matrix as the connect path), and choose what to log
/// in with (see [`mux::Source`]) and where to jump.
/// `--port` is `Option<u16>` so a missing flag lets a host block's `port` win,
/// with 4433 as the final fallback. `--connect-path` is `Option<String>` for the
/// same reason: a missing flag lets a host block's `path` win, with `/quish` as
/// the final fallback (identical to the connect path's `parse_target`).
fn resolve_cp_target(
    user: Option<String>,
    host: String,
    args: &CpArgs,
    cfg: &crate::config::ClientConfig,
) -> Result<(mux::Hop, Option<mux::Hop>)> {
    let options = args.mux.resolve(&host, cfg);
    let raw = crate::RawTarget {
        user,
        host,
        port: args.port,
        path: args.connect_path.clone(),
    };
    let resolved = crate::resolve_target(raw, cfg)?;
    let source = resolved.source(args.identity.as_deref())?;
    let jump = resolved.jump(args.jump.as_deref(), cfg)?;
    let hop = mux::Hop {
        target: resolved.target,
        source,
        options,
    };
    Ok((hop, jump))
}

/// Entry point from `main()`. Parses both specs, enforces exactly-one-remote
/// (before any network I/O), then copies a file or a tree either way.
/// Returns the process exit code: 0, 1 for a failed copy, or that of a signal.
pub(crate) async fn run_cp(args: CpArgs) -> Result<i32> {
    let progress = Progress::new(args.quiet);
    let result = copy(args, &progress).await;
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

async fn copy(args: CpArgs, progress: &Progress) -> Result<i32> {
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
            let (hop, jump) = resolve_cp_target(user, host, &args, &cfg)?;
            let (remote, final_path, is_tree) = spawn_blocking(move || -> Result<_> {
                let remote = if remote.is_empty() {
                    ".".into()
                } else {
                    remote
                };
                let is_dir = local.is_dir();
                let final_path = resolve_local_dst(local, is_dir, &remote)?;
                // Otherwise the server tells whether the source is a directory.
                let is_tree = remote.ends_with('/')
                    || matches!(remote_basename(&remote), "." | "..")
                    || final_path.symlink_metadata().is_ok_and(|m| m.is_dir());
                if !is_tree {
                    check_replaceable(&final_path)?;
                }
                Ok((remote, final_path, is_tree))
            })
            .await??;
            mux::run(hop, jump, async |conn| {
                interruptible(async {
                    if !is_tree {
                        let code =
                            download_one(conn, &remote, &final_path, PRIVATE, progress, false)
                                .await?;
                        if code != quish_proto::IS_DIRECTORY {
                            return Ok(report(conn, progress, Operation::Download, &remote, code));
                        }
                    }
                    progress.start_tree();
                    download_tree(conn, &remote, &final_path, progress).await
                })
                .await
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
            let (hop, jump) = resolve_cp_target(user, host, &args, &cfg)?;
            mux::run(hop, jump, async |conn| {
                if meta.is_dir() {
                    let root_mode = meta.permissions().mode() & 0o777;
                    progress.start_tree();
                    interruptible(upload_tree(conn, local, &remote, root_mode, progress)).await
                } else {
                    interruptible(upload_one(conn, local, &remote, progress, false)).await
                }
            })
            .await
        }
    }
}

/// Files, directories and listings of one copy that are under way at a time. The
/// server allows twice as many channels.
const PARALLEL: usize = 8;

/// Copy a tree, several entries at a time. `operate` copies one entry and returns
/// what is in it, last name first, or `None` after it has reported a failure. So
/// entries start in name order, and never before their directory exists.
///
/// After a failure nothing new starts, but what is under way may finish: nobody
/// could tell what became of an upload that is cut off near its end.
async fn copy_tree<E>(
    root: E,
    progress: &Progress,
    operate: impl AsyncFn(&E, bool) -> Result<Option<Vec<E>>>,
) -> Result<i32> {
    let operate = &operate;
    let mut pending = vec![root];
    let mut running = FuturesUnordered::new();
    let mut result = Ok(0);
    let mut room = true;
    loop {
        while room
            && matches!(result, Ok(0))
            && running.len() < PARALLEL
            && let Some(entry) = pending.pop()
        {
            // One at a time must always work.
            let extra = !running.is_empty();
            running.push(async move { (operate(&entry, extra).await, entry) });
        }
        let Some((outcome, entry)) = running.next().await else {
            return result;
        };
        match outcome {
            Ok(Some(entries)) => {
                pending.extend(entries);
                room = true;
            }
            Ok(None) => result = result.and(Ok(1)),
            Err(error) if error.is::<NoRoom>() => {
                pending.push(entry);
                room = running.is_empty();
            }
            Err(error) if result.is_err() => {
                progress.clear();
                let error = terminal::printable(&format!("{error:#}"));
                terminal::notice(format_args!("{error}"));
            }
            Err(error) => result = Err(error),
        }
    }
}

async fn open(conn: &impl Connection, open: &ChannelOpen, extra: bool) -> Result<Channel> {
    if extra {
        conn.open_extra(open).await
    } else {
        conn.open_channel(open).await
    }
}

/// Something to upload, by its path below the root of the copy.
struct Entry {
    path: PathBuf,
    dir_mode: Option<u32>,
}

/// The files and directories in the local directory `root/rel`, last name first.
/// Reads all of it in one blocking task, not one for each file.
async fn local_entries(root: &Path, rel: &Path) -> Result<Vec<Entry>> {
    let dir = root.join(rel);
    let rel = rel.to_owned();
    spawn_blocking(move || {
        let mut entries = Vec::new();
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
            entries.push(Entry { path, dir_mode });
        }
        entries.sort_unstable_by(|a, b| b.path.as_os_str().cmp(a.path.as_os_str()));
        Ok(entries)
    })
    .await?
}

/// Mode of a single downloaded file, whose own mode we don't know.
const PRIVATE: u32 = 0o600;

/// Something to download, by its path below the root of the copy.
#[derive(Debug, PartialEq, Eq)]
struct RemoteEntry {
    path: String,
    is_dir: bool,
    mode: u32,
}

/// Check a listing of the directory `parent`. Returns the mode of the directory
/// and its files and directories, last name first.
///
/// Never trust the names: a hostile server could use them to write anywhere.
fn check_listing(parent: &str, listing: Vec<DirEntry>) -> Result<(u32, Vec<RemoteEntry>)> {
    let mut listing = listing.into_iter();
    let root = listing
        .next()
        .filter(|root| root.name == b"." && root.kind == EntryKind::Directory)
        .context("the server sent an invalid directory listing")?;
    let mut entries = Vec::with_capacity(listing.len());
    for DirEntry { name, kind, mode } in listing {
        let shown = Path::new(parent).join(OsStr::from_bytes(&name));
        if matches!(name.as_slice(), b"" | b"." | b"..") || name.iter().any(|b| b"/\0".contains(b))
        {
            bail!("the server sent an unsafe file name: {shown:?}");
        }
        if kind == EntryKind::Other {
            eprintln!("quish: skipping non-regular remote entry {shown:?}");
            continue;
        }
        let Ok(name) = String::from_utf8(name) else {
            bail!("cannot download {shown:?}: remote names must be UTF-8; rename the entry");
        };
        entries.push(RemoteEntry {
            path: if parent.is_empty() {
                name
            } else {
                format!("{parent}/{name}")
            },
            is_dir: kind == EntryKind::Directory,
            mode: mode & 0o777,
        });
    }
    entries.sort_unstable_by(|a, b| b.path.cmp(&a.path));
    Ok((root.mode & 0o777, entries))
}

async fn list_dir(
    conn: &impl Connection,
    remote: &str,
    extra: bool,
) -> Result<(i32, Vec<DirEntry>)> {
    let request = ChannelOpen::ListDir {
        path: remote.to_string(),
    };
    let context = || format!("listing remote directory {remote:?}");
    let (mut writer, mut reader) = open(conn, &request, extra).await.with_context(context)?;
    writer.finish().await.with_context(context)?;

    let mut decoder = FrameDecoder::default();
    let mut entries = Vec::new();
    let code = receive_transfer(
        async || reader.next().await,
        async |data: Vec<u8>| {
            decoder.feed(data.as_slice());
            while let Some(body) = decoder.next_frame()? {
                entries.push(quish_proto::decode(&body)?);
            }
            Ok(())
        },
    )
    .await
    .map_err(|error| {
        if error.is::<crate::NoStatus>() {
            error.context("the server may be too old to copy directories (0.3.1 or older)")
        } else {
            error
        }
    })
    .with_context(context)?;
    if code == 0 {
        decoder.finish().with_context(context)?;
    }
    Ok((code, entries))
}

/// Create a directory of a downloaded tree, or keep an existing one. The owner
/// always gets full access, so that its entries can be written. Below the root,
/// don't follow a link that would lead out of the destination.
fn create_local_dir(path: &Path, mode: u32, is_root: bool) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    match std::fs::DirBuilder::new().mode(mode | 0o700).create(path) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = if is_root {
                path.metadata()
            } else {
                path.symlink_metadata()
            };
            anyhow::ensure!(
                meta.is_ok_and(|m| m.is_dir()),
                "refusing to replace {path:?} with a directory"
            );
            Ok(())
        }
        result => result.with_context(|| format!("creating local directory {path:?}")),
    }
}

async fn download_tree(
    conn: &impl Connection,
    remote_root: &str,
    local_root: &Path,
    progress: &Progress,
) -> Result<i32> {
    let root = RemoteEntry {
        path: String::new(),
        is_dir: true,
        mode: 0,
    };
    copy_tree(root, progress, async |entry: &RemoteEntry, extra| {
        let is_root = entry.path.is_empty();
        let (remote, local) = if is_root {
            (remote_root.to_string(), local_root.to_owned())
        } else {
            (
                format!("{}/{}", remote_root.trim_end_matches('/'), entry.path),
                local_root.join(&entry.path),
            )
        };
        if !entry.is_dir {
            let code = download_one(conn, &remote, &local, entry.mode, progress, extra).await?;
            let code = report(conn, progress, Operation::Download, &remote, code);
            return Ok((code == 0).then(Vec::new));
        }
        // List first: a missing or unreadable source must leave nothing behind.
        let (code, listing) = list_dir(conn, &remote, extra).await?;
        if code == quish_proto::NOT_DIRECTORY {
            bail!("remote {remote:?} is not a directory; cannot copy it to {local:?} as one");
        }
        if report(conn, progress, Operation::List, &remote, code) != 0 {
            return Ok(None);
        }
        let (mode, entries) = check_listing(&entry.path, listing)?;
        spawn_blocking(move || create_local_dir(&local, mode, is_root)).await??;
        Ok(Some(entries))
    })
    .await
}

/// Download `remote` to `final_path` without exposing partial contents. Returns
/// the remote status without reporting it.
async fn download_one(
    conn: &impl Connection,
    remote: &str,
    final_path: &std::path::Path,
    mode: u32,
    progress: &Progress,
    extra: bool,
) -> Result<i32> {
    let request = ChannelOpen::ReadFile {
        path: remote.to_string(),
    };
    let (mut writer, mut reader) = open(conn, &request, extra)
        .await
        .with_context(|| format!("opening remote download {remote:?}"))?;
    writer
        .finish()
        .await
        .with_context(|| format!("requesting download {remote:?}"))?;

    let mut transfer = progress.start("download", remote, None);
    let code = receive_download(
        async || {
            let message = reader.next().await?;
            if let Some(ChannelMessage::Data(data)) = &message {
                transfer.advance(data.len());
            }
            Ok(message)
        },
        final_path,
        mode,
    )
    .await
    .with_context(|| format!("download of {remote:?} to local file {final_path:?}"))?;
    if code == 0 {
        transfer.done();
    }
    Ok(code)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Operation {
    Download,
    Upload,
    List,
    CreateDirectory,
}

/// Explain a remote status, if it is a failure. Returns our own exit status: the
/// remote number could look like that of a signal.
fn report(
    conn: &impl Connection,
    progress: &Progress,
    operation: Operation,
    remote: &str,
    code: i32,
) -> i32 {
    if code == 0 {
        return 0;
    }
    progress.clear();
    let what = match operation {
        Operation::Download => "download",
        Operation::Upload => "upload to",
        Operation::List => "list",
        Operation::CreateDirectory => "create directory",
    };
    let why = if conn.capabilities().copy_errors {
        reason(operation, code)
    } else {
        "the server does not say why; that needs quishd 0.6.0 or newer".into()
    };
    eprintln!("quish: cannot {what} {remote:?}: {why}");
    1
}

fn reason(operation: Operation, code: i32) -> String {
    use rustix::io::Errno;

    let text = match FileError::from_status(code) {
        Some(FileError::Os(number)) => {
            let known = match (operation, Errno::from_raw_os_error(number)) {
                (Operation::Upload, Errno::ISDIR) => {
                    Some("it is a directory; end the path with / to copy into it")
                }
                (Operation::Upload, Errno::OPNOTSUPP) => {
                    Some("the destination's filesystem does not support uploads")
                }
                (Operation::CreateDirectory, Errno::EXIST) => {
                    Some("it exists and is not a directory")
                }
                _ => None,
            };
            if let Some(text) = known {
                return text.into();
            }
            let error = std::io::Error::from_raw_os_error(number).to_string();
            let text = error.split(" (os error").next().unwrap_or(&error);
            // Not a proper name in any of these messages.
            let mut chars = text.chars();
            return match chars.next() {
                Some(first) => first.to_lowercase().chain(chars).collect(),
                None => format!("error {number}"),
            };
        }
        Some(FileError::NotRegular) if operation == Operation::Upload => {
            "it exists and is not a regular file"
        }
        Some(FileError::NotRegular) => "it is not a regular file",
        Some(FileError::Changed) => "someone else changed it during the upload",
        Some(FileError::NoShell) => "the login shell of this account runs no commands",
        Some(FileError::Other) => "the server could not do it",
        None => return format!("unknown status {code}"),
    };
    text.into()
}

// A closed queue aborts the transaction. Only validated status 0 + FIN
// authorizes publication. The blocking task owns cleanup even on cancellation.
enum Download {
    Data(Vec<u8>),
    Commit,
}

/// `mode` is subject to umask.
async fn receive_download(
    next: impl AsyncFnMut() -> Result<Option<ChannelMessage>>,
    final_path: &Path,
    mode: u32,
) -> Result<i32> {
    let path = final_path.to_owned();
    let (tx, rx) = mpsc::channel(2);
    let worker = spawn_blocking(move || -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(mode))
            .tempfile_in(parent)
            .context("staging download")?;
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
        result = receive_transfer(next, async |data| queue(&tx, data).await) => result,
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

async fn queue(file: &mpsc::Sender<Download>, data: Vec<u8>) -> Result<()> {
    file.send(Download::Data(data))
        .await
        .map_err(|_| anyhow::anyhow!("download writer stopped"))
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
    transfer: &mut Transfer<'_>,
    remote: &str,
) -> Result<Result<()>> {
    while let Some((frame, len)) = rx.recv().await {
        if let Err(error) = writer
            .send_frame(frame)
            .await
            .with_context(|| format!("sending upload data for {remote:?}"))
        {
            return Ok(Err(error));
        }
        transfer.advance(len);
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
    progress: &Progress,
    extra: bool,
) -> Result<i32> {
    let (file, meta, local) = spawn_blocking(move || -> Result<_> {
        let (file, meta) = open_source(&local)?;
        Ok((file, meta, local))
    })
    .await??;
    let request = ChannelOpen::WriteFile {
        path: remote.to_string(),
        mode: meta.permissions().mode() & 0o777,
    };
    let (mut writer, mut reader) = open(conn, &request, extra)
        .await
        .with_context(|| format!("opening remote upload {remote:?}"))?;

    let (tx, rx) = mpsc::channel(2);
    let mut transfer = progress.start("upload", remote, Some(meta.len()));
    let source = spawn_blocking(move || read_source(file, &local, &tx));
    let refused = || {
        format!(
            "the server ended the upload of {remote:?} without a result; check the \
             destination's permissions and that the account may copy files"
        )
    };
    // Read a refusal even while upload data is blocked. Keep the same reader
    // through FIN; never restart a partial frame read.
    let response = receive_transfer(async || reader.next().await, no_data);
    tokio::pin!(response);
    let sent = tokio::select! {
        biased;
        result = &mut response => return match result {
            Ok(0) => bail!("upload status before request FIN"),
            Ok(code) => Ok(report(conn, progress, Operation::Upload, remote, code)),
            Err(error) if error.is::<crate::NoStatus>() => Err(error.context(refused())),
            Err(error) => Err(error),
        },
        result = send_source(&mut writer, rx, source, &mut transfer, remote) => result?,
    };
    // Once FIN is attempted the server may publish even if its reply is lost.
    let unknown =
        || format!("upload outcome unknown for {remote:?}; check the destination before retrying");
    let sent_all = sent.is_ok();
    let sent = match sent {
        Ok(()) => {
            transfer.unconfirmed();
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
            transfer.confirmed();
            return Err(error);
        }
        Err(error) if !sent_all && error.is::<crate::NoStatus>() => {
            return Err(error.context(refused()));
        }
        reply => reply,
    };
    if !matches!(reply, Ok(code) if code != 0) {
        sent?;
    }
    let code = reply.with_context(unknown)?;
    transfer.confirmed();
    if code == 0 {
        transfer.done();
    }
    Ok(report(conn, progress, Operation::Upload, remote, code))
}

/// Create the single remote directory `remote`; the client creates parents
/// first, so this never needs `mkdir -p`. The owner always gets full access:
/// a copy of a read-only directory must still accept its own entries.
async fn mkdir_one(conn: &impl Connection, remote: &str, mode: u32, extra: bool) -> Result<i32> {
    let request = ChannelOpen::MkDir {
        path: remote.to_string(),
        mode: mode | 0o700,
    };
    let context = || format!("remote mkdir {remote:?}");
    let (mut writer, mut reader) = open(conn, &request, extra).await.with_context(context)?;
    writer.finish().await.with_context(context)?;

    receive_transfer(async || reader.next().await, no_data)
        .await
        .with_context(context)
}
async fn upload_tree(
    conn: &impl Connection,
    local_root: PathBuf,
    remote_root: &str,
    root_mode: u32,
    progress: &Progress,
) -> Result<i32> {
    let root = Entry {
        path: PathBuf::new(),
        dir_mode: Some(root_mode),
    };
    copy_tree(root, progress, async |entry: &Entry, extra| {
        let remote = match wire_path(&entry.path)? {
            "" => remote_root.to_string(),
            rel => format!("{remote_root}/{rel}"),
        };
        let Some(mode) = entry.dir_mode else {
            let local = local_root.join(&entry.path);
            let code = upload_one(conn, local, &remote, progress, extra).await?;
            return Ok((code == 0).then(Vec::new));
        };
        let code = mkdir_one(conn, &remote, mode, extra).await?;
        if report(conn, progress, Operation::CreateDirectory, &remote, code) != 0 {
            return Ok(None);
        }
        local_entries(&local_root, &entry.path).await.map(Some)
    })
    .await
}

/// Upload and mkdir replies are status-only.
async fn no_data(_: Vec<u8>) -> Result<()> {
    bail!("unexpected data in transfer status")
}

/// Pass the data of a reply to `receive` and return its status.
async fn receive_transfer(
    mut next: impl AsyncFnMut() -> Result<Option<ChannelMessage>>,
    mut receive: impl AsyncFnMut(Vec<u8>) -> Result<()>,
) -> Result<i32> {
    loop {
        match crate::validate_output(next().await, next()).await? {
            ChannelMessage::Data(data) => receive(data).await?,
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
    let progress = Progress::new(true);
    upload_one(conn, source.path().into(), "dst", &progress, false).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn reasons_are_our_own_words() {
        use Operation::{CreateDirectory, Download, List, Upload};
        for (operation, code, text) in [
            (Download, 2, "no such file or directory"),
            (List, 13, "permission denied"),
            (Upload, 28, "no space left on device"),
            (Upload, 21, "end the path with /"),
            (Upload, 95, "filesystem"),
            (Upload, 201, "exists and is not a regular file"),
            (Download, 201, "it is not a regular file"),
            (CreateDirectory, 17, "not a directory"),
            (CreateDirectory, 203, "login shell"),
            (Download, -1, "unknown status -1"),
            (Download, 150, "unknown status 150"),
        ] {
            let reason = reason(operation, code);
            assert!(reason.contains(text), "{operation:?} {code}: {reason}");
            assert!(!reason.contains("os error"), "{reason}");
        }
    }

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
                    PRIVATE,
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
            let result = receive_download(async || Ok(frames.next().unwrap()), &dst, PRIVATE).await;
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
            PRIVATE,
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
                PRIVATE,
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
        let err = receive_transfer(
            async || Ok(data.take()),
            async |data| queue(&tx, data).await,
        )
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
        let err = receive_transfer(async || replies.next().unwrap(), no_data)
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
            receive_transfer(
                async || Ok(replies.next()),
                async |data| queue(&tx, data).await
            )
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
        let mut entries = local_entries(dir.path(), Path::new("")).await.unwrap();
        let first = entries.pop().unwrap();
        assert_eq!(wire_path(&first.path).unwrap(), literal);
        assert_eq!(
            std::fs::read(dir.path().join(first.path)).unwrap(),
            b"literal"
        );
        let second = entries.pop().unwrap();
        assert!(
            wire_path(&second.path)
                .unwrap_err()
                .to_string()
                .contains("UTF-8")
        );
        assert_eq!(
            std::fs::read(dir.path().join(second.path)).unwrap(),
            b"native"
        );
    }

    /// A tree in which each path is a directory if others start with it.
    async fn run_tree(
        paths: &[&'static str],
        operate: impl AsyncFn(&str, bool) -> Result<bool>,
    ) -> Result<i32> {
        let progress = Progress::new(true);
        copy_tree("", &progress, async |entry: &&'static str, extra| {
            if !operate(entry, extra).await? {
                return Ok(None);
            }
            let is_child = |path: &&&'static str| {
                !path.is_empty() && path.rsplit_once('/').map_or("", |(dir, _)| dir) == *entry
            };
            Ok(Some(paths.iter().rev().filter(is_child).copied().collect()))
        })
        .await
    }

    const TREE: [&str; 13] = [
        "a", "b", "b/a", "b/b", "b/b/a", "c", "d", "e", "f", "g", "h", "i", "j",
    ];

    #[tokio::test]
    async fn entries_start_in_order_after_their_directory_and_at_most_eight_at_once() {
        use std::cell::{Cell, RefCell};
        let started = RefCell::new(Vec::new());
        let finished = RefCell::new(Vec::new());
        let (running, most) = (Cell::new(0), Cell::new(0));
        let code = run_tree(&TREE, async |path, extra| {
            assert!(!extra || !path.is_empty());
            if let Some((dir, _)) = path.rsplit_once('/') {
                assert!(finished.borrow().iter().any(|done| done == dir), "{path}");
            }
            started.borrow_mut().push(path.to_owned());
            running.set(running.get() + 1);
            most.set(most.get().max(running.get()));
            for _ in 0..path.len() * 3 {
                tokio::task::yield_now().await;
            }
            running.set(running.get() - 1);
            finished.borrow_mut().push(path.to_owned());
            Ok(true)
        })
        .await;
        assert_eq!(code.unwrap(), 0);
        assert_eq!(most.get(), PARALLEL);
        let started = started.into_inner();
        assert_eq!(started.len(), TREE.len() + 1);
        assert_eq!(started[..9], ["", "a", "b", "c", "d", "e", "f", "g", "h"]);
    }

    #[tokio::test]
    async fn after_a_failure_nothing_starts_but_the_rest_finishes() {
        use std::cell::Cell;
        for failure in [Ok(false), Err("broken")] {
            let (started, finished) = (Cell::new(0), Cell::new(0));
            let result = run_tree(&TREE, async |path, _| {
                started.set(started.get() + 1);
                if path == "c" {
                    return failure.map_err(anyhow::Error::msg);
                }
                for _ in 0..if path.is_empty() { 0 } else { 50 } {
                    tokio::task::yield_now().await;
                }
                finished.set(finished.get() + 1);
                Ok(true)
            })
            .await;
            assert_eq!(started.get(), 9);
            assert_eq!(finished.get(), 8);
            match failure {
                Ok(_) => assert_eq!(result.unwrap(), 1),
                Err(text) => assert_eq!(result.unwrap_err().to_string(), text),
            }
        }
    }

    #[tokio::test]
    async fn entries_without_room_wait_and_run_later() {
        use std::cell::{Cell, RefCell};
        for limit in 1..4 {
            let running = Cell::new(0);
            let done = RefCell::new(Vec::new());
            let run = run_tree(&TREE, async |path, extra| {
                if extra && running.get() >= limit {
                    return Err(anyhow::anyhow!("lease busy").context(NoRoom));
                }
                running.set(running.get() + 1);
                tokio::task::yield_now().await;
                running.set(running.get() - 1);
                done.borrow_mut().push(path.to_owned());
                Ok(true)
            });
            let run = tokio::time::timeout(std::time::Duration::from_secs(5), run);
            assert_eq!(run.await.expect("stuck").unwrap(), 0);
            let mut done = done.into_inner();
            done.sort();
            assert_eq!(done[1..], TREE);
        }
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

        let mut pending = local_entries(dir.path(), Path::new("")).await.unwrap();
        let mut found = Vec::new();
        while let Some(entry) = pending.pop() {
            if entry.dir_mode.is_some() {
                pending.extend(local_entries(dir.path(), &entry.path).await.unwrap());
            }
            found.push(entry.path);
        }
        assert_eq!(found, ["real", "sub", "sub/real"].map(PathBuf::from));
    }

    /// Serves listings and files from memory. A path it lacks fails with status 1.
    struct Tree {
        entries: std::collections::HashMap<&'static str, Vec<u8>>,
        admission: quish_client::Admission,
    }

    impl Tree {
        fn new(entries: impl IntoIterator<Item = (&'static str, Vec<u8>)>) -> Self {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
            Self {
                entries: entries.into_iter().collect(),
                admission: quish_client::Admission::new(deadline, deadline),
            }
        }
    }

    impl Connection for Tree {
        async fn open_channel(&self, open: &ChannelOpen) -> Result<quish_client::Channel> {
            let (ChannelOpen::ListDir { path } | ChannelOpen::ReadFile { path }) = open else {
                bail!("unexpected operation {open:?}");
            };
            let content = self.entries.get(path.as_str()).cloned();
            let (client, server) = tokio::net::UnixStream::pair()?;
            tokio::spawn(async move {
                let (mut writer, mut reader) = quish_client::local::channel(server);
                while reader.next().await?.is_some() {}
                // Split frames of a listing.
                for part in content.iter().flat_map(|c| c.chunks(5)) {
                    writer.send(&ChannelMessage::Data(part.to_vec())).await?;
                }
                let status = i32::from(content.is_none());
                writer.send(&ChannelMessage::ExitStatus(status)).await?;
                writer.finish().await
            });
            Ok(quish_client::local::channel(client))
        }
        async fn closed(&self) {
            std::future::pending().await
        }
        fn admission(&self) -> &quish_client::Admission {
            &self.admission
        }
        fn capabilities(&self) -> quish_proto::Capabilities {
            Default::default()
        }
    }

    fn listing(mode: u32, entries: &[(&[u8], EntryKind, u32)]) -> Vec<u8> {
        std::iter::once(&(&b"."[..], EntryKind::Directory, mode))
            .chain(entries)
            .flat_map(|&(name, kind, mode)| {
                let name = name.to_vec();
                quish_proto::encode(&DirEntry { name, kind, mode }).unwrap()
            })
            .collect()
    }

    async fn download(server: &Tree, dst: &Path) -> Result<i32> {
        download_tree(server, "src", dst, &Progress::new(true)).await
    }

    #[tokio::test]
    async fn downloaded_tree_keeps_its_structure_and_permissions() {
        use EntryKind::{Directory, File, Other};
        let server = Tree::new([
            (
                "src",
                listing(
                    0o555,
                    &[
                        (b"sub", Directory, 0o500),
                        (b"link", Other, 0o777),
                        (b"run", File, 0o4700),
                        (b"secret", File, 0o400),
                    ],
                ),
            ),
            ("src/run", b"#!".to_vec()),
            ("src/secret", b"s".to_vec()),
            ("src/sub", listing(0o500, &[(b"empty", File, 0o600)])),
            ("src/sub/empty", Vec::new()),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("dst");
        // The second time replaces files and keeps directories.
        for _ in 0..2 {
            assert_eq!(download(&server, &dst).await.unwrap(), 0);
        }
        let mode = |path: &str| dst.join(path).metadata().unwrap().permissions().mode() & 0o7777;
        assert_eq!(std::fs::read(dst.join("run")).unwrap(), b"#!");
        assert_eq!(std::fs::read(dst.join("sub/empty")).unwrap(), b"");
        assert_eq!(mode("run"), 0o700);
        assert_eq!(mode("secret"), 0o400);
        assert_eq!(mode("sub"), 0o700);
        assert_eq!(mode("") & 0o700, 0o700);
        assert_eq!(dst.read_dir().unwrap().count(), 3);
    }

    fn dir_entry() -> impl Strategy<Value = DirEntry> {
        let name = prop_oneof![
            4 => "[a-c]{1,3}".prop_map(String::into_bytes),
            1 => prop::collection::vec(prop::sample::select(b"./\0a\xff".to_vec()), 0..4),
            1 => prop::collection::vec(any::<u8>(), 0..6),
        ];
        let kinds = vec![EntryKind::File, EntryKind::Directory, EntryKind::Other];
        (name, prop::sample::select(kinds), any::<u32>()).prop_map(|(name, kind, mode)| DirEntry {
            name,
            kind,
            mode,
        })
    }

    proptest! {
        #[test]
        fn listings_yield_only_direct_children_or_nothing(
            parent in prop::sample::select(vec!["", "sub", "sub/dir"]),
            root in prop_oneof![
                9 => any::<u32>().prop_map(|mode| DirEntry {
                    name: b".".to_vec(),
                    kind: EntryKind::Directory,
                    mode,
                }),
                1 => dir_entry(),
            ],
            children in prop::collection::vec(dir_entry(), 0..6),
        ) {
            // One path component that stands for itself.
            let is_child = |name: &[u8]| {
                let name = OsStr::from_bytes(name);
                let mut parts = Path::new(name).components();
                parts.next() == Some(Component::Normal(name))
                    && parts.next().is_none()
                    && !name.as_bytes().contains(&0)
            };
            let valid = root.name == b"."
                && root.kind == EntryKind::Directory
                && children.iter().all(|child| {
                    is_child(&child.name)
                        && (child.kind == EntryKind::Other
                            || std::str::from_utf8(&child.name).is_ok())
                });
            let listing = [vec![root.clone()], children.clone()].concat();
            let Ok((mode, entries)) = check_listing(parent, listing) else {
                prop_assert!(!valid, "refused a valid listing");
                return Ok(());
            };
            prop_assert!(valid, "accepted an invalid listing");
            prop_assert_eq!(mode, root.mode & 0o777);
            let mut expected: Vec<_> = children
                .iter()
                .filter(|child| child.kind != EntryKind::Other)
                .map(|child| {
                    let name = Path::new(OsStr::from_bytes(&child.name));
                    let is_dir = child.kind == EntryKind::Directory;
                    (Path::new(parent).join(name), is_dir, child.mode & 0o777)
                })
                .collect();
            prop_assert!(entries.is_sorted_by(|a, b| a.path >= b.path));
            let mut entries: Vec<_> = entries
                .into_iter()
                .map(|entry| (PathBuf::from(entry.path), entry.is_dir, entry.mode))
                .collect();
            expected.sort();
            entries.sort();
            prop_assert_eq!(entries, expected);
        }
    }

    #[tokio::test]
    async fn hostile_listing_writes_nothing() {
        use EntryKind::{Directory, File, Other};
        let dir = tempfile::tempdir().unwrap();
        for name in [
            &b""[..],
            b".",
            b"..",
            b"../evil",
            b"/evil",
            b"a/b",
            b"nul\0",
            b"\xff",
        ] {
            for kind in [File, Directory] {
                let server = Tree::new([("src", listing(0o755, &[(name, kind, 0o644)]))]);
                let result = download(&server, &dir.path().join("dst")).await;
                assert!(result.is_err(), "accepted {name:?}");
            }
        }
        let mut truncated = listing(0o755, &[(b"file", File, 0o644)]);
        truncated.pop();
        let mut headless = listing(0o755, &[]);
        headless.extend(listing(0o755, &[]));
        for content in [Vec::new(), truncated, headless, vec![0xff; 8]] {
            let server = Tree::new([("src", content)]);
            assert!(download(&server, &dir.path().join("dst")).await.is_err());
        }
        // Not a file or directory, so its name does not matter.
        let server = Tree::new([("src", listing(0o755, &[(b"\xff", Other, 0)]))]);
        assert_eq!(download(&server, &dir.path().join("ok")).await.unwrap(), 0);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[tokio::test]
    async fn download_does_not_follow_links_inside_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        let dst = dir.path().join("dst");
        std::fs::create_dir(&outside).unwrap();
        std::fs::create_dir(&dst).unwrap();
        std::os::unix::fs::symlink(&outside, dst.join("sub")).unwrap();
        let server = Tree::new([
            (
                "src",
                listing(0o755, &[(b"sub", EntryKind::Directory, 0o755)]),
            ),
            (
                "src/sub",
                listing(0o755, &[(b"file", EntryKind::File, 0o644)]),
            ),
            ("src/sub/file", b"data".to_vec()),
        ]);
        let error = download(&server, &dst).await.unwrap_err();
        assert!(
            error.to_string().contains("refusing to replace"),
            "{error:#}"
        );
        assert_eq!(outside.read_dir().unwrap().count(), 0);
        // The user chose the destination itself.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert_eq!(download(&server, &link).await.unwrap(), 0);
        assert_eq!(std::fs::read(outside.join("sub/file")).unwrap(), b"data");
    }

    #[tokio::test]
    async fn failed_download_keeps_earlier_files_and_reports_the_status() {
        use EntryKind::{Directory, File};
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("dst");
        assert_eq!(download(&Tree::new([]), &dst).await.unwrap(), 1);
        assert!(!dst.exists());
        let entries: [(&[u8], _, _); 3] = [
            (b"c", File, 0o644),
            (b"b", Directory, 0o755),
            (b"a", File, 0o644),
        ];
        let server = Tree::new([
            ("src", listing(0o755, &entries)),
            ("src/a", b"a".to_vec()),
            ("src/c", b"c".to_vec()),
        ]);
        assert_eq!(download(&server, &dst).await.unwrap(), 1);
        // The others were under way already.
        assert_eq!(std::fs::read(dst.join("a")).unwrap(), b"a");
        assert_eq!(std::fs::read(dst.join("c")).unwrap(), b"c");
        assert_eq!(dst.read_dir().unwrap().count(), 2);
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
            fn capabilities(&self) -> quish_proto::Capabilities {
                Default::default()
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
        let progress = Progress::new(true);
        let result = upload_tree(&server, dir.path().into(), "dst", 0o555, &progress).await;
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

    /// Ctrl-C must name every upload that the server may still publish.
    #[tokio::test]
    async fn interrupted_uploads_without_a_result_are_all_remembered() {
        /// Creates directories, but never answers an upload.
        struct Silent(quish_client::Admission);
        impl Connection for Silent {
            async fn open_channel(&self, open: &ChannelOpen) -> Result<Channel> {
                let answers = matches!(open, ChannelOpen::MkDir { .. });
                let (client, server) = tokio::net::UnixStream::pair()?;
                tokio::spawn(async move {
                    let (mut writer, mut reader) = quish_client::local::channel(server);
                    while reader.next().await?.is_some() {}
                    if !answers {
                        std::future::pending::<()>().await;
                    }
                    writer.send(&ChannelMessage::ExitStatus(0)).await?;
                    writer.finish().await
                });
                Ok(quish_client::local::channel(client))
            }
            async fn closed(&self) {
                std::future::pending().await
            }
            fn admission(&self) -> &quish_client::Admission {
                &self.0
            }
            fn capabilities(&self) -> quish_proto::Capabilities {
                Default::default()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        for i in 0..PARALLEL + 2 {
            std::fs::write(dir.path().join(i.to_string()), b"data").unwrap();
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        let server = Silent(quish_client::Admission::new(deadline, deadline));
        let progress = Progress::new(true);
        {
            let upload = upload_tree(&server, dir.path().into(), "dst", 0o700, &progress);
            tokio::pin!(upload);
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while progress.unconfirmed().len() < PARALLEL {
                    tokio::select! {
                        result = &mut upload => panic!("ended without results: {result:?}"),
                        () = tokio::task::yield_now() => {}
                    }
                }
            })
            .await
            .unwrap();
        }
        let expected: Vec<_> = (0..PARALLEL).map(|i| format!("dst/{i}")).collect();
        assert_eq!(progress.unconfirmed(), expected);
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
    fn resolve_local_directory_source() {
        for remote in ["/x/y", "/x/y/", "y//"] {
            let landing = resolve_local_dst("dir", true, remote).unwrap();
            assert_eq!(landing, Path::new("dir/y"), "{remote}");
        }
        for remote in [".", "./", "/x/."] {
            let landing = resolve_local_dst("dir", true, remote).unwrap();
            assert_eq!(landing, Path::new("dir"), "{remote}");
        }
        for remote in ["..", "../", "/x/..", "/"] {
            assert!(resolve_local_dst("dir", true, remote).is_err(), "{remote}");
            let landing = resolve_local_dst("new", false, remote).unwrap();
            assert_eq!(landing, Path::new("new"), "{remote}");
        }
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
            jump: None,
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
            jump: None,
            identity: None,
            escape: None,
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
        let (hop, _) = resolve_cp_target(None, "box".into(), &args, &cfg).unwrap();
        assert_eq!(hop.target.host, "host.example.com");
        assert_eq!(hop.target.path, "/custom");
    }

    // An explicit --connect-path still overrides a block's `path`.
    #[test]
    fn cp_flag_beats_block_path() {
        let mut cfg = crate::config::ClientConfig::default();
        cfg.hosts
            .insert("box".into(), block_with_path("host.example.com", "/custom"));
        let args = cp_args(None, Some("/flag".into()));
        let (hop, _) = resolve_cp_target(None, "box".into(), &args, &cfg).unwrap();
        assert_eq!(hop.target.path, "/flag");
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
        assert_eq!(resolve(Some("/flag")).unwrap().0.target.path, "/flag");
    }

    // No flag and no block: the built-in default.
    #[test]
    fn cp_defaults_to_quish_path() {
        let cfg = crate::config::ClientConfig::default();
        let args = cp_args(None, None);
        let (hop, _) = resolve_cp_target(None, "literal.example.com".into(), &args, &cfg).unwrap();
        assert_eq!(hop.target.path, quish_proto::DEFAULT_PATH);
    }
}
