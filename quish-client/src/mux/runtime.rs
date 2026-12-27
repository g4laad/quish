//! Linux filesystem rendezvous for a master. Pin both the directory and socket
//! inodes: AF_UNIX has no connectat/bindat and inode numbers can be reused.

use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use super::RETRY;
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    self, AtFlags, CWD, FileType, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, Stat,
};
use rustix::io::Errno;
use rustix::net::{self, SocketAddrUnix};
use rustix::process::geteuid;
use tokio::net::{UnixListener, UnixSocket, UnixStream};

const ID_LEN: usize = 64;
const PRIVATE: Mode = Mode::from_raw_mode(0o600);

#[derive(Clone)]
pub(crate) struct Runtime {
    dir: Arc<OwnedFd>,
}

/// A published socket and, unless retired, the election lock for its name.
pub(crate) struct Bound {
    listener: UnixListener,
    runtime: Runtime,
    id: String,
    inode: OwnedFd,
    lock: Option<File>,
}

fn valid_id(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn proc_fd(fd: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

fn validate(stat: &Stat, kind: FileType, uid: u32) -> Result<()> {
    let mode = if kind == FileType::Directory {
        Mode::RWXU
    } else {
        ensure!(stat.st_nlink == 1, "unexpected master file link count");
        PRIVATE
    };
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == kind
            && stat.st_uid == uid
            && Mode::from_raw_mode(stat.st_mode) == mode,
        "unsafe master {kind:?}: expected effective UID ownership and mode {:04o}",
        mode.bits()
    );
    Ok(())
}

fn same_inode(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

/// Mark the start of an election in its lock file. The mark stays until the
/// master is ready, so whoever gets the lock next can tell a login that failed
/// from one that ended.
pub(super) fn begin_election(lock: &File) -> Result<()> {
    lock.set_len(1).context("marking the master election")
}

pub(super) fn election_failed(lock: &File) -> Result<bool> {
    Ok(lock.metadata()?.len() != 0)
}

fn verify_peer(stream: &UnixStream, uid: u32) -> Result<()> {
    ensure!(stream.peer_cred()?.uid() == uid, "wrong master peer UID");
    Ok(())
}

impl Runtime {
    pub(crate) fn open() -> Result<Self> {
        let root = std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
        Self::open_at(Path::new(&root)).context("opening private master directory")
    }

    pub(super) fn open_at(root: &Path) -> Result<Self> {
        ensure!(
            root.is_absolute() && !root.components().any(|c| c == Component::ParentDir),
            "XDG_RUNTIME_DIR must be absolute without '..'"
        );
        // Linux sockaddr_un::sun_path includes the terminating NUL. Check the
        // actual public address even though our procfs spelling is shorter.
        ensure!(
            root.join("quish").as_os_str().len() + 1 + ID_LEN < 108,
            "master socket path is too long"
        );
        let flags = OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let parent = fs::openat2(CWD, root, flags, Mode::empty(), ResolveFlags::NO_SYMLINKS)?;
        let uid = geteuid().as_raw();
        validate(&fs::fstat(&parent)?, FileType::Directory, uid)
            .context("unsafe XDG_RUNTIME_DIR")?;
        match fs::mkdirat(&parent, "quish", Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        let dir = fs::openat(&parent, "quish", flags, Mode::empty())?;
        let stat = fs::fstat(&dir)?;
        validate(&stat, FileType::Directory, uid)?;
        ensure!(
            same_inode(&stat, &fs::stat(proc_fd(&dir))?),
            "master directory unavailable through procfs"
        );
        Ok(Self { dir: Arc::new(dir) })
    }

    pub(crate) fn ids(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in fs::Dir::read_from(&*self.dir)? {
            let entry = entry?;
            if let Ok(id) = entry.file_name().to_str()
                && valid_id(id)
                && self.socket(id)?.is_some()
            {
                ids.push(id.to_owned());
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    fn socket(&self, id: &str) -> Result<Option<OwnedFd>> {
        ensure!(valid_id(id), "invalid master ID");
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let inode = match fs::openat(&*self.dir, id, flags, Mode::empty()) {
            Ok(inode) => inode,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let stat = fs::fstat(&inode)?;
        if stat.st_nlink == 0 {
            // Its master ended between the two calls.
            return Ok(None);
        }
        validate(&stat, FileType::Socket, geteuid().as_raw())?;
        Ok(Some(inode))
    }

    pub(crate) async fn connect(&self, id: &str) -> Result<Option<UnixStream>> {
        let Some(inode) = self.socket(id)? else {
            return Ok(None);
        };
        // Connect to the checked inode, never a path that could have turned
        // into a symlink. Only ECONNREFUSED establishes a stale socket.
        let stream = loop {
            match UnixStream::connect(proc_fd(&inode)).await {
                Ok(stream) => break stream,
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => return Ok(None),
                // More commands are waiting than its queue holds, for example
                // while it logs in. Every caller limits how long it waits.
                Err(e) if e.kind() == ErrorKind::WouldBlock => tokio::time::sleep(RETRY).await,
                Err(e) => return Err(e).context("connecting to master"),
            }
        };
        verify_peer(&stream, geteuid().as_raw())?;
        Ok(Some(stream))
    }

    // Never unlink lock files: every contender must flock the same inode,
    // including the next election after a shutdown or a failed bootstrap.
    pub(crate) fn try_lock(&self, id: &str) -> Result<Option<File>> {
        ensure!(valid_id(id), "invalid master ID");
        let name = format!("{id}.lock");
        let flags = OFlags::RDWR
            | OFlags::CREATE
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::NOCTTY;
        let file = File::from(fs::openat(&*self.dir, name.as_str(), flags, PRIVATE)?);
        if self.lock_named(&name, &file)? {
            Ok(Some(file))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn verify_lock(&self, id: &str, file: &File) -> Result<()> {
        ensure!(valid_id(id), "invalid master ID");
        ensure!(
            self.lock_named(&format!("{id}.lock"), file)?,
            "another process owns the master lock"
        );
        Ok(())
    }

    fn lock_named(&self, name: &str, file: &File) -> Result<bool> {
        let stat = fs::fstat(file)?;
        validate(&stat, FileType::RegularFile, geteuid().as_raw())?;
        let acquired = match fs::flock(file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => true,
            Err(Errno::WOULDBLOCK) => false,
            Err(e) => return Err(e.into()),
        };
        let current = fs::statat(&*self.dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(same_inode(&stat, &current), "master lock was replaced");
        Ok(acquired)
    }

    /// `lock` is the verified election lock. It outlives the published name.
    pub(crate) fn bind(&self, id: &str, lock: File) -> Result<Bound> {
        if let Some(inode) = self.socket(id)? {
            // A full backlog is not a stale owner. Probe without blocking the
            // executor or sending any bytes to a possibly live listener.
            let probe = UnixSocket::new_stream()?;
            let addr = SocketAddrUnix::new(proc_fd(&inode))?;
            match net::connect(&probe, &addr) {
                Err(Errno::CONNREFUSED) => self.unlink(id, &inode)?,
                Ok(()) => bail!("master is already listening"),
                Err(e) => return Err(e).context("checking for a live master"),
            }
        }

        // Linux copies the socket mode at bind. Don't change the process-wide
        // umask or publish the name before listen and validation succeed.
        let socket = UnixSocket::new_stream()?;
        fs::fchmod(&socket, PRIVATE)?;
        let dir = proc_fd(&self.dir);
        let staged = tempfile::Builder::new().make_in(&dir, |path| socket.bind(path))?;
        let listener = socket.listen(128)?;
        let inode = fs::open(
            staged.path(),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        validate(&fs::fstat(&inode)?, FileType::Socket, geteuid().as_raw())?;
        staged.persist_noclobber(dir.join(id))?;
        Ok(Bound {
            listener,
            runtime: self.clone(),
            id: id.to_owned(),
            inode,
            lock: Some(lock),
        })
    }

    /// Only the lock holder replaces a name, so it stays ours after this check.
    fn check_owned(&self, id: &str, inode: &OwnedFd) -> Result<()> {
        let current = fs::statat(&*self.dir, id, AtFlags::SYMLINK_NOFOLLOW)?;
        validate(&current, FileType::Socket, geteuid().as_raw())?;
        ensure!(
            same_inode(&current, &fs::fstat(inode)?),
            "master socket was replaced"
        );
        Ok(())
    }

    fn unlink(&self, id: &str, inode: &OwnedFd) -> Result<()> {
        self.check_owned(id, inode)?;
        fs::unlinkat(&*self.dir, id, AtFlags::empty())?;
        Ok(())
    }
}

impl Bound {
    pub(crate) async fn accept(&self) -> Result<UnixStream> {
        let (stream, _) = self.listener.accept().await?;
        verify_peer(&stream, geteuid().as_raw())?;
        Ok(stream)
    }

    /// The election succeeded: later waiters may start the next one.
    pub(crate) fn ready(&self) -> Result<()> {
        if let Some(lock) = &self.lock {
            lock.set_len(0).context("completing the master election")?;
        }
        Ok(())
    }

    /// Leave the public name to a successor, but stay reachable for local
    /// control under this master's own random ID. The lock goes last: until the
    /// name is free, a successor could not bind it.
    pub(crate) fn retire(&mut self, generation: &str) -> Result<()> {
        ensure!(valid_id(generation), "invalid master ID");
        self.runtime.check_owned(&self.id, &self.inode)?;
        let dir = &*self.runtime.dir;
        fs::renameat_with(
            dir,
            self.id.as_str(),
            dir,
            generation,
            RenameFlags::NOREPLACE,
        )?;
        generation.clone_into(&mut self.id);
        self.lock = None;
        Ok(())
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        // An absent or replaced entry no longer belongs to this generation.
        let _ = self.runtime.unlink(&self.id, &self.inode);
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self as disk, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener as StdListener;

    use tempfile::TempDir;

    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn chmod(path: &Path, mode: u32) {
        disk::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    fn root() -> TempDir {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        chmod(dir.path(), 0o700);
        dir
    }

    fn setup() -> (TempDir, Runtime, PathBuf) {
        let root = root();
        let runtime = Runtime::open_at(root.path()).unwrap();
        let path = root.path().join("quish").join(ID);
        (root, runtime, path)
    }

    fn bind(runtime: &Runtime) -> Bound {
        let lock = runtime.try_lock(ID).unwrap().unwrap();
        runtime.bind(ID, lock).unwrap()
    }

    #[test]
    fn rejects_relative_unavailable_and_oversized_runtime_paths() {
        let root = root();
        assert!(Runtime::open_at(Path::new(".")).is_err());
        assert!(Runtime::open_at(&root.path().join("missing")).is_err());
        let long = root.path().join("a".repeat(64));
        disk::create_dir(&long).unwrap();
        chmod(&long, 0o700);
        assert!(Runtime::open_at(&long).is_err());
        assert!(!long.join("quish").exists());
    }

    #[test]
    fn rejects_unsafe_directory_ownership_and_permissions() {
        let root = root();
        let stat = fs::stat(root.path()).unwrap();
        assert!(validate(&stat, FileType::Directory, geteuid().as_raw() ^ 1).is_err());
        chmod(root.path(), 0o750);
        assert!(Runtime::open_at(root.path()).is_err());
        chmod(root.path(), 0o700);
        let dir = root.path().join("quish");
        disk::create_dir(&dir).unwrap();
        chmod(&dir, 0o770);
        assert!(Runtime::open_at(root.path()).is_err());
    }

    #[test]
    fn rejects_symlinks_in_runtime_traversal_and_at_quish() {
        let root = root();
        let nested = root.path().join("d");
        disk::create_dir(&nested).unwrap();
        chmod(&nested, 0o700);
        let alias = root.path().join("link");
        symlink(root.path(), &alias).unwrap();
        assert!(Runtime::open_at(&alias.join("d")).is_err());
        symlink(&nested, root.path().join("quish")).unwrap();
        assert!(Runtime::open_at(root.path()).is_err());
    }

    #[tokio::test]
    async fn directory_swap_cannot_redirect_bind_connect_or_cleanup() {
        let (root, runtime, path) = setup();
        let dir = root.path().join("quish");
        let pinned = root.path().join("old");
        disk::rename(&dir, &pinned).unwrap();
        symlink(root.path(), &dir).unwrap();
        disk::write(&path, "untouched").unwrap();
        let bound = bind(&runtime);
        let _client = runtime.connect(ID).await.unwrap().unwrap();
        let _server = bound.accept().await.unwrap();
        assert_eq!(runtime.ids().unwrap(), [ID]);
        drop(bound);
        assert!(!pinned.join(ID).exists());
        assert_eq!(disk::read(path).unwrap(), b"untouched");
    }

    #[tokio::test]
    async fn refuses_malformed_ids_and_unsafe_socket_entries() {
        let (_root, runtime, path) = setup();
        for invalid in ["../escape", &ID.to_uppercase(), &ID[1..]] {
            assert!(runtime.connect(invalid).await.is_err());
            assert!(runtime.try_lock(invalid).is_err());
            assert!(
                runtime
                    .bind(invalid, tempfile::tempfile().unwrap())
                    .is_err()
            );
        }
        let lock = runtime.try_lock(ID).unwrap().unwrap();
        let bind = || runtime.bind(ID, lock.try_clone().unwrap());
        disk::write(&path, "not a socket").unwrap();
        chmod(&path, 0o600);
        assert!(runtime.connect(ID).await.is_err());
        assert!(bind().is_err());
        assert_eq!(disk::read(&path).unwrap(), b"not a socket");
        disk::remove_file(&path).unwrap();
        let target = path.with_extension("target");
        drop(StdListener::bind(&target).unwrap());
        chmod(&target, 0o600);
        symlink(&target, &path).unwrap();
        assert!(runtime.connect(ID).await.is_err());
        assert!(bind().is_err());
        assert!(path.is_symlink());
        disk::rename(&target, &path).unwrap();
        chmod(&path, 0o660);
        assert!(runtime.connect(ID).await.is_err());
        assert!(bind().is_err());
        assert!(path.exists());
    }

    #[tokio::test]
    async fn a_full_accept_queue_delays_commands_instead_of_failing_them() {
        let (_root, runtime, path) = setup();
        let master = bind(&runtime);
        let mut waiting = Vec::new();
        let full = loop {
            match UnixStream::connect(&path).await {
                Ok(stream) => waiting.push(stream),
                Err(e) => break e,
            }
        };
        assert_eq!(full.kind(), ErrorKind::WouldBlock);
        let mut late = std::pin::pin!(runtime.connect(ID));
        assert!(futures_util::poll!(&mut late).is_pending());
        master.accept().await.unwrap();
        let deadline = std::time::Duration::from_secs(5);
        let late = tokio::time::timeout(deadline, late).await.unwrap();
        assert!(late.unwrap().is_some());
    }

    #[tokio::test]
    async fn only_lock_holder_replaces_a_refused_socket_and_never_a_live_one() {
        let (_root, runtime, path) = setup();
        assert!(runtime.connect(ID).await.unwrap().is_none());
        drop(StdListener::bind(&path).unwrap());
        chmod(&path, 0o600);
        assert!(runtime.connect(ID).await.unwrap().is_none());
        assert!(path.exists());
        let bound = bind(&runtime);
        assert!(runtime.try_lock(ID).unwrap().is_none());
        assert_eq!(
            disk::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let lock = bound.lock.as_ref().unwrap().try_clone().unwrap();
        assert!(runtime.bind(ID, lock).is_err());
        let _client = runtime.connect(ID).await.unwrap().unwrap();
        drop(bound);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn retired_master_stays_reachable_and_never_touches_its_successor() {
        let (_root, runtime, path) = setup();
        let generation = "f".repeat(ID_LEN);
        let mut old = bind(&runtime);
        old.retire(&generation).unwrap();
        assert!(runtime.connect(ID).await.unwrap().is_none());
        let successor = bind(&runtime);
        assert_eq!(runtime.ids().unwrap(), [ID, &generation]);
        let _client = runtime.connect(&generation).await.unwrap().unwrap();
        old.accept().await.unwrap();
        // The successor holds the name now, whatever the old master does.
        assert!(runtime.try_lock(ID).unwrap().is_none());
        drop(old);
        assert_eq!(runtime.ids().unwrap(), [ID]);
        let _client = runtime.connect(ID).await.unwrap().unwrap();
        successor.accept().await.unwrap();

        // Losing the name to anything else keeps the lock, so nobody can bind.
        let mut replaced = successor;
        disk::remove_file(&path).unwrap();
        drop(StdListener::bind(&path).unwrap());
        chmod(&path, 0o600);
        assert!(replaced.retire(&generation).is_err());
        assert!(runtime.try_lock(ID).unwrap().is_none());
        assert!(path.exists());
    }

    #[tokio::test]
    async fn dropping_old_generation_preserves_replacement_listener() {
        let (_root, runtime, path) = setup();
        let first = bind(&runtime);
        disk::remove_file(&path).unwrap();
        let lock = first.lock.as_ref().unwrap().try_clone().unwrap();
        let second = runtime.bind(ID, lock).unwrap();
        drop(first);
        let _client = runtime.connect(ID).await.unwrap().unwrap();
        let _server = second.accept().await.unwrap();
    }

    #[tokio::test]
    async fn peer_credentials_and_socket_owner_must_match_effective_uid() {
        let (_root, runtime, path) = setup();
        let bound = bind(&runtime);
        let client = runtime.connect(ID).await.unwrap().unwrap();
        let server = bound.accept().await.unwrap();
        let wrong_uid = geteuid().as_raw() ^ 1;
        assert!(verify_peer(&client, wrong_uid).is_err());
        assert!(verify_peer(&server, wrong_uid).is_err());
        assert!(validate(&fs::stat(path).unwrap(), FileType::Socket, wrong_uid).is_err());
    }

    #[test]
    fn a_name_that_disappears_during_lookup_is_absent() {
        let (_root, runtime, path) = setup();
        let ending = runtime.clone();
        let masters = std::thread::spawn(move || {
            for _ in 0..500 {
                drop(StdListener::bind(&path).unwrap());
                chmod(&path, 0o600);
                fs::unlinkat(&*ending.dir, ID, AtFlags::empty()).unwrap();
            }
        });
        while !masters.is_finished() {
            if let Err(error) = runtime.socket(ID) {
                // Only the mode may be seen half set up by this test's `bind`.
                assert!(error.to_string().contains("mode 0600"), "{error:#}");
            }
        }
        masters.join().unwrap();
    }

    #[test]
    fn inherited_lock_excludes_contenders_until_last_duplicate_is_closed() {
        let (root, runtime, path) = setup();
        let first = runtime.try_lock(ID).unwrap().unwrap();
        let inherited = first.try_clone().unwrap();
        drop(first);
        let child = Runtime::open_at(root.path()).unwrap();
        child.verify_lock(ID, &inherited).unwrap();
        assert!(runtime.try_lock(ID).unwrap().is_none());
        let unrelated = File::open(path.with_extension("lock")).unwrap();
        assert!(child.verify_lock(ID, &unrelated).is_err());
        drop(inherited);
        assert!(runtime.try_lock(ID).unwrap().is_some());
    }

    #[test]
    fn refuses_replaced_symlinked_or_exposed_locks() {
        let (_root, runtime, path) = setup();
        let lock = runtime.try_lock(ID).unwrap().unwrap();
        let name = path.with_extension("lock");
        let old = path.with_extension("old");
        disk::rename(&name, &old).unwrap();
        let _new = runtime.try_lock(ID).unwrap().unwrap();
        assert!(runtime.verify_lock(ID, &lock).is_err());
        disk::remove_file(&name).unwrap();
        symlink(&old, &name).unwrap();
        assert!(runtime.try_lock(ID).is_err());
        disk::rename(&old, &name).unwrap();
        chmod(&name, 0o640);
        assert!(runtime.try_lock(ID).is_err());
    }
}
