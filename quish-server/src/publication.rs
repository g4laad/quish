//! Atomic, per-file upload publication, run as the destination user.

use std::fs::{self, File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, fchown};
use std::path::{Path, PathBuf};

use quish_proto::FileError;
use rustix::fs::{self as sys, AtFlags, CWD, Mode, OFlags, XattrFlags};
use rustix::io::Errno;

/// Publish only after `write` confirms complete input. No partial upload has a
/// directory entry, even if the monitor kills the helper without running Drop.
pub(crate) fn replace(
    path: &str,
    mode: u32,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    // Don't normalize a trailing slash or `/.` into a regular file name.
    let (parent, name) = path.rsplit_once('/').unwrap_or((".", path));
    if matches!(name, "" | "." | "..") {
        return Err(Errno::ISDIR.into());
    }
    // Pin the parent across the upload, including the final link and rename.
    let dir = sys::open(
        if parent.is_empty() { "/" } else { parent },
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let parent = proc_fd(&dir);
    let dest = parent.join(name);
    let old = match fs::symlink_metadata(&dest) {
        Ok(meta) if meta.is_file() => Some(meta),
        Ok(meta) if meta.is_dir() => return Err(Errno::ISDIR.into()),
        Ok(_) => return Err(io::Error::other(FileError::NotRegular)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    // Let Linux apply umask/default ACLs to the empty, anonymous inode, not
    // by reading and changing the process-wide umask in the threaded server.
    let create_mode = if old.is_some() { 0 } else { mode & 0o777 };
    let mut file = File::from(sys::openat(
        &dir,
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(create_mode),
    )?);
    let staged = file.metadata()?;
    if create_mode != 0 {
        sys::fchmod(&file, Mode::empty())?;
    }
    write(&mut file)?;
    crate::channel::flush_writer(&mut file)?;

    if let Some(old) = old {
        preserve_access(&file, &staged, &dest, &old)?;
        // Never apply stale permissions over a changed destination or replace
        // a symlink introduced while we were receiving data.
        let current = fs::symlink_metadata(&dest)?;
        if !current.is_file()
            || current.dev() != old.dev()
            || current.ino() != old.ino()
            || current.ctime() != old.ctime()
            || current.ctime_nsec() != old.ctime_nsec()
        {
            return Err(io::Error::other(FileError::Changed));
        }
        rename_over(&file, &parent, &dest)
    } else {
        sys::fchmod(&file, Mode::from_raw_mode(staged.mode() & 0o777))?;
        // Exclusive link: don't clobber anything that appeared mid-upload.
        link(&file, &dest)
    }
}

fn preserve_access(file: &File, staged: &Metadata, dest: &Path, old: &Metadata) -> io::Result<()> {
    // Mode bits alone can grant access to a different group, or to named
    // users inherited from the directory's default ACL. Fail closed if we
    // cannot reproduce the original access controls on the new inode.
    if staged.uid() != old.uid() || staged.gid() != old.gid() {
        fchown(file, Some(old.uid()), Some(old.gid()))?;
    }
    const ACL: &str = "system.posix_acl_access";
    match sys::lgetxattr(dest, ACL, &mut [0u8; 0]) {
        Ok(size) => {
            let mut acl = vec![0u8; size];
            let len = sys::lgetxattr(dest, ACL, &mut acl)?;
            sys::fsetxattr(file, ACL, &acl[..len], XattrFlags::empty())?;
        }
        Err(Errno::NODATA) => match sys::fremovexattr(file, ACL) {
            Ok(()) | Err(Errno::NODATA) => {}
            Err(e) => return Err(e.into()),
        },
        Err(Errno::NOTSUP) => {}
        Err(e) => return Err(e.into()),
    }
    // Never carry set-ID bits onto uploaded content.
    sys::fchmod(file, Mode::from_raw_mode(old.mode() & 0o777))?;
    Ok(())
}

fn proc_fd(fd: &impl AsRawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

fn link(file: &File, dest: &Path) -> io::Result<()> {
    // Following our own procfs link avoids needing CAP_DAC_READ_SEARCH for
    // AT_EMPTY_PATH. linkat never follows the destination's last component.
    sys::linkat(CWD, proc_fd(file), CWD, dest, AtFlags::SYMLINK_FOLLOW)?;
    Ok(())
}

fn rename_over(file: &File, parent: &Path, dest: &Path) -> io::Result<()> {
    // Only the completed inode needs a temporary name. persist uses rename
    // and retains the cleanup guard on failure.
    let sibling = tempfile::Builder::new()
        .prefix(".quish-")
        .make_in(parent, |path| link(file, path))?;
    sibling.persist(dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn enospc_discards_anonymous_partial_upload() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("file");
        fs::write(&dest, b"original")?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;

        let err = replace(dest.to_str().unwrap(), 0o777, |file| {
            file.write_all(b"partial")?;
            assert_eq!(file.metadata()?.nlink(), 0);
            assert_eq!(fs::read(&dest)?, b"original");
            Err(io::Error::from_raw_os_error(libc::ENOSPC))
        })
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(fs::read(&dest)?, b"original");
        assert_eq!(dest.metadata()?.mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn replacement_preserves_permissions_without_changing_other_hard_links() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("file");
        let alias = dir.path().join("alias");
        fs::write(&dest, b"old")?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o640))?;
        fs::hard_link(&dest, &alias)?;

        replace(dest.to_str().unwrap(), 0o777, |file| file.write_all(b"new"))?;
        assert_eq!(fs::read(&dest)?, b"new");
        assert_eq!(dest.metadata()?.mode() & 0o777, 0o640);
        assert_eq!(fs::read(&alias)?, b"old");
        Ok(())
    }

    #[test]
    fn empty_upload_gets_normal_creation_mode_only_at_completion() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("file");
        let reference = File::options()
            .create_new(true)
            .write(true)
            .mode(0o767)
            .open(dir.path().join("reference"))?;

        replace(dest.to_str().unwrap(), 0o7767, |file| {
            assert_eq!(file.metadata()?.mode() & 0o7777, 0);
            assert!(!dest.try_exists()?);
            Ok(())
        })?;
        assert_eq!(dest.metadata()?.mode(), reference.metadata()?.mode());
        assert_eq!(dest.metadata()?.len(), 0);
        Ok(())
    }

    #[test]
    fn failed_rename_removes_sibling() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("directory");
        fs::create_dir(&dest)?;
        let file = File::create(dir.path().join("source"))?;
        let err = rename_over(&file, dir.path(), &dest).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory);
        assert!(dest.is_dir());
        assert_eq!(file.metadata()?.nlink(), 1);
        Ok(())
    }

    #[test]
    fn refuses_symlinks_and_special_files() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("target");
        fs::write(&target, b"original")?;
        let link = dir.path().join("link");
        symlink(&target, &link)?;
        let socket = dir.path().join("socket");
        let _listener = UnixListener::bind(&socket)?;
        for path in [&link, &socket] {
            assert!(replace(path.to_str().unwrap(), 0o600, |f| f.write_all(b"new")).is_err());
        }
        assert_eq!(fs::read_link(link)?, target);
        assert_eq!(fs::read(target)?, b"original");
        Ok(())
    }

    #[test]
    fn rejects_symlink_swapped_in_during_upload() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("file");
        fs::write(&dest, b"old")?;
        let result = replace(dest.to_str().unwrap(), 0o600, |file| {
            file.write_all(b"new")?;
            fs::remove_file(&dest)?;
            symlink("missing", &dest)
        });
        assert!(result.is_err());
        assert_eq!(fs::read_link(dest)?, Path::new("missing"));
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }
}
