use std::fs::File;
use std::io;
use std::ops::Deref;
use std::os::fd::OwnedFd;
use tokio::io::unix::AsyncFd;

/// The registered file stays open and unchanged until Tokio deregisters it.
/// Accept only owned descriptors and never expose `get_mut` or `DerefMut`:
/// replacing the file would leave a stale epoll registration (RUSTSEC-2026-0386).
pub(crate) struct RegisteredFd(AsyncFd<File>);

impl RegisteredFd {
    pub(crate) fn new(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: File takes ownership of the open descriptor. The private
        // wrapper exposes only shared access, so the file cannot be replaced
        // or closed before Tokio deregisters it.
        #[expect(unsafe_code, reason = "Tokio requires proof of descriptor stability")]
        let registered = unsafe { AsyncFd::register(File::from(fd)) }?;
        Ok(Self(registered))
    }
}

impl Deref for RegisteredFd {
    type Target = AsyncFd<File>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
