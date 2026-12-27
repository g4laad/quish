//! Descriptor limits. The worker holds up to three descriptors per command and
//! serves every user, so the usual soft limit of 1024 is too low. Sessions get
//! the original limit back: programs using `select` break above it.

use std::sync::OnceLock;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use crate::ipc;

static ORIGINAL: OnceLock<u64> = OnceLock::new();

/// Raise the soft limit to the hard limit. The worker inherits it.
pub(crate) fn raise() {
    let limit = getrlimit(Resource::Nofile);
    let Some(soft) = limit.current.filter(|_| limit.current != limit.maximum) else {
        return;
    };
    match setrlimit(
        Resource::Nofile,
        Rlimit {
            current: limit.maximum,
            ..limit
        },
    ) {
        Ok(()) => {
            let _ = ORIGINAL.set(soft);
        }
        Err(error) => tracing::warn!(%error, "could not raise the descriptor limit"),
    }
}

/// The soft limit replaced by [`raise`], for [`ipc::ENV_SESS_NOFILE`].
pub(crate) fn original() -> Option<u64> {
    ORIGINAL.get().copied()
}

/// Undo [`raise`] in a session helper, before PAM applies its own limits.
pub(crate) fn restore() -> anyhow::Result<()> {
    if let Ok(soft) = std::env::var(ipc::ENV_SESS_NOFILE) {
        let limit = getrlimit(Resource::Nofile);
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(soft.parse()?),
                ..limit
            },
        )?;
    }
    Ok(())
}
