//! Signals that end the client. Each one becomes an ordinary error, so that the
//! connection, the terminal and staged files are cleaned up on the way out.

use std::{
    sync::{Mutex, PoisonError},
    task::{Context as TaskContext, Poll},
};

use anyhow::{Context, Result};
use tokio::signal::unix::{Signal, SignalKind, signal};

/// The process exits with status 128 plus the signal number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ended {
    name: &'static str,
    number: i32,
}

pub(crate) const HUP: Ended = Ended {
    name: "SIGHUP",
    number: 1,
};
pub(crate) const INT: Ended = Ended {
    name: "SIGINT",
    number: 2,
};
pub(crate) const QUIT: Ended = Ended {
    name: "SIGQUIT",
    number: 3,
};
pub(crate) const TERM: Ended = Ended {
    name: "SIGTERM",
    number: 15,
};

pub(crate) const ALL: [Ended; 4] = [HUP, INT, QUIT, TERM];

impl Ended {
    pub(crate) fn status(self) -> i32 {
        128 + self.number
    }
}

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ended by {}", self.name)
    }
}

/// The signals caught so far. Once Tokio has caught one, it never ends the
/// process by default again. So each has one listener until we exit, where it
/// waits for the next step if it arrives between two.
static CAUGHT: Mutex<Vec<(Ended, Signal)>> = Mutex::new(Vec::new());

/// Wait for the first of these signals.
pub(crate) async fn ended_by(signals: &[Ended]) -> Result<Ended> {
    catch_unless_ignored(signals)?;
    Ok(next(signals).await)
}

/// `nohup` and shells that start us in the background ignore some signals.
fn catch_unless_ignored(signals: &[Ended]) -> Result<()> {
    let ignored = ignored()?;
    signals
        .iter()
        .filter(|end| ignored & 1 << (end.number - 1) == 0)
        .try_for_each(|&end| catch(end))
}

/// Keep this signal for `next` from now on.
pub(crate) fn catch(end: Ended) -> Result<()> {
    let mut caught = CAUGHT.lock().unwrap_or_else(PoisonError::into_inner);
    if caught.iter().all(|(other, _)| *other != end) {
        let listener = signal(SignalKind::from_raw(end.number))
            .with_context(|| format!("{} handler", end.name))?;
        caught.push((end, listener));
    }
    Ok(())
}

/// Take the first of these signals that was caught. Each one is taken only once,
/// and only one task at a time may wait for it.
pub(crate) async fn next(signals: &[Ended]) -> Ended {
    std::future::poll_fn(|cx: &mut TaskContext<'_>| {
        CAUGHT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter_mut()
            .filter(|(end, _)| signals.contains(end))
            .find_map(|(end, listener)| listener.poll_recv(cx).is_ready().then_some(*end))
            .map_or(Poll::Pending, Poll::Ready)
    })
    .await
}

/// The signals this process ignores, as a mask.
fn ignored() -> Result<u64> {
    let status =
        std::fs::read_to_string("/proc/self/status").context("reading /proc/self/status")?;
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .context("no SigIgn in /proc/self/status")?;
    u64::from_str_radix(mask.trim(), 16).context("invalid SigIgn in /proc/self/status")
}

/// Run a step that does not handle signals itself. Every step needs this or its
/// own handling.
pub(crate) async fn interruptible<T>(step: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::select! {
        biased;
        result = step => result,
        ended = ended_by(&[HUP, INT, TERM]) => Err(anyhow::Error::msg(ended?)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustix::process::{Signal as Number, getpid, kill_process};
    use tokio::time::timeout;

    use super::*;

    /// Other tests share this process, so this must be a signal they never use.
    const USR1: Ended = Ended {
        name: "SIGUSR1",
        number: 10,
    };

    #[tokio::test]
    async fn signal_between_two_steps_ends_the_next_one_and_no_other() {
        let wait = |time| timeout(time, ended_by(&[USR1]));
        // A step that ends without a signal.
        wait(Duration::from_millis(1)).await.unwrap_err();

        let mut arrived = signal(SignalKind::from_raw(USR1.number)).unwrap();
        kill_process(getpid(), Number::USR1).unwrap();
        arrived.recv().await;

        let ended = wait(Duration::from_secs(5)).await.expect("signal lost");
        assert_eq!(ended.unwrap(), USR1);
        wait(Duration::from_millis(50)).await.unwrap_err();
    }
}
