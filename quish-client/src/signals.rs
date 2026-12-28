//! Signals that end the client. Each one becomes an ordinary error, so that the
//! connection, the terminal and staged files are cleaned up on the way out.

use std::task::Poll;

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

/// Wait for the first of these signals.
pub(crate) async fn ended_by(signals: &[Ended]) -> Result<Ended> {
    Ok(first(handlers(signals)?).await)
}

fn handlers(signals: &[Ended]) -> Result<Vec<(Signal, Ended)>> {
    let ignored = ignored()?;
    signals
        .iter()
        // `nohup` and shells that start us in the background ignore some.
        .filter(|end| ignored & 1 << (end.number - 1) == 0)
        .map(|&end| {
            let handler = signal(SignalKind::from_raw(end.number))
                .with_context(|| format!("{} handler", end.name))?;
            Ok((handler, end))
        })
        .collect()
}

async fn first(mut handlers: Vec<(Signal, Ended)>) -> Ended {
    std::future::poll_fn(|cx| {
        handlers
            .iter_mut()
            .find_map(|(handler, end)| handler.poll_recv(cx).is_ready().then_some(*end))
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

/// Run a step that does not handle signals itself. Once Tokio has caught one, it
/// no longer ends the process, so every step needs this or its own handling.
pub(crate) async fn interruptible<T>(step: impl Future<Output = Result<T>>) -> Result<T> {
    // Listen before the step starts. An earlier step may have made Tokio catch
    // these signals, and one that arrives with nobody listening is lost.
    let ended = first(handlers(&[HUP, INT, TERM])?);
    tokio::select! {
        biased;
        result = step => result,
        ended = ended => Err(anyhow::Error::msg(ended)),
    }
}
