//! Authentication attempts in progress.
//!
//! Home directories and NSS can block for good, for example on a dead network
//! filesystem, and a blocked call cannot be cancelled. After [`STUCK_AFTER`] an
//! attempt stops using shared capacity. Its account is refused until the call
//! returns, so no account can hold more threads than one burst. PAM runs in a
//! process of its own, which is killed before that.

use std::collections::HashMap;
use std::future::pending;
use std::net::IpAddr;
use std::time::Duration;

use quish_auth::{Account, Verdict};
use tokio::task::{Id, JoinSet};
use tokio::time::{Instant, sleep_until};

use crate::ipc;

/// Matches the worker's limit for one attempt.
const STUCK_AFTER: Duration = Duration::from_secs(30);
/// Beyond this many stuck attempts, further ones keep using shared capacity.
const STUCK_LIMIT: usize = 64;

struct Attempt {
    rpc: u64,
    conn_id: u64,
    peer: IpAddr,
    /// The unverified name in the credentials, if they carry one.
    user: Option<String>,
    password: bool,
    deadline: Instant,
}

pub(super) enum Event {
    /// `verdict` is `None` if the connection closed meanwhile.
    Finished {
        rpc: u64,
        conn_id: u64,
        peer: IpAddr,
        verdict: Option<Verdict<Account>>,
    },
    /// Still running, but its connection may try again.
    Stuck { rpc: u64 },
}

#[derive(Default)]
pub(super) struct Attempts {
    jobs: JoinSet<Verdict<Account>>,
    running: HashMap<Id, Attempt>,
    stuck: HashMap<Id, Option<String>>,
    /// The attempt that may still log each connection in.
    active: HashMap<u64, Id>,
}

impl Attempts {
    pub(super) fn is_active(&self, conn_id: u64) -> bool {
        self.active.contains_key(&conn_id)
    }

    /// Whether another attempt for `user` may start. Passwords have their own limit.
    pub(super) fn has_capacity(&self, user: Option<&str>, password: bool) -> bool {
        let running = self.running.values().filter(|a| a.password == password);
        running.count() < ipc::auth_limit(password)
            && (user.is_none() || !self.stuck.values().any(|stuck| stuck.as_deref() == user))
    }

    pub(super) fn start(
        &mut self,
        rpc: u64,
        conn_id: u64,
        peer: IpAddr,
        user: Option<String>,
        password: bool,
        verdict: impl Future<Output = Verdict<Account>> + Send + 'static,
    ) {
        let id = self.jobs.spawn(verdict).id();
        self.active.insert(conn_id, id);
        self.running.insert(
            id,
            Attempt {
                rpc,
                conn_id,
                peer,
                user,
                password,
                deadline: Instant::now() + STUCK_AFTER,
            },
        );
    }

    /// Withdraw the connection's right to log in, even with a verdict that is
    /// ready but not yet collected.
    pub(super) fn close(&mut self, conn_id: u64) {
        self.active.remove(&conn_id);
    }

    /// Cancel-safe. Pending while nothing is in progress.
    pub(super) async fn next(&mut self) -> anyhow::Result<Event> {
        loop {
            let deadline = (self.stuck.len() < STUCK_LIMIT)
                .then(|| self.running.values().map(|a| a.deadline).min())
                .flatten();
            let expired = async {
                match deadline {
                    Some(deadline) => sleep_until(deadline).await,
                    None => pending().await,
                }
            };
            tokio::select! {
                biased;
                Some(result) = self.jobs.join_next_with_id() => {
                    let (id, verdict) = result?;
                    let Some(attempt) = self.running.remove(&id) else {
                        // Its request already failed.
                        self.stuck.remove(&id);
                        continue;
                    };
                    let current = self.active.get(&attempt.conn_id) == Some(&id);
                    if current {
                        self.active.remove(&attempt.conn_id);
                    }
                    return Ok(Event::Finished {
                        rpc: attempt.rpc,
                        conn_id: attempt.conn_id,
                        peer: attempt.peer,
                        verdict: current.then_some(verdict),
                    });
                }
                () = expired => {
                    let now = Instant::now();
                    let Some(id) = self
                        .running
                        .iter()
                        .find_map(|(id, a)| (a.deadline <= now).then_some(*id))
                    else {
                        continue;
                    };
                    let attempt = self.running.remove(&id).expect("found above");
                    if self.active.get(&attempt.conn_id) == Some(&id) {
                        self.active.remove(&attempt.conn_id);
                    }
                    tracing::warn!(
                        conn_id = attempt.conn_id,
                        peer = %attempt.peer,
                        "a login is stuck, probably on an account lookup or home directory"
                    );
                    self.stuck.insert(id, attempt.user);
                    return Ok(Event::Stuck { rpc: attempt.rpc });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[tokio::test(start_paused = true)]
    async fn stuck_account_is_refused_without_using_shared_capacity() {
        let mut attempts = Attempts::default();
        let mut blocked = Vec::new();
        for n in 0..ipc::AUTH_LIMIT as u64 {
            let (release, wait) = oneshot::channel::<()>();
            blocked.push(release);
            attempts.start(n, 100 + n, PEER, Some("alice".into()), false, async move {
                let _ = wait.await;
                Verdict::Deny
            });
        }
        assert!(!attempts.has_capacity(Some("bob"), false));
        assert!(attempts.has_capacity(Some("bob"), true));
        for _ in 0..ipc::AUTH_LIMIT {
            assert!(matches!(
                attempts.next().await.unwrap(),
                Event::Stuck { .. }
            ));
        }
        assert!(attempts.has_capacity(Some("bob"), false));
        assert!(attempts.has_capacity(None, false));
        assert!(!attempts.has_capacity(Some("alice"), false));
        assert!(!attempts.has_capacity(Some("alice"), true));
        assert!(!attempts.is_active(100));

        // A late verdict must not answer the request again or log anyone in.
        blocked.clear();
        attempts.start(50, 200, PEER, Some("bob".into()), true, async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Verdict::Deny
        });
        assert!(matches!(
            attempts.next().await.unwrap(),
            Event::Finished {
                rpc: 50,
                conn_id: 200,
                peer: PEER,
                verdict: Some(Verdict::Deny)
            }
        ));
        assert!(attempts.has_capacity(Some("alice"), true));
    }
}
