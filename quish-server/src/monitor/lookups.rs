//! Account lookups for new sessions.
//!
//! LDAP, SSSD and other name services can block for good, and a blocked call
//! cannot be cancelled. Lookups therefore run on blocking threads. After a
//! deadline the request fails, and its account is refused until the call returns.

use std::collections::HashMap;
use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use nix::unistd::{Uid, User};
use quish_auth::Account;
use tokio::task::{Id, JoinSet};
use tokio::time::{Instant, sleep_until};
use tracing::warn;

/// Shorter than for logins: waiting requests hold worker slots that all users share.
const DEADLINE: Duration = Duration::from_secs(10);
/// Includes calls past the deadline. Leaves most of the runtime's 512 blocking
/// threads for ending and reaping sessions.
const LIMIT: usize = 128;

pub(super) type Resolve = Arc<dyn Fn(&str, Uid) -> Result<User> + Send + Sync>;

struct Lookup<T> {
    account: Account,
    deadline: Instant,
    /// `None` once the deadline has passed.
    request: Option<T>,
}

pub(super) enum Event<T> {
    Finished { request: T, user: Result<User> },
    Stuck { request: T },
}

pub(super) struct Lookups<T> {
    resolve: Resolve,
    limit: Duration,
    jobs: JoinSet<Result<User>>,
    running: HashMap<Id, Lookup<T>>,
}

impl<T> Default for Lookups<T> {
    fn default() -> Self {
        Self::new(Arc::new(crate::privdrop::session_user), DEADLINE)
    }
}

impl<T> Lookups<T> {
    pub(super) fn new(resolve: Resolve, limit: Duration) -> Self {
        Self {
            resolve,
            limit,
            jobs: JoinSet::new(),
            running: HashMap::new(),
        }
    }

    /// Whether another lookup for `uid` may start.
    pub(super) fn has_capacity(&self, uid: u32) -> bool {
        self.running.len() < LIMIT
            && !self
                .running
                .values()
                .any(|lookup| lookup.request.is_none() && lookup.account.uid == uid)
    }

    pub(super) fn start(&mut self, account: Account, request: T) {
        let resolve = self.resolve.clone();
        let Account { name, uid } = account.clone();
        let id = self
            .jobs
            .spawn_blocking(move || resolve(&name, Uid::from_raw(uid)))
            .id();
        self.running.insert(
            id,
            Lookup {
                account,
                deadline: Instant::now() + self.limit,
                request: Some(request),
            },
        );
    }

    /// Cancel-safe. Pending while nothing is in progress.
    pub(super) async fn next(&mut self) -> Result<Event<T>> {
        loop {
            let next = self
                .running
                .iter()
                .filter(|(_, lookup)| lookup.request.is_some())
                .min_by_key(|(_, lookup)| lookup.deadline)
                .map(|(id, lookup)| (*id, lookup.deadline));
            let expired = async {
                match next {
                    Some((id, deadline)) => {
                        sleep_until(deadline).await;
                        id
                    }
                    None => pending().await,
                }
            };
            tokio::select! {
                biased;
                Some(result) = self.jobs.join_next_with_id() => {
                    let (id, user) = result?;
                    // Otherwise its request already failed.
                    if let Some(request) = self.running.remove(&id).and_then(|l| l.request) {
                        return Ok(Event::Finished { request, user });
                    }
                }
                id = expired => {
                    if let Some(lookup) = self.running.get_mut(&id)
                        && let Some(request) = lookup.request.take()
                    {
                        warn!(
                            user = lookup.account.name,
                            "an account lookup is stuck, probably on a directory server"
                        );
                        return Ok(Event::Stuck { request });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, mpsc};

    #[tokio::test]
    async fn stuck_lookups_are_bounded_and_refuse_only_their_account() {
        let (release, wait) = mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        let resolve = move |_: &str, _| {
            let _ = wait.lock().unwrap().recv();
            anyhow::bail!("no such user")
        };
        let mut lookups = Lookups::new(Arc::new(resolve), Duration::ZERO);
        let account = |uid| Account {
            name: format!("u{uid}"),
            uid,
        };
        for uid in 1..LIMIT as u32 {
            lookups.start(account(uid), uid);
        }
        for _ in 1..LIMIT {
            let event = lookups.next().await.unwrap();
            assert!(matches!(event, Event::Stuck { .. }));
        }
        assert!(!lookups.has_capacity(1));
        assert!(lookups.has_capacity(1000));
        lookups.limit = DEADLINE;
        lookups.start(account(1000), 1000);
        assert!(!lookups.has_capacity(1001));

        // Late results must not answer their requests a second time.
        drop(release);
        assert!(matches!(
            lookups.next().await.unwrap(),
            Event::Finished {
                request: 1000,
                user: Err(_)
            }
        ));
    }
}
