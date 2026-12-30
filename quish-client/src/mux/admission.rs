//! Only admitted opens consume QUIC streams. A busy listener or bulk transfer
//! must leave room for its data channels and for interactive sessions.
use std::{collections::HashMap, sync::Mutex, time::Duration};

use anyhow::{Context, Result, ensure};
use quish_proto::ChannelOpen;
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, timeout},
};

use super::HANDSHAKE;

pub(super) struct Limits {
    streams: Semaphore,
    bulk: Semaphore,
    listeners: Semaphore,
}

pub(super) struct Permit<'a> {
    _stream: SemaphorePermit<'a>,
    _bulk: Option<SemaphorePermit<'a>>,
    _listener: Option<SemaphorePermit<'a>>,
}

impl Limits {
    pub(super) fn new() -> Self {
        Self {
            streams: Semaphore::new(16),
            bulk: Semaphore::new(12),
            listeners: Semaphore::new(6),
        }
    }

    pub(super) async fn admit(&self, open: &ChannelOpen) -> Result<Permit<'_>> {
        let listener = matches!(open, ChannelOpen::RemoteForwardListen { .. })
            .then(|| self.listeners.try_acquire())
            .transpose()
            .context("remote listener limit reached")?;
        let interactive = open.has_terminal() || matches!(open, ChannelOpen::Exec { .. });
        let bulk = (!interactive)
            .then(|| self.bulk.try_acquire())
            .transpose()
            .context("bulk channel limit reached")?;
        // Allow short commands in a cold-start burst to clear the bounded queue.
        let stream = timeout(HANDSHAKE, self.streams.acquire())
            .await
            .context("master busy")??;
        Ok(Permit {
            _stream: stream,
            _bulk: bulk,
            _listener: listener,
        })
    }
}

/// Remote-forward connections that wait for the client to pick them up.
const MAX_CLAIMS: usize = 128;
/// How long the server keeps such a connection.
const CLAIM_LIFETIME: Duration = Duration::from_secs(30);

// One table per lease. The server allocates unique references across listeners
// and discards parked sockets on expiry or when the listener is cancelled.
#[derive(Default)]
pub(super) struct Claims(Mutex<HashMap<u64, (u64, Instant)>>);

pub(super) struct Listener<'a> {
    claims: &'a Claims,
    id: u64,
}

impl Claims {
    pub(super) fn listener(&self, id: u64) -> Listener<'_> {
        Listener { claims: self, id }
    }

    pub(super) fn take(&self, conn_ref: u64) -> Result<()> {
        ensure!(
            self.0
                .lock()
                .unwrap()
                .remove(&conn_ref)
                .is_some_and(|(_, deadline)| deadline > Instant::now()),
            "unknown or expired remote-forward reference"
        );
        Ok(())
    }
}

impl Listener<'_> {
    /// Returns whether there was room. The server drops a connection that nobody
    /// claims, so refusing one leaves the listener and all others alone.
    pub(super) fn accepted(&self, conn_ref: u64) -> Result<bool> {
        let now = Instant::now();
        let mut table = self.claims.0.lock().unwrap();
        table.retain(|_, (_, deadline)| *deadline > now);
        ensure!(
            !table.contains_key(&conn_ref),
            "invalid remote-forward acceptance"
        );
        if table.len() >= MAX_CLAIMS {
            return Ok(false);
        }
        table.insert(conn_ref, (self.id, now + CLAIM_LIFETIME));
        Ok(true)
    }
}

impl Drop for Listener<'_> {
    fn drop(&mut self) {
        self.claims
            .0
            .lock()
            .unwrap()
            .retain(|_, (id, _)| *id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_are_single_use_live_and_lease_scoped() {
        let a = Claims::default();
        let b = Claims::default();
        let first = a.listener(1);
        let second = a.listener(2);
        first.accepted(42).unwrap();
        second.accepted(43).unwrap();
        assert!(b.take(42).is_err());
        assert!(a.take(42).is_ok());
        assert!(a.take(42).is_err());
        first.accepted(44).unwrap();
        drop(first);
        assert!(a.take(44).is_err());
        assert!(a.take(43).is_ok());
        second.accepted(45).unwrap();
        a.0.lock().unwrap().get_mut(&45).unwrap().1 = Instant::now();
        assert!(a.take(45).is_err());
        assert!(second.accepted(43).is_ok());
        assert!(second.accepted(43).is_err());
    }

    #[tokio::test]
    async fn saturated_listeners_leave_room_for_data_and_exec() {
        let limits = Limits::new();
        let listen = ChannelOpen::RemoteForwardListen {
            bind: "localhost".into(),
            port: 2345,
        };
        let data = ChannelOpen::RemoteForwardData { conn_ref: 42 };
        let mut held = Vec::new();
        for _ in 0..6 {
            held.push(limits.admit(&listen).await.unwrap());
        }
        assert!(limits.admit(&listen).await.is_err());
        for _ in 0..6 {
            held.push(limits.admit(&data).await.unwrap());
        }
        assert!(limits.admit(&data).await.is_err());
        let exec = ChannelOpen::Exec {
            command: "true".into(),
        };
        let terminal = ChannelOpen::ExecTerminal {
            command: "true".into(),
            term: "xterm".into(),
            cols: 80,
            rows: 24,
        };
        for open in [&exec, &terminal, &exec, &terminal] {
            held.push(limits.admit(open).await.unwrap());
        }
        assert!(futures_util::poll!(Box::pin(limits.admit(&exec))).is_pending());
        held.pop();
        assert!(limits.admit(&exec).await.is_ok());
    }
}
