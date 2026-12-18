use super::{
    DRAIN, HANDSHAKE,
    admission::{Claims, Limits},
    relay,
    runtime::Bound,
    wire::{self, Reply, Request, Status, Token},
};
use crate::known_hosts::Host;
use anyhow::{Result, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quish_client::Connection;
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{Semaphore, mpsc},
    time::{Instant, sleep_until, timeout},
};

const PER_LEASE: usize = 8;
type Incoming = (UnixStream, Token);

fn random() -> Result<Token> {
    let mut bytes = [0; 32];
    ensure!(
        rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())? == bytes.len(),
        "short random read"
    );
    Ok(bytes)
}
async fn handshake(mut socket: UnixStream) -> Result<(UnixStream, Request)> {
    // The largest public request contains only two tokens and a lease number.
    let request = timeout(HANDSHAKE, wire::recv_bounded(&mut socket, 128)).await??;
    Ok((socket, request))
}

struct Master<'a, C> {
    conn: &'a C,
    generation: Token,
    limits: Limits,
    pending: Semaphore,
}

impl<C: Connection> Master<'_, C> {
    // All pumps borrow this lease's state. Dropping the set on EOF cancels even
    // pending opens and blocked writes before the owner reports the lease idle.
    async fn lease(
        &self,
        mut socket: UnixStream,
        id: u64,
        mut incoming: mpsc::Receiver<Incoming>,
    ) -> u64 {
        let mut tickets = HashMap::new();
        let claims = Claims::default();
        let mut channels = FuturesUnordered::new();
        let mut sequence = 0;
        let mut draining = false;
        loop {
            tokio::select! {
                biased;
                _ = self.conn.admission().expired(), if !draining => {
                    // Wake idle listeners without ending the lease: the foreground
                    // may still be consuming output already queued on a channel.
                    draining = true;
                    tickets.clear();
                    if !matches!(timeout(HANDSHAKE, socket.write_u8(DRAIN)).await, Ok(Ok(()))) { break; }
                }
                byte = socket.read_u8() => {
                    if !matches!(byte, Ok(wire::TICKET)) { break; }
                    let now = Instant::now();
                    tickets.retain(|_, deadline| *deadline > now);
                    let ticket = if !draining && tickets.len() < PER_LEASE {
                        let Ok(ticket) = random() else { break };
                        tickets.insert(ticket, now + HANDSHAKE);
                        Some(ticket)
                    } else {
                        None
                    };
                    let send = async {
                        socket.write_u8(wire::TICKET).await?;
                        wire::send(&mut socket, &ticket).await
                    };
                    if !matches!(timeout(HANDSHAKE, send).await, Ok(Ok(()))) { break; }
                }
                Some(_) = channels.next(), if !channels.is_empty() => {}
                Some((mut stream, ticket)) = incoming.recv() => {
                    let valid = tickets.remove(&ticket).is_some_and(|until| until > Instant::now());
                    if valid && channels.len() < PER_LEASE && !self.conn.admission().is_expired()
                        && let Ok(slot) = self.pending.try_acquire() {
                        sequence += 1;
                        let claims = &claims;
                        channels.push(async move {
                            let _slot = slot;
                            relay::serve(stream, self.conn, &self.limits, claims, sequence).await
                        });
                    } else {
                        tracing::debug!(master = %quish_proto::lowercase_hex(&self.generation), "channel admission denied");
                        let _ = wire::send(&mut stream, &Reply::Refused).await;
                    }
                }
            }
        }
        id
    }

    async fn attach(&self, socket: &mut UnixStream, id: u64) -> Result<()> {
        wire::send(
            socket,
            &Reply::Attached(self.generation, id, self.conn.admission().remaining()),
        )
        .await
    }
}

/// One owner serializes readiness, attachment, revocation and idle expiry.
/// Handshakes and channel pumps remain independent, including while idle.
pub(super) async fn run(
    listener: &Bound,
    first: UnixStream,
    key: &str,
    persist: Duration,
    host: &Host,
    conn: &impl Connection,
) -> Result<()> {
    let started = Instant::now();
    let master = Master {
        conn,
        generation: random()?,
        limits: Limits::new(),
        pending: Semaphore::new(64),
    };
    let id = quish_proto::lowercase_hex(&master.generation);
    let mut active = HashMap::new();
    let mut leases = FuturesUnordered::new();
    let mut pending = FuturesUnordered::new();
    let mut drain_reason = None;
    let mut idle = None;
    let (mut socket, request) = handshake(first).await?;
    ensure!(
        matches!(&request, Request::Attach(k) if k == key),
        "missing starter lease"
    );
    host.revalidate()?;
    ensure!(!conn.admission().is_expired(), "login expired");
    let mut next = 0;
    master.attach(&mut socket, next).await?;
    let (tx, rx) = mpsc::channel(PER_LEASE);
    active.insert(next, tx);
    leases.push(master.lease(socket, next, rx));
    tracing::debug!(master = %id, "cold start");
    let reason = loop {
        if let Some(reason) = drain_reason
            && active.is_empty()
        {
            break reason;
        }
        let (mut socket, request) = tokio::select! {
            _ = conn.closed() => break "transport closed",
            _ = conn.admission().expired(), if drain_reason.is_none() => {
                drain_reason = Some("login expired");
                continue;
            }
            _ = async { if let Some(deadline) = idle { sleep_until(deadline).await; } }, if idle.is_some() => break "idle timeout",
            Some(lease) = leases.next(), if !leases.is_empty() => {
                active.remove(&lease);
                if active.is_empty() { idle = Some(Instant::now() + persist); }
                continue;
            }
            accepted = listener.accept(), if pending.len() < 64 => {
                if let Ok(socket) = accepted { pending.push(handshake(socket)); }
                continue;
            }
            Some(result) = pending.next(), if !pending.is_empty() => match result { Ok(pair) => pair, Err(_) => continue },
        };
        let response = match request {
            Request::Check => Reply::Status(Status {
                id: id.clone(),
                pid: std::process::id(),
                age: started.elapsed(),
                active: active.len(),
                idle: idle.map(|deadline| deadline.saturating_duration_since(Instant::now())),
                draining: drain_reason.is_some() || conn.admission().is_expired(),
            }),
            Request::Exit(generation) if generation == id => {
                let _ = wire::send(&mut socket, &Reply::Ok).await;
                break "exit";
            }
            Request::Stop(generation) if generation == id => {
                drain_reason = Some("stop");
                Reply::Ok
            }
            Request::Attach(k)
                if k == key
                    && drain_reason.is_none()
                    && !conn.admission().is_expired()
                    && active.len() < 64 =>
            {
                if host.revalidate().is_err() {
                    Reply::Untrusted
                } else if idle.is_some_and(|deadline| Instant::now() >= deadline) {
                    // A ready handshake can win select! against an elapsed timer.
                    break "idle timeout";
                } else if conn.admission().is_expired() {
                    Reply::Refused
                } else {
                    next += 1;
                    if master.attach(&mut socket, next).await.is_ok() {
                        tracing::debug!(master = %id, "warm attach");
                        idle = None;
                        let (tx, rx) = mpsc::channel(PER_LEASE);
                        active.insert(next, tx);
                        leases.push(master.lease(socket, next, rx));
                    }
                    continue;
                }
            }
            Request::Channel {
                generation,
                lease,
                ticket,
            } if generation == master.generation => {
                if let Some(owner) = active.get(&lease)
                    && let Ok(slot) = owner.try_reserve()
                {
                    slot.send((socket, ticket));
                    continue;
                }
                Reply::Refused
            }
            _ => Reply::Refused,
        };
        if matches!(response, Reply::Refused | Reply::Untrusted) {
            tracing::debug!(master = %id, "admission denied");
        }
        let _ = wire::send(&mut socket, &response).await;
    };
    tracing::debug!(master = %id, reason, active = active.len(), "master shutdown");
    Ok(())
}

/// Exercise the real lease, ticket monitor and relay on connected Unix sockets,
/// bypassing only filesystem discovery, bootstrap and the public accept queue.
#[cfg(test)]
pub(crate) async fn with_lease(
    conn: &impl Connection,
    operation: impl AsyncFnOnce(&super::Session<'_>) -> Result<()>,
) -> Result<()> {
    let master = Master {
        conn,
        generation: random()?,
        limits: Limits::new(),
        pending: Semaphore::new(64),
    };
    let (mut lease, control) = UnixStream::pair()?;
    let (dispatch, incoming) = mpsc::channel(PER_LEASE);
    let (tickets, requests) = mpsc::channel(PER_LEASE);
    let (_live, closed) = tokio::sync::watch::channel(false);
    let deadline = Instant::now() + conn.admission().remaining();
    let shared = relay::Shared::new(
        quish_client::Admission::new(deadline, deadline),
        move || {
            let dispatch = dispatch.clone();
            let tickets = tickets.clone();
            Box::pin(async move {
                let (mut client, stream) = UnixStream::pair()?;
                dispatch
                    .send((stream, super::ticket(&tickets).await?))
                    .await?;
                ensure!(
                    matches!(wire::recv(&mut client).await?, Reply::Ok),
                    "lease rejected"
                );
                Ok(client)
            })
        },
        closed,
    );
    let session = super::Session::Shared(&shared);
    tokio::select! {
        biased;
        _ = conn.closed() => anyhow::bail!("transport lost"),
        _ = master.lease(control, 0, incoming) => anyhow::bail!("lease lost"),
        _ = super::monitor_lease(&mut lease, requests, shared.admission()) => anyhow::bail!("monitor ended"),
        result = operation(&session) => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quish_client::Admission;

    #[tokio::test]
    async fn malformed_handshakes_never_reach_dispatch() -> Result<()> {
        for body in [
            vec![0, 2],
            vec![wire::VERSION, 255],
            vec![wire::VERSION, 2, 0],
            vec![0; 129],
        ] {
            let (mut client, server) = UnixStream::pair()?;
            wire::write(&mut client, &body).await?;
            assert!(handshake(server).await.is_err());
        }
        let (mut client, server) = UnixStream::pair()?;
        client.write_u32(32).await?;
        client.write_u8(wire::VERSION).await?;
        client.shutdown().await?;
        assert!(handshake(server).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn tickets_are_single_use_and_lease_loss_aborts_pending_opens() -> Result<()> {
        let until = Instant::now() + Duration::from_secs(60);
        let (opens, mut remote) = mpsc::channel(1);
        let (_live, closed) = tokio::sync::watch::channel(false);
        let conn = relay::Shared::new(
            Admission::new(until, until),
            move || {
                let opens = opens.clone();
                Box::pin(async move {
                    let (local, server) = UnixStream::pair()?;
                    opens.send(server).await?;
                    Ok(local)
                })
            },
            closed,
        );
        let master = Master {
            conn: &conn,
            generation: random()?,
            limits: Limits::new(),
            pending: Semaphore::new(64),
        };
        let (mut lease, control) = UnixStream::pair()?;
        let (dispatch, incoming) = mpsc::channel(PER_LEASE);
        let exchange = async {
            lease.write_u8(wire::TICKET).await?;
            assert_eq!(lease.read_u8().await?, wire::TICKET);
            let ticket = wire::recv::<Option<Token>>(&mut lease).await?.unwrap();
            let (mut channel, stream) = UnixStream::pair()?;
            dispatch.send((stream, ticket)).await?;
            assert!(matches!(wire::recv(&mut channel).await?, Reply::Ok));
            for invalid in [ticket, random()?] {
                let (mut client, stream) = UnixStream::pair()?;
                dispatch.send((stream, invalid)).await?;
                assert!(matches!(wire::recv(&mut client).await?, Reply::Refused));
            }
            assert!(remote.try_recv().is_err());
            let open = quish_proto::ChannelOpen::Exec {
                command: "true".into(),
            };
            channel.write_all(&quish_proto::encode(&open)?).await?;
            let mut pending = remote.recv().await.unwrap();
            assert!(matches!(
                quish_client::local::read(&mut pending).await?,
                quish_client::local::Frame::Data(_)
            ));
            drop(lease);
            assert_eq!(channel.read(&mut [0]).await?, 0);
            assert_eq!(pending.read(&mut [0]).await?, 0);
            Ok::<_, anyhow::Error>(())
        };
        let (id, result) = timeout(Duration::from_secs(2), async {
            tokio::join!(master.lease(control, 1, incoming), exchange)
        })
        .await?;
        assert_eq!(id, 1);
        result
    }
}
