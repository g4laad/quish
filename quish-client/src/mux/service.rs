use super::{
    HANDSHAKE, relay,
    runtime::Bound,
    wire::{self, Reply, Request, Status, Token},
};
use crate::known_hosts::Host;
use anyhow::{Result, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quish_client::Connection;
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::UnixStream,
    sync::watch,
    time::{Instant, sleep_until, timeout},
};

fn random() -> Result<Token> {
    let mut bytes = [0; 32];
    ensure!(
        rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())? == bytes.len(),
        "short random read"
    );
    Ok(bytes)
}
async fn handshake(mut socket: UnixStream) -> Result<(UnixStream, Request)> {
    let request = timeout(HANDSHAKE, wire::recv(&mut socket)).await??;
    Ok((socket, request))
}
async fn lease(mut socket: UnixStream, token: Token) -> Token {
    let _ = socket.read_u8().await;
    token
}
async fn channel(socket: UnixStream, conn: &impl Connection, mut revoked: watch::Receiver<()>) {
    tokio::select! {
        _ = revoked.changed() => {},
        _ = relay::serve(socket,conn) => {},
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
    let id = quish_proto::lowercase_hex(&random()?);
    let mut active = HashMap::new();
    let mut leases = FuturesUnordered::new();
    let mut channels = FuturesUnordered::new();
    let mut pending = FuturesUnordered::new();
    let mut draining = false;
    let mut idle = None;
    // Do not publish even to already queued callers until the starter
    // acknowledges login over the private socket.
    let (mut socket, request) = handshake(first).await?;
    ensure!(
        matches!(&request, Request::Attach(k) if k == key),
        "missing starter lease"
    );
    host.revalidate()?;
    ensure!(!conn.admission().is_expired(), "login expired");
    let token = random()?;
    wire::send(
        &mut socket,
        &Reply::Attached(token, conn.admission().remaining()),
    )
    .await?;
    active.insert(token, watch::channel(()).0);
    leases.push(lease(socket, token));
    loop {
        if draining && active.is_empty() {
            return Ok(());
        }
        let (mut socket, request) = tokio::select! {
            _ = conn.closed() => return Ok(()),
            _ = conn.admission().expired(), if !draining => { draining = true; continue; }
            _ = async { if let Some(deadline) = idle { sleep_until(deadline).await; } }, if idle.is_some() => return Ok(()),
            Some(token) = leases.next(), if !leases.is_empty() => {
                active.remove(&token);
                if active.is_empty() { idle = Some(Instant::now() + persist); }
                continue;
            }
            Some(()) = channels.next(), if !channels.is_empty() => continue,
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
                draining,
            }),
            Request::Exit(generation) if generation == id => {
                let _ = wire::send(&mut socket, &Reply::Ok).await;
                return Ok(());
            }
            Request::Stop(generation) if generation == id => {
                draining = true;
                Reply::Ok
            }
            Request::Attach(k)
                if k == key && !draining && !conn.admission().is_expired() && active.len() < 64 =>
            {
                if host.revalidate().is_err() {
                    Reply::Untrusted
                } else {
                    let token = random()?;
                    if wire::send(
                        &mut socket,
                        &Reply::Attached(token, conn.admission().remaining()),
                    )
                    .await
                    .is_ok()
                    {
                        idle = None;
                        active.insert(token, watch::channel(()).0);
                        leases.push(lease(socket, token));
                    }
                    continue;
                }
            }
            Request::Channel(token) if channels.len() < 64 && !conn.admission().is_expired() => {
                if let Some(owner) = active.get(&token) {
                    if wire::send(&mut socket, &Reply::Ok).await.is_ok() {
                        channels.push(channel(socket, conn, owner.subscribe()));
                    }
                    continue;
                }
                Reply::Refused
            }
            _ => Reply::Refused,
        };
        let _ = wire::send(&mut socket, &response).await;
    }
}
