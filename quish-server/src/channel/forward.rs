//! One forwarding policy and bounded rendezvous table per server.
use super::{FrameReader, SendHalf, send_frame, send_msg, with_frames, with_stall_signal};
use anyhow::{Context, Result};
use quish_proto::{ChannelMessage, DataFrame};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::{info, warn};

/// How long an accepted-but-unpaired inbound connection stays parked before it
/// is dropped (bounds a client that never opens the matching data channel).
const PARK_TIMEOUT: Duration = Duration::from_secs(30);

/// Ceiling on inbound connections parked at once across all listeners (bounds
/// memory against an accept flood on an idle client).
const MAX_PARKED: usize = 128;

pub(crate) struct ForwardManager {
    local: bool,
    remote: bool,
    table: Arc<Mutex<Table>>,
}

#[derive(Default)]
struct Table {
    next: u64,
    parked: HashMap<u64, Parked>,
}

struct Parked {
    conn_id: u64,
    listener: u64,
    tcp: TcpStream,
    deadline: Instant,
    _expiry: Expiry,
}

// Cancel the timer immediately on pairing or teardown, even under heavy churn.
struct Expiry(tokio::task::AbortHandle);
impl Drop for Expiry {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// The transport owns all listener futures in its connection JoinSet. Dropping
// one releases only its own unpaired sockets, including on connection loss.
struct Listener<'a> {
    manager: &'a ForwardManager,
    conn_id: u64,
    id: u64,
}

impl Drop for Listener<'_> {
    fn drop(&mut self) {
        self.manager
            .table
            .lock()
            .unwrap()
            .parked
            .retain(|_, p| p.listener != self.id);
    }
}

impl Listener<'_> {
    fn park(&self, tcp: TcpStream, deadline: Instant) -> Option<u64> {
        let mut table = self.manager.table.lock().unwrap();
        if table.parked.len() >= MAX_PARKED {
            return None;
        }
        table.next += 1;
        let conn_ref = table.next;
        let weak = Arc::downgrade(&self.manager.table);
        let expiry = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(table) = weak.upgrade() {
                table.lock().unwrap().parked.remove(&conn_ref);
            }
        });
        table.parked.insert(
            conn_ref,
            Parked {
                conn_id: self.conn_id,
                listener: self.id,
                tcp,
                deadline,
                _expiry: Expiry(expiry.abort_handle()),
            },
        );
        Some(conn_ref)
    }
}

impl ForwardManager {
    pub(crate) fn new(local: bool, remote: bool) -> Self {
        Self {
            local,
            remote,
            table: Arc::default(),
        }
    }

    fn listener(&self, conn_id: u64) -> Listener<'_> {
        let mut table = self.table.lock().unwrap();
        table.next += 1;
        Listener {
            manager: self,
            conn_id,
            id: table.next,
        }
    }

    fn take(&self, conn_id: u64, conn_ref: u64) -> Option<TcpStream> {
        let mut table = self.table.lock().unwrap();
        if table.parked.get(&conn_ref)?.conn_id != conn_id {
            return None;
        }
        let parked = table.parked.remove(&conn_ref)?;
        (Instant::now() < parked.deadline).then_some(parked.tcp)
    }

    /// Serve a `Forward` channel: enforce the loopback-only egress policy, then
    /// bridge the H3 channel to a server-side TCP connection. The channel is closed
    /// WITHOUT connecting when forwarding is disabled or the destination resolves to
    /// any non-loopback address — the security check runs strictly before
    /// `TcpStream::connect`, and we connect only to an address already verified
    /// loopback (so a DNS rebind cannot slip a non-loopback address through).
    pub(super) async fn connect(
        &self,
        mut send: SendHalf,
        reader: FrameReader,
        host: String,
        port: u16,
    ) -> Result<()> {
        if !self.local {
            warn!(%port, "forward channel refused: forwarding disabled");
            return send.finish().await.map_err(Into::into);
        }
        // Resolve, then require EVERY returned address to be loopback.
        let addrs: Vec<std::net::SocketAddr> =
            match tokio::net::lookup_host((host.as_str(), port)).await {
                Ok(it) => it.collect(),
                Err(e) => {
                    send.stop_stream(h3::error::Code::H3_CONNECT_ERROR);
                    return Err(e).context("resolving forward destination");
                }
            };
        if addrs.is_empty() || !addrs.iter().all(|a| a.ip().is_loopback()) {
            warn!(%host, %port, "forward channel refused: destination not loopback-only");
            return send.finish().await.map_err(Into::into);
        }
        // Connect only to an address we have already checked is loopback.
        let target = addrs[0];
        let tcp = match TcpStream::connect(target).await {
            Ok(s) => s,
            Err(e) => {
                send.stop_stream(h3::error::Code::H3_CONNECT_ERROR);
                return Err(e).context("connecting to forward destination");
            }
        };
        info!(%target, "forward channel connected");
        pump_forward(&mut send, reader, tcp).await
    }

    /// Serve a `RemoteForwardListen` control channel: enforce the gate, bind a
    /// loopback listener at `bind:port`, and for each inbound accept park the socket
    /// and signal the client with `Accepted { conn_ref }`. The channel stays open
    /// for the listener's lifetime and ends when the client closes it (recv EOF) or
    /// the listener errors. No stream is ever server-initiated: the server only
    /// sends `Accepted` down this already-open, client-opened channel.
    pub(super) async fn listen(
        &self,
        mut send: SendHalf,
        reader: FrameReader,
        conn_id: u64,
        bind: String,
        port: u16,
    ) -> Result<()> {
        if !self.remote {
            warn!(%port, "remote-forward listen refused: remote forwarding disabled");
            return send.finish().await.map_err(Into::into);
        }
        // Resolve, then require the gate policy (loopback-only, unprivileged port).
        let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((bind.as_str(), port)).await {
            Ok(it) => it.collect(),
            Err(e) => {
                send.stop_stream(h3::error::Code::H3_CONNECT_ERROR);
                return Err(e).context("resolving remote-forward listener");
            }
        };
        if !remote_bind_allowed(port, &addrs) {
            warn!(%bind, %port, "remote-forward listen refused: non-loopback bind or privileged port");
            return send.finish().await.map_err(Into::into);
        }
        // Bind only an address already verified loopback + unprivileged.
        let listener = match TcpListener::bind(addrs[0]).await {
            Ok(l) => l,
            Err(e) => {
                send.stop_stream(h3::error::Code::H3_CONNECT_ERROR);
                return Err(e).context("binding remote-forward listener");
            }
        };
        info!(addr = %addrs[0], "remote-forward listener bound");

        let pending = self.listener(conn_id);
        let stream = &mut send;
        let result = with_frames(reader, |mut frames| async move {
            loop {
                let (tcp, peer) = tokio::select! {
                    accept = listener.accept() => match accept {
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        result => result.context("accepting remote-forward connection")?,
                    },
                    msg = frames.recv() => {
                        anyhow::ensure!(msg?.is_none(), "unexpected remote-forward control input");
                        return stream.finish().await.context("finishing remote-forward listener");
                    }
                };
                let Some(conn_ref) = pending.park(tcp, Instant::now() + PARK_TIMEOUT) else {
                    warn!(%peer, "remote-forward accept dropped: park table full");
                    continue;
                };
                info!(%conn_ref, %peer, "remote-forward inbound accepted");
                let sig = quish_proto::AcceptedSignal { conn_ref };
                send_msg(stream, &sig).await?;
            }
        })
        .await;
        if result.is_err() {
            send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        }
        result
    }

    /// Serve a `RemoteForwardData` channel: reclaim the parked inbound socket for
    /// `conn_ref` (scoped to this connection) and bridge it to the H3 channel,
    /// reusing the `-L` forward pump. The channel closes without bridging when the
    /// `conn_ref` is unknown, expired, or belongs to another connection.
    pub(super) async fn pair(
        &self,
        mut send: SendHalf,
        reader: FrameReader,
        conn_id: u64,
        conn_ref: u64,
    ) -> Result<()> {
        let Some(tcp) = self.take(conn_id, conn_ref) else {
            warn!(%conn_ref, "remote-forward data channel: no parked socket (expired or forged)");
            return send.finish().await.map_err(Into::into);
        };
        info!(%conn_ref, "remote-forward data channel paired");
        pump_forward(&mut send, reader, tcp).await
    }
}
/// Symmetric byte pump for a forward channel: client channel frames ⇄ the
/// server-side TCP stream, both directions carried as `ChannelMessage::Data`
/// (no stderr/resize/exit). EOF closes only the corresponding write half;
/// each direction must still make progress while the other is backpressured.
async fn pump_forward(send: &mut SendHalf, reader: FrameReader, mut tcp: TcpStream) -> Result<()> {
    let (mut tcp_read, mut tcp_write) = tcp.split();
    let stream = &mut *send;
    let result = with_stall_signal(reader, |mut frames, blocked| async move {
        let input_closed = Notify::new();
        let to_tcp = async {
            let explicit_eof = loop {
                let bytes = match frames.recv().await? {
                    Some(ChannelMessage::Data(bytes)) => bytes,
                    Some(ChannelMessage::ForwardEof) => break true,
                    None => break false,
                    _ => anyhow::bail!("unexpected forward input"),
                };
                let mut remaining = bytes.as_slice();
                while !remaining.is_empty() {
                    match tcp_write.write(remaining).await {
                        Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                        Ok(n) => remaining = &remaining[n..],
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
            };
            loop {
                match tcp_write.shutdown().await {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => break result.context("half-closing TCP stream")?,
                }
            }
            // The client waits for response FIN before finishing its request.
            input_closed.notify_one();
            if explicit_eof {
                anyhow::ensure!(frames.recv().await?.is_none(), "input after forward EOF");
            }
            Ok::<_, anyhow::Error>(())
        };
        let to_h3 = async {
            let mut buf = [0; 8192];
            let mut output_eof = false;
            loop {
                // Keep probing after TCP EOF. Finish each frame before
                // selecting again, including when both halves close together.
                let n = tokio::select! {
                    _ = input_closed.notified(), if output_eof => {
                        return stream.finish().await.context("finishing forward stream");
                    }
                    _ = blocked.notified() => 0,
                    read = tcp_read.read(&mut buf), if !output_eof => match read {
                        Ok(0) => {
                            send_msg(stream, &ChannelMessage::ForwardEof).await?;
                            output_eof = true;
                            continue;
                        }
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    }
                };
                send_frame(stream, DataFrame::Data(&buf[..n]).encode()?).await?;
            }
        };
        tokio::try_join!(to_tcp, to_h3)?;
        Ok(())
    })
    .await;
    if result.is_err() {
        // Dropping a Quinn send half implicitly finishes it, hiding TCP errors.
        send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
    }
    result
}

/// Whether a remote-forward bind request passes the gate's bind policy: the port
/// must be unprivileged (>= 1024) and every resolved address must be loopback.
/// Pure, so the policy is unit-testable without DNS or a real bind.
fn remote_bind_allowed(port: u16, addrs: &[SocketAddr]) -> bool {
    port >= 1024 && !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (listener.accept().await.unwrap().0, peer)
    }

    async fn closed(mut peer: TcpStream) {
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut [0]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn pairing_is_server_and_connection_scoped_and_single_use() {
        let a = ForwardManager::new(false, true);
        let b = ForwardManager::new(true, false);
        let listener = a.listener(1);
        let (tcp, peer) = pair().await;
        let id = listener.park(tcp, Instant::now() + PARK_TIMEOUT).unwrap();
        assert!(b.take(1, id).is_none());
        assert!(a.take(2, id).is_none());
        let socket = a.take(1, id).unwrap();
        assert_eq!(socket.peer_addr().unwrap(), peer.local_addr().unwrap());
        assert!(a.take(1, id).is_none());
    }

    #[tokio::test]
    async fn expiry_closes_unclaimed_socket_and_listener_drop_preserves_siblings() {
        let manager = ForwardManager::new(false, true);
        let listener = manager.listener(1);
        let sibling = manager.listener(1);
        let (tcp, peer) = pair().await;
        let expired = listener.park(tcp, Instant::now()).unwrap();
        closed(peer).await;
        assert!(manager.take(1, expired).is_none());
        let (tcp, peer) = pair().await;
        listener.park(tcp, Instant::now() + PARK_TIMEOUT).unwrap();
        let (other, _peer) = pair().await;
        let id = sibling.park(other, Instant::now() + PARK_TIMEOUT).unwrap();
        drop(listener);
        closed(peer).await;
        assert!(manager.take(1, id).is_some());
    }

    #[tokio::test]
    async fn capacity_is_shared_across_connections_and_released_on_teardown() {
        let manager = ForwardManager::new(false, true);
        let first = manager.listener(1);
        let second = manager.listener(2);
        let deadline = Instant::now() + PARK_TIMEOUT;
        for _ in 0..MAX_PARKED {
            first.park(pair().await.0, deadline).unwrap();
        }
        let (tcp, peer) = pair().await;
        assert!(second.park(tcp, deadline).is_none());
        closed(peer).await;
        drop(first);
        assert!(second.park(pair().await.0, deadline).is_some());
    }

    fn sa(ip: IpAddr) -> SocketAddr {
        SocketAddr::new(ip, 8080)
    }

    #[test]
    fn remote_bind_allows_loopback_unprivileged() {
        assert!(remote_bind_allowed(
            8080,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
        assert!(remote_bind_allowed(
            1024,
            &[sa(IpAddr::V6(Ipv6Addr::LOCALHOST))]
        ));
    }

    #[test]
    fn remote_bind_refuses_privileged_port() {
        assert!(!remote_bind_allowed(
            1023,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
        assert!(!remote_bind_allowed(
            80,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
        assert!(!remote_bind_allowed(
            0,
            &[sa(IpAddr::V4(Ipv4Addr::LOCALHOST))]
        ));
    }

    #[test]
    fn remote_bind_refuses_non_loopback() {
        assert!(!remote_bind_allowed(
            8080,
            &[sa(IpAddr::V4(Ipv4Addr::UNSPECIFIED))]
        ));
        assert!(!remote_bind_allowed(
            8080,
            &[sa(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))]
        ));
        // Any non-loopback address in the resolved set disqualifies the bind.
        assert!(!remote_bind_allowed(
            8080,
            &[
                sa(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                sa(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            ]
        ));
    }

    #[test]
    fn remote_bind_refuses_empty() {
        assert!(!remote_bind_allowed(8080, &[]));
    }
}
