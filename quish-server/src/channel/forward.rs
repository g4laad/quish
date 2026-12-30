//! One forwarding policy and bounded rendezvous table per server.
use super::{FrameReader, send_frame, send_msg, with_frames, with_stall_signal};
use anyhow::{Context, Result};
use quish_proto::{ChannelMessage, DataFrame, ResetCode};
use quish_webtransport::SendStream;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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

/// Pause after a failed accept, which would otherwise repeat at once.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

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
    /// bridge the channel to a server-side TCP connection. The channel is closed
    /// WITHOUT connecting when forwarding is disabled or the destination is not
    /// loopback (see [`loopback_addrs`]).
    pub(super) async fn connect(
        &self,
        mut send: SendStream,
        reader: FrameReader,
        host: String,
        port: u16,
    ) -> Result<()> {
        if !self.local {
            warn!(%port, "forward channel refused: forwarding disabled");
            return send.finish().map_err(Into::into);
        }
        let addrs = loopback_addrs(&host, port);
        if addrs.is_empty() {
            // Never log a refused name: it could imitate another record.
            warn!(%port, "forward channel refused: destination not loopback-only");
            return send.finish().map_err(Into::into);
        }
        info!(%host, %port, "forward channel connecting");
        // A `localhost` service may listen on only one address family.
        pump_forward(&mut send, reader, TcpStream::connect(addrs.as_slice())).await
    }

    /// Serve a `RemoteForwardListen` control channel: enforce the gate, bind a
    /// loopback listener at `bind:port`, and for each inbound accept park the socket
    /// and signal the client with `Accepted { conn_ref }`. The channel stays open
    /// for the listener's lifetime and ends when the client closes it (recv EOF) or
    /// the listener errors. No stream is ever server-initiated: the server only
    /// sends `Accepted` down this already-open, client-opened channel.
    pub(super) async fn listen(
        &self,
        mut send: SendStream,
        reader: FrameReader,
        conn_id: u64,
        bind: String,
        port: u16,
    ) -> Result<()> {
        if !self.remote {
            warn!(%port, "remote-forward listen refused: remote forwarding disabled");
            return send.finish().map_err(Into::into);
        }
        let Some(addr) = remote_bind_addr(&bind, port) else {
            warn!(%port, "remote-forward listen refused: non-loopback bind or privileged port");
            return send.finish().map_err(Into::into);
        };
        let listener = match TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                send.reset(ResetCode::ConnectFailed.into());
                return Err(e).context("binding remote-forward listener");
            }
        };
        info!(%addr, "remote-forward listener bound");

        let pending = self.listener(conn_id);
        let stream = &mut send;
        let result = with_frames(reader, |mut frames| async move {
            let mut delay = Duration::ZERO;
            loop {
                let accept = async {
                    tokio::time::sleep(delay).await;
                    listener.accept().await
                };
                let (tcp, peer) = tokio::select! {
                    accepted = accept => match accepted {
                        Ok(accepted) => accepted,
                        // Accepting can fail for a while, for example without a
                        // free descriptor. The listener itself stays valid.
                        Err(error) => {
                            warn!(%error, "could not accept a remote-forward connection");
                            delay = ACCEPT_RETRY;
                            continue;
                        }
                    },
                    msg = frames.recv() => {
                        anyhow::ensure!(msg?.is_none(), "unexpected remote-forward control input");
                        return stream.finish().context("finishing remote-forward listener");
                    }
                };
                delay = Duration::ZERO;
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
            send.reset(ResetCode::Failed.into());
        }
        result
    }

    /// Serve a `RemoteForwardData` channel: reclaim the parked inbound socket for
    /// `conn_ref` (scoped to this connection) and bridge it to the channel,
    /// reusing the `-L` forward pump. The channel closes without bridging when the
    /// `conn_ref` is unknown, expired, or belongs to another connection.
    pub(super) async fn pair(
        &self,
        mut send: SendStream,
        reader: FrameReader,
        conn_id: u64,
        conn_ref: u64,
    ) -> Result<()> {
        let Some(tcp) = self.take(conn_id, conn_ref) else {
            warn!(%conn_ref, "remote-forward data channel: no parked socket (expired or forged)");
            return send.finish().map_err(Into::into);
        };
        info!(%conn_ref, "remote-forward data channel paired");
        pump_forward(&mut send, reader, std::future::ready(Ok(tcp))).await
    }
}

/// Symmetric byte pump for a forward channel: client channel frames ⇄ the
/// server-side TCP stream, both directions carried as `ChannelMessage::Data`
/// (no stderr/resize/exit). EOF closes only the corresponding write half;
/// each direction must still make progress while the other is backpressured.
/// A client that leaves also cancels `connect`, which can otherwise take minutes.
async fn pump_forward(
    send: &mut SendStream,
    reader: FrameReader,
    connect: impl Future<Output = io::Result<TcpStream>>,
) -> Result<()> {
    let stream = &mut *send;
    let mut error = ResetCode::ConnectFailed;
    let code = &mut error;
    let result = with_stall_signal(reader, None, |mut frames, blocked| async move {
        let mut tcp = connect.await.context("connecting to forward destination")?;
        *code = ResetCode::Failed;
        let (mut tcp_read, mut tcp_write) = tcp.split();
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
            // The client waits for our FIN before it finishes its own direction.
            input_closed.notify_one();
            if explicit_eof {
                anyhow::ensure!(frames.recv().await?.is_none(), "input after forward EOF");
            }
            Ok::<_, anyhow::Error>(())
        };
        let to_client = async {
            let mut buf = [0; 8192];
            let mut output_eof = false;
            loop {
                // Keep probing after TCP EOF. Finish each frame before
                // selecting again, including when both halves close together.
                let n = tokio::select! {
                    _ = input_closed.notified(), if output_eof => {
                        return stream.finish().context("finishing forward stream");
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
        tokio::try_join!(to_tcp, to_client)?;
        Ok(())
    })
    .await;
    if result.is_err() {
        // Dropping a Quinn send half implicitly finishes it, hiding TCP errors.
        send.reset(error.into());
    }
    result
}

/// Loopback addresses named by `host`: `localhost` or a loopback IP literal.
/// Anything else is empty (refused). Never call the system resolver here: it
/// opens files, which the worker's seccomp filter answers by killing the process.
fn loopback_addrs(host: &str, port: u16) -> Vec<SocketAddr> {
    let ips = if host.eq_ignore_ascii_case("localhost") {
        vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    } else {
        Vec::from_iter(host.parse::<IpAddr>().ok().filter(IpAddr::is_loopback))
    };
    ips.into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect()
}

/// Listener address for a remote forward: loopback, on an unprivileged port.
/// `localhost` binds 127.0.0.1.
fn remote_bind_addr(bind: &str, port: u16) -> Option<SocketAddr> {
    loopback_addrs(bind, port)
        .into_iter()
        .next()
        .filter(|_| port >= 1024)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn only_loopback_literals_and_localhost_are_forwardable() {
        let v4: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let v6: SocketAddr = "[::1]:80".parse().unwrap();
        assert_eq!(loopback_addrs("127.0.0.1", 80), [v4]);
        assert_eq!(loopback_addrs("::1", 80), [v6]);
        assert_eq!(loopback_addrs("LocalHost", 80), [v4, v6]);
        for host in [
            "",
            "0.0.0.0",
            "::",
            "10.0.0.1",
            "example.org",
            "localhost.evil",
        ] {
            assert!(loopback_addrs(host, 80).is_empty(), "{host}");
        }
    }

    #[test]
    fn remote_bind_requires_loopback_and_unprivileged_port() {
        for bind in ["127.0.0.1", "localhost"] {
            assert_eq!(
                remote_bind_addr(bind, 1024),
                Some("127.0.0.1:1024".parse().unwrap())
            );
            for port in [0, 80, 1023] {
                assert_eq!(remote_bind_addr(bind, port), None);
            }
        }
        assert_eq!(remote_bind_addr("0.0.0.0", 8080), None);
        assert_eq!(remote_bind_addr("example.org", 8080), None);
    }
}
