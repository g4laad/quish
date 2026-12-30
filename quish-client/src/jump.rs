//! A way to another server through this one (`-J`). It carries the UDP packets of a
//! second QUIC connection, whose TLS ends at the target: the server in between sees
//! neither the credentials nor the content.

use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use quish_client::{ChannelReader, ChannelWriter, Connection};
use quish_proto::{
    ChannelMessage, ChannelOpen, JumpError, MAX_JUMP_ADDRESSES, PacketDecoder, push_packet,
};
use tokio::{
    sync::mpsc::{self, error::TryRecvError, error::TrySendError},
    task::JoinHandle,
    time::timeout,
};

use crate::Target;

/// The server gives up on a name after ten seconds.
const OPEN_LIMIT: Duration = Duration::from_secs(20);
/// How long the last packets may take on their way.
const CLOSE_GRACE: Duration = Duration::from_secs(1);
/// Packets that wait in each direction.
const QUEUE: usize = 128;
/// Bytes that are sent together.
const BATCH: usize = 32 * 1024;

/// Quinn wants a socket address for the target, which only the jump host knows. These
/// are from a prefix that is never routed (RFC 6666).
fn stand_in(address: u8, port: u16) -> SocketAddr {
    let ip = Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, u16::from(address) + 1);
    (ip, port).into()
}

pub(crate) fn is_stand_in(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(addr) if addr.ip().segments()[..4] == [0x100, 0, 0, 0])
}

enum Outgoing {
    Packet(u8, Bytes),
    /// Nothing follows. Everything before it is still sent.
    End,
}

/// Where the connection to the target starts.
pub(crate) struct Tunnel {
    endpoint: quinn::Endpoint,
    addresses: u8,
    port: u16,
}

/// Carries the packets of a [`Tunnel`]. Dropping it cuts the connection inside off.
pub(crate) struct Carrier {
    outgoing: mpsc::Sender<Outgoing>,
    to_server: JoinHandle<Result<()>>,
    from_server: JoinHandle<Result<()>>,
    ended: bool,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.to_server.abort();
        self.from_server.abort();
    }
}

impl Tunnel {
    pub(crate) async fn open(conn: &impl Connection, target: &Target) -> Result<(Self, Carrier)> {
        ensure!(
            conn.capabilities().jump,
            "the jump host cannot lead to other servers; it needs quishd 0.6.0 or newer"
        );
        let request = ChannelOpen::Jump {
            host: target.host.clone(),
            port: target.port,
        };
        let opened = timeout(OPEN_LIMIT, async {
            let (writer, mut reader) = conn.open_channel(&request).await?;
            let first = crate::validate_output(reader.next().await, reader.next()).await?;
            anyhow::Ok((writer, reader, first))
        });
        let (writer, reader, first) = opened
            .await
            .context("the jump host did not answer")?
            .context("opening the way through the jump host")?;
        let (addresses, rest) = match &first {
            ChannelMessage::Data(data) => {
                let (&count, rest) = data.split_first().context("empty answer to a jump")?;
                ensure!(
                    (1..=MAX_JUMP_ADDRESSES).contains(&usize::from(count)),
                    "the jump host sent an invalid number of addresses"
                );
                (count, rest)
            }
            ChannelMessage::ExitStatus(status) => return Err(refusal(target, *status)),
            _ => bail!("unexpected answer to a jump"),
        };
        let mut packets = PacketDecoder::default();
        packets.feed(rest);

        let (outgoing, queue) = mpsc::channel(QUEUE);
        let (arrived, incoming) = mpsc::channel(QUEUE);
        let socket = Socket {
            outgoing: outgoing.clone(),
            incoming: Mutex::new(incoming),
            port: target.port,
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(socket),
            quinn::default_runtime().context("no async runtime for quinn")?,
        )
        .context("creating client endpoint")?;
        let tunnel = Self {
            endpoint,
            addresses,
            port: target.port,
        };
        let carrier = Carrier {
            outgoing,
            to_server: tokio::spawn(send(writer, queue)),
            from_server: tokio::spawn(receive(reader, packets, addresses, arrived)),
            ended: false,
        };
        Ok((tunnel, carrier))
    }

    pub(crate) fn addresses(&self) -> impl Iterator<Item = SocketAddr> {
        (0..self.addresses).map(|address| stand_in(address, self.port))
    }

    pub(crate) fn endpoint(&self) -> quinn::Endpoint {
        self.endpoint.clone()
    }
}

impl Carrier {
    /// Resolves only when the jump host ends the tunnel.
    pub(crate) async fn lost(&mut self) -> anyhow::Error {
        let result = tokio::select! {
            result = &mut self.from_server => result,
            result = &mut self.to_server => result,
        };
        self.ended = true;
        let lost = "lost the connection through the jump host";
        match result {
            Ok(Err(error)) => error.context(lost),
            Ok(Ok(())) | Err(_) => anyhow::anyhow!(lost),
        }
    }

    /// Wait until what was sent so far has reached the target, as far as the jump host
    /// can tell.
    pub(crate) async fn close(mut self) {
        if self.ended {
            return;
        }
        let _ = timeout(CLOSE_GRACE, async {
            let _ = self.outgoing.send(Outgoing::End).await;
            let _ = (&mut self.from_server).await;
        })
        .await;
    }
}

fn refusal(target: &Target, status: i32) -> anyhow::Error {
    let Target { host, port, .. } = target;
    match JumpError::from_status(status) {
        Some(JumpError::NotAllowed) => anyhow::anyhow!(
            "the jump host does not allow connections to {host}:{port}; its administrator \
             can add the target to `allow_jump_to`"
        ),
        Some(JumpError::Unresolved) => {
            anyhow::anyhow!("the jump host finds no address for {host}")
        }
        Some(JumpError::Unreachable) => anyhow::anyhow!("the jump host has no route to {host}"),
        None => anyhow::anyhow!("the jump host failed with status {status}"),
    }
}

async fn send(mut writer: ChannelWriter, mut queue: mpsc::Receiver<Outgoing>) -> Result<()> {
    let mut batch = Vec::with_capacity(BATCH + 4096);
    let mut end = false;
    while !end {
        let mut next = queue.recv().await.ok_or(TryRecvError::Disconnected);
        batch.clear();
        loop {
            match next {
                Ok(Outgoing::Packet(address, payload)) => {
                    push_packet(&mut batch, address, &payload);
                }
                Ok(Outgoing::End) | Err(TryRecvError::Disconnected) => {
                    end = true;
                    break;
                }
                Err(TryRecvError::Empty) => break,
            }
            if batch.len() >= BATCH {
                break;
            }
            next = queue.try_recv();
        }
        if !batch.is_empty() {
            writer.send_data(&batch).await?;
        }
    }
    writer.finish().await?;
    // `lost` watches this, too. After a proper end, only the server's answer counts.
    std::future::pending().await
}

async fn receive(
    mut reader: ChannelReader,
    mut packets: PacketDecoder,
    addresses: u8,
    arrived: mpsc::Sender<(u8, Bytes)>,
) -> Result<()> {
    loop {
        while let Some((address, payload)) = packets.next_packet()? {
            ensure!(address < addresses, "packet from an unknown address");
            // Nobody waits for them while the tunnel closes.
            let _ = arrived.send((address, payload)).await;
        }
        match crate::validate_output(reader.next().await, reader.next()).await? {
            ChannelMessage::Data(data) => packets.feed(&data),
            ChannelMessage::ExitStatus(0) => return Ok(()),
            ChannelMessage::ExitStatus(status) => bail!("jump ended with status {status}"),
            _ => bail!("unexpected jump message"),
        }
    }
}

/// What Quinn uses instead of a UDP socket.
struct Socket {
    outgoing: mpsc::Sender<Outgoing>,
    incoming: Mutex<mpsc::Receiver<(u8, Bytes)>>,
    port: u16,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Socket(jump)")
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Room {
            outgoing: self.outgoing.clone(),
            waiting: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let SocketAddr::V6(to) = transmit.destination else {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        };
        let address = (to.ip().segments()[7] - 1) as u8;
        // `max_transmit_segments` is one, so this is a single packet.
        let packet = Outgoing::Packet(address, Bytes::copy_from_slice(transmit.contents));
        match self.outgoing.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            Err(TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().unwrap_or_else(PoisonError::into_inner);
        let mut count = 0;
        for (buf, meta) in bufs.iter_mut().zip(meta) {
            let (address, payload) = match incoming.poll_recv(cx) {
                Poll::Ready(Some(packet)) => packet,
                // `lost` reports the end. An error here would only add noise.
                Poll::Ready(None) | Poll::Pending => break,
            };
            // Like a socket with a packet larger than the buffer.
            let len = payload.len().min(buf.len());
            buf[..len].copy_from_slice(&payload[..len]);
            *meta = RecvMeta::default();
            meta.addr = stand_in(address, self.port);
            meta.len = len;
            meta.stride = len;
            count += 1;
        }
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok((Ipv6Addr::UNSPECIFIED, 0).into())
    }

    /// Keeps packets at 1200 bytes. Larger ones could fit into the tunnel, but not
    /// through the network behind the jump host.
    fn may_fragment(&self) -> bool {
        true
    }
}

type Reserved = Pin<Box<dyn Future<Output = bool> + Send + Sync>>;

/// Waits for room in the queue to the server.
struct Room {
    outgoing: mpsc::Sender<Outgoing>,
    waiting: Option<Reserved>,
}

impl fmt::Debug for Room {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Room")
    }
}

impl UdpPoller for Room {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let waiting = this.waiting.get_or_insert_with(|| {
            let outgoing = this.outgoing.clone();
            // Gives the place back at once. Someone else may take it, and then Quinn
            // asks again.
            Box::pin(async move { outgoing.reserve().await.is_ok() })
        });
        let open = ready!(waiting.as_mut().poll(cx));
        this.waiting = None;
        Poll::Ready(if open {
            Ok(())
        } else {
            Err(io::ErrorKind::BrokenPipe.into())
        })
    }
}
