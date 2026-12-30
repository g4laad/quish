//! Jump hosts: which targets the settings allow, and the helper that carries packets
//! between a client and such a target.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result};
use quish_proto::{JumpError, MAX_JUMP_ADDRESSES, MAX_PACKET_LEN, PacketDecoder, push_packet};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::net::{RecvFlags, recv};

/// The setting `allow_jump_to`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Targets(Vec<Target>);

#[derive(Clone, Debug)]
struct Target {
    /// As in the settings.
    entry: String,
    /// `None` allows every host, or every port.
    host: Option<String>,
    port: Option<u16>,
}

impl Targets {
    pub(crate) fn parse(entries: Vec<String>) -> Result<Self> {
        let parse = |entry: String| {
            let (host, port) = parse_entry(&entry).with_context(|| {
                format!(
                    "allow_jump_to: {entry:?} is not `host:port`, `[ipv6]:port` or `*`; \
                     either part may be `*`"
                )
            })?;
            Ok(Target { entry, host, port })
        };
        entries
            .into_iter()
            .map(parse)
            .collect::<Result<_>>()
            .map(Self)
    }

    /// The entry that allows this target. Names are compared as they are: resolving
    /// them here would give the name server a say.
    pub(crate) fn matching(&self, host: &str, port: u16) -> Option<&str> {
        // No host name is longer.
        if host.is_empty() || host.len() > 255 || port == 0 {
            return None;
        }
        let allows = |target: &&Target| {
            target.port.is_none_or(|allowed| allowed == port)
                && target
                    .host
                    .as_ref()
                    .is_none_or(|allowed| same_host(allowed, host))
        };
        self.0.iter().find(allows).map(|target| &*target.entry)
    }
}

fn parse_entry(entry: &str) -> Option<(Option<String>, Option<u16>)> {
    if entry == "*" {
        return Some((None, None));
    }
    let (host, port) = entry.rsplit_once(':')?;
    let host = match host.strip_prefix('[') {
        Some(rest) => {
            let host = rest.strip_suffix(']')?;
            host.parse::<Ipv6Addr>().ok()?;
            host
        }
        None => host,
    };
    let is_name = |c: char| c.is_ascii_alphanumeric() || "-._:".contains(c);
    let host = match host {
        "*" => None,
        host if !host.is_empty() && host.chars().all(is_name) => Some(host.to_owned()),
        _ => return None,
    };
    if entry.starts_with(|c| c != '[') && host.as_ref().is_some_and(|h| h.contains(':')) {
        return None;
    }
    let port = match port {
        "*" => None,
        port => Some(port.parse().ok().filter(|port| *port != 0)?),
    };
    Some((host, port))
}

fn same_host(allowed: &str, host: &str) -> bool {
    match (allowed.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        (Ok(allowed), Ok(host)) => allowed == host,
        _ => allowed.eq_ignore_ascii_case(host),
    }
}

/// A name server that does not answer must not keep the client waiting.
const RESOLVE_LIMIT: Duration = Duration::from_secs(10);

/// Pass packets between the pipes and `host`, as the user, until the client is done.
/// Firewall rules for the user therefore apply.
pub(crate) fn run_helper(host: &str) -> Result<()> {
    let port = crate::ipc::env(crate::ipc::ENV_SESS_JUMP_PORT)?.parse()?;
    let sockets = match resolve(host, port).and_then(|addresses| connect(&addresses)) {
        Ok(sockets) => sockets,
        Err(error) => std::process::exit(error as i32),
    };
    let mut output = io::stdout().lock();
    output.write_all(&[sockets.len() as u8])?;
    output.flush()?;
    let senders = sockets
        .iter()
        .map(UdpSocket::try_clone)
        .collect::<io::Result<Vec<_>>>()?;
    std::thread::spawn(move || {
        let done = to_target(io::stdin().lock(), &senders);
        std::process::exit(i32::from(done.is_err()));
    });
    to_client(&sockets, output)
}

fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, JumpError> {
    let (done, resolved) = mpsc::channel();
    let host = host.to_owned();
    std::thread::spawn(move || {
        let addresses = (host.as_str(), port).to_socket_addrs().map(Vec::from_iter);
        let _ = done.send(addresses);
    });
    match resolved.recv_timeout(RESOLVE_LIMIT) {
        Ok(Ok(addresses)) if !addresses.is_empty() => Ok(addresses),
        _ => Err(JumpError::Unresolved),
    }
}

/// Connected sockets, on which the kernel drops packets from anyone else.
fn connect(addresses: &[SocketAddr]) -> Result<Vec<UdpSocket>, JumpError> {
    let connect = |address: &SocketAddr| -> io::Result<UdpSocket> {
        let local: IpAddr = match address {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket = UdpSocket::bind((local, 0))?;
        socket.connect(address)?;
        Ok(socket)
    };
    // Without a route for one address family, the other may still work.
    let sockets: Vec<_> = addresses
        .iter()
        .filter_map(|address| connect(address).ok())
        .take(MAX_JUMP_ADDRESSES)
        .collect();
    if sockets.is_empty() {
        return Err(JumpError::Unreachable);
    }
    Ok(sockets)
}

fn to_target(mut input: impl Read, sockets: &[UdpSocket]) -> Result<()> {
    let mut packets = PacketDecoder::default();
    let mut buf = vec![0; 64 * 1024];
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        packets.feed(&buf[..n]);
        while let Some((address, payload)) = packets.next_packet()? {
            let socket = sockets.get(usize::from(address));
            // Errors belong to earlier packets, for example that nobody listens. The
            // connection inside notices by itself, as without a jump.
            let _ = socket.context("no such address")?.send(&payload);
        }
    }
}

/// Blocks while the client is slower. The kernel then drops what does not fit into
/// the sockets, which tells the target to slow down.
fn to_client(sockets: &[UdpSocket], mut output: impl Write) -> Result<()> {
    let mut packet = [0; MAX_PACKET_LEN + 1];
    let mut batch = Vec::with_capacity(BATCH + MAX_PACKET_LEN + 8);
    let mut fds: Vec<_> = sockets
        .iter()
        .map(|socket| PollFd::new(socket, PollFlags::IN))
        .collect();
    loop {
        match poll(&mut fds, None) {
            Err(rustix::io::Errno::INTR) => continue,
            result => result?,
        };
        for (address, socket) in sockets.iter().enumerate() {
            while batch.len() < BATCH {
                match recv(socket, &mut packet[..], RecvFlags::DONTWAIT) {
                    Ok((_, len)) => push_packet(&mut batch, address as u8, &packet[..len]),
                    Err(rustix::io::Errno::AGAIN) => break,
                    // Reported once for an earlier packet.
                    Err(_) => {}
                }
            }
        }
        output.write_all(&batch)?;
        output.flush()?;
        batch.clear();
    }
}

/// Bytes to collect before they are passed on together.
const BATCH: usize = 32 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(entries: &[&str]) -> Result<Targets> {
        Targets::parse(entries.iter().map(|entry| entry.to_string()).collect())
    }

    #[test]
    fn only_listed_targets_match_and_none_by_default() {
        assert!(Targets::default().matching("web", 4433).is_none());
        let targets = targets(&[
            "web.internal:4433",
            "10.0.0.5:4433",
            "[fd00::5]:4433",
            "db:*",
            "*:7000",
        ])
        .unwrap();
        for (host, port, entry) in [
            ("web.internal", 4433, "web.internal:4433"),
            ("WEB.Internal", 4433, "web.internal:4433"),
            ("10.0.0.5", 4433, "10.0.0.5:4433"),
            ("fd00:0::5", 4433, "[fd00::5]:4433"),
            ("db", 1, "db:*"),
            ("anything", 7000, "*:7000"),
        ] {
            assert_eq!(targets.matching(host, port), Some(entry), "{host}:{port}");
        }
        let long = "a".repeat(256);
        for (host, port) in [
            ("web.internal", 4434),
            ("web.internal.", 4433),
            ("web", 4433),
            ("10.0.0.50", 4433),
            ("web.internal:4433", 4433),
            ("web.internal\0", 4433),
            ("", 7000),
            ("db", 0),
            (long.as_str(), 7000),
        ] {
            assert_eq!(targets.matching(host, port), None, "{host}:{port}");
        }
        assert_eq!(
            super::tests::targets(&["*"]).unwrap().matching("x", 1),
            Some("*")
        );
    }

    #[test]
    fn malformed_entries_are_refused_by_name() {
        for entry in [
            "",
            "web",
            ":1",
            "web:",
            "web:0",
            "web:70000",
            "fd00::5:4433",
            "[web]:1",
            "a b:1",
            "10.0.0.0/8:1",
            "web\n:1",
            "[fd00::5]",
        ] {
            let error = targets(&[entry]).unwrap_err().to_string();
            assert!(error.contains("allow_jump_to"), "{entry:?}: {error}");
        }
    }

    #[test]
    fn packets_go_to_the_chosen_address_and_back() {
        let servers = [(); 2].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
        let addresses = servers.each_ref().map(|s| s.local_addr().unwrap());
        let sockets = connect(&addresses).unwrap();
        let mut input = Vec::new();
        push_packet(&mut input, 1, b"second");
        push_packet(&mut input, 0, b"first");
        to_target(&input[..], &sockets).unwrap();
        let mut buf = [0; 16];
        for (server, expected) in servers.iter().zip([&b"first"[..], b"second"]) {
            let (len, peer) = server.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..len], expected);
            server.send_to(b"reply", peer).unwrap();
        }
        // Nobody else gets in.
        let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = stranger.send_to(b"forged", sockets[0].local_addr().unwrap());

        struct Once(Vec<u8>);
        impl Write for Once {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(data);
                if self.0.len() >= 2 * (3 + 5) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut output = Once(Vec::new());
        assert!(to_client(&sockets, &mut output).is_err());
        let mut packets = PacketDecoder::default();
        packets.feed(&output.0);
        let mut addresses = Vec::new();
        while let Some((address, payload)) = packets.next_packet().unwrap() {
            assert_eq!(&payload[..], b"reply");
            addresses.push(address);
        }
        addresses.sort();
        assert_eq!(addresses, [0, 1]);

        // Not one of its sockets.
        let mut input = Vec::new();
        push_packet(&mut input, 2, b"x");
        assert!(to_target(&input[..], &sockets).is_err());
    }
}
