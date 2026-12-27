use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::process::Command;

/// Run `command` over a link that delivers about 250 kB/s from the server and
/// drops whatever exceeds a short queue.
pub(super) async fn over_slow_link(
    server: SocketAddr,
    fingerprint: &str,
    user: &str,
    command: &str,
) -> std::process::Output {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = relay.local_addr().unwrap();
    let (quish, home) = super::network::pinned_client(addr, fingerprint).await;
    let mut cmd = Command::new(&quish);
    cmd.env("HOME", home.path())
        .env("QUISH_PASSWORD", "anything")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .arg(format!("{user}@{addr}"))
        .arg(command);
    let result = cmd.output();
    tokio::pin!(result);
    let mut client = None;
    let mut queue = std::collections::VecDeque::new();
    let mut slot = tokio::time::interval(Duration::from_millis(5));
    let mut buf = [0; 2048];
    loop {
        tokio::select! {
            output = &mut result => return output.unwrap(),
            _ = slot.tick() => if let (Some(peer), Some(packet)) = (client, queue.pop_front()) {
                let packet: Vec<u8> = packet;
                let _ = relay.send_to(&packet, peer).await;
            },
            packet = relay.recv_from(&mut buf) => {
                let (len, from) = packet.unwrap();
                if from != server {
                    client = Some(from);
                    relay.send_to(&buf[..len], server).await.unwrap();
                } else if queue.len() < 16 {
                    queue.push_back(buf[..len].to_vec());
                }
            }
        }
    }
}
