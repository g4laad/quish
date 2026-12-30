//! Real CLI sessions through a constrained loopback path. The relay never terminates TLS.
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::sync::oneshot;

const MAX_PAYLOAD: usize = 1200;

pub(super) async fn pinned_client(
    addr: SocketAddr,
    fingerprint: &str,
) -> (PathBuf, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let quish = Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish");
    let pin = Command::new(&quish)
        .env("HOME", home.path())
        .args(["known-hosts", "add", &addr.to_string(), fingerprint])
        .output()
        .await
        .unwrap();
    assert!(pin.status.success(), "pinning relay address: {pin:?}");
    (quish, home)
}

/// Run a command whose client moves to another address halfway: first to another
/// port, as after a NAT rebinding, then to another IP, as from Wi-Fi to mobile data.
/// The server's answers to the old address are lost.
pub(super) async fn roam(server: SocketAddr, fingerprint: &str, user: &str, password: &str) {
    let setup = async |addr| {
        let (_, home) = pinned_client(addr, fingerprint).await;
        (home, format!("{user}@{addr}"))
    };
    roam_with(server, password, setup).await;
}

/// `setup` gets the address of the relay in front of `server`. It returns the home of
/// the client and where to log in.
pub(super) async fn roam_with<H: AsRef<Path>>(
    server: SocketAddr,
    password: &str,
    setup: impl AsyncFn(SocketAddr) -> (H, String),
) {
    // More than the server may send before the client has proved its new address.
    const SIZE: usize = 1_000_000;
    for new_ip in ["127.0.0.1", "127.0.0.2"] {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        let (home, target) = setup(addr).await;
        let quish = Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish");
        let mut child = Command::new(quish)
            .env("HOME", home.as_ref())
            .env("QUISH_PASSWORD", password)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .arg(target)
            .arg(format!(
                "read a; echo $a; read b; head -c {SIZE} /dev/zero; echo $b"
            ))
            .spawn()
            .unwrap();
        let (moved, mut moving) = oneshot::channel();

        let link = async {
            let mut outside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut client = None;
            let mut has_moved = false;
            let (mut up, mut down) = ([0; 2048], [0; 2048]);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut moving, if !has_moved => {
                        // Bind first, or the new socket could get the same port.
                        outside = UdpSocket::bind((new_ip, 0)).await.unwrap();
                        has_moved = true;
                    }
                    packet = relay.recv_from(&mut up) => {
                        let (len, from) = packet.unwrap();
                        client = Some(from);
                        outside.send_to(&up[..len], server).await.unwrap();
                    }
                    packet = outside.recv_from(&mut down) => {
                        let (len, _) = packet.unwrap();
                        relay.send_to(&down[..len], client.unwrap()).await.unwrap();
                    }
                }
            }
        };
        let session = async {
            let mut stdin = child.stdin.take().unwrap();
            let mut stdout = child.stdout.take().unwrap();
            stdin.write_all(b"before\n").await.unwrap();
            let mut before = [0; 7];
            stdout.read_exact(&mut before).await.unwrap();
            assert_eq!(&before, b"before\n");
            moved.send(()).unwrap();
            stdin.write_all(b"after\n").await.unwrap();
            let mut rest = Vec::new();
            stdout.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest.len(), SIZE + 6, "moving to {new_ip}");
            assert!(rest.ends_with(b"\0after\n"));
            assert!(child.wait().await.unwrap().success());
        };
        super::lifecycle::bounded(async {
            tokio::select! {
                () = session => {}
                () = link => {}
            }
        })
        .await;
    }
}

pub(super) async fn reconnect(server: SocketAddr, fingerprint: &str, user: &str, password: &str) {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = relay.local_addr().unwrap();
    let (quish, home) = pinned_client(addr, fingerprint).await;

    // Separate processes force fresh handshakes and logins against the same pin.
    for digit in ["1", "2"] {
        let mut cmd = Command::new(&quish);
        cmd.env("HOME", home.path())
            .env("QUISH_PASSWORD", password)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .arg(format!("{user}@{addr}"))
            .args(["printf", "%016384d", digit]);
        super::lifecycle::bounded(async {
            let result = cmd.output();
            tokio::pin!(result);
            let mut client = None;
            let mut sent_full = false;
            let mut received_full = false;
            // One extra byte distinguishes an oversized (possibly truncated)
            // datagram from an exactly 1200-byte payload in either direction.
            let mut buf = [0; MAX_PAYLOAD + 1];
            let output = loop {
                let (len, from) = tokio::select! {
                    output = &mut result => break output.unwrap(),
                    packet = relay.recv_from(&mut buf) => packet.unwrap(),
                };
                if len > MAX_PAYLOAD {
                    continue;
                }
                let to = if from == server {
                    let Some(peer) = client else { continue };
                    received_full |= len == MAX_PAYLOAD;
                    peer
                } else {
                    // Lose the first client Initial on each login. Ignore any
                    // shorter close packets queued by the previous process.
                    let Some(peer) = client else {
                        if len == MAX_PAYLOAD && buf[0] & 0x80 != 0 {
                            client = Some(from);
                        }
                        continue;
                    };
                    assert_eq!(peer, from);
                    sent_full |= len == MAX_PAYLOAD;
                    server
                };
                relay.send_to(&buf[..len], to).await.unwrap();
            };
            assert!(output.status.success(), "login {digit}: {output:?}");
            assert!(sent_full && received_full, "path limit not exercised");
            assert_eq!(output.stdout.len(), 16384);
            assert!(output.stdout[..16383].iter().all(|&b| b == b'0'));
            assert_eq!(&output.stdout[16383..], digit.as_bytes());
        })
        .await;
    }
}
