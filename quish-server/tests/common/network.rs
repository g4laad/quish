//! Real CLI sessions through a constrained loopback path. The relay never terminates TLS.
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::net::UdpSocket;
use tokio::process::Command;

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
