//! A WebTransport client for login races, reuse, stream resets and explicit closes.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use http::StatusCode;
use quish_proto::{ChannelMessage, ChannelOpen, ResetCode, Signal, decode, encode, take_frame};
use quish_webtransport::{
    Answer, ConnectRequest, ConnectResponse, RecvStream, SendStream, Session, StreamError, Url,
    code,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use super::lifecycle_server;

#[derive(Debug)]
struct Pin(String);

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        assert_eq!(quish_proto::cert_fingerprint(cert), self.0);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        unreachable!("QUIC requires TLS 1.3")
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            signature,
            &quish_tls::PROVIDER.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        quish_tls::PROVIDER
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(super) struct Channel {
    send: SendStream,
    recv: RecvStream,
}

impl Channel {
    pub(super) async fn send_data(&mut self, data: Bytes) -> Result<(), StreamError> {
        self.send.send(data).await
    }

    pub(super) async fn recv_data(&mut self) -> Result<Option<Bytes>, StreamError> {
        self.recv.recv().await
    }

    pub(super) fn finish(&mut self) -> Result<(), StreamError> {
        self.send.finish()
    }

    pub(super) fn cancel(&mut self) {
        self.send.reset(ResetCode::Cancelled.into());
    }

    async fn expect_expired(mut self) {
        let error = self.recv_data().await.unwrap_err();
        let expired = ResetCode::Expired as u32;
        assert!(
            matches!(error, StreamError::Reset(Some(code)) if code == expired),
            "{error:?}"
        );
    }
}

pub(super) struct Client {
    pub(super) conn: quinn::Connection,
    http: quish_webtransport::Connection,
    session: std::sync::OnceLock<Session>,
}

fn pinned_endpoint(pin: &str) -> quinn::Endpoint {
    let tls = quish_tls::client(Arc::new(Pin(pin.into()))).unwrap();
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    endpoint
}

// Linux process totals include all reactor threads. Fields after the final
// ')' start at field 3 (state); utime and stime are fields 14 and 15.
fn cpu_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let mut fields = stat.rsplit_once(')').unwrap().1.split_whitespace();
    let user: u64 = fields.nth(11).unwrap().parse().unwrap();
    user + fields.next().unwrap().parse::<u64>().unwrap()
}

fn peak_kib(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// Fresh server, no HTTP requests or credentials. Keep the sample within
/// both the per-source handshake burst and connection limits, even if closes are still draining.
#[tokio::test]
#[ignore]
async fn preauth_baseline() {
    let server = lifecycle_server();
    let worker = server.worker_pid();
    let parent = server.child.id();
    let endpoint = pinned_endpoint(&server.fingerprint);
    let monitor_pid = (parent != worker).then_some(parent);
    let ticks = || cpu_ticks(worker) + monitor_pid.map_or(0, cpu_ticks);
    let before = ticks();
    let mut latency = [0; 32];
    let (mut tx, mut rx) = (0, 0);
    bounded(async {
        for sample in &mut latency {
            let start = std::time::Instant::now();
            let conn = endpoint
                .connect(server.addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            *sample = start.elapsed().as_micros();
            let stats = conn.stats();
            tx += stats.udp_tx.bytes;
            rx += stats.udp_rx.bytes;
            conn.close(0u32.into(), b"");
        }
        endpoint.wait_idle().await;
    })
    .await;
    let cpu = ticks() - before;
    latency.sort_unstable();
    let monitor = monitor_pid.map_or(0, peak_kib);
    println!(
        "preauth samples={} tx_bytes={tx} rx_bytes={rx} p50_us={} p95_us={} cpu_ticks={cpu} worker_peak_kib={} monitor_peak_kib={monitor}",
        latency.len(),
        latency[15],
        latency[30],
        peak_kib(worker),
    );
}

fn connect_request(addr: SocketAddr, path: &str) -> ConnectRequest {
    ConnectRequest::new(Url::parse(&format!("https://{addr}{path}")).unwrap())
}

impl Client {
    pub(super) async fn dial(addr: SocketAddr, pin: &str) -> Self {
        let conn = pinned_endpoint(pin)
            .connect(addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let http = quish_webtransport::Connection::new(conn.clone())
            .await
            .unwrap();
        Self {
            conn,
            http,
            session: Default::default(),
        }
    }

    pub(super) async fn connect(addr: SocketAddr, pin: &str) -> Self {
        let client = Self::dial(addr, pin).await;
        client
            .login(super::lifecycle_auth(), super::test_user())
            .await;
        client
    }

    pub(super) fn login_request(&self, authorization: String) -> ConnectRequest {
        connect_request(self.conn.remote_address(), quish_proto::DEFAULT_PATH)
            .with_protocol(quish_proto::PROTOCOL)
            .with_header(
                http::header::AUTHORIZATION,
                authorization.try_into().unwrap(),
            )
    }

    /// Send a login. If it succeeds, its session becomes the client's.
    pub(super) async fn exchange(&self, request: ConnectRequest) -> ConnectResponse {
        match self.http.connect(request).await.unwrap() {
            Answer::Refused(response) => response,
            Answer::Accepted(response, session) => {
                assert!(self.session.set(session).is_ok(), "two sessions");
                response
            }
        }
    }

    pub(super) async fn login(
        &self,
        authorization: String,
        expected_user: impl AsRef<str>,
    ) -> Duration {
        let response = self.exchange(self.login_request(authorization)).await;
        assert_eq!(response.status, StatusCode::OK);
        let accounts = response.headers.get_all(quish_proto::HEADER_ACCOUNT);
        let mut values = accounts.iter();
        let account = values.next().expect("missing authenticated account");
        assert_eq!(
            account.to_str().unwrap(),
            quish_proto::account_header(expected_user.as_ref())
        );
        assert!(values.next().is_none(), "duplicate authenticated account");
        let capabilities = response.headers.get(quish_proto::HEADER_CAPABILITIES);
        assert!(capabilities.is_some(), "missing capabilities");
        let lifetimes = response.headers.get_all(quish_proto::HEADER_LIFETIME_MS);
        let mut values = lifetimes.iter();
        let value = values
            .next()
            .expect("missing admission lifetime")
            .to_str()
            .unwrap();
        assert!(values.next().is_none(), "duplicate admission lifetime");
        let lifetime = Duration::from_millis(value.parse().unwrap());
        assert!(!lifetime.is_zero());
        lifetime
    }

    /// Open a stream for a session that the server has not accepted.
    pub(super) async fn expect_unauthorized_channel(&self) {
        let (mut send, mut recv) = self.conn.open_bi().await.unwrap();
        // Signal value 0x41, then the ID of the first possible session.
        send.write_all(&[0x40, 0x41, 0x00]).await.unwrap();
        let rejected = quinn::VarInt::from_u32(code::WT_BUFFERED_STREAM_REJECTED as u32);
        assert_eq!(
            recv.read(&mut [0]).await,
            Err(quinn::ReadError::Reset(rejected))
        );
        assert!(self.conn.close_reason().is_none());
    }

    /// A connection has room for one session, whatever the credentials.
    pub(super) async fn expect_second_login_rejected(&self, request: ConnectRequest) {
        let (mut send, mut recv) = self.conn.open_bi().await.unwrap();
        request.write(&mut send).await.unwrap();
        let rejected = quinn::VarInt::from_u32(code::H3_REQUEST_REJECTED as u32);
        assert_eq!(
            recv.read(&mut [0]).await,
            Err(quinn::ReadError::Reset(rejected))
        );
    }

    fn session(&self) -> &Session {
        self.session.get().expect("not logged in")
    }

    async fn stream(&self) -> Channel {
        let (send, recv) = self.session().open().await.unwrap();
        Channel { send, recv }
    }

    pub(super) async fn expect_drain(&mut self, lifetime: Duration) {
        let deadline = tokio::time::Instant::now() + lifetime;
        let (channel, mut gate, _) = self.blocked(":").await;
        // The stream is open, but no opening frame arrives before expiry.
        let pending = self.stream().await;
        // Allow for millisecond truncation in the lifetime header.
        tokio::time::sleep_until(deadline + Duration::from_millis(2)).await;
        self.stream().await.expect_expired().await;
        pending.expect_expired().await;
        let mut draining = self.http.draining().subscribe();
        draining.wait_for(|draining| *draining).await.unwrap();
        gate.write_all(b"go\n").await.unwrap();
        expect_exit(channel, b"", 37).await;
        self.conn.closed().await;
        assert!(self.session().open().await.is_err());
    }

    pub(super) async fn open(&mut self, open: ChannelOpen) -> Channel {
        let mut stream = self.stream().await;
        let frame = encode(&open).unwrap();
        stream.send_data(frame.into()).await.unwrap();
        stream
    }

    pub(super) fn close(&self) {
        self.conn.close(0u32.into(), b"test disconnect");
    }

    // Bash's fd 3 is a test-only barrier independent of all three session
    // pipes. Its first line identifies the live leader after `setup` ran.
    pub(super) async fn blocked(&mut self, setup: &str) -> (Channel, TcpStream, u32) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let command = format!(
            r#"exec /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port} || exit 1
                {setup}
                echo $$ >&3
                read -r <&3 || exit 2
                echo completed >&3
                exit 37'"#
        );
        let stream = self.open(ChannelOpen::Exec { command }).await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        BufReader::new(&mut socket)
            .read_line(&mut line)
            .await
            .unwrap();
        let pid = line.trim().parse().expect("command did not report a PID");
        assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
        (stream, socket, pid)
    }

    pub(super) async fn sibling(&mut self) {
        let mut stream = self
            .open(ChannelOpen::Exec {
                command: "printf sibling".into(),
            })
            .await;
        stream.finish().unwrap();
        expect_exit(stream, b"sibling", 0).await;
    }
}

pub(super) async fn expect_exit(mut stream: Channel, stdout: &[u8], code: i32) {
    let mut buf = BytesMut::new();
    let mut output = Vec::new();
    let mut status = None;
    while let Some(chunk) = stream.recv_data().await.unwrap() {
        buf.put(chunk);
        while let Some(frame) = take_frame(&mut buf).unwrap() {
            assert!(status.is_none(), "frame after exit");
            match decode(&frame).unwrap() {
                ChannelMessage::Data(data) => output.extend(data),
                ChannelMessage::ExitStatus(value) => status = Some(value),
                other => panic!("unexpected response: {other:?}"),
            }
        }
    }
    assert!(buf.is_empty(), "truncated frame");
    assert_eq!(output, stdout);
    assert_eq!(status, Some(code));
}

pub(super) async fn bounded(test: impl Future<Output = ()>) {
    timeout(Duration::from_secs(15), test)
        .await
        .expect("session lifecycle stalled");
}

#[tokio::test]
#[ignore]
async fn requests_are_checked_for_the_path_and_then_the_version() {
    bounded(async {
        let server = lifecycle_server();
        let client = Client::dial(server.addr, &server.fingerprint).await;
        for (path, protocol, status) in [
            ("/wrong", quish_proto::PROTOCOL, StatusCode::NOT_FOUND),
            ("/wrong", "quish/5", StatusCode::NOT_FOUND),
            ("/quish", "quish/5", StatusCode::UPGRADE_REQUIRED),
        ] {
            let mut request = client.login_request(super::lifecycle_auth());
            request.url.set_path(path);
            request.protocols = vec![protocol.into()];
            assert_eq!(client.exchange(request).await.status, status, "{path}");
        }
        client.expect_unauthorized_channel().await;
    })
    .await;
}

/// Protocol v3 used the same path and `:protocol`, but announced no WebTransport.
#[tokio::test]
#[ignore]
async fn protocol_v3_client_learns_that_it_must_upgrade() {
    bounded(async {
        let server = lifecycle_server();
        let conn = pinned_endpoint(&server.fingerprint)
            .connect(server.addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut control = conn.open_uni().await.unwrap();
        control.write_all(&[0, 4, 2, 8, 1]).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let name = http::HeaderName::from_static;
        connect_request(server.addr, quish_proto::DEFAULT_PATH)
            .with_header(name("quish-version"), "3".parse().unwrap())
            .with_header(name("quish-purpose"), "login".parse().unwrap())
            .with_header(
                http::header::AUTHORIZATION,
                super::lifecycle_auth().try_into().unwrap(),
            )
            .write(&mut send)
            .await
            .unwrap();
        send.finish().unwrap();
        let response = ConnectResponse::read(&mut recv).await.unwrap();
        assert_eq!(response.status, StatusCode::UPGRADE_REQUIRED);
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn second_login_is_rejected_without_ending_the_first() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        for authorization in [
            super::lifecycle_auth(),
            quish_auth::basic_header("nonexistent", "wrong"),
        ] {
            let request = client.login_request(authorization);
            client.expect_second_login_rejected(request).await;
        }
        client.sibling().await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn failed_login_does_not_admit_channels() {
    bounded(async {
        let server = lifecycle_server();
        let client = Client::dial(server.addr, &server.fingerprint).await;
        let request = client.login_request(quish_auth::basic_header("nonexistent", "wrong"));
        let response = client.exchange(request).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        for header in [
            quish_proto::HEADER_ACCOUNT,
            quish_proto::HEADER_CAPABILITIES,
        ] {
            assert!(!response.headers.contains_key(header), "{header}");
        }
        client.expect_unauthorized_channel().await;
    })
    .await;
}

/// The bytes that a client writes to log in.
fn login_bytes(client: &Client) -> Vec<u8> {
    let mut bytes = Vec::new();
    let request = client.login_request(super::lifecycle_auth());
    request.encode(&mut bytes).unwrap();
    bytes
}

#[tokio::test]
#[ignore]
async fn login_stream_carries_only_capsules() {
    bounded(async {
        let server = lifecycle_server();
        let client = Client::dial(server.addr, &server.fingerprint).await;
        let open = ChannelOpen::Exec {
            command: "true".into(),
        };
        // A close capsule that is too short, where version 3 had a channel.
        let mut bytes = login_bytes(&client);
        bytes.extend([0x00, 0x03, 0x68, 0x43, 0x00]);
        bytes.extend(encode(&open).unwrap());
        let (mut send, _recv) = client.conn.open_bi().await.unwrap();
        send.write_all(&bytes).await.unwrap();
        let quinn::ConnectionError::ApplicationClosed(close) = client.conn.closed().await else {
            panic!("wrong end")
        };
        assert_eq!(close.error_code.into_inner(), code::H3_MESSAGE_ERROR);
        server.lifecycle_client().await.sibling().await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn channel_cannot_race_an_unfinished_login() {
    bounded(async {
        let server = lifecycle_server();
        let client = Client::dial(server.addr, &server.fingerprint).await;
        let bytes = login_bytes(&client);
        let (last, start) = bytes.split_last().unwrap();
        let (mut send, mut recv) = client.conn.open_bi().await.unwrap();
        send.write_all(start).await.unwrap();
        // The competing channel names the right session, but must not queue
        // behind the login and inherit its success.
        assert_eq!(quinn::VarInt::from(send.id()).into_inner(), 0);
        client.expect_unauthorized_channel().await;
        send.write_all(&[*last]).await.unwrap();
        let response = ConnectResponse::read(&mut recv).await.unwrap();
        assert_eq!(response.status, StatusCode::OK);

        let (mut send, mut recv) = client.conn.open_bi().await.unwrap();
        let open = ChannelOpen::Exec {
            command: "printf sibling".into(),
        };
        let channel = [&[0x40, 0x41, 0x00], &encode(&open).unwrap()[..]].concat();
        send.write_all(&channel).await.unwrap();
        let output = recv.read_to_end(1024).await.unwrap();
        let expected = [
            encode(&ChannelMessage::Data(b"sibling".to_vec())).unwrap(),
            encode(&ChannelMessage::ExitStatus(0)).unwrap(),
        ];
        assert_eq!(output, expected.concat());
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn expired_login_drains_existing_command_then_closes() {
    bounded(async {
        let server = super::lifecycle_server_with_args(&["--admission-lifetime-secs", "1"]);
        let mut client = Client::dial(server.addr, &server.fingerprint).await;
        let lifetime = client
            .login(super::lifecycle_auth(), super::test_user())
            .await;
        assert!(
            lifetime <= Duration::from_secs(1),
            "advertised {lifetime:?}"
        );
        client.expect_drain(lifetime).await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn sessions_start_after_the_server_program_is_replaced() {
    bounded(async {
        let dir = tempfile::tempdir().unwrap();
        let quishd = dir.path().join("quishd");
        std::fs::copy(env!("CARGO_BIN_EXE_quishd"), &quishd).unwrap();
        let server = super::lifecycle_server_from(&quishd);
        let mut client = server.lifecycle_client().await;
        client.sibling().await;
        let comm = format!("/proc/{}/comm", server.worker_pid());
        assert_eq!(std::fs::read_to_string(comm).unwrap(), "quishd\n");

        // Package managers rename the new file into place. It may speak another
        // version of the internal protocol, so the running server must not use it.
        let new = dir.path().join("new");
        std::fs::copy("/bin/false", &new).unwrap();
        std::fs::rename(&new, &quishd).unwrap();
        for removed in [false, true] {
            if removed {
                std::fs::remove_file(&quishd).unwrap();
            }
            client.sibling().await;
            let mut shell = client
                .open(ChannelOpen::Shell {
                    term: "xterm".into(),
                    cols: 80,
                    rows: 24,
                })
                .await;
            let input = ChannelMessage::Data(b"exit 7\n".to_vec());
            shell
                .send_data(encode(&input).unwrap().into())
                .await
                .unwrap();
            let mut received = BytesMut::new();
            while let Some(chunk) = shell.recv_data().await.unwrap() {
                received.put(chunk);
            }
            let status = encode(&ChannelMessage::ExitStatus(7)).unwrap();
            assert!(received.ends_with(&status), "{received:?}");
            let copy = client
                .open(ChannelOpen::ReadFile {
                    path: "/proc/version".into(),
                })
                .await;
            let version = std::fs::read("/proc/version").unwrap();
            expect_exit(copy, &version, 0).await;
        }
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn cancelling_a_forward_stops_its_pending_connection() {
    bounded(async {
        let server = super::lifecycle_server_with_args(&["--allow-forward"]);
        // Fill the accept queue, so that Linux ignores further connections.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(tcp) = timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            queued.push(tcp.unwrap());
        }

        let mut client = server.lifecycle_client().await;
        client.sibling().await;
        let pid = server.worker_pid();
        let idle = fd_count(pid);
        let mut stream = client
            .open(ChannelOpen::Forward {
                host: "127.0.0.1".into(),
                port: addr.port(),
            })
            .await;
        while fd_count(pid) == idle {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        stream.cancel();
        while fd_count(pid) > idle {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn remote_forward_is_connection_scoped_and_releases_unpaired_sockets() {
    let server = super::lifecycle_server_with_args(&["--allow-remote-forward"]);
    bounded(async {
        let mut owner = server.lifecycle_client().await;
        let mut stranger = server.lifecycle_client().await;
        for disconnect in [false, true] {
            let port = super::free_local_port();
            let mut listener = owner
                .open(ChannelOpen::RemoteForwardListen {
                    bind: "127.0.0.1".into(),
                    port,
                })
                .await;
            let mut inbound = loop {
                match TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(tcp) => break tcp,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        tokio::task::yield_now().await
                    }
                    Err(e) => panic!("connecting to remote listener: {e}"),
                }
            };
            let mut buf = BytesMut::new();
            let signal = loop {
                buf.put(
                    listener
                        .recv_data()
                        .await
                        .unwrap()
                        .expect("listener closed"),
                );
                if let Some(frame) = take_frame(&mut buf).unwrap() {
                    break decode::<quish_proto::AcceptedSignal>(&frame).unwrap();
                }
            };
            let mut refused = stranger
                .open(ChannelOpen::RemoteForwardData {
                    conn_ref: signal.conn_ref,
                })
                .await;
            assert!(refused.recv_data().await.unwrap().is_none());
            if disconnect {
                owner.close();
            } else {
                listener.finish().unwrap();
                assert!(listener.recv_data().await.unwrap().is_none());
            }
            assert_eq!(inbound.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await;
}

pub(super) async fn drain_half_closes(spawn: impl FnOnce(&str) -> std::process::Child) {
    let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let lport = super::free_local_port();
    let mut client = spawn(&format!("{lport}:127.0.0.1:{port}"));
    bounded(async {
        for service_first in [true, false] {
            let local = super::connect_retry(lport, Duration::from_secs(5));
            local.set_nonblocking(true).unwrap();
            let local = TcpStream::from_std(local).unwrap();
            let (remote, _) = service.accept().await.unwrap();
            let (mut first, mut second) = if service_first {
                (remote, local)
            } else {
                (local, remote)
            };
            first.write_all(b"request").await.unwrap();
            first.shutdown().await.unwrap();
            let mut buf = Vec::new();
            second.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"request");
            second.write_all(b"reply after EOF").await.unwrap();
            second.shutdown().await.unwrap();
            buf.clear();
            first.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"reply after EOF");
        }
    })
    .await;
    let _ = client.kill();
    let _ = client.wait();
}

pub(super) async fn reaped(pid: u32) {
    let path = format!("/proc/{pid}");
    while std::fs::exists(&path).unwrap() {
        sleep(Duration::from_millis(10)).await;
    }
}

pub(super) fn fd_count(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .count()
}

#[tokio::test]
#[ignore]
async fn quiet_exit_waits_for_side_effect_without_blocking_a_sibling() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let (mut channel, mut gate, _) = client.blocked("exec 1>&- 2>&-").await;
        channel.finish().unwrap();
        client.sibling().await;
        gate.write_all(b"go\n").await.unwrap();
        let mut completed = [0; 10];
        gate.read_exact(&mut completed).await.unwrap();
        assert_eq!(&completed, b"completed\n");
        expect_exit(channel, b"", 37).await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn signal_reaches_command_after_output_eof() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let (mut channel, _gate, _) = client.blocked("trap \"exit 42\" INT; exec 1>&- 2>&-").await;
        client.sibling().await;
        // Unlike the quiet FIN case, the control direction stays open.
        let signal = encode(&ChannelMessage::Signal(Signal::Int)).unwrap();
        channel.send_data(signal.into()).await.unwrap();
        expect_exit(channel, b"", 42).await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn exec_stdin_eof_is_stream_local_and_idempotent() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let mut channel = client
            .open(ChannelOpen::Exec {
                command: "cat; exit 37".into(),
            })
            .await;
        let input = encode(&ChannelMessage::Data(b"input".to_vec())).unwrap();
        channel.send_data(input.into()).await.unwrap();
        let eof = encode(&ChannelMessage::StdinEof).unwrap();
        channel.send_data(eof.repeat(2).into()).await.unwrap();
        expect_exit(channel, b"input", 37).await;

        // Data after EOF is invalid.
        let mut channel = client
            .open(ChannelOpen::Exec {
                command: "cat; exit 0".into(),
            })
            .await;
        let data = encode(&ChannelMessage::Data(vec![1])).unwrap();
        channel
            .send_data([eof, data].concat().into())
            .await
            .unwrap();
        let _ = channel.finish();
        reject_channel(channel).await;
        client.sibling().await;
    })
    .await;
}

pub(super) fn assert_source_error(
    dest: &std::path::Path,
    body: &[u8],
    upload: impl FnOnce(&str) -> std::process::Output,
) {
    use std::os::unix::fs::PermissionsExt;
    let mode = || std::fs::metadata(dest).unwrap().permissions().mode();
    let before = mode();
    // Linux permits opening this regular file, but reading address zero fails.
    let out = upload("/proc/self/mem");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("reading local file \"/proc/self/mem\""),
        "{out:?}"
    );
    assert_eq!(std::fs::read(dest).unwrap(), body);
    assert_eq!(mode(), before);
}

fn on_terminal(command: String, term: &str) -> ChannelOpen {
    ChannelOpen::ExecTerminal {
        command,
        term: term.into(),
        cols: 80,
        rows: 24,
    }
}

/// The monitor receives the command and the terminal type in one message.
#[tokio::test]
#[ignore]
async fn over_long_command_with_its_terminal_type_is_refused_before_it_starts() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let ran = std::env::temp_dir().join(format!("quish-over-long-{}", server.addr.port()));
        let command = |len: usize| format!("{:len$}", format!("touch {};", ran.display()));
        const HALF: usize = 31 * 1024;
        for (command, term) in [
            (command(HALF), "t".repeat(HALF)),
            (command(2 * HALF), "xterm".into()),
            (command(0), "t".repeat(2 * HALF)),
        ] {
            let mut stream = client.open(on_terminal(command, &term)).await;
            assert!(!matches!(stream.recv_data().await, Ok(Some(_))));
        }
        client.sibling().await;
        assert!(!ran.exists(), "a refused command ran");
        // Without the padding it does run.
        let mut stream = client.open(on_terminal(command(0), "xterm")).await;
        while stream.recv_data().await.unwrap().is_some() {}
        std::fs::remove_file(ran).unwrap();
    })
    .await;
}

async fn reject_channel(mut stream: Channel) {
    let mut response = quish_proto::FrameDecoder::default();
    while let Ok(Some(chunk)) = stream.recv_data().await {
        response.feed(chunk);
        while let Some(body) = response.next_frame().unwrap() {
            assert_ne!(
                decode::<ChannelMessage>(&body).unwrap(),
                ChannelMessage::ExitStatus(0)
            );
        }
    }
}

#[tokio::test]
#[ignore]
async fn transactional_upload() {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
        let path = dir.path().join("destination");
        let open = || ChannelOpen::WriteFile {
            path: path.to_str().unwrap().into(),
            mode: 0o777,
        };
        let end = |bytes| Bytes::from(encode(&ChannelMessage::UploadEnd { bytes }).unwrap());
        let data = Bytes::from(encode(&ChannelMessage::Data(b"new".to_vec())).unwrap());

        // Closing the stream alone publishes nothing.
        let mut stream = client.open(open()).await;
        stream.finish().unwrap();
        reject_channel(stream).await;
        assert!(!path.exists());
        let mut stream = client.open(open()).await;
        stream.send_data(end(0)).await.unwrap();
        stream.finish().unwrap();
        expect_exit(stream, b"", 0).await;
        assert_eq!(fs::read(&path).unwrap(), b"");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        for case in [
            "reset",
            "no-reason",
            "truncated",
            "missing",
            "count",
            "trailing",
            "duplicate",
        ] {
            let mut stream = client.open(open()).await;
            stream.send_data(data.clone()).await.unwrap();
            match case {
                "reset" => stream.cancel(),
                "no-reason" => stream.send.reset(0),
                _ => {
                    if case != "missing" {
                        stream
                            .send_data(end(if case == "count" { 2 } else { 3 }))
                            .await
                            .unwrap();
                    }
                    match case {
                        "truncated" => stream
                            .send_data(Bytes::from_static(&[0, 0, 0, 2, 0]))
                            .await
                            .unwrap(),
                        "trailing" => stream.send_data(data.clone()).await.unwrap(),
                        "duplicate" => stream.send_data(end(3)).await.unwrap(),
                        _ => {}
                    }
                    stream.finish().unwrap();
                }
            }
            reject_channel(stream).await;
            assert_eq!(fs::read(&path).unwrap(), b"old", "{case}");
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }

        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        let mut stream = client
            .open(ChannelOpen::WriteFile {
                path: link.to_str().unwrap().into(),
                mode: 0o644,
            })
            .await;
        stream.send_data(end(0)).await.unwrap();
        stream.finish().unwrap();
        reject_channel(stream).await;
        assert!(link.is_symlink());
        assert_eq!(fs::read(&path).unwrap(), b"old");

        let mut stream = client.open(open()).await;
        stream.send_data(data).await.unwrap();
        stream.send_data(end(3)).await.unwrap();
        stream.finish().unwrap();
        expect_exit(stream, b"", 0).await;
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn stream_reset_reaps_stubborn_command_and_releases_pipes() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let worker = server.worker_pid();
        // Keep a second channel live throughout cancellation. Its closed
        // outputs leave only the stdin writer in the baseline.
        let (sibling, mut release, _) = client.blocked("exec 1>&- 2>&-").await;
        client.sibling().await;
        let baseline = fd_count(worker);
        let (mut stream, _gate, pid) = client.blocked("trap \"\" HUP TERM").await;
        while fd_count(worker) <= baseline {
            sleep(Duration::from_millis(10)).await;
        }
        // Reset only our direction. Keep both the other one and the QUIC
        // connection alive, and don't unblock the command by closing its gate.
        stream.cancel();
        reaped(pid).await;
        while fd_count(worker) > baseline {
            sleep(Duration::from_millis(10)).await;
        }
        release.write_all(b"go\n").await.unwrap();
        expect_exit(sibling, b"", 37).await;
        client.sibling().await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn nohup_job_outlives_its_command_or_shell() {
    bounded(async {
        let server = lifecycle_server();
        for shell in [false, true] {
            let mut client = server.lifecycle_client().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            // The job also keeps the command's output open. The command ends
            // right away, often before `nohup` can ignore any signal.
            let command = format!(
                "nohup /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}; read -r <&3; echo alive >&3' &"
            );
            let mut stream = if shell {
                let mut stream = client.open(ChannelOpen::Shell {
                    term: "xterm".into(),
                    cols: 80,
                    rows: 24,
                }).await;
                // GNU `nohup` gives up if it cannot tell a terminal what it redirects,
                // and this one closes right away.
                let command = command.replace(" &", " </dev/null >/dev/null 2>&1 &");
                let input = format!("{command}\nexit\n").into_bytes();
                stream.send_data(encode(&ChannelMessage::Data(input)).unwrap().into()).await.unwrap();
                stream
            } else {
                client.open(ChannelOpen::Exec { command }).await
            };
            while stream.recv_data().await.unwrap().is_some() {}
            client.close();
            let (mut job, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            job.write_all(b"go\n").await.unwrap();
            let mut reply = String::new();
            BufReader::new(job).read_line(&mut reply).await.unwrap();
            assert_eq!(reply, "alive\n", "shell: {shell}");
        }
    }).await;
}

#[tokio::test]
#[ignore]
async fn disconnect_kills_background_jobs() {
    bounded(async {
        let server = lifecycle_server();
        // Losing its input or terminal makes the leader exit by itself, which
        // must not count as a normal exit. Repeat, as this is a race.
        for round in 0..20 {
            let mut client = server.lifecycle_client().await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            // Interactive shells put jobs in separate process groups. Only the job
            // holds this socket: PTY echo can't fake readiness or job termination.
            let job = format!(
                "/bin/bash -c 'trap \"\" HUP TERM; exec 3<>/dev/tcp/127.0.0.1/{port}; printf R >&3; exec sleep 293' &"
            );
            let command = format!("{job} cat");
            let _stream = if round % 3 == 0 {
                let mut shell = client.open(ChannelOpen::Shell {
                    term: "xterm".into(),
                    cols: 80,
                    rows: 24,
                }).await;
                let input = format!("{job}\n").into_bytes();
                shell.send_data(encode(&ChannelMessage::Data(input)).unwrap().into()).await.unwrap();
                shell
            } else {
                client.open(if round % 3 == 1 {
                    ChannelOpen::Exec { command }
                } else {
                    on_terminal(command, "xterm")
                }).await
            };
            let (mut job, _) = listener.accept().await.unwrap();
            assert_eq!(job.read_u8().await.unwrap(), b'R');
            client.close();
            let ended = timeout(Duration::from_secs(3), job.read(&mut [0])).await;
            assert_eq!(ended.expect("job survived disconnect").unwrap(), 0);
        }
    }).await;
}

#[tokio::test]
#[ignore]
async fn connection_close_racing_exit_leaves_server_usable() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let (_channel, mut gate, pid) = client.blocked(":").await;
        gate.write_all(b"go\n").await.unwrap();
        client.close();
        reaped(pid).await;
        server.lifecycle_client().await.sibling().await;
    })
    .await;
}
