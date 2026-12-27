//! A real H3 client for login races, reuse, request resets and explicit closes.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use quish_proto::{ChannelMessage, ChannelOpen, Signal, decode, encode, take_frame};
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

pub(super) type Channel = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

pub(super) struct Client {
    pub(super) conn: quinn::Connection,
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub(super) request: Request<()>,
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

fn connect_request(addr: SocketAddr, purpose: &str) -> Request<()> {
    Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{addr}{}", quish_proto::DEFAULT_PATH))
        .extension(h3::ext::Protocol::WEB_TRANSPORT)
        .header(quish_proto::HEADER_VERSION, quish_proto::PROTOCOL_VERSION)
        .header(quish_proto::HEADER_PURPOSE, purpose)
        .body(())
        .unwrap()
}

async fn empty_response(mut stream: Channel) -> Response<()> {
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert!(stream.recv_data().await.unwrap().is_none(), "expected FIN");
    response
}

impl Client {
    pub(super) async fn dial(addr: SocketAddr, pin: &str) -> Self {
        let conn = pinned_endpoint(pin)
            .connect(addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut driver, requests) = h3::client::builder()
            .enable_extended_connect(true)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Self {
            conn,
            requests,
            request: connect_request(addr, quish_proto::PURPOSE_CHANNEL),
        }
    }

    pub(super) async fn connect(addr: SocketAddr, pin: &str) -> Self {
        let client = Self::dial(addr, pin).await;
        client
            .login(super::lifecycle_auth(), super::test_user())
            .await;
        client
    }

    pub(super) fn login_request(&self, authorization: String) -> Request<()> {
        let mut req = connect_request(self.conn.remote_address(), quish_proto::PURPOSE_LOGIN);
        req.headers_mut().insert(
            quish_proto::HEADER_AUTHORIZATION,
            authorization.try_into().unwrap(),
        );
        req
    }

    pub(super) async fn exchange(&self, request: Request<()>) -> Response<()> {
        let stream = self.requests.clone().send_request(request).await.unwrap();
        empty_response(stream).await
    }

    pub(super) async fn login(
        &self,
        authorization: String,
        expected_user: impl AsRef<str>,
    ) -> Duration {
        let response = self.exchange(self.login_request(authorization)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let accounts = response.headers().get_all(quish_proto::HEADER_ACCOUNT);
        let mut values = accounts.iter();
        let account = values.next().expect("missing authenticated account");
        assert_eq!(
            account.to_str().unwrap(),
            quish_proto::account_header(expected_user.as_ref())
        );
        assert!(values.next().is_none(), "duplicate authenticated account");
        let lifetimes = response.headers().get_all(quish_proto::HEADER_LIFETIME_MS);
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

    pub(super) async fn expect_unauthorized_channel(&self) {
        let response = self.exchange(self.request.clone()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !response
                .headers()
                .contains_key(quish_proto::HEADER_CHALLENGE)
        );
    }

    pub(super) async fn expect_drain(&mut self, lifetime: Duration) {
        let deadline = tokio::time::Instant::now() + lifetime;
        let (channel, mut gate, _) = self.blocked(":").await;
        // CONNECT succeeded, but no opening frame arrived before expiry.
        let mut pending = self
            .requests
            .send_request(self.request.clone())
            .await
            .unwrap();
        assert_eq!(
            pending.recv_response().await.unwrap().status(),
            StatusCode::OK
        );
        // Allow for millisecond truncation in the lifetime header.
        tokio::time::sleep_until(deadline + Duration::from_millis(2)).await;
        let response = self.exchange(self.request.clone()).await;
        assert_eq!(response.status(), StatusCode::GONE);
        assert!(pending.recv_data().await.unwrap().is_none());
        let trailers = pending.recv_trailers().await.unwrap().unwrap();
        assert_eq!(
            trailers[quish_proto::HEADER_ADMISSION],
            quish_proto::ADMISSION_EXPIRED
        );
        gate.write_all(b"go\n").await.unwrap();
        expect_exit(channel, b"", 37).await;
        self.conn.closed().await;
        assert!(
            self.requests
                .send_request(self.request.clone())
                .await
                .is_err()
        );
    }

    pub(super) async fn open(&mut self, open: ChannelOpen) -> Channel {
        let mut stream = self
            .requests
            .send_request(self.request.clone())
            .await
            .unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let requested = self
            .request
            .headers()
            .get(quish_proto::HEADER_CAPABILITIES)
            .map(|v| v.to_str().unwrap());
        let expected = quish_proto::Capabilities::parse(requested.into_iter()).header();
        assert_eq!(
            response
                .headers()
                .get(quish_proto::HEADER_CAPABILITIES)
                .map(|v| v.to_str().unwrap()),
            expected
        );
        stream
            .send_data(encode(&open).unwrap().into())
            .await
            .unwrap();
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
        stream.finish().await.unwrap();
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
async fn purposes_are_explicit_and_checked_after_path_and_version() {
    use quish_proto::{HEADER_PURPOSE, HEADER_VERSION, PURPOSE_LOGIN};

    bounded(async {
        let server = lifecycle_server();
        let client = Client::dial(server.addr, &server.fingerprint).await;
        let mut req = client.login_request(super::lifecycle_auth());
        req.headers_mut().remove(HEADER_PURPOSE);
        assert_eq!(
            client.exchange(req.clone()).await.status(),
            StatusCode::BAD_REQUEST
        );
        req.headers_mut()
            .insert(HEADER_VERSION, "2".parse().unwrap());
        assert_eq!(
            client.exchange(req.clone()).await.status(),
            StatusCode::UPGRADE_REQUIRED
        );
        *req.uri_mut() = format!("https://{}/wrong", server.addr).parse().unwrap();
        assert_eq!(client.exchange(req).await.status(), StatusCode::NOT_FOUND);

        let unknown = connect_request(server.addr, "other");
        assert_eq!(
            client.exchange(unknown).await.status(),
            StatusCode::BAD_REQUEST
        );
        for purpose in [PURPOSE_LOGIN, quish_proto::PURPOSE_CHANNEL] {
            let mut req = client.login_request(super::lifecycle_auth());
            req.headers_mut()
                .append(HEADER_PURPOSE, purpose.parse().unwrap());
            assert_eq!(client.exchange(req).await.status(), StatusCode::BAD_REQUEST);
        }
        client.expect_unauthorized_channel().await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn authenticated_channels_reject_credentials_and_relogin() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        for (header, value) in [
            (quish_proto::HEADER_AUTHORIZATION, super::lifecycle_auth()),
            (quish_proto::HEADER_CHALLENGE, "challenge".into()),
            (quish_proto::HEADER_CHALLENGE_RESPONSE, "answer".into()),
        ] {
            let mut request = client.request.clone();
            request
                .headers_mut()
                .insert(header, value.try_into().unwrap());
            assert_eq!(
                client.exchange(request).await.status(),
                StatusCode::BAD_REQUEST,
                "{header}"
            );
        }
        let relogin = client.login_request(super::lifecycle_auth());
        assert_eq!(
            client.exchange(relogin).await.status(),
            StatusCode::UNAUTHORIZED
        );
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
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key(quish_proto::HEADER_ACCOUNT));
        client.expect_unauthorized_channel().await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn login_rejects_an_opening_frame_without_committing() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = Client::dial(server.addr, &server.fingerprint).await;
        let request = client.login_request(super::lifecycle_auth());
        let mut stream = client.requests.send_request(request).await.unwrap();
        let open = ChannelOpen::Exec {
            command: "true".into(),
        };
        stream
            .send_data(encode(&open).unwrap().into())
            .await
            .unwrap();
        assert_eq!(
            empty_response(stream).await.status(),
            StatusCode::BAD_REQUEST
        );
        client.expect_unauthorized_channel().await;
    })
    .await;
}

#[tokio::test]
#[ignore]
async fn channel_cannot_race_an_unfinished_login() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = Client::dial(server.addr, &server.fingerprint).await;
        let request = client.login_request(super::lifecycle_auth());
        let pending = client.requests.send_request(request).await.unwrap();
        // Keep FIN back: valid headers alone must not commit the login, and
        // the competing CONNECT must not queue behind it and inherit success.
        client.expect_unauthorized_channel().await;
        assert_eq!(empty_response(pending).await.status(), StatusCode::OK);
        client.sibling().await;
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
        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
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
                listener.finish().await.unwrap();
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
        channel.finish().await.unwrap();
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
        for (value, negotiated) in [
            (None, false),
            (Some("unknown, exec-stdin-eof"), true),
            (Some("not-exec-stdin-eof"), false),
            (Some("exec-stdin-eof, unknown, upload-end"), true),
        ] {
            if let Some(value) = value {
                client
                    .request
                    .headers_mut()
                    .insert(quish_proto::HEADER_CAPABILITIES, value.parse().unwrap());
            }
            let open = || ChannelOpen::Exec {
                command: "cat; exit 37".into(),
            };
            let mut channel = client.open(open()).await;
            channel
                .send_data(
                    encode(&ChannelMessage::Data(b"input".to_vec()))
                        .unwrap()
                        .into(),
                )
                .await
                .unwrap();
            let eof = Bytes::from(encode(&ChannelMessage::StdinEof).unwrap());
            if negotiated {
                channel
                    .send_data([&eof[..], &eof[..]].concat().into())
                    .await
                    .unwrap();
            } else {
                channel.finish().await.unwrap();
            }
            expect_exit(channel, b"input", 37).await;

            // Without agreement EOF itself is invalid; with agreement Data after it is invalid.
            let mut channel = client
                .open(ChannelOpen::Exec {
                    command: "cat; exit 0".into(),
                })
                .await;
            let mut invalid = eof.to_vec();
            if negotiated {
                invalid.extend(encode(&ChannelMessage::Data(vec![1])).unwrap());
            }
            channel.send_data(invalid.into()).await.unwrap();
            let _ = channel.finish().await;
            reject_channel(channel).await;
        }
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

        // Legacy clients cannot accidentally replace a file by closing stdin.
        for value in [None, Some("not-upload-end")] {
            if let Some(value) = value {
                client
                    .request
                    .headers_mut()
                    .insert(quish_proto::HEADER_CAPABILITIES, value.parse().unwrap());
            }
            let mut stream = client.open(open()).await;
            stream.finish().await.unwrap();
            expect_exit(stream, b"", 1).await;
            assert!(!path.exists());
        }
        client.request.headers_mut().insert(
            quish_proto::HEADER_CAPABILITIES,
            "unknown, upload-end".parse().unwrap(),
        );
        let mut stream = client.open(open()).await;
        stream.send_data(end(0)).await.unwrap();
        stream.finish().await.unwrap();
        expect_exit(stream, b"", 0).await;
        assert_eq!(fs::read(&path).unwrap(), b"");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        for case in [
            "reset",
            "no-error",
            "truncated",
            "missing",
            "count",
            "trailing",
            "duplicate",
        ] {
            let mut stream = client.open(open()).await;
            stream.send_data(data.clone()).await.unwrap();
            match case {
                "reset" => stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
                "no-error" => stream.stop_stream(h3::error::Code::H3_NO_ERROR),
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
                    stream.finish().await.unwrap();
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
        stream.finish().await.unwrap();
        reject_channel(stream).await;
        assert!(link.is_symlink());
        assert_eq!(fs::read(&path).unwrap(), b"old");

        let mut stream = client.open(open()).await;
        stream.send_data(data).await.unwrap();
        stream.send_data(end(3)).await.unwrap();
        stream.finish().await.unwrap();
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
async fn request_reset_reaps_stubborn_command_and_releases_pipes() {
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
        // Reset only the request body. Keep both the response and the QUIC
        // connection alive, and don't unblock the command by closing its gate.
        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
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
                let input = format!("cd /tmp; {command}\nexit\n").into_bytes();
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
            let _stream = if round % 2 == 0 {
                let mut shell = client.open(ChannelOpen::Shell {
                    term: "xterm".into(),
                    cols: 80,
                    rows: 24,
                }).await;
                let input = format!("{job}\n").into_bytes();
                shell.send_data(encode(&ChannelMessage::Data(input)).unwrap().into()).await.unwrap();
                shell
            } else {
                client.open(ChannelOpen::Exec { command: format!("{job} cat") }).await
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
