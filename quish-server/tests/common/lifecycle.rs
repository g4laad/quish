//! A real H3 client for operations the CLI cannot express: multiple execs on
//! one connection, a request RESET_STREAM, and an explicit connection close.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::prelude::{BASE64_STANDARD, Engine};
use bytes::{BufMut, Bytes, BytesMut};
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
    conn: quinn::Connection,
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    request: http::Request<()>,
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
/// both the signing burst and per-IP limits, even if closes are still draining.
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

impl Client {
    pub(super) async fn connect(addr: SocketAddr, pin: &str, user: &str, password: &str) -> Self {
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
        let basic = BASE64_STANDARD.encode(format!("{user}:{password}"));
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://{addr}{}", quish_proto::DEFAULT_PATH))
            .extension(h3::ext::Protocol::WEB_TRANSPORT)
            .header(quish_proto::HEADER_VERSION, quish_proto::PROTOCOL_VERSION)
            .header(quish_proto::HEADER_AUTHORIZATION, format!("Basic {basic}"))
            .body(())
            .unwrap();
        Self {
            conn,
            requests,
            request,
        }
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
async fn remote_forward_is_connection_scoped_and_releases_unpaired_sockets() {
    let server = super::forwarding_server();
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

fn fd_count(pid: u32) -> usize {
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
async fn disconnect_kills_pty_background_job() {
    bounded(async {
        let server = lifecycle_server();
        let mut client = server.lifecycle_client().await;
        let mut shell = client.open(ChannelOpen::Shell {
            term: "xterm".into(),
            cols: 80,
            rows: 24,
        }).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Interactive shells put jobs in separate process groups. Only the job
        // holds this socket: PTY echo can't fake readiness or job termination.
        let script = format!(
            "/bin/bash -c 'trap \"\" HUP TERM; exec 3<>/dev/tcp/127.0.0.1/{port}; printf R >&3; exec sleep 293' &\n"
        );
        shell.send_data(encode(&ChannelMessage::Data(script.into_bytes())).unwrap().into()).await.unwrap();
        let (mut job, _) = listener.accept().await.unwrap();
        assert_eq!(job.read_u8().await.unwrap(), b'R');
        client.close();
        assert_eq!(job.read(&mut [0]).await.unwrap(), 0, "job survived disconnect");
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
