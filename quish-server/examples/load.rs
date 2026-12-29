//! Compare how two production builds of `quishd` handle many new connections:
//! `load <baseline quishd> <candidate quishd>`. Needs root and the `quish`
//! account; `dist/test/measure-load.sh` provides both in a container.
//!
//! Trials alternate between the builds, so that noise hits both. Connections stop
//! before the login. Clients use loopback addresses as separate sources.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use nix::sys::signal::{Signal, kill};
use nix::time::ClockId;
use nix::unistd::Pid;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::task::JoinSet;
use tokio::time::{sleep, sleep_until};

const BUILDS: [&str; 2] = ["baseline", "candidate"];
/// What one source may have open, and start at once.
const PER_SOURCE: usize = 32;

#[derive(Debug)]
struct Pin(Vec<u8>);

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if cert.as_ref() == self.0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("wrong certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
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

struct Server {
    child: Child,
    worker: Pid,
    addr: SocketAddr,
    log: Arc<Mutex<Vec<String>>>,
    client: quinn::ClientConfig,
}

impl Server {
    fn start(quishd: &Path, key: &Path) -> Result<Self> {
        let mut child = Command::new(quishd)
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .arg("--host-key")
            .arg(key)
            .args(["--listen", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().context("no stdout")?;
        let log = Arc::new(Mutex::new(Vec::new()));
        let (ready, address) = mpsc::channel();
        let lines = log.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line.contains("quishd listening")
                    && let Some(addr) = line.split(['(', ')']).find_map(|part| part.parse().ok())
                {
                    let _ = ready.send(addr);
                }
                lines.lock().unwrap().push(line);
            }
        });
        let addr = address
            .recv_timeout(Duration::from_secs(10))
            .context("quishd did not start")?;

        let pid = child.id();
        let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))?;
        let worker = children.split_whitespace().next().context("no worker")?;
        let status = std::fs::read_to_string(format!("/proc/{worker}/status"))?;
        ensure!(
            status.contains("Seccomp:\t2") && status.contains("NoNewPrivs:\t1"),
            "the worker is not sandboxed"
        );

        let pin = Pin(std::fs::read(key.with_extension("crt"))?);
        let tls =
            quinn::crypto::rustls::QuicClientConfig::try_from(quish_tls::client(Arc::new(pin))?)?;
        Ok(Self {
            child,
            worker: Pid::from_raw(worker.parse()?),
            addr,
            log,
            client: quinn::ClientConfig::new(Arc::new(tls)),
        })
    }

    fn monitor(&self) -> Pid {
        Pid::from_raw(self.child.id() as i32)
    }

    /// CPU time of the monitor and worker.
    fn cpu(&self) -> Result<Duration> {
        let mut total = Duration::ZERO;
        for pid in [self.monitor(), self.worker] {
            total += Duration::from(ClockId::pid_cpu_clock_id(pid)?.now()?);
        }
        Ok(total)
    }

    fn peak_kib(pid: Pid) -> Result<u64> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
        let kib = line.and_then(|line| line.split_whitespace().next());
        Ok(kib.context("no VmHWM")?.parse()?)
    }

    fn signing_refusals(&self) -> usize {
        let log = self.log.lock().unwrap();
        log.iter()
            .filter(|line| line.contains("signing rate limit"))
            .count()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = kill(self.worker, Signal::SIGKILL);
        let _ = self.child.kill();
        let _ = self.child.wait();
        let sockets = format!("/run/quishd.sock.d-{}", self.child.id());
        let _ = std::fs::remove_dir_all(sockets);
    }
}

struct Connected {
    latency: Duration,
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
}

async fn connect(server: &Server, source: Ipv4Addr) -> Result<Connected> {
    let mut endpoint = quinn::Endpoint::client((source, 0).into())?;
    endpoint.set_default_client_config(server.client.clone());
    let start = Instant::now();
    let connecting = endpoint.connect(server.addr, "localhost")?;
    let conn = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .context("timeout")??;
    Ok(Connected {
        latency: start.elapsed(),
        conn,
        endpoint,
    })
}

/// What happened to the connections of one scenario and build.
#[derive(Default)]
struct Tally {
    tried: usize,
    open: usize,
    latency: Vec<Duration>,
    errors: BTreeMap<String, usize>,
}

impl Tally {
    /// Count results. A connection must also survive 50 ms, because the server
    /// may refuse it only after the client is done.
    async fn add(&mut self, results: &[Result<Connected>]) {
        sleep(Duration::from_millis(50)).await;
        self.tried += results.len();
        for result in results {
            match result {
                Ok(connected) => {
                    self.latency.push(connected.latency);
                    self.open += usize::from(connected.conn.close_reason().is_none());
                }
                Err(error) => *self.errors.entry(format!("{error:#}")).or_default() += 1,
            }
        }
    }

    fn report(mut self) -> String {
        let slow = |l: &&Duration| **l > Duration::from_millis(500);
        format!(
            "open={}/{} p50_ms={:.2} p95_ms={:.2} max_ms={:.2} over_500ms={} errors={:?}",
            self.open,
            self.tried,
            percentile(&mut self.latency, 50),
            percentile(&mut self.latency, 95),
            percentile(&mut self.latency, 100),
            self.latency.iter().filter(slow).count(),
            self.errors,
        )
    }
}

fn percentile(samples: &mut [Duration], percent: usize) -> f64 {
    samples.sort_unstable();
    let rank = (samples.len() * percent).div_ceil(100).max(1);
    samples
        .get(rank - 1)
        .map_or(f64::NAN, |sample| sample.as_secs_f64() * 1000.0)
}

fn mean_us(total: Duration, count: usize) -> u128 {
    total.as_micros() / count as u128
}

/// Connect `count` clients at the same moment, spread over `sources` addresses.
async fn burst(server: &Arc<Server>, count: usize, sources: usize) -> Vec<Result<Connected>> {
    let gate = Arc::new(tokio::sync::Barrier::new(count));
    let mut tasks = JoinSet::new();
    for i in 0..count {
        let (server, gate) = (server.clone(), gate.clone());
        tasks.spawn(async move {
            gate.wait().await;
            connect(&server, Ipv4Addr::new(127, 0, 1, 1 + (i % sources) as u8)).await
        });
    }
    tasks.join_all().await
}

async fn close(results: Vec<Result<Connected>>) {
    let mut tasks = JoinSet::new();
    for connected in results.into_iter().flatten() {
        connected.conn.close(0u32.into(), b"");
        tasks.spawn(async move {
            let idle = connected.endpoint.wait_idle();
            let _ = tokio::time::timeout(Duration::from_millis(500), idle).await;
        });
    }
    tasks.join_all().await;
}

/// Packets lost in this network namespace because a receive buffer was full.
fn lost_packets() -> Result<u64> {
    let snmp = std::fs::read_to_string("/proc/net/snmp")?;
    let mut udp = snmp.lines().filter(|line| line.starts_with("Udp:"));
    let (names, values) = (udp.next(), udp.next());
    let names = names.context("no UDP counters")?.split_whitespace();
    let mut values = values.context("no UDP counters")?.split_whitespace();
    let column = names.into_iter().position(|name| name == "RcvbufErrors");
    let value = values.nth(column.context("no RcvbufErrors")?);
    Ok(value.context("no RcvbufErrors")?.parse()?)
}

struct Bench {
    quishd: [PathBuf; 2],
    key: PathBuf,
    host: &'static str,
}

impl Bench {
    fn start(&self, build: usize) -> Result<Arc<Server>> {
        Server::start(&self.quishd[build], &self.key).map(Arc::new)
    }

    fn print(&self, scenario: &str, build: usize, result: &str) {
        println!("{scenario} host={} {} {result}", self.host, BUILDS[build]);
    }

    /// Handshakes one after another against a fresh server.
    async fn sequential(&self) -> Result<()> {
        const BATCHES: usize = 20;
        let mut latency = [Vec::new(), Vec::new()];
        let (mut cpu, mut bytes) = ([Duration::ZERO; 2], [0; 2]);
        for trial in 0..=BATCHES {
            for build in alternate(trial) {
                let server = self.start(build)?;
                let before = server.cpu()?;
                let mut done = Vec::new();
                for _ in 0..PER_SOURCE {
                    let connected = connect(&server, Ipv4Addr::LOCALHOST).await?;
                    connected.conn.close(0u32.into(), b"");
                    done.push(connected);
                }
                // The first batch only warms up.
                if trial > 0 {
                    for connected in &done {
                        latency[build].push(connected.latency);
                        let stats = connected.conn.stats();
                        bytes[build] += stats.udp_tx.bytes + stats.udp_rx.bytes;
                    }
                }
                close(done.into_iter().map(Ok).collect()).await;
                if trial > 0 {
                    cpu[build] += server.cpu()? - before;
                }
            }
        }
        for build in 0..2 {
            let count = BATCHES * PER_SOURCE;
            let result = format!(
                "p50_ms={:.2} p95_ms={:.2} cpu_us={} udp_bytes={}",
                percentile(&mut latency[build], 50),
                percentile(&mut latency[build], 95),
                mean_us(cpu[build], count),
                bytes[build] / count as u64,
            );
            self.print("sequential", build, &result);
        }
        Ok(())
    }

    /// All clients at once. A `warm` server has completed one handshake before.
    async fn bursts(&self, count: usize, sources: usize, warm: bool, trials: usize) -> Result<()> {
        let mut tally = [Tally::default(), Tally::default()];
        let (mut cpu, mut lost) = ([Duration::ZERO; 2], [0; 2]);
        let (mut worker, mut monitor) = ([0; 2], [0; 2]);
        for trial in 0..trials {
            for build in alternate(trial) {
                let server = self.start(build)?;
                if warm {
                    close(burst(&server, 1, 1).await).await;
                    // Regain the handshake.
                    sleep(Duration::from_millis(650)).await;
                }
                let (cpu_before, lost_before) = (server.cpu()?, lost_packets()?);
                let results = burst(&server, count, sources).await;
                tally[build].add(&results).await;
                cpu[build] += server.cpu()? - cpu_before;
                lost[build] += lost_packets()? - lost_before;
                worker[build] = Server::peak_kib(server.worker)?.max(worker[build]);
                monitor[build] = Server::peak_kib(server.monitor())?.max(monitor[build]);
                close(results).await;
            }
        }
        let state = if warm { "warm" } else { "cold" };
        let scenario = format!("burst count={count} sources={sources} {state}");
        for (build, tally) in tally.into_iter().enumerate() {
            let result = format!(
                "{} lost_packets={} cpu_us={} worker_kib={} monitor_kib={}",
                tally.report(),
                lost[build],
                mean_us(cpu[build], count * trials),
                worker[build],
                monitor[build],
            );
            self.print(&scenario, build, &result);
        }
        Ok(())
    }

    /// One client more than a source may connect, then one while the others stay
    /// connected, then one after they left.
    async fn limit(&self) -> Result<()> {
        const TRIALS: usize = 5;
        for build in 0..2 {
            let mut tally = Tally::default();
            let (mut blocked, mut recovered) = (0, 0);
            for _ in 0..TRIALS {
                let server = self.start(build)?;
                let held = burst(&server, PER_SOURCE + 1, 1).await;
                tally.add(&held).await;
                sleep(Duration::from_millis(1200)).await;
                let refused = burst(&server, 1, 1).await;
                blocked += usize::from(refused[0].is_err());
                close(refused).await;
                let released = tokio::time::Instant::now();
                close(held).await;
                sleep_until(released + Duration::from_millis(500)).await;
                let admitted = burst(&server, 1, 1).await;
                recovered += usize::from(admitted[0].is_ok());
                close(admitted).await;
            }
            let result = format!(
                "{} blocked_while_held={blocked}/{TRIALS} recovered={recovered}/{TRIALS}",
                tally.report()
            );
            self.print("limit", build, &result);
        }
        Ok(())
    }

    /// New connections for 20 seconds, each held for 100 ms.
    async fn sustained(&self, per_second: usize, sources: usize) -> Result<()> {
        for build in 0..2 {
            let server = self.start(build)?;
            let before = server.cpu()?;
            let start = tokio::time::Instant::now();
            let count = 20 * per_second;
            let mut tasks = JoinSet::new();
            for i in 0..count {
                let server = server.clone();
                tasks.spawn(async move {
                    sleep_until(start + Duration::from_secs(1) * i as u32 / per_second as u32)
                        .await;
                    let source = Ipv4Addr::new(127, 0, 2, 1 + (i % sources) as u8);
                    let results = vec![connect(&server, source).await];
                    let mut tally = Tally::default();
                    tally.add(&results).await;
                    sleep(Duration::from_millis(50)).await;
                    close(results).await;
                    tally
                });
            }
            let mut total = Tally::default();
            for tally in tasks.join_all().await {
                total.tried += tally.tried;
                total.open += tally.open;
                total.latency.extend(tally.latency);
                for (error, count) in tally.errors {
                    *total.errors.entry(error).or_default() += count;
                }
            }
            let result = format!(
                "{} cpu_us={} signing_refusals={}",
                total.report(),
                mean_us(server.cpu()? - before, count),
                server.signing_refusals(),
            );
            let scenario = format!("sustained per_second={per_second} sources={sources}");
            self.print(&scenario, build, &result);
        }
        Ok(())
    }
}

/// Which build goes first in a trial.
fn alternate(trial: usize) -> [usize; 2] {
    if trial.is_multiple_of(2) {
        [0, 1]
    } else {
        [1, 0]
    }
}

/// The longest overrun of a 10 ms sleep. If this is large, the machine stalled
/// and the results are not usable.
async fn watch_stalls(max: Arc<Mutex<Duration>>) {
    let nap = Duration::from_millis(10);
    loop {
        let start = Instant::now();
        sleep(nap).await;
        let overrun = start.elapsed().saturating_sub(nap);
        let mut max = max.lock().unwrap();
        *max = overrun.max(*max);
    }
}

/// `quishd` provisions only P-384 keys but also accepts P-256.
fn write_p256(path: &Path) -> Result<()> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec!["quish".into()])?.self_signed(&key)?;
    std::fs::write(path, key.serialize_der())?;
    std::fs::write(path.with_extension("crt"), cert.der())?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let (Some(baseline), Some(candidate), None) = (args.next(), args.next(), args.next()) else {
        anyhow::bail!("usage: load <baseline quishd> <candidate quishd>");
    };
    let quishd = [baseline, candidate];
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
    let keys = tempfile::tempdir()?;
    let p384 = keys.path().join("p384.der");
    let provisioned = Command::new(&quishd[1])
        .arg("--provision-host-key")
        .arg(&p384)
        .stdout(Stdio::null())
        .status()?;
    ensure!(provisioned.success(), "could not provision a host key");
    let p256 = keys.path().join("p256.der");
    write_p256(&p256)?;

    let stall = Arc::new(Mutex::new(Duration::ZERO));
    tokio::spawn(watch_stalls(stall.clone()));
    for (host, key) in [("p384", p384), ("p256", p256)] {
        let quishd = quishd.clone();
        let bench = Bench { quishd, key, host };
        bench.sequential().await?;
        bench.bursts(PER_SOURCE, 1, false, 20).await?;
        bench.bursts(PER_SOURCE, 1, true, 20).await?;
        // Random refusal starts at 128 connections without a login.
        bench.bursts(64, 4, false, 10).await?;
        bench.bursts(127, 4, false, 10).await?;
        bench.limit().await?;
        bench.sustained(4, 1).await?;
        bench.sustained(50, 64).await?;
        let stall = std::mem::take(&mut *stall.lock().unwrap());
        println!("longest_stall host={host} ms={}", stall.as_millis());
    }
    Ok(())
}
