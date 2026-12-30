//! The inherited socket is the only prompt route. It becomes the starter's
//! lease after login; the public listener never accepts bootstrap messages.
use super::{Credentials, Driver, Method, Runtime, STARTUP, Source, Target, service, wire};
use anyhow::{Context, Result, bail, ensure};
use close_fds::CloseFdsBuilder;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream as Socket,
    },
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{net::UnixStream, time::timeout};
use zeroize::Zeroizing;

pub(crate) type Binding = [u8; quish_proto::CHANNEL_BINDING_LEN];

/// In characters. Keeps an error that quotes the peer within one frame.
const MAX_REASON: usize = 8 * 1024;

#[derive(Serialize, Deserialize)]
struct Start<T, M> {
    target: T,
    method: M,
    persist: Duration,
    debug: bool,
}
#[derive(Serialize, Deserialize)]
enum Prompt {
    Approve(String, String),
    /// Asks for the password, token or, for a key, a proof for this user and
    /// connection. The key itself stays with the starter.
    Credential {
        user: String,
        binding: Binding,
    },
    Challenge(quish_proto::Prompt),
    Ready,
    /// Why there will be no shared login. The master has no other way to say so.
    Failed(String),
}

pub(super) async fn start(
    lock: File,
    target: &Target,
    method: &Method,
    source: &Source,
    asker: &crate::prompt::Asker,
    persist: Duration,
) -> Result<UnixStream> {
    let (parent, child) = Socket::pair()?;
    parent.set_nonblocking(true)?;
    let mut socket = UnixStream::from_std(parent)?;
    ensure!(
        socket.peer_cred()?.uid() == rustix::process::geteuid().as_raw(),
        "wrong bootstrap peer"
    );
    // Command remaps 0–2 before exec. Don't let inherited duplicates (e.g.
    // 3>&1) keep the caller's pipes open for the master's entire lifetime.
    CloseFdsBuilder::new().threadsafe(true).cloexecfrom(3);
    let mut process = Command::new(std::env::current_exe()?)
        .arg("--internal-master")
        .env_clear()
        .current_dir("/")
        .env("HOME", std::env::var_os("HOME").context("HOME not set")?)
        .env(
            "XDG_RUNTIME_DIR",
            std::env::var_os("XDG_RUNTIME_DIR").context("missing runtime directory")?,
        )
        .stdin(OwnedFd::from(child))
        .stdout(lock)
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::spawn(move || {
        let _ = process.wait();
    });
    wire::send(
        &mut socket,
        &Start {
            target,
            method,
            persist,
            debug: tracing::enabled!(tracing::Level::DEBUG),
        },
    )
    .await?;
    answer(&mut socket, target, source, asker).await?;
    Ok(socket)
}

/// Answer the master's questions until it is ready.
async fn answer(
    socket: &mut UnixStream,
    target: &Target,
    source: &Source,
    asker: &crate::prompt::Asker,
) -> Result<()> {
    let mut secret = None;
    loop {
        let prompt = wire::recv(socket)
            .await
            .context("master exited during startup without giving a reason")?;
        let reply = match prompt {
            Prompt::Approve(host, fp) => {
                let accepted = crate::prompt::accept_host(&host, &fp).await;
                Zeroizing::new(vec![u8::from(accepted)])
            }
            Prompt::Credential { user, binding } => {
                ensure!(
                    user == target.user,
                    "the shared login asked for another user"
                );
                // The master asks again if it had to reconnect meanwhile.
                let secret = match &secret {
                    Some(secret) => secret,
                    None => secret.insert(source.read(&user, asker).await?),
                };
                secret.credential(&user, &binding).await?
            }
            Prompt::Challenge(prompt) => {
                let answer = crate::connection::read_prompt(&prompt, asker).await?;
                Zeroizing::new(answer.into_bytes())
            }
            Prompt::Ready => return Ok(()),
            Prompt::Failed(error) => bail!(error),
        };
        wire::write(socket, &reply).await?;
    }
}

// Blocking here is fine: the transport runs on the worker threads. Only one login
// runs in this process and each challenge is answered before the next request.
fn private_socket() -> Result<Socket> {
    Ok(Socket::from(std::io::stdin().as_fd().try_clone_to_owned()?))
}
fn read(socket: &mut Socket) -> Result<Zeroizing<Vec<u8>>> {
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix)?;
    let mut body = Zeroizing::new(vec![0; wire::frame_len(prefix, wire::MAX)?]);
    socket.read_exact(&mut body)?;
    Ok(body)
}
fn write(socket: &mut Socket, message: &Prompt) -> Result<()> {
    let body = wire::encode(message)?;
    socket.write_all(&wire::prefix(&body)?)?;
    socket.write_all(&body)?;
    Ok(())
}
fn prompt(request: Prompt) -> Result<Zeroizing<Vec<u8>>> {
    let mut socket = private_socket()?;
    write(&mut socket, &request)?;
    read(&mut socket)
}
/// Pass on a startup error in full: it may be a changed host key.
fn report<T>(socket: &mut Socket, result: Result<T>) -> Result<T> {
    result.inspect_err(|error| {
        tracing::debug!(error = format!("{error:#}"), "master startup failed");
        let text = format!("{error:#}").chars().take(MAX_REASON).collect();
        let _ = write(socket, &Prompt::Failed(text));
    })
}
pub(crate) fn approve(host: &str, fingerprint: &str) -> bool {
    prompt(Prompt::Approve(host.into(), fingerprint.into())).is_ok_and(|v| v.as_slice() == [1])
}
pub(super) fn credential(user: &str, binding: &Binding) -> Result<Zeroizing<Vec<u8>>> {
    prompt(Prompt::Credential {
        user: user.into(),
        binding: *binding,
    })
}
pub(crate) fn challenge(question: &quish_proto::Prompt) -> Result<String> {
    let mut answer = prompt(Prompt::Challenge(question.clone()))?;
    std::str::from_utf8(&answer)?;
    Ok(String::from_utf8(std::mem::take(&mut answer))?)
}

async fn watch_starter(socket: Socket) -> Result<()> {
    use rustix::event::{PollFd, PollFlags, poll};
    let wait = async {
        loop {
            let mut fds = [PollFd::new(&socket, PollFlags::RDHUP)];
            if poll(&mut fds, Some(&rustix::event::Timespec::default()))? != 0 {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let _ = timeout(STARTUP, wait).await;
    socket.shutdown(std::net::Shutdown::Both)?;
    Ok(())
}

// A persistent master must not retain the caller's stderr or block behind a
// log reader. Forward only mux diagnostics to local syslog (user.debug).
fn enable_debug() {
    use std::os::unix::net::UnixDatagram;

    struct Syslog(UnixDatagram);
    impl Write for Syslog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(&[b"<15>quish: ", buf].concat());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let Ok(socket) = UnixDatagram::unbound() else {
        return;
    };
    if socket.set_nonblocking(true).is_err() || socket.connect("/dev/log").is_err() {
        return;
    }
    tracing_subscriber::fmt()
        .with_env_filter("quish::mux=debug")
        .with_ansi(false)
        .without_time()
        .with_writer(std::sync::Mutex::new(Syslog(socket)))
        .init();
}

pub(crate) fn master() -> Result<()> {
    rustix::process::setsid()?;
    let lock = File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    let null = File::options().read(true).write(true).open("/dev/null")?;
    rustix::stdio::dup2_stdout(&null)?;
    let mut socket = private_socket()?;
    ensure!(
        rustix::net::sockopt::socket_peercred(&socket)?.uid == rustix::process::geteuid(),
        "wrong bootstrap peer"
    );
    socket.set_read_timeout(Some(STARTUP))?;
    socket.set_write_timeout(Some(STARTUP))?;
    let start: Start<Target, Method> = wire::decode(&read(&mut socket)?)?;
    if start.debug {
        enable_debug();
    }
    let prepared = start.method.id(&start.target).and_then(|id| {
        let runtime = Runtime::open()?;
        runtime.verify_lock(&id, &lock)?;
        Ok((id, runtime))
    });
    let (id, runtime) = report(&mut socket, prepared)?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(async {
            let mut listener = report(&mut socket, runtime.bind(&id, lock))?;
            let credentials = Credentials::Bootstrap(&start.method);
            let login = Driver::connect(&start.target, credentials, None);
            // Observe socket hangup even if the starter cancels without exiting.
            // A separate task can interrupt our synchronous prompt I/O.
            let mut watchdog = tokio::spawn(watch_starter(socket.try_clone()?));
            let (driver, host) = tokio::select! {
                biased;
                _ = &mut watchdog => bail!("starter disappeared or timed out"),
                result = login => report(&mut socket, result)?,
            };
            // Do not keep a duplicate of the lease or time out a healthy command.
            watchdog.abort();
            rustix::stdio::dup2_stdin(&null)?;
            socket.set_nonblocking(true)?;
            let mut first = UnixStream::from_std(socket)?;
            let result = async {
                wire::send(&mut first, &Prompt::Ready).await?;
                service::run(
                    &mut listener,
                    first,
                    &id,
                    start.persist,
                    &host,
                    driver.channels(),
                )
                .await
            }
            .await;
            drop(listener);
            driver.shutdown().await?;
            result
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use quish_auth::pubkey::{Identity, KeyAlgorithm, generate_keypair, is_proof_of};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn the_starter_sends_a_proof_and_never_the_key() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = Target {
            user: "alice".into(),
            host: "localhost".into(),
            port: 4433,
            path: "/quish".into(),
        };
        for algorithm in [
            KeyAlgorithm::MlDsa44Ed25519,
            KeyAlgorithm::P384,
            KeyAlgorithm::Ed25519,
        ] {
            let (pem, _) = generate_keypair("me", algorithm, None)?;
            let path = dir.path().join("key");
            std::fs::write(&path, &pem)?;
            let fingerprint = Identity::from_openssh(pem.as_bytes())?
                .public()
                .fingerprint();
            let (mut starter, mut master) = UnixStream::pair()?;
            for user in ["alice", "bob"] {
                let request = Prompt::Credential {
                    user: user.into(),
                    binding: [7; 32],
                };
                wire::send(&mut master, &request).await?;
            }
            let source = Source::Key(path);
            let asker = Default::default();
            assert!(
                answer(&mut starter, &target, &source, &asker)
                    .await
                    .is_err()
            );
            drop(starter);

            // Everything that ever went to the master. A proof has no room for
            // anything else.
            let mut sent = Vec::new();
            master.read_to_end(&mut sent).await?;
            let (prefix, proof) = sent.split_at(4);
            assert_eq!(prefix, wire::prefix(proof)?);
            let header = quish_auth::bearer_header(std::str::from_utf8(proof)?);
            assert!(is_proof_of(&header, &fingerprint, "alice", &[7; 32]));
        }
        Ok(())
    }
}
