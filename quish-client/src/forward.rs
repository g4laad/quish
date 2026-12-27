//! Port forwarding in both directions: `-L` and `-R` specs, their listeners and
//! the bridges between TCP connections and channels.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, Result, bail};
use futures_util::{FutureExt, StreamExt, TryStreamExt, stream};
use quish_client::Connection;
use quish_proto::{ChannelMessage, ChannelOpen};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use crate::{
    signals::{self, interruptible},
    terminal,
};

/// Every forward that one invocation asked for.
#[derive(Debug, Default)]
pub(crate) struct Forwards {
    /// `-L`: listen here, connect from the server.
    pub(crate) local: Vec<Spec>,
    /// `-R`: listen on the server, connect from here.
    pub(crate) remote: Vec<Spec>,
}

impl Forwards {
    pub(crate) fn parse(local: &[String], remote: &[String]) -> Result<Self> {
        Ok(Self {
            local: local
                .iter()
                .map(|s| Spec::local(s))
                .collect::<Result<_>>()?,
            remote: remote
                .iter()
                .map(|s| Spec::remote(s))
                .collect::<Result<_>>()?,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.local.is_empty() && self.remote.is_empty()
    }
}

/// Listen on `bind:listen` and tunnel every accepted connection to `host:port`
/// on the other side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    pub(crate) bind: IpAddr,
    pub(crate) listen: u16,
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Spec {
    /// Parse `-L [bind:]lport:rhost:rport`.
    pub(crate) fn local(s: &str) -> Result<Self> {
        Self::parse(s, "forward spec", ["local", "remote"])
    }

    /// Parse `-R [bind:]rport:lhost:lport`. The server enforces the loopback
    /// bind and its refusal of ports below 1024 independently.
    fn remote(s: &str) -> Result<Self> {
        Self::parse(s, "remote forward spec", ["remote", "local"])
    }

    /// Bracket IPv6 literals (`[::1]`) so their colons don't split. `bind`
    /// defaults to `127.0.0.1` and MUST be loopback. `near` is the listening
    /// side, `far` the connecting one.
    fn parse(s: &str, kind: &str, [near, far]: [&str; 2]) -> Result<Self> {
        let tokens = split_forward_tokens(s)?;
        let (bind, listen, host, port) = match tokens.as_slice() {
            [listen, host, port] => (None, listen, host, port),
            [bind, listen, host, port] => (Some(bind), listen, host, port),
            _ => {
                let [n, f] = [near, far].map(|side| &side[..1]);
                bail!("{kind} `{s}` must be [bind:]{n}port:{f}host:{f}port");
            }
        };
        let listen = listen
            .parse()
            .with_context(|| format!("invalid {near} port in {kind} `{s}`"))?;
        let port = port
            .parse()
            .with_context(|| format!("invalid {far} port in {kind} `{s}`"))?;
        if host.is_empty() {
            bail!("missing {far} host in {kind} `{s}`");
        }
        let bind = match bind {
            Some(bind) => bind
                .parse()
                .with_context(|| format!("invalid bind address in {kind} `{s}`"))?,
            None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        if !bind.is_loopback() {
            bail!("refusing non-loopback bind address {bind} in {kind} `{s}` (loopback-only)");
        }
        Ok(Self {
            bind,
            listen,
            host: host.clone(),
            port,
        })
    }
}

/// Split a forward spec on `:`, keeping a bracketed IPv6 literal (`[::1]`) as one
/// token (brackets stripped). A bare IPv6 literal (unbracketed) yields too many
/// tokens and is rejected upstream — bracket it.
fn split_forward_tokens(s: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut rest = s;
    loop {
        if let Some(inner) = rest.strip_prefix('[') {
            let (addr, after) = inner
                .split_once(']')
                .context("missing closing ']' in forward spec")?;
            tokens.push(addr.to_string());
            match after.strip_prefix(':') {
                Some(r) => rest = r,
                None if after.is_empty() => return Ok(tokens),
                None => bail!("unexpected text after ']' in forward spec `{s}`"),
            }
        } else {
            match rest.split_once(':') {
                Some((tok, r)) => {
                    tokens.push(tok.to_string());
                    rest = r;
                }
                None => {
                    tokens.push(rest.to_string());
                    return Ok(tokens);
                }
            }
        }
    }
}

/// Forward while `session` runs, like OpenSSH: a forward that cannot start is
/// only a warning, and when the session ends the listeners close but connections
/// already forwarded may finish.
pub(crate) async fn during(
    conn: &impl Connection,
    forwards: Forwards,
    session: impl Future<Output = Result<i32>>,
) -> Result<i32> {
    // Request every listener first, since the command may use it right away.
    let listeners = interruptible(async {
        let listeners = stream::FuturesUnordered::new();
        for spec in forwards.local {
            match bind_local(&spec).await {
                Ok(listener) => listeners.push(accept_loop(conn, listener, spec).left_future()),
                Err(error) => warn!("{error:#}"),
            }
        }
        for spec in forwards.remote {
            match open_remote_forward(conn, &spec).await {
                Ok(control) => {
                    listeners.push(serve_remote_forward(conn, control, spec).right_future());
                }
                Err(error) => {
                    let error = terminal::printable(&format!("{error:#}"));
                    warn!("remote forward of port {}: {error}", spec.listen);
                }
            }
        }
        Ok(listeners)
    })
    .await?;
    let forwarding = listeners.for_each(|result| {
        if let Err(error) = result {
            let error = terminal::printable(&format!("{error:#}"));
            warn!("forward stopped: {error}");
        }
        std::future::ready(())
    });
    tokio::pin!(forwarding, session);
    let code = tokio::select! {
        code = &mut session => code?,
        // Every listener failed, or the login expired. The session continues.
        () = &mut forwarding => return session.await,
    };
    conn.admission().expire();
    let drained = async {
        if tokio::time::timeout(std::time::Duration::from_secs(1), &mut forwarding)
            .await
            .is_err()
        {
            terminal::notice(format_args!(
                "waiting for forwarded connections to finish (Ctrl-C to quit)"
            ));
            forwarding.await;
        }
    };
    tokio::select! {
        () = drained => {}
        () = conn.closed() => {}
        // Handlers installed for a shell stay in place after it ends.
        _ = signals::ended_by(&signals::ALL) => {}
    }
    Ok(code)
}

async fn bind_local(spec: &Spec) -> Result<TcpListener> {
    let listener = TcpListener::bind((spec.bind, spec.listen))
        .await
        .with_context(|| format!("binding local forward {}:{}", spec.bind, spec.listen))?;
    info!(
        bind = %spec.bind, lport = spec.listen, rhost = %spec.host, rport = spec.port,
        "local forward listening"
    );
    Ok(listener)
}

/// Forward without a session (`-N`), failing if any forward cannot start.
/// All listeners and bridges borrow the connection. Returning, including on a
/// later bind failure or cancellation, drops them before the driver is joined.
pub(crate) async fn run(conn: &impl Connection, forwards: Forwards) -> Result<i32> {
    let listeners = stream::FuturesUnordered::new();
    for spec in forwards.local {
        let listener = bind_local(&spec).await?;
        listeners.push(accept_loop(conn, listener, spec).left_future());
    }
    for spec in forwards.remote {
        listeners.push(remote_forward_listen(conn, spec).right_future());
    }
    interruptible(async {
        tokio::select! {
            result = listeners.try_collect::<()>() => {
                result?;
                // Listeners end cleanly only when admission stops and their bridges drain.
                bail!("login expired");
            }
            _ = conn.closed() => bail!(conn.admission().error("connection closed while forwarding")),
        }
    })
    .await
}

async fn remote_forward_listen(conn: &impl Connection, spec: Spec) -> Result<()> {
    match open_remote_forward(conn, &spec).await {
        // Other listeners may already have active data bridges to drain.
        Err(_) if conn.admission().is_expired() => Ok(()),
        control => serve_remote_forward(conn, control?, spec).await,
    }
}

type RemoteControl = (quish_client::ChannelWriter, quish_client::ChannelReader);

async fn open_remote_forward(conn: &impl Connection, spec: &Spec) -> Result<RemoteControl> {
    let open = ChannelOpen::RemoteForwardListen {
        bind: spec.bind.to_string(),
        port: spec.listen,
    };
    let (control, recv, _) = conn.open_channel(&open).await?;
    info!(
        bind = %spec.bind, rport = spec.listen, lhost = %spec.host, lport = spec.port,
        "remote forward requested"
    );
    Ok((control, recv))
}

/// Keep the control stream open and its single reader alive across data
/// channel completions. A failed bridge does not take down the listener.
async fn serve_remote_forward(
    conn: &impl Connection,
    control: RemoteControl,
    spec: Spec,
) -> Result<()> {
    let lhost = spec.host.as_str();
    let incoming = stream::try_unfold(control, |(control, mut reader)| async move {
        let body = match reader.next_frame().await {
            // Admission can be refused by trailer after a successful CONNECT.
            Err(err) if err.is::<quish_client::LoginExpired>() => return Ok(None),
            result => result?.context("remote-forward control channel closed")?,
        };
        let quish_proto::AcceptedSignal { conn_ref } =
            quish_proto::decode::<quish_proto::AcceptedSignal>(&body)
                .context("decoding remote-forward accept signal")?;
        Ok(Some((conn_ref, (control, reader))))
    });
    serve_forwards(conn.admission(), incoming, |conn_ref| async move {
        if let Err(e) = remote_forward_data(conn, lhost, spec.port, conn_ref).await {
            let error = terminal::printable(&e.to_string());
            warn!(%error, "remote-forward connection ended");
        }
    })
    .await
}

/// A failed local dial leaves the server's parked socket to time out.
async fn remote_forward_data(
    conn: &impl Connection,
    lhost: &str,
    lport: u16,
    conn_ref: u64,
) -> Result<()> {
    let tcp = tokio::select! {
        biased;
        _ = conn.admission().expired() => return Ok(()),
        result = TcpStream::connect((lhost, lport)) => result
            .with_context(|| format!("remote-forward: local dial to {lhost}:{lport} failed"))?,
    };
    bridge(conn, tcp, &ChannelOpen::RemoteForwardData { conn_ref }).await
}

/// Accept connections on one local listener; tunnel each over its own channel.
pub(crate) async fn accept_loop(
    conn: &impl Connection,
    listener: TcpListener,
    spec: Spec,
) -> Result<()> {
    let open = ChannelOpen::Forward {
        host: spec.host,
        port: spec.port,
    };
    let incoming = stream::try_unfold(listener, |listener| async move {
        let (tcp, peer) = listener.accept().await.context("accepting local forward")?;
        info!(%peer, "forward connection accepted");
        Ok(Some((tcp, listener)))
    });
    serve_forwards(conn.admission(), incoming, |tcp| async {
        if let Err(e) = bridge(conn, tcp, &open).await {
            let error = terminal::printable(&e.to_string());
            warn!(%error, "forward connection ended");
        }
    })
    .await
}

/// Expiry must remain observable even when all bridge slots are occupied.
/// Drop the listener (including any pending accept) before draining bridges.
async fn serve_forwards<T, F: Future<Output = ()>>(
    admission: &quish_client::Admission,
    incoming: impl stream::Stream<Item = Result<T>>,
    start: impl Fn(T) -> F,
) -> Result<()> {
    let mut bridges = stream::FuturesUnordered::new();
    {
        tokio::pin!(incoming);
        let expired = admission.expired();
        tokio::pin!(expired);
        loop {
            tokio::select! {
                biased;
                _ = &mut expired => break,
                _ = bridges.next(), if !bridges.is_empty() => {}
                next = incoming.next(), if bridges.len() < 16 => match next {
                    Some(item) => bridges.push(start(item?)),
                    None => break,
                },
            }
        }
    }
    while bridges.next().await.is_some() {}
    Ok(())
}

/// Each EOF half-closes only its destination. The dedicated receive loop stays
/// pinned until both directions finish or an error aborts the whole bridge.
async fn bridge(conn: &impl Connection, mut tcp: TcpStream, open: &ChannelOpen) -> Result<()> {
    let (mut writer, mut reader, _) = conn.open_channel(open).await?;
    let (mut tcp_read, mut tcp_write) = tcp.split();
    let down = async move {
        let mut eof = false;
        while let Some(msg) = reader.next().await? {
            match msg {
                // A zero-byte probe keeps cancellation observable after TCP EOF.
                ChannelMessage::Data(data) if data.is_empty() => {}
                ChannelMessage::Data(data) if !eof => crate::write_chunk(&mut tcp_write, &data)
                    .await
                    .context("writing forwarded data")?,
                ChannelMessage::ForwardEof if !eof => {
                    tcp_write.shutdown().await?;
                    eof = true;
                }
                _ => bail!("unexpected message on forward channel"),
            }
        }
        if !eof {
            tcp_write.shutdown().await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    // Keep the request open after TCP EOF: dropping the bridge must still
    // reset a server pump blocked on a silent destination.
    let up = async {
        let mut buf = vec![0u8; 8192];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) => return writer.send(&ChannelMessage::ForwardEof).await,
                Ok(n) => writer.send_data(&buf[..n]).await?,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("reading forwarded data"),
            }
        }
    };
    tokio::try_join!(down, up)?;
    writer.finish().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_directions_parse_with_and_without_a_bind_address() {
        for parse in [Spec::local, Spec::remote] {
            let mut expected = Spec {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                listen: 8080,
                host: "127.0.0.1".into(),
                port: 5432,
            };
            assert_eq!(parse("8080:127.0.0.1:5432").unwrap(), expected);
            assert_eq!(parse("127.0.0.1:8080:127.0.0.1:5432").unwrap(), expected);
            expected.bind = "::1".parse().unwrap();
            expected.host = "::1".into();
            assert_eq!(parse("[::1]:8080:[::1]:5432").unwrap(), expected);
        }
    }

    #[test]
    fn errors_name_the_side_that_is_wrong() {
        for (spec, local, remote) in [
            (
                "nonsense",
                "forward spec `nonsense` must be [bind:]lport:rhost:rport",
                "remote forward spec `nonsense` must be [bind:]rport:lhost:lport",
            ),
            (
                "8080:127.0.0.1",
                "forward spec `8080:127.0.0.1` must be [bind:]lport:rhost:rport",
                "remote forward spec `8080:127.0.0.1` must be [bind:]rport:lhost:lport",
            ),
            (
                "x:h:1",
                "invalid local port in forward spec `x:h:1`",
                "invalid remote port in remote forward spec `x:h:1`",
            ),
            (
                "1:h:x",
                "invalid remote port in forward spec `1:h:x`",
                "invalid local port in remote forward spec `1:h:x`",
            ),
            (
                "1::2",
                "missing remote host in forward spec `1::2`",
                "missing local host in remote forward spec `1::2`",
            ),
            (
                "a:1:h:2",
                "invalid bind address in forward spec `a:1:h:2`",
                "invalid bind address in remote forward spec `a:1:h:2`",
            ),
            (
                "0.0.0.0:1:h:2",
                "refusing non-loopback bind address 0.0.0.0 in forward spec `0.0.0.0:1:h:2` (loopback-only)",
                "refusing non-loopback bind address 0.0.0.0 in remote forward spec `0.0.0.0:1:h:2` (loopback-only)",
            ),
        ] {
            assert_eq!(Spec::local(spec).unwrap_err().to_string(), local);
            assert_eq!(Spec::remote(spec).unwrap_err().to_string(), remote);
        }
    }
}
