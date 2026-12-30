//! Monitor⇄worker IPC message types and framing.
//!
//! Two channels:
//!   * **control** — `tokio_seqpacket::UnixSeqpacket`, async, passes session fds
//!     via `SCM_RIGHTS` (received as `OwnedFd`, so no `unsafe` in our code).
//!     Carries [`Request`]/[`Response`].
//!   * **signing** — a blocking `std::os::unix::net::UnixStream`; the worker's
//!     rustls cert resolver proxies each handshake signature here so the host key
//!     never leaves the monitor. The monitor announces its fixed TLS signature
//!     scheme (`u16`) once, then answers each [`SignRequest`] with a
//!     `Packet<SignResponse>`.
//!     All messages are length-prefixed (SOCK_STREAM has no message boundaries).

use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{BorrowedFd, OwnedFd};

use anyhow::{Context, Result, bail};
use serde::{Serialize, de::DeserializeOwned};
use tokio_seqpacket::UnixSeqpacket;
use tokio_seqpacket::ancillary::{AncillaryMessageWriter, OwnedAncillaryMessage};
use tracing::warn;

/// Cap on a single IPC message body.
pub(crate) const IPC_CAP: usize = 64 * 1024;
/// Ancillary buffer big enough for a few fds.
const ANC_CAP: usize = 64;

/// Env var names the monitor uses to hand connection info to the re-exec'd worker.
pub const ENV_CTRL_PATH: &str = "QUISH_CTRL_PATH";
pub const ENV_SIGN_PATH: &str = "QUISH_SIGN_PATH";
pub const ENV_LISTEN: &str = "QUISH_LISTEN";
pub const ENV_PATH: &str = "QUISH_PATH";
pub const ENV_CHROOT: &str = "QUISH_CHROOT";
pub const ENV_USER: &str = "QUISH_USER";
/// Decimal TLS signature scheme expected on the monitor's signing socket.
pub const ENV_SIGN_SCHEME: &str = "QUISH_SIGN_SCHEME";
pub const ENV_MAX_AUTH_FAILS: &str = "QUISH_MAX_AUTH_FAILS";
/// The worker's [`crate::ratelimit::PendingLimits`].
pub const ENV_MAX_PENDING_PER_SOURCE: &str = "QUISH_MAX_PENDING_PER_SOURCE";
pub const ENV_MAX_PENDING_PER_SITE: &str = "QUISH_MAX_PENDING_PER_SITE";
pub const ENV_MAX_PENDING: &str = "QUISH_MAX_PENDING";
/// The server's certificate (public) as base64 DER, passed to the worker.
pub const ENV_CERT: &str = "QUISH_CERT";
/// Whether `-L` TCP forwarding is enabled; `"true"`/`"false"`. Set by the monitor
/// on the worker re-exec, read by `worker::run`.
pub const ENV_ALLOW_FORWARD: &str = "QUISH_ALLOW_FORWARD";
/// Whether `-R` remote TCP forwarding is enabled; `"true"`/`"false"`. Set by the
/// monitor on the worker re-exec, read by `worker::run`. Absent/anything-but-
/// `"true"` = disabled (fail closed).
pub const ENV_ALLOW_REMOTE_FORWARD: &str = "QUISH_ALLOW_REMOTE_FORWARD";
/// Whether to DISABLE the worker's seccomp filter (escape hatch); `"true"`/
/// `"false"`. Set by the monitor on the worker re-exec, read by `worker::run`.
/// Absent/anything-but-`"true"` = enforcing (fail closed).
pub const ENV_NO_SECCOMP: &str = "QUISH_NO_SECCOMP";

/// Env vars for the `--internal-run-session` helper.
pub const ENV_SESS_UID: &str = "QUISH_SESS_UID";
pub const ENV_SESS_GID: &str = "QUISH_SESS_GID";
pub const ENV_SESS_USER: &str = "QUISH_SESS_USER";
pub const ENV_SESS_HOME: &str = "QUISH_SESS_HOME";
pub const ENV_SESS_SHELL: &str = "QUISH_SESS_SHELL";
pub const ENV_SESS_TERM: &str = "QUISH_SESS_TERM";
pub const ENV_SESS_COMMAND: &str = "QUISH_SESS_COMMAND";
/// Present (= slave pts path) only for channels with a terminal: the helper
/// reopens it after `setsid` to acquire the controlling terminal.
pub const ENV_SESS_TTY: &str = "QUISH_SESS_TTY";
/// Present (= file path) only for transfer channels: the helper open()s this
/// path AFTER dropping to the target user, refuses non-regular files, then
/// copies it to stdout. Never set for shell/exec.
pub const ENV_SESS_TRANSFER_PATH: &str = "QUISH_SESS_TRANSFER_PATH";
/// Present (= file path) only for UPLOAD transfer channels: the helper
/// receives framed data on stdin into an unnamed file and publishes it at this
/// path once complete, all AFTER dropping to the target user. Never set
/// together with `ENV_SESS_TRANSFER_PATH`.
pub const ENV_SESS_TRANSFER_WRITE_PATH: &str = "QUISH_SESS_TRANSFER_WRITE_PATH";
/// The creation mode (decimal string of a u32) for an upload. Read only when
/// `ENV_SESS_TRANSFER_WRITE_PATH` is set.
pub const ENV_SESS_TRANSFER_MODE: &str = "QUISH_SESS_TRANSFER_MODE";
/// Present (= directory path) only for MKDIR transfer channels: the helper
/// mkdir()s this path AFTER dropping to the target user (mode from
/// `ENV_SESS_TRANSFER_MODE`; an existing directory is success). Never set
/// together with the other `ENV_SESS_TRANSFER_*` path vars.
pub const ENV_SESS_MKDIR_PATH: &str = "QUISH_SESS_MKDIR_PATH";
/// Present (= directory path) only for LISTING channels: the helper reads this
/// directory AFTER dropping to the target user and writes its entries to stdout.
/// Never set together with the other path vars.
pub const ENV_SESS_LIST_PATH: &str = "QUISH_SESS_LIST_PATH";
/// Present only for JUMP channels: the target whose packets the helper carries.
pub const ENV_SESS_JUMP_HOST: &str = "QUISH_SESS_JUMP_HOST";
pub const ENV_SESS_JUMP_PORT: &str = "QUISH_SESS_JUMP_PORT";
/// Soft descriptor limit to restore in a session (see [`crate::nofile`]).
pub const ENV_SESS_NOFILE: &str = "QUISH_SESS_NOFILE";
/// Client address, read by the login helper for `PAM_RHOST`.
pub const ENV_SESS_RHOST: &str = "QUISH_SESS_RHOST";
/// Present (base64) only when the `pam` feature opened a PAM session: the
/// serialized PAM environment (`pam_getenvlist`) the login helper captured after
/// opening it. Encoded by [`encode_pam_env`], merged by the session helper
/// via [`decode_pam_env`] into its exec env (helper-set `HOME`/`USER`/… win).
/// Absent in no-PAM builds, so the merge is a no-op there.
pub const ENV_SESS_PAM_ENV: &str = "QUISH_SESS_PAM_ENV";

/// Serialize a PAM env list into the value of [`ENV_SESS_PAM_ENV`].
///
/// Format: `\n`-joined `KEY=VALUE` records (each value may itself contain `=`),
/// then base64 so arbitrary bytes and `=` in values survive the env round-trip.
/// PAM env values do not contain NUL (they become `execve` env entries) nor, in
/// practice, `\n`; a `\n` inside a value is the one unrepresentable edge and is
/// not produced by standard PAM modules.
/// Only the login helper (under `--features pam`) encodes; the helper always decodes.
#[cfg(feature = "pam")]
pub fn encode_pam_env(env: &[(std::ffi::OsString, std::ffi::OsString)]) -> String {
    use base64::prelude::{BASE64_STANDARD, Engine};
    use std::os::unix::ffi::OsStrExt;
    let mut blob: Vec<u8> = Vec::new();
    for (k, v) in env {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        // Skip records that can't round-trip cleanly rather than corrupt the blob.
        if kb.contains(&b'=') || kb.contains(&b'\n') || vb.contains(&b'\n') {
            continue;
        }
        blob.extend_from_slice(kb);
        blob.push(b'=');
        blob.extend_from_slice(vb);
        blob.push(b'\n');
    }
    BASE64_STANDARD.encode(blob)
}

/// Decode [`ENV_SESS_PAM_ENV`] back into `(key, value)` pairs. A malformed blob
/// or a record without `=` is skipped (fail-soft: never abort the login over a
/// mangled env passthrough).
pub fn decode_pam_env(encoded: &str) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    use base64::prelude::{BASE64_STANDARD, Engine};
    use std::os::unix::ffi::OsStrExt;
    let Ok(blob) = BASE64_STANDARD.decode(encoded) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in blob.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Some(eq) = line.iter().position(|&b| b == b'=') {
            let key = std::ffi::OsStr::from_bytes(&line[..eq]).to_owned();
            let val = std::ffi::OsStr::from_bytes(&line[eq + 1..]).to_owned();
            out.push((key, val));
        }
    }
    out
}

/// Read a required handoff env var (set by the monitor on the worker/session
/// re-exec), or an error naming it.
pub fn env(key: &str) -> Result<String> {
    std::env::var(key).with_context(|| format!("missing env {key}"))
}

/// [`env`] parsed as a `u32`.
pub fn env_u32(key: &str) -> Result<u32> {
    env(key)?.parse().with_context(|| format!("bad {key}"))
}

/// [`env`] parsed as a bool: `true` only for exactly `"true"`. A missing or
/// unrecognized value is `false` (fail closed).
pub fn env_bool(key: &str) -> bool {
    matches!(std::env::var(key).as_deref(), Ok("true"))
}

/// Correlates a packet and its SCM_RIGHTS payload with one outstanding RPC.
pub(crate) type Packet<T> = (u64, T);
/// Logins with keys and tokens that may be checked at the same time.
pub(crate) const AUTH_LIMIT: usize = 8;
/// The same for passwords. PAM can take seconds to refuse one, so a few wrong ones
/// would otherwise block every login. PAM needs no thread of the monitor.
pub(crate) const PASSWORD_LIMIT: usize = 32;

pub(crate) fn auth_limit(password: bool) -> usize {
    if password { PASSWORD_LIMIT } else { AUTH_LIMIT }
}
pub(crate) const SPAWN_LIMIT: usize = 32;
/// Live sessions per account. Bounds the descriptors one user can hold.
pub(crate) const USER_SESSION_LIMIT: usize = 256;

/// Proof that the worker received the successful login reply. A predictable
/// connection ID alone cannot distinguish a request queued before commitment.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Grant {
    pub conn_id: u64,
    nonce: [u8; 16],
}

impl Grant {
    pub(crate) fn issue(conn_id: u64) -> Option<Self> {
        let mut nonce = [0; 16];
        quish_tls::PROVIDER.secure_random.fill(&mut nonce).ok()?;
        Some(Self { conn_id, nonce })
    }
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant")
            .field("conn_id", &self.conn_id)
            .finish_non_exhaustive()
    }
}

/// Control-channel request (worker → monitor).
#[derive(Debug, Serialize, serde::Deserialize)]
pub enum Request {
    /// Verify a connection's `Authorization`. The monitor binds the resulting
    /// identity to `conn_id`; subsequent requests never supply an account.
    Authenticate {
        conn_id: u64,
        authorization: Option<String>,
        peer: String,
        channel_binding: [u8; 32],
        /// Present only on a challenge follow-up round: the client's echoed
        /// token plus its responses. The monitor matches the token against the
        /// per-connection state it parked for `conn_id`, never trusting the
        /// worker to hold it.
        challenge_answer: Option<quish_proto::ChallengeAnswer>,
    },
    /// Check membership for every channel, including forwards without a helper.
    Admit { grant: Grant },
    /// Open a PTY for the authenticated user (response passes the master fd) and run
    /// `command` on it, or else a shell.
    SpawnShell {
        grant: Grant,
        command: Option<String>,
        term: String,
        cols: u16,
        rows: u16,
    },
    /// Run a command for the authenticated user (response passes stdin/out/err fds).
    SpawnExec { grant: Grant, command: String },
    /// Defer the reply until exit; signals and cancellation remain available.
    Status { session_id: u64 },
    /// Relinquish a session and request asynchronous teardown if still live.
    Terminate { session_id: u64 },
    /// Connection gone: drop its identity + bookkeeping.
    Close { conn_id: u64 },
    /// Deliver a signal to a spawned session's process group.
    Signal {
        session_id: u64,
        signal: quish_proto::Signal,
    },
    /// Open `path` for the authenticated user and stream it back: the session
    /// helper drops to the user, then open()s the file (response passes the
    /// helper's stdout read fd). The worker never resolves or opens the path.
    SpawnTransfer { grant: Grant, path: String },
    /// Like `SpawnTransfer`, but the helper writes the entries of the directory
    /// `path` instead of the content of a file.
    SpawnList { grant: Grant, path: String },
    /// Spawn an UPLOAD transfer helper for the authenticated user. The response
    /// passes the helper's stdin WRITE fd (SCM_RIGHTS); the worker pumps client
    /// bytes into it. The worker never resolves or opens the path.
    SpawnTransferWrite {
        grant: Grant,
        path: String,
        mode: u32,
    },
    /// Create a directory after dropping to the authenticated user. No fds
    /// are returned; the worker collects the result via `Status`.
    SpawnMkdir {
        grant: Grant,
        path: String,
        mode: u32,
    },
    /// Carry packets to another server, if the settings allow it. The helper
    /// resolves the name as the authenticated user (response passes the write end
    /// of its stdin and the read end of its stdout).
    SpawnJump {
        grant: Grant,
        host: String,
        port: u16,
    },
}

/// Control-channel response (monitor → worker).
#[derive(Debug, Serialize, serde::Deserialize)]
pub enum Response {
    /// Login committed. Relay the account header; only the monitor's stored
    /// identity authorizes subsequent requests.
    Authenticated {
        grant: Grant,
        account_header: String,
        remaining: std::time::Duration,
        expires_at: Option<std::time::SystemTime>,
    },
    /// The connection may open a channel.
    Admitted,
    /// Authentication failed or no login has been committed.
    Denied,
    /// The connection's committed login no longer admits channels.
    Expired,
    /// A further factor is required: the worker relays this to the client as a
    /// `401` + challenge header. The monitor keeps the matching state parked.
    Challenge { challenge: quish_proto::Challenge },
    /// Session spawned; any fds ride alongside via `SCM_RIGHTS`.
    Spawned { session_id: u64 },
    /// Collected exit code.
    Exited(i32),
    /// The settings do not allow this jump target.
    NotAllowed,
    /// Request could not be served.
    Failed,
    /// Ack for `Close`, `Terminate` or `Signal`.
    Closed,
}

/// Signing request: sign `message` with the host key under the scheme the monitor
/// pinned at startup. The worker does not get to choose the scheme (or send one).
#[derive(Debug, Serialize, serde::Deserialize)]
pub struct SignRequest {
    /// Returned with the response, so a late one cannot answer a later request.
    pub id: u64,
    pub message: Vec<u8>,
}

/// Signing response.
#[derive(Debug, Serialize, serde::Deserialize)]
pub enum SignResponse {
    Signature(Vec<u8>),
    Failed,
}

// ---- control channel (async, fd-passing) --------------------------------

/// Send one control message, optionally passing `fds` via `SCM_RIGHTS`.
pub async fn ctrl_send<T: Serialize>(
    sock: &UnixSeqpacket,
    msg: &T,
    fds: &[BorrowedFd<'_>],
) -> Result<()> {
    let bytes = postcard::to_stdvec(msg).context("encode ipc")?;
    anyhow::ensure!(bytes.len() <= IPC_CAP, "control message too large");
    let iov = [IoSlice::new(&bytes)];
    let mut anc_buf = [0u8; ANC_CAP];
    let mut anc = AncillaryMessageWriter::new(&mut anc_buf);
    if !fds.is_empty() {
        anc.add_fds(fds.iter().copied())
            .map_err(|e| anyhow::anyhow!("attaching fds: {e}"))?;
    }
    sock.send_vectored_with_ancillary(&iov, &mut anc)
        .await
        .context("ctrl send")?;
    Ok(())
}

/// Outcome of one control-channel receive.
pub enum Recv<T> {
    /// A decoded message plus any passed fds. Empty if the kernel could not
    /// deliver all of them, for example at the descriptor limit.
    Msg(T, Vec<OwnedFd>),
    /// The frame could not be decoded (oversized/truncated/garbled). The caller
    /// should skip it and keep serving.
    Bad,
    /// Peer closed the channel cleanly.
    Closed,
}

/// Receive one control message plus any passed fds. A malformed frame yields
/// [`Recv::Bad`] instead of an error so a single bad request can't tear down the
/// control loop; a genuine socket error still propagates.
pub async fn ctrl_recv<T: DeserializeOwned>(sock: &UnixSeqpacket) -> Result<Recv<T>> {
    let mut buf = vec![0u8; IPC_CAP];
    let mut anc_buf = [0u8; ANC_CAP];
    let mut iov = [IoSliceMut::new(&mut buf)];
    let (info, reader) = sock
        .recv_vectored_with_ancillary(&mut iov, &mut anc_buf)
        .await
        .context("ctrl recv")?;

    // A truncated packet may itself be a valid postcard prefix. Dropping the
    // ancillary reader also closes any descriptors that did fit.
    if info.truncated() {
        warn!("truncated ipc frame; skipping");
        return Ok(Recv::Bad);
    }
    let lost = info.ancillary_truncated();
    let mut fds = Vec::new();
    for m in reader.into_messages() {
        if let OwnedAncillaryMessage::FileDescriptors(f) = m {
            fds.extend(f);
        }
    }
    if lost {
        // The message is intact, so its RPC can fail without the others.
        warn!("could not receive passed descriptors");
        fds.clear();
    }
    let n = info.bytes_read();
    if n == 0 && fds.is_empty() {
        return Ok(Recv::Closed);
    }
    match postcard::take_from_bytes(&buf[..n]) {
        Ok((msg, [])) => Ok(Recv::Msg(msg, fds)),
        Ok(_) => {
            warn!(n, "trailing bytes in ipc frame; skipping");
            Ok(Recv::Bad)
        }
        Err(e) => {
            // A bad request gets no session: drop any received fds (they close
            // on drop) and skip the frame rather than killing the loop.
            warn!(n, error = %e, "undecodable ipc frame; skipping");
            Ok(Recv::Bad)
        }
    }
}

// ---- signing channel (blocking, length-prefixed, no fds) ----------------

/// Write a length-prefixed postcard message to the signing stream.
pub fn sign_write<T: Serialize>(stream: &mut impl Write, msg: &T) -> Result<()> {
    let bytes = postcard::to_stdvec(msg).context("encode sign")?;
    if bytes.len() > IPC_CAP {
        bail!("sign message too large");
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

/// Read a length-prefixed postcard message from the signing stream. `Ok(None)`
/// on clean EOF.
pub fn sign_read<T: DeserializeOwned>(stream: &mut impl Read) -> Result<Option<T>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("sign read len"),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > IPC_CAP {
        bail!("sign message too large");
    }
    let mut body = vec![0u8; n];
    stream.read_exact(&mut body).context("sign read body")?;
    Ok(Some(postcard::from_bytes(&body).context("decode sign")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_cap_includes_response_tag_and_length() {
        // One variant byte and a three-byte postcard length at this boundary.
        let mut frame = Vec::new();
        sign_write(&mut frame, &SignResponse::Signature(vec![42; IPC_CAP - 4])).unwrap();
        assert_eq!(frame.len(), 4 + IPC_CAP);
        assert!(
            matches!(sign_read::<SignResponse>(&mut frame.as_slice()).unwrap(),
            Some(SignResponse::Signature(sig)) if sig.len() == IPC_CAP - 4)
        );
        frame.clear();
        assert!(sign_write(&mut frame, &SignResponse::Signature(vec![42; IPC_CAP - 3])).is_err());
        assert!(frame.is_empty());
        let oversized = (IPC_CAP as u32 + 1).to_be_bytes();
        assert!(
            sign_read::<SignResponse>(&mut oversized.as_slice())
                .unwrap_err()
                .to_string()
                .contains("too large")
        );
    }

    #[tokio::test]
    async fn ctrl_recv_decodes_valid_message() {
        let (a, b) = UnixSeqpacket::pair().unwrap();
        ctrl_send(&a, &Response::Exited(42), &[]).await.unwrap();
        match ctrl_recv::<Response>(&b).await.unwrap() {
            Recv::Msg(Response::Exited(42), fds) => assert!(fds.is_empty()),
            _ => panic!("expected Msg(Exited(42))"),
        }
    }

    #[tokio::test]
    async fn ctrl_recv_skips_undecodable_frame() {
        let (a, b) = UnixSeqpacket::pair().unwrap();
        // A lone 0x7f varint selects Response variant 127, which does not exist.
        a.send(&[0x7fu8]).await.unwrap();
        assert!(matches!(
            ctrl_recv::<Response>(&b).await.unwrap(),
            Recv::Bad
        ));
    }

    #[tokio::test]
    async fn ctrl_recv_requires_one_complete_packet_and_recovers() {
        let (a, b) = UnixSeqpacket::pair().unwrap();
        // The extra byte would otherwise be discarded by recvmsg, leaving
        // exactly one fully decodable packet in the receive buffer.
        let packet = (u64::MAX, "x".repeat(IPC_CAP - 10 - 3));
        let mut bytes = postcard::to_stdvec(&packet).unwrap();
        assert_eq!(bytes.len(), IPC_CAP);
        bytes.push(0);
        a.send(&bytes).await.unwrap();
        assert!(matches!(
            ctrl_recv::<Packet<String>>(&b).await.unwrap(),
            Recv::Bad
        ));
        a.send(&bytes[..IPC_CAP - 1]).await.unwrap();
        assert!(matches!(
            ctrl_recv::<Packet<String>>(&b).await.unwrap(),
            Recv::Bad
        ));
        // Trailing bytes inside the cap are not part of the RPC either.
        a.send(&[1, 0, 0]).await.unwrap();
        assert!(matches!(
            ctrl_recv::<Packet<String>>(&b).await.unwrap(),
            Recv::Bad
        ));
        ctrl_send(&a, &packet, &[]).await.unwrap();
        assert!(matches!(
            ctrl_recv::<Packet<String>>(&b).await.unwrap(),
            Recv::Msg(received, _) if received == packet
        ));
    }

    #[tokio::test]
    async fn ctrl_recv_keeps_the_message_but_no_partial_descriptors() {
        use std::os::fd::AsFd;

        let (a, b) = UnixSeqpacket::pair().unwrap();
        let mut storage = [0; ANC_CAP * 4];
        let mut anc = AncillaryMessageWriter::new(&mut storage);
        let file = std::fs::File::open("/dev/null").unwrap();
        anc.add_fds([file.as_fd(); 24]).unwrap();
        let bytes = postcard::to_stdvec(&Response::Spawned { session_id: 1 }).unwrap();
        a.send_vectored_with_ancillary(&[IoSlice::new(&bytes)], &mut anc)
            .await
            .unwrap();
        assert!(matches!(
            ctrl_recv::<Response>(&b).await.unwrap(),
            Recv::Msg(Response::Spawned { session_id: 1 }, fds) if fds.is_empty()
        ));
    }

    #[tokio::test]
    async fn ctrl_recv_reports_clean_close() {
        let (a, b) = UnixSeqpacket::pair().unwrap();
        drop(a);
        assert!(matches!(
            ctrl_recv::<Response>(&b).await.unwrap(),
            Recv::Closed
        ));
    }
}
