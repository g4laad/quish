//! quish wire protocol: shared types + frame codec. No I/O — callers own the streams.
//!
//! A quish connection carries one WebTransport session. The CONNECT request that
//! asks for the session also logs in (see the header consts below). Each channel is
//! a bidirectional stream of the session, which exchanges length-prefixed postcard
//! frames: a leading [`ChannelOpen`] from the client, then [`ChannelMessage`]s each
//! way. A [`ResetCode`] says why a stream ended early.

use base64::prelude::{BASE64_STANDARD, Engine};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

/// The application protocol that both sides negotiate for the session, in
/// `WT-Available-Protocols` and `WT-Protocol`. Bumped on any incompatible wire change.
///
/// Version 4 carries channels on WebTransport streams. Up to version 3, every
/// channel was an Extended CONNECT request of its own.
pub const PROTOCOL: &str = "quish/4";

/// ALPN for the QUIC/TLS handshake. quish speaks HTTP/3, so this is `h3`.
pub const ALPN: &[u8] = b"h3";

/// Security-sensitive fields must be single-valued and valid header text.
pub fn single_header<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

/// Successful login response: remaining channel admission time in milliseconds.
pub const HEADER_LIFETIME_MS: &str = "quish-lifetime-ms";

/// Successful login response: authenticated account, encoded by [`account_header`].
pub const HEADER_ACCOUNT: &str = "quish-account";

/// Successful login response: the server's [`Capabilities`]. Never sent with a
/// refusal, which must not reveal anything about the server.
pub const HEADER_CAPABILITIES: &str = "quish-capabilities";

/// Limit for the value of [`HEADER_CAPABILITIES`].
const MAX_CAPABILITIES_LEN: usize = 1024;

/// Optional features of a server, which it lists by name. They only add
/// something: an incompatible change bumps [`PROTOCOL`] instead. A client checks
/// for a feature before it opens a channel that needs it.
///
/// The process behind a shared login passes this on as it is, so a new field also
/// changes the client's local protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// `exec-terminal`: commands can have a terminal.
    pub exec_terminal: bool,
    /// `copy-errors`: file operations end with a [`FileError`].
    pub copy_errors: bool,
    /// `jump`: the server can carry a connection to another one.
    pub jump: bool,
}

impl Capabilities {
    fn names(&mut self) -> [(&'static str, &mut bool); 3] {
        [
            ("exec-terminal", &mut self.exec_terminal),
            ("copy-errors", &mut self.copy_errors),
            ("jump", &mut self.jump),
        ]
    }

    /// The value of [`HEADER_CAPABILITIES`].
    pub fn encode(mut self) -> String {
        let supported: Vec<_> = self
            .names()
            .into_iter()
            .filter_map(|(name, supported)| supported.then_some(name))
            .collect();
        supported.join(",")
    }

    /// Without the header, a server has none, like all before 0.5.0. `None` if it
    /// is malformed or repeated.
    pub fn from_headers(headers: &http::HeaderMap) -> Option<Self> {
        if !headers.contains_key(HEADER_CAPABILITIES) {
            return Some(Self::default());
        }
        Self::parse(single_header(headers, HEADER_CAPABILITIES)?)
    }

    /// Lowercase names separated by commas, which spaces may surround. Unknown
    /// names are ignored: the server may be newer.
    pub fn parse(value: &str) -> Option<Self> {
        let mut capabilities = Self::default();
        if value.is_empty() {
            return Some(capabilities);
        }
        if value.len() > MAX_CAPABILITIES_LEN {
            return None;
        }
        for name in value.split(',') {
            let name = name.trim_matches(' ');
            let valid = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
            if name.is_empty() || !name.bytes().all(valid) {
                return None;
            }
            for (known, supported) in capabilities.names() {
                *supported |= name == known;
            }
        }
        Some(capabilities)
    }
}

/// Why a channel stream was reset, or is no longer read. These are WebTransport
/// application error codes; 0 is left for streams that end without a reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ResetCode {
    /// The sender gave up. Its peer must not treat earlier data as complete.
    Cancelled = 1,
    /// The login expired before the operation started.
    Expired = 2,
    /// The server no longer accepts this login. The operation did not start.
    Denied = 3,
    /// The server could not bind or reach the forwarded address.
    ConnectFailed = 4,
    /// The operation failed after it started.
    Failed = 5,
}

impl From<ResetCode> for u32 {
    fn from(code: ResetCode) -> Self {
        code as Self
    }
}

/// Default secret path; anything else gets a generic 404 before quish logic runs.
pub const DEFAULT_PATH: &str = "/quish";

/// TLS-exporter label both sides feed to `Connection::export_keying_material` to
/// derive the 32-byte channel binding that pubkey tokens are signed over.
pub const CHANNEL_BINDING_LABEL: &[u8] = b"quish channel binding";

/// Length of the exported channel binding.
pub const CHANNEL_BINDING_LEN: usize = 32;

/// Lowercase-hex SHA-256 of a DER certificate — the host-identity fingerprint.
/// The single source of truth for the TOFU pin string: the server logs it and
/// the client pins/compares it in `known_hosts`, so both sides MUST derive it
/// here (identical bytes in, identical string out).
pub fn cert_fingerprint(cert_der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    lowercase_hex(&Sha256::digest(cert_der))
}

/// Lowercase hex of the account's exact UTF-8 bytes for [`HEADER_ACCOUNT`].
pub fn account_header(user: &str) -> String {
    lowercase_hex(user.as_bytes())
}

pub fn lowercase_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(value, "{byte:02x}");
    }
    value
}

/// HTTP header carrying credentials (`Basic ` password / `Bearer ` pubkey token).
pub const HEADER_AUTHORIZATION: &str = "authorization";

/// Response header the server sends on a `401` when it needs a further factor
/// (multi-round auth). Value is base64(postcard([`Challenge`])). Its presence on
/// a `401` is what tells the client to run a challenge round rather than treat
/// the `401` as a terminal failure. Carries no signal about whether the first
/// factor was valid — anti-enumeration requires an identical challenge for every
/// login reaching a challenge-capable backend.
pub const HEADER_CHALLENGE: &str = "quish-challenge";

/// Request header the client sends on the follow-up CONNECT carrying its answer
/// to a [`Challenge`]. Value is base64(postcard([`ChallengeAnswer`])).
pub const HEADER_CHALLENGE_RESPONSE: &str = "quish-challenge-response";

/// Hard cap on a single frame body (postcard-encoded, before the length prefix).
/// Bounds the pre-auth parser. 64 KiB comfortably fits a PTY write plus overhead.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// Width of the big-endian length prefix that precedes every frame body.
pub const LEN_PREFIX: usize = 4;

/// First frame the client sends on a freshly opened channel stream. Postcard
/// numbers the variants by position, so add new ones at the end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub enum ChannelOpen {
    /// Interactive session on a PTY of the given terminal type and size.
    Shell { term: String, cols: u16, rows: u16 },
    /// One-shot command, run under the login shell.
    Exec { command: String },
    /// Open a forwarded TCP connection to `host:port` on the server side.
    /// The server enforces its egress policy before connecting.
    Forward { host: String, port: u16 },
    /// Download a regular file from the server, read AS the authenticated user
    /// (open() happens in the setuid'd session helper, never as root/worker).
    /// The server streams the file as `Data` frames + a terminal `ExitStatus`.
    ReadFile { path: String },
    /// Upload a regular file to the server, created/written AS the authenticated
    /// user (open() happens in the setuid'd session helper, never as root/worker).
    /// The client sends Data*, UploadEnd and a clean FIN. The server
    /// replies with `ExitStatus` after publication or failure. `mode` is the
    /// creation mode, applied subject to the user's umask.
    WriteFile { path: String, mode: u32 },
    /// Create a directory on the server AS the authenticated user (mkdir happens
    /// in the setuid'd session helper, never as root/worker). Single-level (the
    /// client creates parents first, top-down). `mode` is the creation mode,
    /// applied subject to the user's umask. An existing directory at `path` is
    /// success; the server replies with a terminal `ExitStatus` only.
    MkDir { path: String, mode: u32 },
    /// Ask the server to bind a loopback listener at `bind:port` and forward
    /// each inbound connection back to the client (`-R` remote forwarding). This
    /// channel stays open as the CONTROL channel: for every accept the server
    /// sends an [`AcceptedSignal`] naming a `conn_ref`; the client then
    /// opens a [`ChannelOpen::RemoteForwardData`] channel for that `conn_ref`.
    /// The server enforces its gate (off by default) and loopback-only/`<1024`
    /// bind policy before binding. `bind` is a server-side address (e.g.
    /// `127.0.0.1`/`::1`); `port` MUST be >= 1024.
    RemoteForwardListen { bind: String, port: u16 },
    /// Client-initiated DATA channel pairing with a parked inbound connection the
    /// server accepted on a [`ChannelOpen::RemoteForwardListen`] listener. The
    /// server looks up the parked socket by `conn_ref` (scoped to this
    /// connection, so it cannot be forged to hijack another connection's pending
    /// socket) and bridges it to this channel as `Data` frames. Both directions
    /// carry `ChannelMessage::Data`, exactly like [`ChannelOpen::Forward`].
    RemoteForwardData { conn_ref: u64 },
    /// List a directory AS the authenticated user, without following the links in
    /// it. `Data` carries a stream of encoded [`DirEntry`] frames, split anywhere,
    /// before the terminal `ExitStatus`. The first entry is the directory itself,
    /// named `.`; the others have no particular order.
    ListDir { path: String },
    /// Like `Exec`, but on a PTY, and then the channel works like `Shell`. Only for
    /// servers with [`Capabilities::exec_terminal`].
    ExecTerminal {
        command: String,
        term: String,
        cols: u16,
        rows: u16,
    },
    /// Carry UDP packets between the client and `host:port`, which the server
    /// resolves. Only for servers with [`Capabilities::jump`].
    ///
    /// Both directions are a stream of bytes in `Data`, split anywhere. The server
    /// starts with one byte, the number of addresses of `host`, at most
    /// [`MAX_JUMP_ADDRESSES`]. Everything else are packets as [`push_packet`] writes
    /// them. If there is no first byte, the final `ExitStatus` is a [`JumpError`].
    Jump { host: String, port: u16 },
}

impl ChannelOpen {
    /// Whether the channel is a terminal: it carries `Data` and `Resize`, and
    /// interrupts are input.
    pub fn has_terminal(&self) -> bool {
        matches!(self, Self::Shell { .. } | Self::ExecTerminal { .. })
    }
}

/// Why a file operation failed: its final exit status, from servers with
/// [`Capabilities::copy_errors`]. Others only tell [`IS_DIRECTORY`] and
/// [`NOT_DIRECTORY`] from any other failure.
///
/// A number and never text, so that neither side can show the other its own words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// A Linux error number, which is the same on every architecture we support.
    #[error("OS error {0}")]
    Os(i32),
    #[error("other failure")]
    Other,
    #[error("not a regular file")]
    NotRegular,
    /// Someone else changed the destination during the upload.
    #[error("destination changed")]
    Changed,
    /// The account's login shell runs no commands, so it may not copy files.
    #[error("login shell runs no commands")]
    NoShell,
}

impl FileError {
    /// The highest number that Linux uses.
    const MAX_OS: i32 = 133;

    pub fn status(self) -> i32 {
        match self {
            Self::Os(number @ 1..=Self::MAX_OS) => number,
            Self::Os(_) | Self::Other => 200,
            Self::NotRegular => 201,
            Self::Changed => 202,
            Self::NoShell => 203,
        }
    }

    /// `None` if the status is unknown, or success.
    pub fn from_status(status: i32) -> Option<Self> {
        Some(match status {
            1..=Self::MAX_OS => Self::Os(status),
            200 => Self::Other,
            201 => Self::NotRegular,
            202 => Self::Changed,
            203 => Self::NoShell,
            _ => return None,
        })
    }
}

/// Why a [`ChannelOpen::Jump`] never started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[repr(i32)]
pub enum JumpError {
    /// The settings of the server do not allow this target.
    #[error("jump target not allowed")]
    NotAllowed = 10,
    #[error("jump target has no address")]
    Unresolved = 11,
    #[error("no route to the jump target")]
    Unreachable = 12,
}

impl JumpError {
    pub fn from_status(status: i32) -> Option<Self> {
        [Self::NotAllowed, Self::Unresolved, Self::Unreachable]
            .into_iter()
            .find(|error| *error as i32 == status)
    }
}

/// Addresses of a jump target that the client may try.
pub const MAX_JUMP_ADDRESSES: usize = 8;

/// The largest UDP payload that a jump carries. QUIC over the Internet stays below
/// 1500 bytes.
pub const MAX_PACKET_LEN: usize = 2048;

const PACKET_HEADER: usize = 3;

/// Append one packet of a [`ChannelOpen::Jump`]: the number of the address, the
/// length in two bytes and the payload. Drops what is too large, as a network does.
pub fn push_packet(out: &mut Vec<u8>, address: u8, payload: &[u8]) {
    if payload.len() > MAX_PACKET_LEN {
        return;
    }
    out.push(address);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Finds the packets again that [`push_packet`] wrote.
#[derive(Default)]
pub struct PacketDecoder {
    buf: BytesMut,
}

impl PacketDecoder {
    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next address and payload, once complete. Drain it after each `feed`.
    pub fn next_packet(&mut self) -> Result<Option<(u8, Bytes)>, CodecError> {
        let Some(&[address, high, low]) = self.buf.first_chunk() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes([high, low]));
        if len > MAX_PACKET_LEN {
            return Err(CodecError::PacketTooLarge { len });
        }
        if self.buf.len() < PACKET_HEADER + len {
            return Ok(None);
        }
        self.buf.advance(PACKET_HEADER);
        Ok(Some((address, self.buf.split_to(len).freeze())))
    }
}

/// Exit status of [`ChannelOpen::ReadFile`] if the path is a directory (`EISDIR`).
pub const IS_DIRECTORY: i32 = 21;
/// Exit status of [`ChannelOpen::ListDir`] if the path is anything else (`ENOTDIR`).
pub const NOT_DIRECTORY: i32 = 20;

/// One entry of a [`ChannelOpen::ListDir`] reply. The receiver must check `name`
/// before using it in a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct DirEntry {
    /// Exact bytes, which need not be UTF-8.
    pub name: Vec<u8>,
    pub kind: EntryKind,
    /// Permission bits (`& 0o777`).
    pub mode: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    /// A symbolic link, device, FIFO or socket.
    Other,
}

/// A forwardable interrupt from the client's terminal (exec channels only).
/// A fixed allowlist — the server maps each to a real signal; the client can
/// never request an arbitrary signum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub enum Signal {
    /// Ctrl-C → SIGINT.
    Int,
    /// Ctrl-\ → SIGQUIT.
    Quit,
    /// SIGTERM (graceful terminate).
    Term,
}

/// Frames exchanged over an open channel, both directions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub enum ChannelMessage {
    /// stdin (client→server) or stdout (server→client) bytes.
    Data(Vec<u8>),
    /// stderr bytes (server→client, exec channels only).
    DataErr(Vec<u8>),
    /// Terminal resize (client→server, only if the channel has a terminal).
    Resize { cols: u16, rows: u16 },
    /// Process exit code; last frame server→client, closes the channel.
    ExitStatus(i32),
    /// Deliver a signal to the remote process (client→server, exec only).
    Signal(Signal),
    /// Final upload byte count. Without it the server publishes nothing.
    UploadEnd { bytes: u64 },
    /// Exec only: close stdin, leaving the stream open for signals.
    StdinEof,
    /// Half-close forwarded TCP in this direction. Keep both stream halves open
    /// for cancellation until both TCP directions end. The server may still
    /// send empty `Data` probes after its `ForwardEof`.
    ForwardEof,
}

/// Standalone control-plane frame the server sends on a
/// [`ChannelOpen::RemoteForwardListen`] control channel when an inbound
/// connection is accepted and parked under `conn_ref`. Kept OUT of
/// [`ChannelMessage`] deliberately: the byte-stream frame type stays focused on
/// data plane, and control signaling rides its own type on its own (control)
/// channel — no data-plane consumer has to handle a control-only variant. The
/// client replies by opening a [`ChannelOpen::RemoteForwardData`] channel naming
/// this `conn_ref`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct AcceptedSignal {
    pub conn_ref: u64,
}

/// Errors in the frame envelope or postcard body.
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("frame body {len} exceeds cap {MAX_FRAME_LEN}")]
    TooLarge { len: usize },
    #[error("end of stream with {buffered} bytes of an unfinished frame")]
    Truncated { buffered: usize },
    #[error("packet of {len} bytes exceeds cap {MAX_PACKET_LEN}")]
    PacketTooLarge { len: usize },
    #[error("{remaining} trailing bytes after postcard message")]
    TrailingBytes { remaining: usize },
    #[error("postcard: {0}")]
    Postcard(#[from] postcard::Error),
}

/// Encode a message into a full frame: `[len: u32 big-endian][postcard body]`.
/// Errors if the body would exceed [`MAX_FRAME_LEN`].
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
    let body = postcard::to_stdvec(msg)?;
    if body.len() > MAX_FRAME_LEN {
        return Err(CodecError::TooLarge { len: body.len() });
    }
    let mut out = Vec::with_capacity(LEN_PREFIX + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Borrowed view of the first two [`ChannelMessage`] variants.
/// Keep their order: postcard encodes enum discriminants by position.
#[derive(Serialize, Deserialize)]
pub enum DataFrame<'a> {
    Data(#[serde(serialize_with = "serialize_bytes")] &'a [u8]),
    DataErr(#[serde(serialize_with = "serialize_bytes")] &'a [u8]),
}

// Postcard encodes bytes identically to Vec<u8>, but writes them in bulk.
fn serialize_bytes<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

impl DataFrame<'_> {
    /// Write directly into one exactly sized allocation owned by the transport.
    pub fn encode(self) -> Result<Bytes, CodecError> {
        let len = postcard::experimental::serialized_size(&self)?;
        if len > MAX_FRAME_LEN {
            return Err(CodecError::TooLarge { len });
        }
        let mut frame = Vec::with_capacity(LEN_PREFIX + len);
        frame.extend_from_slice(&(len as u32).to_be_bytes());
        Ok(Bytes::from(postcard::to_io(&self, frame)?))
    }
}

/// Decode a frame body (the bytes *after* the length prefix) into a message.
/// Each body must contain exactly one message.
pub fn decode<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, CodecError> {
    if body.len() > MAX_FRAME_LEN {
        return Err(CodecError::TooLarge { len: body.len() });
    }
    let (msg, rest) = postcard::take_from_bytes(body)?;
    if !rest.is_empty() {
        return Err(CodecError::TrailingBytes {
            remaining: rest.len(),
        });
    }
    Ok(msg)
}

/// Parse a 4-byte big-endian length prefix, rejecting anything over the cap.
/// Returns the body length to read next.
pub fn parse_len(prefix: [u8; LEN_PREFIX]) -> Result<usize, CodecError> {
    let len = u32::from_be_bytes(prefix) as usize;
    if len > MAX_FRAME_LEN {
        return Err(CodecError::TooLarge { len });
    }
    Ok(len)
}

/// Split one complete length-prefixed frame body off the front of `buf`.
///
/// Returns `Ok(Some(body))` when a full `[len][body]` frame is buffered (the
/// frame is removed from `buf`), `Ok(None)` when more bytes are needed, and
/// `Err` if the length prefix exceeds [`MAX_FRAME_LEN`]. The split is O(1) and
/// does not shift the remaining bytes; the returned `Bytes` shares the buffer's
/// allocation (no copy). Callers accumulate incoming chunks into `buf` (e.g. via
/// `bytes::BufMut::put`) and call this in a loop.
pub fn take_frame(buf: &mut BytesMut) -> Result<Option<Bytes>, CodecError> {
    if buf.len() < LEN_PREFIX {
        return Ok(None);
    }
    let len = parse_len(buf[..LEN_PREFIX].try_into().unwrap())?;
    if buf.len() < LEN_PREFIX + len {
        return Ok(None);
    }
    let mut frame = buf.split_to(LEN_PREFIX + len); // O(1); `buf` keeps the tail
    frame.advance(LEN_PREFIX); // drop the length prefix, O(1)
    Ok(Some(frame.freeze())) // -> Bytes, no copy
}

/// Incremental decoder for a channel direction. Drain [`Self::next_frame`]
/// until `None` after each chunk, then call [`Self::finish`] on clean FIN.
#[derive(Default)]
pub struct FrameDecoder {
    buf: BytesMut,
}

impl FrameDecoder {
    pub fn feed(&mut self, data: impl Buf) {
        self.buf.put(data);
    }

    /// Return a raw body for [`decode`]; its type depends on the channel state.
    pub fn next_frame(&mut self) -> Result<Option<Bytes>, CodecError> {
        take_frame(&mut self.buf)
    }

    pub fn finish(&self) -> Result<(), CodecError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(CodecError::Truncated {
                buffered: self.buf.len(),
            })
        }
    }
}

/// One prompt in a challenge round. `echo == false` marks a secret the client
/// must read with terminal echo disabled (e.g. a one-time code); `true` is an
/// ordinary visible field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Prompt {
    pub message: String,
    pub echo: bool,
}

/// Server → client challenge (rides [`HEADER_CHALLENGE`]). `token` is an
/// opaque, server-issued handle the client echoes back verbatim in its answer;
/// it names the connection-bound challenge state the server parked and carries
/// no first-factor signal. `prompts` is what the client must collect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Challenge {
    pub token: String,
    pub prompts: Vec<Prompt>,
}

/// Client → server answer (rides [`HEADER_CHALLENGE_RESPONSE`]). Echoes
/// the challenge `token` and supplies one response per prompt, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ChallengeAnswer {
    pub token: String,
    pub responses: Vec<String>,
}

/// Encode a [`Challenge`] into its [`HEADER_CHALLENGE`] value: base64 of the
/// postcard body (HTTP header values must be ASCII).
pub fn encode_challenge(challenge: &Challenge) -> String {
    BASE64_STANDARD.encode(postcard::to_allocvec(challenge).expect("challenge encodes"))
}

/// Decode a [`HEADER_CHALLENGE`] value. `None` on any malformed input.
pub fn decode_challenge(value: &str) -> Option<Challenge> {
    let bytes = BASE64_STANDARD.decode(value.trim()).ok()?;
    postcard::from_bytes(&bytes).ok()
}

/// Encode a [`ChallengeAnswer`] into its [`HEADER_CHALLENGE_RESPONSE`] value.
pub fn encode_challenge_answer(answer: &ChallengeAnswer) -> String {
    // Size first: growing a Vec during serialization can leave plaintext copies.
    let len = postcard::experimental::serialized_size(answer).expect("answer encodes");
    let mut bytes = zeroize::Zeroizing::new(vec![0; len]);
    BASE64_STANDARD.encode(postcard::to_slice(answer, &mut bytes).expect("answer encodes"))
}

/// Decode a [`HEADER_CHALLENGE_RESPONSE`] value. `None` on any malformed input.
pub fn decode_challenge_answer(value: &str) -> Option<ChallengeAnswer> {
    let bytes = zeroize::Zeroizing::new(BASE64_STANDARD.decode(value.trim()).ok()?);
    postcard::from_bytes(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};

    #[test]
    fn challenge_header_roundtrips() {
        let c = Challenge {
            token: "opaque-token-123".into(),
            prompts: vec![Prompt {
                message: "TOTP code: ".into(),
                echo: false,
            }],
        };
        let encoded = encode_challenge(&c);
        assert_eq!(decode_challenge(&encoded), Some(c));
        assert!(decode_challenge("!!! not base64").is_none());
    }

    #[test]
    fn challenge_answer_roundtrips() {
        let a = ChallengeAnswer {
            token: "opaque-token-123".into(),
            responses: vec!["123456".into()],
        };
        let encoded = encode_challenge_answer(&a);
        assert_eq!(decode_challenge_answer(&encoded), Some(a));
        assert!(decode_challenge_answer("%%%").is_none());
    }

    #[test]
    fn borrowed_data_matches_owned_frames_at_varint_and_size_boundaries() {
        let payload: Vec<u8> = (0..MAX_FRAME_LEN).map(|i| i as u8).collect();
        // One variant byte and a three-byte length at the cap.
        let max = MAX_FRAME_LEN - 4;
        for len in [0, 1, 127, 128, 8192, 16383, 16384, 32768, max] {
            let bytes = &payload[..len];
            assert_eq!(
                DataFrame::Data(bytes).encode().unwrap(),
                encode(&ChannelMessage::Data(bytes.to_vec())).unwrap()
            );
            assert_eq!(
                DataFrame::DataErr(bytes).encode().unwrap(),
                encode(&ChannelMessage::DataErr(bytes.to_vec())).unwrap()
            );
        }
        assert!(matches!(
            DataFrame::Data(&payload[..=max]).encode(),
            Err(CodecError::TooLarge { len }) if len == MAX_FRAME_LEN + 1
        ));
    }

    #[test]
    fn frame_roundtrips() {
        let msg = ChannelMessage::Data(b"hello pty".to_vec());
        let frame = encode(&msg).unwrap();
        let len = parse_len(frame[..LEN_PREFIX].try_into().unwrap()).unwrap();
        assert_eq!(len, frame.len() - LEN_PREFIX);
        let got: ChannelMessage = decode(&frame[LEN_PREFIX..]).unwrap();
        assert_eq!(got, msg);
    }

    #[test]
    fn account_header_preserves_utf8_and_case() {
        assert_eq!(account_header("Zoë"), "5a6fc3ab");
    }

    #[test]
    fn capabilities_ignore_unknown_names_and_refuse_malformed_lists() {
        let none = Capabilities::default();
        let terminal = Capabilities {
            exec_terminal: true,
            ..none
        };
        let all = Capabilities {
            copy_errors: true,
            jump: true,
            ..terminal
        };
        assert_eq!(terminal.encode(), "exec-terminal");
        assert_eq!(all.encode(), "exec-terminal,copy-errors,jump");
        let longest = format!("exec-terminal,{}", "x".repeat(1024 - 14));
        for (value, expected) in [
            ("", Some(none)),
            ("exec-terminal", Some(terminal)),
            ("other,exec-terminal,sha3-512", Some(terminal)),
            (" other , exec-terminal ", Some(terminal)),
            ("exec-terminal,exec-terminal", Some(terminal)),
            ("exec-terminals,exec", Some(none)),
            (&longest, Some(terminal)),
            (&format!("{longest}x"), None),
            (",", None),
            (" ", None),
            ("exec-terminal,", None),
            ("Exec-Terminal", None),
            ("exec terminal", None),
            ("exec-terminal;q=1", None),
            ("exec-términal", None),
        ] {
            assert_eq!(Capabilities::parse(value), expected, "{value:?}");
        }
        for capabilities in [none, terminal, all] {
            let encoded = capabilities.encode();
            assert_eq!(Capabilities::parse(&encoded), Some(capabilities));
        }
    }

    #[test]
    fn capabilities_come_from_at_most_one_ascii_header() {
        let mut headers = http::HeaderMap::new();
        let read = Capabilities::from_headers;
        assert_eq!(read(&headers), Some(Capabilities::default()));
        let value = http::HeaderValue::from_static("exec-terminal");
        headers.insert(HEADER_CAPABILITIES, value.clone());
        assert!(read(&headers).unwrap().exec_terminal);
        headers.append(HEADER_CAPABILITIES, value);
        assert_eq!(read(&headers), None);
        let value = http::HeaderValue::from_bytes(b"exec-terminal,\xe9").unwrap();
        headers.insert(HEADER_CAPABILITIES, value);
        assert_eq!(read(&headers), None);
    }

    #[test]
    fn packets_survive_any_split_and_oversized_ones_are_refused() {
        let packets: [(u8, Vec<u8>); 4] = [
            (0, vec![1; 1200]),
            (7, Vec::new()),
            (1, vec![2; MAX_PACKET_LEN]),
            (255, vec![3]),
        ];
        let mut bytes = Vec::new();
        for (address, payload) in &packets {
            push_packet(&mut bytes, *address, payload);
        }
        push_packet(&mut bytes, 0, &[0; MAX_PACKET_LEN + 1]);
        for size in [1, 2, 3, 1000, bytes.len()] {
            let mut decoder = PacketDecoder::default();
            let mut found = Vec::new();
            for chunk in bytes.chunks(size) {
                decoder.feed(chunk);
                while let Some((address, payload)) = decoder.next_packet().unwrap() {
                    found.push((address, payload.to_vec()));
                }
            }
            assert_eq!(found, packets);
            assert!(decoder.buf.is_empty());
        }
        let mut decoder = PacketDecoder::default();
        decoder.feed(&[0, 0x08, 0x01]);
        assert!(decoder.next_packet().is_err());
    }

    #[test]
    fn jump_errors_keep_their_numbers() {
        for (error, status) in [
            (JumpError::NotAllowed, 10),
            (JumpError::Unresolved, 11),
            (JumpError::Unreachable, 12),
        ] {
            assert_eq!(error as i32, status);
            assert_eq!(JumpError::from_status(status), Some(error));
        }
        for status in [0, 1, 13, -1] {
            assert_eq!(JumpError::from_status(status), None);
        }
    }

    #[test]
    fn file_errors_keep_their_numbers() {
        for (error, status) in [
            (FileError::Os(1), 1),
            (FileError::Os(IS_DIRECTORY), 21),
            (FileError::Os(133), 133),
            (FileError::Other, 200),
            (FileError::NotRegular, 201),
            (FileError::Changed, 202),
            (FileError::NoShell, 203),
        ] {
            assert_eq!(error.status(), status);
            assert_eq!(FileError::from_status(status), Some(error));
        }
        // These must not look like success or like something else.
        for number in [0, -1, 134, 201] {
            assert_eq!(FileError::Os(number).status(), 200);
        }
        for status in [i32::MIN, -1, 0, 134, 199, 204, i32::MAX] {
            assert_eq!(FileError::from_status(status), None);
        }
    }

    #[test]
    fn cert_fingerprint_is_lowercase_hex_sha256() {
        // Known vector: SHA-256("") — locks the exact TOFU pin string both the
        // server (log) and client (known_hosts) must agree on.
        assert_eq!(
            cert_fingerprint(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn open_roundtrips() {
        let open = ChannelOpen::Shell {
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
        };
        let got: ChannelOpen = decode(&encode(&open).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, open);
    }

    #[test]
    fn forward_open_roundtrips() {
        let open = ChannelOpen::Forward {
            host: "127.0.0.1".into(),
            port: 5432,
        };
        let got: ChannelOpen = decode(&encode(&open).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, open);
    }

    #[test]
    fn readfile_open_roundtrips() {
        let open = ChannelOpen::ReadFile {
            path: "/etc/hostname".into(),
        };
        let got: ChannelOpen = decode(&encode(&open).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, open);
    }

    #[test]
    fn writefile_open_roundtrips() {
        let open = ChannelOpen::WriteFile {
            path: "/tmp/x".into(),
            mode: 0o644,
        };
        let got: ChannelOpen = decode(&encode(&open).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, open);
    }

    #[test]
    fn mkdir_open_roundtrips() {
        let open = ChannelOpen::MkDir {
            path: "/tmp/d".into(),
            mode: 0o755,
        };
        let got: ChannelOpen = decode(&encode(&open).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, open);
    }

    #[test]
    fn remote_forward_listen_open_roundtrips() {
        let open = ChannelOpen::RemoteForwardListen {
            bind: "127.0.0.1".into(),
            port: 8080,
        };
        let got: ChannelOpen = decode(&encode(&open).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, open);
    }

    #[test]
    fn remote_forward_data_open_roundtrips() {
        let open = ChannelOpen::RemoteForwardData { conn_ref: 42 };
        let got: ChannelOpen = decode(&encode(&open).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, open);
    }

    #[test]
    fn accepted_signal_roundtrips() {
        let msg = AcceptedSignal { conn_ref: 7 };
        let got: AcceptedSignal = decode(&encode(&msg).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, msg);
    }

    /// Released versions exchange exactly these bytes.
    #[test]
    fn channel_open_encoding_is_stable() {
        let path = || "p".to_owned();
        for (open, expected) in [
            (
                ChannelOpen::Shell {
                    term: "vt".into(),
                    cols: 300,
                    rows: 24,
                },
                &b"\x00\x02vt\xac\x02\x18"[..],
            ),
            (
                ChannelOpen::Exec {
                    command: "id".into(),
                },
                b"\x01\x02id",
            ),
            (
                ChannelOpen::Forward {
                    host: "h".into(),
                    port: 80,
                },
                b"\x02\x01h\x50",
            ),
            (ChannelOpen::ReadFile { path: path() }, b"\x03\x01p"),
            (
                ChannelOpen::WriteFile {
                    path: path(),
                    mode: 0o644,
                },
                b"\x04\x01p\xa4\x03",
            ),
            (
                ChannelOpen::MkDir {
                    path: path(),
                    mode: 0o755,
                },
                b"\x05\x01p\xed\x03",
            ),
            (
                ChannelOpen::RemoteForwardListen {
                    bind: "h".into(),
                    port: 8080,
                },
                b"\x06\x01h\x90\x3f",
            ),
            (ChannelOpen::RemoteForwardData { conn_ref: 42 }, b"\x07\x2a"),
            (ChannelOpen::ListDir { path: path() }, b"\x08\x01p"),
            (
                ChannelOpen::ExecTerminal {
                    command: "id".into(),
                    term: "vt".into(),
                    cols: 300,
                    rows: 24,
                },
                b"\x09\x02id\x02vt\xac\x02\x18",
            ),
        ] {
            assert_eq!(&encode(&open).unwrap()[LEN_PREFIX..], expected);
            assert_eq!(decode::<ChannelOpen>(expected).unwrap(), open);
        }
    }

    #[test]
    fn message_discriminants_are_stable() {
        for (tag, msg) in [
            ChannelMessage::Data(vec![]),
            ChannelMessage::DataErr(vec![]),
            ChannelMessage::Resize { cols: 1, rows: 1 },
            ChannelMessage::ExitStatus(0),
            ChannelMessage::Signal(Signal::Int),
            ChannelMessage::UploadEnd { bytes: 0 },
            ChannelMessage::StdinEof,
            ChannelMessage::ForwardEof,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(encode(msg).unwrap()[LEN_PREFIX], tag as u8);
        }
    }

    #[test]
    fn signal_frame_roundtrips() {
        let msg = ChannelMessage::Signal(Signal::Int);
        let got: ChannelMessage = decode(&encode(&msg).unwrap()[LEN_PREFIX..]).unwrap();
        assert_eq!(got, msg);
    }

    #[test]
    fn oversized_body_rejected() {
        let big = ChannelMessage::Data(vec![0u8; MAX_FRAME_LEN + 1]);
        assert!(matches!(encode(&big), Err(CodecError::TooLarge { .. })));
    }

    #[test]
    fn oversized_prefix_rejected() {
        let prefix = ((MAX_FRAME_LEN + 1) as u32).to_be_bytes();
        assert!(matches!(
            parse_len(prefix),
            Err(CodecError::TooLarge { .. })
        ));
    }

    #[test]
    fn every_split_preserves_frames_and_detects_premature_fin() {
        let msg = ChannelMessage::Data(vec![1, 2, 3]);
        let frame = encode(&msg).unwrap();
        let signal = AcceptedSignal { conn_ref: 42 };
        let next = encode(&signal).unwrap();
        for split in 0..frame.len() {
            let mut decoder = FrameDecoder::default();
            decoder.feed(&frame[..split]);
            assert!(decoder.next_frame().unwrap().is_none());
            if split == 0 {
                decoder.finish().unwrap();
            } else {
                assert!(
                    matches!(decoder.finish(), Err(CodecError::Truncated { buffered }) if buffered == split)
                );
            }

            decoder.feed((&frame[split..]).chain(&next[..]));
            let first = decoder.next_frame().unwrap().unwrap();
            let second = decoder.next_frame().unwrap().unwrap();
            assert_eq!(decode::<ChannelMessage>(&first).unwrap(), msg);
            assert_eq!(decode::<AcceptedSignal>(&second).unwrap(), signal);
            assert!(decoder.next_frame().unwrap().is_none());
            decoder.finish().unwrap();
        }
    }

    #[test]
    fn decoder_accepts_exact_cap_and_rejects_larger_prefix_immediately() {
        let mut decoder = FrameDecoder::default();
        // One variant byte and a three-byte postcard length at this size.
        let msg = ChannelMessage::Data(vec![0; MAX_FRAME_LEN - 4]);
        let frame = encode(&msg).unwrap();
        assert_eq!(frame.len(), LEN_PREFIX + MAX_FRAME_LEN);
        decoder.feed(&frame[..]);
        let body = decoder.next_frame().unwrap().unwrap();
        assert_eq!(decode::<ChannelMessage>(&body).unwrap(), msg);
        decoder.finish().unwrap();
        decoder.feed(&((MAX_FRAME_LEN + 1) as u32).to_be_bytes()[..]);
        assert!(matches!(
            decoder.next_frame(),
            Err(CodecError::TooLarge { .. })
        ));
    }

    #[test]
    fn malformed_or_extra_postcard_data_is_not_a_message() {
        assert!(matches!(
            decode::<ChannelMessage>(&[0xff]),
            Err(CodecError::Postcard(_))
        ));
        let mut frame = encode(&ChannelMessage::ExitStatus(0)).unwrap();
        frame.push(0);
        assert!(matches!(
            decode::<ChannelMessage>(&frame[LEN_PREFIX..]),
            Err(CodecError::TrailingBytes { remaining: 1 })
        ));
    }

    #[test]
    fn take_frame_returns_one_full_frame() {
        let framed = encode(&ChannelMessage::Data(vec![9, 8, 7])).unwrap();
        let mut buf = BytesMut::from(&framed[..]);
        let body = take_frame(&mut buf).unwrap().expect("one full frame");
        assert!(buf.is_empty(), "frame fully consumed, no leftover");
        assert_eq!(
            decode::<ChannelMessage>(&body).unwrap(),
            ChannelMessage::Data(vec![9, 8, 7])
        );
    }

    #[test]
    fn take_frame_needs_more_when_partial() {
        let framed = encode(&ChannelMessage::Data(vec![1, 2, 3, 4])).unwrap();
        let mut buf = BytesMut::new();
        buf.put_slice(&framed[..2]);
        assert!(take_frame(&mut buf).unwrap().is_none());
        buf.put_slice(&framed[2..framed.len() - 1]);
        assert!(take_frame(&mut buf).unwrap().is_none());
        buf.put_slice(&framed[framed.len() - 1..]);
        let body = take_frame(&mut buf).unwrap().expect("now complete");
        assert_eq!(
            decode::<ChannelMessage>(&body).unwrap(),
            ChannelMessage::Data(vec![1, 2, 3, 4])
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn take_frame_splits_two_frames_in_one_buffer() {
        let mut framed = encode(&ChannelMessage::Data(vec![1])).unwrap();
        framed.extend_from_slice(&encode(&ChannelMessage::Data(vec![2, 2])).unwrap());
        let mut buf = BytesMut::from(&framed[..]);
        let a = take_frame(&mut buf).unwrap().unwrap();
        let b = take_frame(&mut buf).unwrap().unwrap();
        assert_eq!(
            decode::<ChannelMessage>(&a).unwrap(),
            ChannelMessage::Data(vec![1])
        );
        assert_eq!(
            decode::<ChannelMessage>(&b).unwrap(),
            ChannelMessage::Data(vec![2, 2])
        );
        assert!(take_frame(&mut buf).unwrap().is_none());
    }

    #[test]
    fn take_frame_rejects_oversized_length() {
        let mut buf = BytesMut::new();
        buf.put_u32((MAX_FRAME_LEN + 1) as u32);
        assert!(take_frame(&mut buf).is_err());
    }
}
