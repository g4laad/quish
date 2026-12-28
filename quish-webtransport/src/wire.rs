//! Parsers for what an unauthenticated peer controls. Generic over the stream,
//! so that they can be tested and fuzzed without QUIC. None is cancel-safe.

use http::StatusCode;
use tokio::io::{AsyncRead, AsyncReadExt};
use web_transport_proto::{
    Capsule, CapsuleError, ConnectError, ConnectRequest, Frame, Http3CapsuleReader, Setting,
    Settings, SettingsError, StreamUni, VarInt,
};

use crate::code;

/// Largest HEADERS payload accepted, and the field-section size advertised.
pub const MAX_FIELD_SECTION_SIZE: u32 = 8 * 1024;
/// Largest SETTINGS payload. Real peers send well under 100 bytes.
const MAX_SETTINGS_SIZE: u64 = 1024;
/// Longest close message (section 6).
const MAX_CLOSE_MESSAGE: usize = 1024;

/// SETTINGS_WT_ENABLED as of draft 17. `web-transport-proto` only knows the
/// codepoint of drafts 15 and 16, which share the wire format.
const WT_ENABLED_17: Setting = Setting(VarInt::from_u32(0x20b8_933b));

const GOAWAY: u64 = 0x07;
/// HTTP/2 frames without an HTTP/3 meaning (RFC 9114 section 7.2.8).
const RESERVED_FRAMES: [u64; 4] = [0x02, 0x06, 0x08, 0x09];
const CANCEL_PUSH: u64 = 0x03;
const PUSH_PROMISE: u64 = 0x05;
const MAX_PUSH_ID: u64 = 0x0d;

const WT_DRAIN_SESSION: u64 = 0x78ae;
/// Capsules that only exist in WebTransport over HTTP/2 (section 5.4).
const PROHIBITED_CAPSULES: [u64; 2] = [0x190b_4d3e, 0x190b_4d42];

/// A DATA frame with an empty WT_DRAIN_SESSION capsule.
pub(crate) const DRAIN: [u8; 7] = [0x00, 0x05, 0x80, 0x00, 0x78, 0xae, 0x00];

/// A peer error that ends the whole connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{reason} (code {code:#x})")]
pub struct Violation {
    pub code: u64,
    pub reason: &'static str,
}

const fn violation(code: u64, reason: &'static str) -> Violation {
    Violation { code, reason }
}

/// Our SETTINGS, including the control stream type that precedes them.
pub fn settings() -> Vec<u8> {
    let mut settings = Settings::default();
    settings.enable_webtransport(1);
    settings.insert(WT_ENABLED_17, VarInt::from_u32(1));
    settings.insert(
        Setting::MAX_FIELD_SECTION_SIZE,
        VarInt::from_u32(MAX_FIELD_SECTION_SIZE),
    );
    let mut bytes = Vec::new();
    settings.encode(&mut bytes);
    bytes
}

/// Whether the peer's SETTINGS allow a session.
pub fn supports_webtransport(settings: &Settings) -> bool {
    settings.supports_webtransport() > 0
        && settings.get(&Setting::ENABLE_DATAGRAM) == Some(&VarInt::from_u32(1))
}

/// Read the first frame of a control stream, after its stream type.
pub async fn read_settings(stream: &mut (impl AsyncRead + Unpin)) -> Result<Settings, Violation> {
    let closed = violation(
        code::H3_CLOSED_CRITICAL_STREAM,
        "control stream ended before SETTINGS",
    );
    let kind = VarInt::read(stream).await.map_err(|_| closed)?;
    if Frame(kind) != Frame::SETTINGS {
        return Err(violation(
            code::H3_MISSING_SETTINGS,
            "control stream does not start with SETTINGS",
        ));
    }
    let len = VarInt::read(stream).await.map_err(|_| closed)?;
    if len.into_inner() > MAX_SETTINGS_SIZE {
        return Err(violation(code::H3_EXCESSIVE_LOAD, "oversized SETTINGS"));
    }
    let mut frame = Vec::with_capacity(16 + len.into_inner() as usize);
    StreamUni::CONTROL.encode(&mut frame);
    if !read_payload(stream, kind, len, &mut frame).await {
        return Err(closed);
    }
    let invalid = violation(code::H3_SETTINGS_ERROR, "invalid setting");
    let mut settings = Settings::decode(&mut frame.as_slice()).map_err(|error| match error {
        SettingsError::InvalidWtEnabled(_) => invalid,
        _ => violation(code::H3_FRAME_ERROR, "malformed SETTINGS"),
    })?;
    // HTTP/2 settings without an HTTP/3 meaning (RFC 9114 section 7.2.4.1).
    if (0x02..=0x05).any(|id| settings.contains_key(&Setting(VarInt::from_u32(id)))) {
        return Err(invalid);
    }
    for flag in [
        Setting::ENABLE_CONNECT_PROTOCOL,
        Setting::ENABLE_DATAGRAM,
        WT_ENABLED_17,
    ] {
        if settings.get(&flag).is_some_and(|v| v.into_inner() > 1) {
            return Err(invalid);
        }
    }
    if settings.get(&WT_ENABLED_17) == Some(&VarInt::from_u32(1)) {
        // Makes the codec choose the `webtransport-h3` token.
        settings.insert(Setting::WT_ENABLED, VarInt::from_u32(1));
    }
    Ok(settings)
}

/// Follow a control stream after SETTINGS. Returns after each GOAWAY; every
/// other return is a violation, because this stream must never end.
pub async fn read_goaway(stream: &mut (impl AsyncRead + Unpin)) -> Result<(), Violation> {
    let closed = violation(code::H3_CLOSED_CRITICAL_STREAM, "control stream ended");
    loop {
        let kind = VarInt::read(stream).await.map_err(|_| closed)?;
        let len = VarInt::read(stream).await.map_err(|_| closed)?.into_inner();
        match kind.into_inner() {
            0x00 | 0x01 | 0x04 | 0x41 | PUSH_PROMISE => {
                return Err(violation(
                    code::H3_FRAME_UNEXPECTED,
                    "unexpected frame on the control stream",
                ));
            }
            kind if RESERVED_FRAMES.contains(&kind) => {
                return Err(violation(
                    code::H3_FRAME_UNEXPECTED,
                    "HTTP/2 frame on the control stream",
                ));
            }
            kind => {
                if !skip(stream, len).await {
                    return Err(closed);
                }
                if kind == GOAWAY {
                    return Ok(());
                }
            }
        }
    }
}

/// How a client-initiated bidirectional stream starts.
#[derive(Debug)]
pub enum Head {
    /// A stream of the WebTransport session with this ID.
    Stream(u64),
    /// An HTTP request that asks for a WebTransport session.
    Connect(Box<ConnectRequest>),
    /// Any other request. Answer it with this status.
    Refuse(StatusCode),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeadError {
    /// End the connection.
    #[error(transparent)]
    Violation(#[from] Violation),
    /// Only reset the stream, with this code.
    #[error("unusable request (code {0:#x})")]
    Reset(u64),
}

/// Read the start of a bidirectional stream, up to its first payload byte.
pub async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Result<Head, HeadError> {
    let incomplete = HeadError::Reset(code::H3_REQUEST_INCOMPLETE);
    let mut first = true;
    loop {
        let kind = VarInt::read(stream).await.map_err(|_| incomplete)?;
        let value = VarInt::read(stream).await.map_err(|_| incomplete)?;
        let len = value.into_inner();
        match kind.into_inner() {
            // WT_STREAM has no length: the session ID follows (section 4.3).
            0x41 if first => return Ok(Head::Stream(session_id(value)?)),
            0x01 => {
                if len > MAX_FIELD_SECTION_SIZE.into() {
                    return Ok(Head::Refuse(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE));
                }
                let mut frame = Vec::with_capacity(16 + len as usize);
                if !read_payload(stream, kind, value, &mut frame).await {
                    return Err(incomplete);
                }
                return connect(&frame);
            }
            0x00 | 0x04 | 0x41 | GOAWAY | MAX_PUSH_ID | CANCEL_PUSH | PUSH_PROMISE => {
                return Err(violation(
                    code::H3_FRAME_UNEXPECTED,
                    "request stream starts with an unexpected frame",
                )
                .into());
            }
            kind if RESERVED_FRAMES.contains(&kind) => {
                return Err(violation(
                    code::H3_FRAME_UNEXPECTED,
                    "HTTP/2 frame on a request stream",
                )
                .into());
            }
            // Unknown frames are allowed, but nobody needs large ones here.
            _ if len > MAX_FIELD_SECTION_SIZE.into() => {
                return Err(HeadError::Reset(code::H3_EXCESSIVE_LOAD));
            }
            _ if !skip(stream, len).await => return Err(incomplete),
            _ => first = false,
        }
    }
}

fn connect(mut frame: &[u8]) -> Result<Head, HeadError> {
    match ConnectRequest::decode(&mut frame) {
        Ok(request) => Ok(Head::Connect(Box::new(request))),
        Err(ConnectError::QpackError(_)) => Err(violation(
            code::QPACK_DECOMPRESSION_FAILED,
            "cannot decode the request header",
        )
        .into()),
        Err(ConnectError::FieldSectionTooLarge) => {
            Ok(Head::Refuse(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE))
        }
        // A valid request for something that is not here.
        Err(
            ConnectError::WrongMethod(_)
            | ConnectError::WrongProtocol(_)
            | ConnectError::InvalidProtocol,
        ) => Ok(Head::Refuse(StatusCode::NOT_FOUND)),
        Err(_) => Err(HeadError::Reset(code::H3_MESSAGE_ERROR)),
    }
}

/// Session IDs name a client-initiated bidirectional stream (section 4).
pub(crate) fn session_id(id: VarInt) -> Result<u64, Violation> {
    let id = id.into_inner();
    if id.is_multiple_of(4) {
        Ok(id)
    } else {
        Err(violation(code::H3_ID_ERROR, "invalid WebTransport session"))
    }
}

/// What the peer says about the session itself.
#[derive(Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// Open no new streams; existing ones may finish.
    Drain,
    Closed {
        code: u32,
    },
}

/// The capsules on an accepted CONNECT stream.
pub struct SessionEvents<S>(Http3CapsuleReader<S>);

impl<S: AsyncRead + Unpin> SessionEvents<S> {
    pub fn new(stream: S) -> Self {
        Self(Http3CapsuleReader::new(stream))
    }

    pub async fn next(&mut self) -> Result<SessionEvent, Violation> {
        loop {
            let capsule = self.0.read().await.map_err(|error| match error {
                CapsuleError::MessageTooLong => {
                    violation(code::H3_EXCESSIVE_LOAD, "oversized capsule")
                }
                _ => violation(code::H3_MESSAGE_ERROR, "malformed or interrupted capsule"),
            })?;
            match capsule {
                // A plain FIN means the same as closing with code 0.
                None => return Ok(SessionEvent::Closed { code: 0 }),
                Some(Capsule::CloseWebTransportSession { code, reason }) => {
                    if reason.len() > MAX_CLOSE_MESSAGE {
                        return Err(violation(code::H3_MESSAGE_ERROR, "oversized close message"));
                    }
                    return Ok(SessionEvent::Closed { code });
                }
                Some(Capsule::Unknown { typ, .. }) => match typ.into_inner() {
                    WT_DRAIN_SESSION => return Ok(SessionEvent::Drain),
                    typ if PROHIBITED_CAPSULES.contains(&typ) => {
                        return Err(violation(code::H3_MESSAGE_ERROR, "prohibited capsule"));
                    }
                    // Includes flow control, which we do not enable.
                    _ => {}
                },
                Some(Capsule::Grease { .. }) => {}
            }
        }
    }
}

/// Append a frame to `out`, reading exactly its payload.
async fn read_payload(
    stream: &mut (impl AsyncRead + Unpin),
    kind: VarInt,
    len: VarInt,
    out: &mut Vec<u8>,
) -> bool {
    kind.encode(out);
    len.encode(out);
    let end = out.len() + len.into_inner() as usize;
    let read = stream.take(len.into_inner()).read_to_end(out).await;
    read.is_ok() && out.len() == end
}

async fn skip(stream: &mut (impl AsyncRead + Unpin), len: u64) -> bool {
    let copied = tokio::io::copy(&mut stream.take(len), &mut tokio::io::sink()).await;
    copied.is_ok_and(|copied| copied == len)
}

/// The header in front of every stream that a client opens in a session.
pub(crate) fn stream_header(session: VarInt) -> Vec<u8> {
    let mut header = Vec::with_capacity(2 + VarInt::MAX_SIZE);
    Frame::WEBTRANSPORT.encode(&mut header);
    session.encode(&mut header);
    header
}

#[cfg(test)]
mod tests;
