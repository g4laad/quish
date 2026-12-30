//! WebTransport over HTTP/3 (draft-ietf-webtrans-http3-17), reduced to what
//! quish needs: one session on a dedicated QUIC connection, whose streams the
//! client opens. Both endpoints and their tests share this implementation.
//!
//! `web-transport-proto` supplies the codecs. This crate adds the connection
//! rules: which streams and frames may appear, and what ends the session.
//!
//! A session is never outlived by its connection, so ending either ends both.
//! That also aborts every stream, as section 6 requires. Without a second
//! session there is no WebTransport flow control (section 5.1): the limits of
//! the QUIC connection apply.
//!
//! Known gap: Quinn has no RESET_STREAM_AT, which drafts 15 to 17 require. A
//! stream that is reset right after opening can therefore lose its header. The
//! receiver then cannot attribute it, and drops it as it would have anyway.

mod congestion;
mod connection;
mod stream;
pub mod wire;

pub use connection::{Answer, Connection, Incoming, Pending, Request, Session, configure};
pub use stream::{RecvStream, SendStream, ShortQueue, Stream, StreamError};
pub use url::Url;
pub use web_transport_proto::{ConnectRequest, ConnectResponse};
pub use wire::Violation;

/// HTTP/3 and WebTransport error codes used on the wire.
pub mod code {
    pub const H3_NO_ERROR: u64 = 0x100;
    pub const H3_STREAM_CREATION_ERROR: u64 = 0x103;
    pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
    pub const H3_FRAME_UNEXPECTED: u64 = 0x105;
    pub const H3_FRAME_ERROR: u64 = 0x106;
    pub const H3_EXCESSIVE_LOAD: u64 = 0x107;
    pub const H3_ID_ERROR: u64 = 0x108;
    pub const H3_SETTINGS_ERROR: u64 = 0x109;
    pub const H3_MISSING_SETTINGS: u64 = 0x10a;
    pub const H3_REQUEST_REJECTED: u64 = 0x10b;
    pub const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
    pub const H3_MESSAGE_ERROR: u64 = 0x10e;
    pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
    pub const WT_ALPN_ERROR: u64 = 0x0817_b3dd;
    pub const WT_REQUIREMENTS_NOT_MET: u64 = 0x212c_0d48;
    pub const WT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;
}

/// Why a connection cannot be used, or no longer.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("the peer broke the HTTP/3 rules: {0}")]
    Violation(#[from] Violation),
    #[error("the server does not support WebTransport")]
    Unsupported,
    #[error("the server did not select an offered application protocol")]
    Protocol,
    #[error("invalid CONNECT message")]
    Connect(#[from] web_transport_proto::ConnectError),
    #[error("the peer closed the WebTransport session with code {0}")]
    SessionClosed(u32),
    #[error(transparent)]
    Connection(#[from] quinn::ConnectionError),
}

impl Error {
    /// The peer left on purpose and without reporting a problem.
    pub fn is_clean(&self) -> bool {
        match self {
            Self::SessionClosed(code) => *code == 0,
            Self::Connection(quinn::ConnectionError::ApplicationClosed(close)) => {
                close.error_code.into_inner() == code::H3_NO_ERROR
            }
            _ => false,
        }
    }
}
