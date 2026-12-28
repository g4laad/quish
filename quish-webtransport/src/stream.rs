//! Streams of a session. Application codes are mapped into the range that
//! WebTransport reserves in the HTTP/3 error space (section 4.4).

use bytes::Bytes;
use quinn::VarInt;

/// Why a stream direction ended early. `None` is a code outside the application
/// range, for example because the whole session is gone.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StreamError {
    #[error("the peer reset the stream (code {0:?})")]
    Reset(Option<u32>),
    #[error("the peer stopped reading the stream (code {0:?})")]
    Stopped(Option<u32>),
    #[error("the stream is already closed")]
    Closed,
    #[error(transparent)]
    Connection(#[from] quinn::ConnectionError),
}

fn encode(code: u32) -> VarInt {
    VarInt::from_u64(web_transport_proto::error_to_http3(code)).expect("codes fit a varint")
}

fn decode(code: VarInt) -> Option<u32> {
    web_transport_proto::error_from_http3(code.into_inner())
}

/// Dropping it finishes the stream, as in Quinn. Reset it to report a failure.
#[derive(Debug)]
pub struct SendStream(pub(crate) quinn::SendStream);

impl SendStream {
    /// Not cancel-safe: part of `data` may already be queued.
    pub async fn send(&mut self, data: Bytes) -> Result<(), StreamError> {
        self.0.write_chunk(data).await.map_err(|error| match error {
            quinn::WriteError::Stopped(code) => StreamError::Stopped(decode(code)),
            quinn::WriteError::ConnectionLost(error) => error.into(),
            quinn::WriteError::ClosedStream | quinn::WriteError::ZeroRttRejected => {
                StreamError::Closed
            }
        })
    }

    pub fn finish(&mut self) -> Result<(), StreamError> {
        self.0.finish().map_err(|_| StreamError::Closed)
    }

    /// Discard unsent data. Does nothing after the stream ended.
    pub fn reset(&mut self, code: u32) {
        let _ = self.0.reset(encode(code));
    }
}

/// Dropping it before its end asks the peer to stop, with code 0.
#[derive(Debug)]
pub struct RecvStream(pub(crate) quinn::RecvStream);

impl RecvStream {
    /// The next bytes, or `None` after a clean end.
    pub async fn recv(&mut self) -> Result<Option<Bytes>, StreamError> {
        match self.0.read_chunk(usize::MAX, true).await {
            Ok(chunk) => Ok(chunk.map(|chunk| chunk.bytes)),
            Err(quinn::ReadError::Reset(code)) => Err(StreamError::Reset(decode(code))),
            Err(quinn::ReadError::ConnectionLost(error)) => Err(error.into()),
            Err(_) => Err(StreamError::Closed),
        }
    }

    pub fn stop(&mut self, code: u32) {
        let _ = self.0.stop(encode(code));
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        // Quinn would send a code outside the application range.
        self.stop(0);
    }
}

/// A bidirectional stream that the peer opened.
#[derive(Debug)]
pub struct Stream {
    pub session: u64,
    pub send: SendStream,
    pub recv: RecvStream,
}

impl Stream {
    /// Refuse a stream whose session does not exist, or not yet.
    pub fn reject(mut self) {
        let code = VarInt::from_u32(crate::code::WT_BUFFERED_STREAM_REJECTED as u32);
        let _ = self.send.0.reset(code);
        let _ = self.recv.0.stop(code);
    }
}
