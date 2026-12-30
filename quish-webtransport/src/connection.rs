//! The HTTP/3 connection under a session, and the session itself.

use std::sync::{Arc, OnceLock};

use http::StatusCode;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use web_transport_proto::{ConnectRequest, ConnectResponse, Settings, StreamUni, VarInt};

use crate::wire::{self, Head, HeadError, SessionEvent, SessionEvents, Violation};
use crate::{Error, RecvStream, SendStream, Stream, code, congestion};

/// HTTP/3 needs three (control and two QPACK). Leave room for unknown types.
const MAX_UNI_STREAMS: u32 = 8;
/// WebTransport requires datagram support, but quish never reads any. Quinn
/// drops the oldest ones beyond this.
const DATAGRAM_BUFFER: usize = 4 * 1024;

/// Apply the QUIC settings that both endpoints need.
pub fn configure(transport: &mut quinn::TransportConfig) {
    transport.max_concurrent_uni_streams(MAX_UNI_STREAMS.into());
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
    transport.congestion_controller_factory(Arc::new(congestion::Config::default()));
}

fn close(quic: &quinn::Connection, code: u64, reason: &str) {
    quic.close(quinn_code(code), reason.as_bytes());
    congestion::lift(quic);
    // The first close stands. This only makes Quinn try to send it again.
    quic.close(quinn_code(code), reason.as_bytes());
}

fn quinn_code(code: u64) -> quinn::VarInt {
    quinn::VarInt::from_u64(code).expect("codes fit a varint")
}

#[derive(Clone)]
struct Shared {
    quic: quinn::Connection,
    draining: watch::Sender<bool>,
    /// Why we closed the connection, if the peer gave us a reason to.
    failure: Arc<OnceLock<Error>>,
}

impl Shared {
    fn fail(&self, error: Error) {
        let (code, reason) = match &error {
            Error::Violation(violation) => (violation.code, violation.reason),
            Error::Unsupported => (code::WT_REQUIREMENTS_NOT_MET, "WebTransport required"),
            Error::Protocol => (code::WT_ALPN_ERROR, "application protocol required"),
            _ => (code::H3_NO_ERROR, ""),
        };
        // A connection that is already lost has its own reason.
        if self.quic.close_reason().is_none() {
            let _ = self.failure.set(error);
            close(&self.quic, code, reason);
        }
    }

    fn close_reason(&self) -> Option<Error> {
        let reason = self.quic.close_reason()?;
        Some(self.failure.get().cloned().unwrap_or(reason.into()))
    }
}

/// Dropping it closes the QUIC connection with H3_NO_ERROR.
pub struct Connection {
    shared: Shared,
    peer: Settings,
    supported: bool,
    /// Ending the control stream would be a connection error.
    _control: quinn::SendStream,
    _streams: JoinSet<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close();
    }
}

impl Connection {
    /// Exchange SETTINGS on a new QUIC connection. Waits for the peer's, since
    /// they decide how to read everything else (section 7.1).
    pub async fn new(quic: quinn::Connection) -> Result<Self, Error> {
        let shared = Shared {
            quic,
            draining: watch::Sender::new(false),
            failure: Arc::default(),
        };
        let mut streams = JoinSet::new();
        let (tx, settings) = oneshot::channel();
        streams.spawn(accept_uni(shared.clone(), tx));

        let lost = |shared: &Shared| {
            let reason = shared.close_reason();
            reason.unwrap_or(quinn::ConnectionError::LocallyClosed.into())
        };
        let mut control = shared.quic.open_uni().await?;
        if control.write_all(&wire::settings()).await.is_err() {
            return Err(lost(&shared));
        }
        let Ok(peer) = settings.await else {
            return Err(lost(&shared));
        };
        let supported =
            wire::supports_webtransport(&peer) && shared.quic.max_datagram_size().is_some();
        Ok(Self {
            shared,
            peer,
            supported,
            _control: control,
            _streams: streams,
        })
    }

    /// Whether the peer announced everything that a session requires.
    pub fn peer_supports_webtransport(&self) -> bool {
        self.supported
    }

    /// Set when the peer announces that it will accept no more work. Local users
    /// may set it too.
    pub fn draining(&self) -> watch::Sender<bool> {
        self.shared.draining.clone()
    }

    pub fn close_reason(&self) -> Option<Error> {
        self.shared.close_reason()
    }

    /// Close without an error. Unsent and unread data is lost.
    pub fn close(&self) {
        if self.shared.quic.close_reason().is_none() {
            close(&self.shared.quic, code::H3_NO_ERROR, "");
        }
    }

    /// Close without an error, and wait until the peer has been sent word of it.
    /// Quinn sends in the background, which a process that exits would cut short.
    /// The caller must limit the time, as the network may not accept the packet.
    pub async fn finish(self) {
        if self.shared.quic.close_reason().is_some() {
            return;
        }
        // Quinn does not count the close frames it sends, but a closed connection
        // sends nothing else.
        let sent = || self.shared.quic.stats().udp_tx.datagrams;
        self.close();
        // If the close is already out, nothing follows, and the caller's limit
        // ends the wait. That is rare, and not knowing would lose the close.
        let closed = sent();
        while sent() == closed {
            tokio::task::yield_now().await;
        }
    }

    /// Client: ask for a session. After a refusal, the connection can be used
    /// for another request. There must be no session yet.
    pub async fn connect(&self, request: ConnectRequest) -> Result<Answer, Error> {
        if !self.supported {
            self.shared.fail(Error::Unsupported);
            return Err(Error::Unsupported);
        }
        let shared = &self.shared;
        let explain = |error: Error| shared.close_reason().unwrap_or(error);
        let (mut send, mut recv) = shared.quic.open_bi().await.map_err(|e| explain(e.into()))?;
        let request = request.with_peer_settings(&self.peer);
        request
            .write(&mut send)
            .await
            .map_err(|e| explain(e.into()))?;
        let response = ConnectResponse::read(&mut recv)
            .await
            .map_err(|e| explain(e.into()))?;
        if !response.status.is_success() {
            let _ = recv.stop(quinn_code(code::H3_NO_ERROR));
            return Ok(Answer::Refused(response));
        }
        let selected = response.protocol.as_ref();
        if !request.protocols.is_empty() && !selected.is_some_and(|p| request.protocols.contains(p))
        {
            self.shared.fail(Error::Protocol);
            return Err(Error::Protocol);
        }
        let session = Session::new(self.shared.clone(), send, recv);
        Ok(Answer::Accepted(response, session))
    }

    /// Server: the next request or stream. Cancel-safe.
    pub async fn accept(&self) -> Result<Pending, Error> {
        match self.shared.quic.accept_bi().await {
            Ok((send, recv)) => Ok(Pending {
                shared: self.shared.clone(),
                send,
                recv,
            }),
            Err(error) => Err(self.shared.close_reason().unwrap_or(error.into())),
        }
    }
}

/// The server's answer to a request for a session.
pub enum Answer {
    Accepted(ConnectResponse, Session),
    Refused(ConnectResponse),
}

/// A bidirectional stream whose first bytes are still unread.
pub struct Pending {
    shared: Shared,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

pub enum Incoming {
    Request(Request),
    Stream(Stream),
}

impl Pending {
    /// Find out what the stream is. `None` was a request for something else,
    /// which has been answered.
    pub async fn resolve(mut self) -> Result<Option<Incoming>, HeadError> {
        match wire::read_head(&mut self.recv).await {
            Ok(Head::Stream(session)) => Ok(Some(Incoming::Stream(Stream {
                session,
                send: SendStream(self.send, self.shared.quic.clone()),
                recv: RecvStream(self.recv),
            }))),
            Ok(Head::Connect(connect)) => Ok(Some(Incoming::Request(Request {
                connect: *connect,
                stream: self,
            }))),
            Ok(Head::Refuse(status)) => {
                // Nothing depends on the answer arriving.
                let _ = self.refuse(status.into()).await;
                Ok(None)
            }
            Err(error) => {
                match error {
                    HeadError::Violation(violation) => self.shared.fail(violation.into()),
                    HeadError::Reset(code) => self.reset(code),
                }
                Err(error)
            }
        }
    }

    async fn refuse(
        mut self,
        response: ConnectResponse,
    ) -> Result<(), web_transport_proto::ConnectError> {
        response.write(&mut self.send).await?;
        let _ = self.send.finish();
        let _ = self.recv.stop(quinn_code(code::H3_NO_ERROR));
        Ok(())
    }

    fn reset(&mut self, code: u64) {
        let _ = self.send.reset(quinn_code(code));
        let _ = self.recv.stop(quinn_code(code));
    }
}

/// A client's request for a session.
pub struct Request {
    pub connect: ConnectRequest,
    stream: Pending,
}

impl Request {
    /// The ID that a session will have if this request is accepted.
    pub fn id(&self) -> u64 {
        quinn::VarInt::from(self.stream.send.id()).into_inner()
    }

    pub async fn accept(
        mut self,
        response: ConnectResponse,
    ) -> Result<Session, web_transport_proto::ConnectError> {
        debug_assert!(response.status.is_success());
        response.write(&mut self.stream.send).await?;
        let Pending { shared, send, recv } = self.stream;
        Ok(Session::new(shared, send, recv))
    }

    /// Answer with an error status. The client may try again.
    pub async fn refuse(
        self,
        response: impl Into<ConnectResponse>,
    ) -> Result<(), web_transport_proto::ConnectError> {
        let response = response.into();
        debug_assert_ne!(response.status, StatusCode::OK);
        self.stream.refuse(response).await
    }

    /// Without flow control, a connection has room for one session (section 5.1).
    pub fn reject_second_session(mut self) {
        self.stream.reset(code::H3_REQUEST_REJECTED);
    }
}

/// An established session. Dropping it ends the session, and the peer then
/// closes the connection.
pub struct Session {
    id: VarInt,
    shared: Shared,
    connect: quinn::SendStream,
    _events: JoinSet<()>,
}

impl Session {
    fn new(shared: Shared, connect: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        let id = quinn::VarInt::from(connect.id()).into_inner();
        let mut events = JoinSet::new();
        events.spawn(follow(shared.clone(), recv));
        Self {
            id: VarInt::from_u64(id).expect("stream IDs fit a varint"),
            shared,
            connect,
            _events: events,
        }
    }

    pub fn id(&self) -> u64 {
        self.id.into_inner()
    }

    /// Client: open a stream. An error means that the server has not seen it.
    pub async fn open(&self) -> Result<(SendStream, RecvStream), Error> {
        let explain = |error: Error| self.shared.close_reason().unwrap_or(error);
        let opened = self.shared.quic.open_bi().await;
        let (send, recv) = opened.map_err(|e| explain(e.into()))?;
        let mut send = SendStream(send, self.shared.quic.clone());
        let recv = RecvStream(recv);
        // The window of a new stream always has room for the header.
        if send
            .send(wire::stream_header(self.id).into())
            .await
            .is_err()
        {
            return Err(explain(quinn::ConnectionError::LocallyClosed.into()));
        }
        Ok((send, recv))
    }

    /// Ask the peer to open no more streams. Existing ones are not affected.
    pub async fn drain(&mut self) -> Result<(), quinn::WriteError> {
        self.connect.write_all(&wire::DRAIN).await
    }
}

/// Follow the CONNECT stream until the session ends, then end the connection.
async fn follow(shared: Shared, recv: quinn::RecvStream) {
    let mut events = SessionEvents::new(recv);
    let end = loop {
        match events.next().await {
            Ok(SessionEvent::Drain) => {
                shared.draining.send_replace(true);
            }
            Ok(SessionEvent::Closed { code }) => break Error::SessionClosed(code),
            Err(violation) => break violation.into(),
        }
    };
    shared.fail(end);
}

/// A unidirectional stream after its type, or the end of one that must not end.
enum Uni {
    Typed(StreamUni, quinn::RecvStream),
    Done(Result<(), Violation>),
}

/// Serve the peer's unidirectional streams. HTTP/3 rules are enforced here for
/// the lifetime of the connection.
async fn accept_uni(shared: Shared, settings: oneshot::Sender<Settings>) {
    let mut settings = Some(settings);
    let mut seen = [false; 3];
    let mut streams = JoinSet::new();
    let violation = loop {
        let uni = tokio::select! {
            accepted = shared.quic.accept_uni() => {
                let Ok(recv) = accepted else { return };
                streams.spawn(read_type(recv));
                continue;
            }
            Some(uni) = streams.join_next() => uni,
        };
        let (kind, mut recv) = match uni {
            Ok(Uni::Typed(kind, recv)) => (kind, recv),
            Ok(Uni::Done(Ok(()))) | Err(_) => continue,
            Ok(Uni::Done(Err(violation))) => break violation,
        };
        let critical = match kind {
            StreamUni::CONTROL => 0,
            StreamUni::QPACK_ENCODER => 1,
            StreamUni::QPACK_DECODER => 2,
            StreamUni::PUSH => {
                break Violation {
                    code: code::H3_STREAM_CREATION_ERROR,
                    reason: "unexpected push stream",
                };
            }
            // Neither side of quish opens unidirectional session streams.
            StreamUni::WEBTRANSPORT => {
                let _ = recv.stop(quinn_code(code::WT_BUFFERED_STREAM_REJECTED));
                continue;
            }
            _ => {
                let _ = recv.stop(quinn_code(code::H3_STREAM_CREATION_ERROR));
                continue;
            }
        };
        if std::mem::replace(&mut seen[critical], true) {
            break Violation {
                code: code::H3_STREAM_CREATION_ERROR,
                reason: "duplicate critical stream",
            };
        }
        if critical == 0 {
            let settings = settings.take().expect("one control stream");
            streams.spawn(control(shared.clone(), recv, settings));
        } else {
            streams.spawn(qpack(recv));
        }
    };
    shared.fail(violation.into());
}

async fn read_type(mut recv: quinn::RecvStream) -> Uni {
    // Streams may end before their type is complete (RFC 9114 section 6.2).
    let Ok(kind) = VarInt::read(&mut recv).await.map(StreamUni) else {
        return Uni::Done(Ok(()));
    };
    if kind == StreamUni::WEBTRANSPORT {
        match VarInt::read(&mut recv).await.map(wire::session_id) {
            Ok(Ok(_)) => {}
            Ok(Err(violation)) => return Uni::Done(Err(violation)),
            Err(_) => return Uni::Done(Ok(())),
        }
    }
    Uni::Typed(kind, recv)
}

async fn control(
    shared: Shared,
    mut recv: quinn::RecvStream,
    settings: oneshot::Sender<Settings>,
) -> Uni {
    match wire::read_settings(&mut recv).await {
        Ok(peer) => drop(settings.send(peer)),
        Err(violation) => return Uni::Done(Err(violation)),
    }
    loop {
        match wire::read_goaway(&mut recv).await {
            Ok(()) => drop(shared.draining.send_replace(true)),
            Err(violation) => return Uni::Done(Err(violation)),
        }
    }
}

/// We advertise no dynamic table, so the instructions here change nothing.
async fn qpack(mut recv: quinn::RecvStream) -> Uni {
    while let Ok(Some(_)) = recv.read_chunk(usize::MAX, true).await {}
    Uni::Done(Err(Violation {
        code: code::H3_CLOSED_CRITICAL_STREAM,
        reason: "QPACK stream ended",
    }))
}
