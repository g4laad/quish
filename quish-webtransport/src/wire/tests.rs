use super::*;
use crate::Url;

/// QPACK: a field line with a literal name, without Huffman coding.
fn field(name: &str, value: &str) -> Vec<u8> {
    fn int(first: u8, bits: u32, value: usize) -> Vec<u8> {
        let max = (1 << bits) - 1;
        if value < max {
            return vec![first | value as u8];
        }
        let mut out = vec![first | max as u8];
        let mut rest = value - max;
        while rest >= 128 {
            out.push(rest as u8 | 128);
            rest /= 128;
        }
        out.push(rest as u8);
        out
    }
    let name_len = int(0x20, 3, name.len());
    [
        &name_len,
        name.as_bytes(),
        &int(0, 7, value.len()),
        value.as_bytes(),
    ]
    .concat()
}

fn frame(kind: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    VarInt::from_u32(kind).encode(&mut out);
    VarInt::from_u32(payload.len() as u32).encode(&mut out);
    out.extend_from_slice(payload);
    out
}

fn request(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut payload = vec![0, 0];
    for (name, value) in fields {
        payload.extend(field(name, value));
    }
    frame(1, &payload)
}

const CONNECT: [(&str, &str); 5] = [
    (":method", "CONNECT"),
    (":scheme", "https"),
    (":authority", "localhost"),
    (":path", "/quish"),
    (":protocol", "webtransport-h3"),
];

async fn head(bytes: &[u8]) -> Result<Head, HeadError> {
    read_head(&mut &bytes[..]).await
}

fn setting(id: u32, value: u32) -> Vec<u8> {
    let mut out = Vec::new();
    VarInt::from_u32(id).encode(&mut out);
    VarInt::from_u32(value).encode(&mut out);
    out
}

#[tokio::test]
async fn own_settings_announce_every_requirement_of_draft_17() {
    let bytes = settings();
    assert_eq!(bytes[..2], [0, 4], "control stream type, then SETTINGS");
    let mut stream = &bytes[1..];
    let settings = read_settings(&mut stream).await.unwrap();
    assert!(stream.is_empty());
    assert!(supports_webtransport(&settings));
    for (id, value) in [(0x20b8_933b, 1), (0x08, 1), (0x33, 1), (0x06, 8192)] {
        let found = settings.get(&Setting(VarInt::from_u32(id)));
        assert_eq!(found, Some(&VarInt::from_u32(value)), "{id:#x}");
    }
    // Any of these would turn on flow control, which is not implemented.
    for id in [0x2b61, 0x2b64, 0x2b65] {
        assert!(!settings.contains_key(&Setting(VarInt::from_u32(id))));
    }
}

#[tokio::test]
async fn sessions_need_webtransport_and_datagrams() {
    for (payload, expected) in [
        ([setting(0x20b8_933b, 1), setting(0x33, 1)].concat(), true),
        ([setting(0x2c7c_f000, 1), setting(0x33, 1)].concat(), true),
        (setting(0x20b8_933b, 1), false),
        (setting(0x33, 1), false),
        // Protocol v3: extended CONNECT without WebTransport.
        (
            [setting(0x08, 1), setting(0x2b60_3742, 0), setting(0x33, 0)].concat(),
            false,
        ),
        (vec![], false),
    ] {
        let bytes = frame(4, &payload);
        let settings = read_settings(&mut &bytes[..]).await.unwrap();
        assert_eq!(supports_webtransport(&settings), expected, "{payload:x?}");
    }
}

#[tokio::test]
async fn invalid_control_streams_name_the_standard_error() {
    let ok = frame(4, &[]);
    for (bytes, code) in [
        (vec![], code::H3_CLOSED_CRITICAL_STREAM),
        (vec![4, 2, 8], code::H3_CLOSED_CRITICAL_STREAM),
        (frame(7, &[0]), code::H3_MISSING_SETTINGS),
        (frame(0x21, &[]), code::H3_MISSING_SETTINGS),
        (frame(4, &[8]), code::H3_FRAME_ERROR),
        (frame(4, &setting(2, 0)), code::H3_SETTINGS_ERROR),
        (frame(4, &setting(0x08, 2)), code::H3_SETTINGS_ERROR),
        (frame(4, &setting(0x33, 2)), code::H3_SETTINGS_ERROR),
        (frame(4, &setting(0x20b8_933b, 2)), code::H3_SETTINGS_ERROR),
        (frame(4, &setting(0x2c7c_f000, 2)), code::H3_SETTINGS_ERROR),
        // Refused by its declared length, before any payload arrives.
        (vec![4, 0x44, 0x01], code::H3_EXCESSIVE_LOAD),
        ([&ok[..], &ok[..]].concat(), code::H3_FRAME_UNEXPECTED),
        (
            [&ok[..], &frame(0, &[])].concat(),
            code::H3_FRAME_UNEXPECTED,
        ),
        (
            [&ok[..], &frame(1, &[])].concat(),
            code::H3_FRAME_UNEXPECTED,
        ),
        (
            [&ok[..], &frame(6, &[])].concat(),
            code::H3_FRAME_UNEXPECTED,
        ),
        (
            [&ok[..], &frame(0x41, &[])].concat(),
            code::H3_FRAME_UNEXPECTED,
        ),
        (ok.clone(), code::H3_CLOSED_CRITICAL_STREAM),
        (
            [&ok[..], &[7, 2, 0]].concat(),
            code::H3_CLOSED_CRITICAL_STREAM,
        ),
    ] {
        let mut stream = &bytes[..];
        let result = async {
            read_settings(&mut stream).await?;
            read_goaway(&mut stream).await
        };
        assert_eq!(result.await.unwrap_err().code, code, "{bytes:x?}");
    }
    let bytes = [ok, frame(0x21, b"grease"), frame(0xd, &[1]), frame(7, &[0])].concat();
    let mut stream = &bytes[..];
    read_settings(&mut stream).await.unwrap();
    read_goaway(&mut stream).await.unwrap();
    assert!(stream.is_empty());
}

#[tokio::test]
async fn stream_heads_are_classified_without_reading_the_payload() {
    // Figure 3: signal 0x41, session ID, body.
    let mut stream = &[0x40, 0x41, 0x04, b'x'][..];
    assert!(matches!(read_head(&mut stream).await, Ok(Head::Stream(4))));
    assert_eq!(stream, b"x");

    let bytes = [frame(0x21, b"grease"), request(&CONNECT), b"y".to_vec()].concat();
    let mut stream = &bytes[..];
    let Ok(Head::Connect(connect)) = read_head(&mut stream).await else {
        panic!("not a CONNECT")
    };
    assert_eq!(connect.url.path(), "/quish");
    assert_eq!(stream, b"y");
}

#[tokio::test]
async fn invalid_heads_end_the_connection_only_when_the_standard_says_so() {
    let violation = |bytes: &[u8], code| (bytes.to_vec(), Err(code));
    let oversized = "p".repeat(MAX_FIELD_SECTION_SIZE as usize);
    let replace =
        |name, value| request(&CONNECT.map(|f| if f.0 == name { (name, value) } else { f }));
    for (bytes, expected) in [
        violation(&[0x40, 0x41, 0x01], Ok(code::H3_ID_ERROR)),
        violation(&[0x21, 0, 0x40, 0x41, 0x04], Ok(code::H3_FRAME_UNEXPECTED)),
        violation(&frame(0, b"data"), Ok(code::H3_FRAME_UNEXPECTED)),
        violation(&frame(4, &[]), Ok(code::H3_FRAME_UNEXPECTED)),
        violation(&frame(2, &[]), Ok(code::H3_FRAME_UNEXPECTED)),
        // A reference to the dynamic table, which we do not have.
        violation(
            &frame(1, &[0, 0, 0x80]),
            Ok(code::QPACK_DECOMPRESSION_FAILED),
        ),
        violation(&[0x21, 0x80, 0, 0x40, 0], Err(code::H3_EXCESSIVE_LOAD)),
        violation(&request(&CONNECT[..3]), Err(code::H3_MESSAGE_ERROR)),
        violation(
            &replace(":authority", "user@host"),
            Err(code::H3_MESSAGE_ERROR),
        ),
        (replace(":method", "GET"), Ok(StatusCode::NOT_FOUND)),
        (replace(":protocol", "websocket"), Ok(StatusCode::NOT_FOUND)),
        (
            request(&[("x", &oversized)]),
            Ok(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
        ),
        // Refused by its declared length, before any payload arrives.
        (
            vec![1, 0x60, 0x01],
            Ok(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
        ),
    ] {
        match (head(&bytes).await, expected) {
            (Ok(Head::Refuse(status)), Ok(expected)) => assert_eq!(status, expected),
            (Err(HeadError::Violation(v)), Err(Ok(code))) => assert_eq!(v.code, code),
            (Err(HeadError::Reset(code)), Err(Err(expected))) => assert_eq!(code, expected),
            (result, expected) => panic!("{result:?} instead of {expected:?}: {bytes:x?}"),
        }
    }
}

#[tokio::test]
async fn every_truncated_head_is_incomplete() {
    for bytes in [vec![0x40, 0x41, 0x40, 0x44], request(&CONNECT)] {
        assert!(head(&bytes).await.is_ok());
        for end in 0..bytes.len() {
            let error = head(&bytes[..end]).await.unwrap_err();
            assert_eq!(
                error,
                HeadError::Reset(code::H3_REQUEST_INCOMPLETE),
                "{end}"
            );
        }
    }
}

#[tokio::test]
async fn header_limit_fits_the_largest_request_we_send() {
    let url = Url::parse("https://localhost/quish").unwrap();
    for (len, fits) in [(8000, true), (8192, false)] {
        let mut bytes = Vec::new();
        ConnectRequest::new(url.clone())
            .with_header(
                http::header::AUTHORIZATION,
                "a".repeat(len).parse().unwrap(),
            )
            .encode(&mut bytes)
            .unwrap();
        let connect = matches!(head(&bytes).await, Ok(Head::Connect(_)));
        assert_eq!(connect, fits, "{len}");
    }
}

fn close(reason: &[u8]) -> Vec<u8> {
    let mut capsule = vec![0x68, 0x43];
    VarInt::from_u32(4 + reason.len() as u32).encode(&mut capsule);
    capsule.extend(7u32.to_be_bytes());
    capsule.extend_from_slice(reason);
    capsule
}

async fn events(bytes: &[u8]) -> (Vec<SessionEvent>, Option<u64>) {
    let mut events = SessionEvents::new(bytes);
    let mut seen = Vec::new();
    loop {
        match events.next().await {
            Ok(event @ SessionEvent::Closed { .. }) => {
                seen.push(event);
                return (seen, None);
            }
            Ok(event) => seen.push(event),
            Err(violation) => return (seen, Some(violation.code)),
        }
    }
}

#[tokio::test]
async fn session_ends_with_a_capsule_or_fin_after_any_drain() {
    use SessionEvent::{Closed, Drain};
    // WT_MAX_DATA, which must be ignored without flow control, and an unknown one.
    let ignored = [0x99, 0x0b, 0x4d, 0x3d, 1, 9, 0x34, 0];
    let split = close(b"bye");
    let split = [
        frame(0, &split[..3]),
        frame(0x21, b"grease"),
        frame(0, &split[3..]),
    ];
    for (bytes, expected) in [
        (vec![], vec![Closed { code: 0 }]),
        (DRAIN.to_vec(), vec![Drain, Closed { code: 0 }]),
        (frame(0, &close(b"")), vec![Closed { code: 7 }]),
        (frame(0, &close(&[b'a'; 1024])), vec![Closed { code: 7 }]),
        (
            [DRAIN.to_vec(), frame(0, &ignored), split.concat()].concat(),
            vec![Drain, Closed { code: 7 }],
        ),
    ] {
        assert_eq!(events(&bytes).await, (expected, None), "{bytes:x?}");
    }
}

#[tokio::test]
async fn malformed_capsules_are_violations() {
    let long = close(&[b'a'; 1025]);
    for (capsules, code) in [
        (&long[..], code::H3_MESSAGE_ERROR),
        (&close(&[0xff]), code::H3_MESSAGE_ERROR),
        (&close(b"cut")[..8], code::H3_MESSAGE_ERROR),
        // WT_MAX_STREAM_DATA only exists over HTTP/2.
        (&[0x99, 0x0b, 0x4d, 0x3e, 0], code::H3_MESSAGE_ERROR),
        (&[0x34, 0x80, 1, 0, 1], code::H3_EXCESSIVE_LOAD),
    ] {
        let (seen, error) = events(&frame(0, capsules)).await;
        assert_eq!((seen, error), (vec![], Some(code)), "{capsules:x?}");
    }
}
