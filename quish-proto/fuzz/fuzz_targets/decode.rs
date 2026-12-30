#![no_main]
//! Fuzz the frame decoder. Any logged-in user controls these bytes, and the worker
//! serves every user, so decoding must never panic, hang or over-allocate.

use libfuzzer_sys::fuzz_target;
use quish_proto::{AcceptedSignal, ChannelMessage, ChannelOpen, FrameDecoder, PacketDecoder, decode};

fuzz_target!(|data: &[u8]| {
    // Bare body decode for both frame enums.
    let _ = decode::<ChannelMessage>(data);
    let _ = decode::<ChannelOpen>(data);

    let mut packets = PacketDecoder::default();
    packets.feed(data);
    while let Ok(Some((_, payload))) = packets.next_packet() {
        assert!(payload.len() <= quish_proto::MAX_PACKET_LEN);
    }

    let mut decoder = FrameDecoder::default();
    let chunk_size = 1 + usize::from(data.first().copied().unwrap_or_default());
    let mut consumed = 0;
    for chunk in data.chunks(chunk_size) {
        decoder.feed(chunk);
        loop {
            match decoder.next_frame() {
                Ok(Some(body)) => {
                    consumed += quish_proto::LEN_PREFIX + body.len();
                    let _ = decode::<ChannelMessage>(&body);
                    let _ = decode::<ChannelOpen>(&body);
                    let _ = decode::<AcceptedSignal>(&body);
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
    assert_eq!(decoder.finish().is_ok(), consumed == data.len());
});
