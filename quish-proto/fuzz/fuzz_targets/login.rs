#![no_main]
//! Fuzz the login headers. Anyone can send these, and `claimed_user` parses the
//! credentials as the monitor does, which runs as root. The capabilities are what
//! a server answers with.

use base64::prelude::{BASE64_STANDARD, Engine};
use libfuzzer_sys::fuzz_target;
use quish_proto::Capabilities;

fuzz_target!(|data: &[u8]| {
    // The raw header reaches the scheme and Base64 checks. Encoded, the input
    // reaches the parser behind each scheme.
    if let Ok(header) = std::str::from_utf8(data) {
        let _ = quish_auth::claimed_user(Some(header));
        let _ = quish_proto::decode_challenge_answer(header);
        if let Some(capabilities) = Capabilities::parse(header) {
            assert_eq!(
                Capabilities::parse(&capabilities.encode()),
                Some(capabilities)
            );
        }
    }
    let encoded = BASE64_STANDARD.encode(data);
    for scheme in ["Basic ", "Bearer ", "Bearer qpk~"] {
        let _ = quish_auth::claimed_user(Some(&format!("{scheme}{encoded}")));
    }
    let _ = quish_proto::decode_challenge_answer(&encoded);
});
