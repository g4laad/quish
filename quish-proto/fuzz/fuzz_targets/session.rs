#![no_main]
//! Fuzz what a peer sends before and besides channels: the start of each stream,
//! the control stream and session capsules. Most of it needs no login.

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use libfuzzer_sys::fuzz_target;
use quish_webtransport::wire::{SessionEvent, SessionEvents, read_goaway, read_head, read_settings};

/// Input in memory is always ready, so one poll must finish the parser.
fn run<T>(parser: impl Future<Output = T>) -> T {
    match pin!(parser).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("parser waits although its input has ended"),
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = run(read_head(&mut &data[..]));

    let mut control = data;
    if run(read_settings(&mut control)).is_ok() {
        // The end of the input is an error, so this always stops.
        while run(read_goaway(&mut control)).is_ok() {}
    }

    let mut events = SessionEvents::new(data);
    while let Ok(SessionEvent::Drain) = run(events.next()) {}
});
