//! Congestion control that does not hold back the end of a connection.
//!
//! Packets with CONNECTION_CLOSE do not count towards the congestion window (RFC
//! 9002, section 2). But if other frames are still queued, Quinn makes the close
//! wait for the window too. A closed connection ignores acknowledgements, so the
//! window never opens again and the peer only notices at its idle timeout.

use std::{
    any::Any,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics, CubicConfig};
use quinn_proto::RttEstimator;

/// Quinn's default algorithm, until the connection closes.
#[derive(Default)]
pub(crate) struct Config(Arc<CubicConfig>);

impl ControllerFactory for Config {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(UntilClosed {
            inner: self.0.clone().build(now, mtu),
            closed: Arc::default(),
        })
    }
}

struct UntilClosed {
    inner: Box<dyn Controller>,
    /// Shared by all clones, which Quinn makes for new paths and for us.
    closed: Arc<AtomicBool>,
}

/// Let the close of this connection out. Call it only after closing, or queued
/// data would go out in one burst. Quinn must then be woken to try again.
pub(crate) fn lift(closed: &quinn::Connection) {
    if let Ok(controller) = closed
        .congestion_state()
        .into_any()
        .downcast::<UntilClosed>()
    {
        controller.closed.store(true, Ordering::Relaxed);
    }
}

impl Controller for UntilClosed {
    fn window(&self) -> u64 {
        if self.closed.load(Ordering::Relaxed) {
            // Quinn does not pace windows of this size either.
            u64::MAX
        } else {
            self.inner.window()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            closed: self.closed.clone(),
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }
}
