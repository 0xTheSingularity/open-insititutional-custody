//! Process-wide counts of transport events that Commonware only logs.

use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    filter::filter_fn,
    layer::{Context, Layer},
    registry::LookupSpan,
};

static HANDSHAKE_FAILURES: AtomicU64 = AtomicU64::new(0);
// The exact debug message Commonware's lookup listener and dialer emit when
// the authenticated handshake of a TCP connection fails: unknown key, foreign
// namespace, or a timestamp outside the synchrony bound (clock skew, N24).
const HANDSHAKE_FAILED: &str = "failed to upgrade connection";
const P2P_TARGET: &str = "commonware_p2p";

/// Handshake failures counted in this process since
/// [`handshake_failure_layer`] was installed. Every [`crate::TransportStats`]
/// reports it as `handshake_failures`. Without the layer it stays 0.
pub fn handshake_failures() -> u64 {
    HANDSHAKE_FAILURES.load(Ordering::Relaxed)
}

/// A `tracing` layer that counts Commonware p2p handshake failures (RFC 0003
/// §9, "handshake failures (often clock skew)").
///
/// Commonware 2026.9.0 has no metric for a failed authenticated handshake; it
/// only emits a `debug` event. This layer has its own filter that admits only
/// Commonware p2p events, so it counts that event whatever level the log
/// formatter prints, and it never hides or adds events for other layers.
///
/// Use: install it once, at process start, next to the log formatter. Give
/// the formatter its own filter with `with_filter` instead of adding a global
/// `EnvFilter` layer, because a global filter at `info` would hide the
/// `debug` event from this layer too:
///
/// ```
/// use tracing_subscriber::{prelude::*, EnvFilter};
/// let subscriber = tracing_subscriber::registry()
///     .with(oic_node::handshake_failure_layer())
///     .with(tracing_subscriber::fmt::layer().with_filter(EnvFilter::new("info")));
/// let _guard = tracing::subscriber::set_default(subscriber);
/// assert_eq!(oic_node::handshake_failures(), 0);
/// ```
///
/// Then read [`handshake_failures`], [`crate::Transport::stats`], or the
/// `oic_transport_handshake_failures_total` line of
/// [`crate::Transport::metrics`]. The test
/// `crates/node/tests/sockets.rs::real_socket_unknown_key_foreign_namespace_and_unregistered_source_ip_do_not_connect`
/// shows a foreign-namespace dial being counted.
pub fn handshake_failure_layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    Counter.with_filter(filter_fn(|metadata: &Metadata<'_>| metadata.is_event() && metadata.target().starts_with(P2P_TARGET)))
}

struct Counter;

impl<S: Subscriber> Layer<S> for Counter {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        struct Message(bool);
        impl Visit for Message {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}") == HANDSHAKE_FAILED;
                }
            }
        }
        let mut message = Message(false);
        event.record(&mut message);
        if message.0 {
            HANDSHAKE_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
    }
}
