//! Prometheus counters, hand-rolled. Zero deps — a metrics/exporter crate is a large tree
//! for ~7 counters (ponytail: not worth it). Each ingest outcome bumps one `AtomicU64`;
//! `/metrics` renders the standard exposition format.
//!
//! Note: bodies rejected by the body-size limit (`413`) never reach the handler, so they
//! aren't counted here. Add a fallback layer counter only if that blind spot ever matters.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct Metrics {
    pub accepted: AtomicU64,
    pub duplicate: AtomicU64,
    pub unauthorized: AtomicU64,
    pub bad_request: AtomicU64,
    pub server_error: AtomicU64,
    pub timeout: AtomicU64,
    pub queue_full: AtomicU64,
}

impl Metrics {
    /// Prometheus text exposition for `webhook_ingest_total{result="..."}`.
    pub fn render(&self) -> String {
        let rows = [
            ("accepted", &self.accepted),
            ("duplicate", &self.duplicate),
            ("unauthorized", &self.unauthorized),
            ("bad_request", &self.bad_request),
            ("server_error", &self.server_error),
            ("timeout", &self.timeout),
            ("queue_full", &self.queue_full),
        ];
        let mut out = String::from(
            "# HELP webhook_ingest_total Webhook ingest outcomes\n\
             # TYPE webhook_ingest_total counter\n",
        );
        for (result, counter) in rows {
            out.push_str(&format!(
                "webhook_ingest_total{{result=\"{result}\"}} {}\n",
                counter.load(Relaxed)
            ));
        }
        out
    }
}
