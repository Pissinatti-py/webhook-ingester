//! webhook-ingester: a small, high-throughput webhook front-end.
//!
//! Wiring lives here so `main.rs` and the integration tests build the exact same router.

pub mod config;
pub mod handler;
pub mod metrics;
pub mod signature;
pub mod store;

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};

pub use handler::AppState;

/// Builds the HTTP router from injected dependencies (`AppState`).
pub fn app(state: AppState) -> Router {
    let max_body = state.max_body;
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/ready", get(handler::ready))
        .route("/metrics", get(handler::metrics))
        .route("/webhook", post(handler::ingest_default))
        .route("/webhook/:provider", post(handler::ingest_named))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}
