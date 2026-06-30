//! webhook-ingester: a small, high-throughput webhook front-end.
//!
//! Wiring lives here so `main.rs` and the integration tests build the exact same router.

pub mod config;
pub mod handler;
pub mod signature;
pub mod store;

use axum::{
    routing::{get, post},
    Router,
};

pub use handler::AppState;

/// Builds the HTTP router from injected dependencies (`AppState`).
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/webhook", post(handler::ingest))
        .with_state(state)
}
