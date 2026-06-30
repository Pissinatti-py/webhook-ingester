use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::Duration;

use webhook_ingester::config::{Config, RawProvider};
use webhook_ingester::handler::Provider;
use webhook_ingester::metrics::Metrics;
use webhook_ingester::signature::{HmacSha256Verifier, StripeStyleVerifier, Verifier};
use webhook_ingester::store::RedisStore;
use webhook_ingester::{app, AppState};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = Config::from_env();

    // One multiplexed connection, shared by every provider (each gets its own queue).
    let base = RedisStore::connect(&cfg.redis_url, String::new())
        .await
        .expect("redis connect failed");

    let mut providers = HashMap::new();
    for rp in cfg.providers {
        providers.insert(rp.name.clone(), build_provider(&base, rp));
    }
    tracing::info!("providers: {:?}", providers.keys().collect::<Vec<_>>());

    let state = AppState {
        providers: Arc::new(providers),
        dedup_ttl: cfg.dedup_ttl,
        redis_timeout: cfg.redis_timeout,
        max_body: cfg.max_body,
        max_queue_depth: cfg.max_queue_depth,
        metrics: Arc::new(Metrics::default()),
    };

    let listener = tokio::net::TcpListener::bind(&cfg.bind).await.unwrap();
    tracing::info!("listening on {}", cfg.bind);
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
}

/// Turns a `RawProvider` (pure config) into a live `Provider`: pick the verifier for its
/// scheme and bind it to its own queue on the shared connection.
fn build_provider(base: &RedisStore, rp: RawProvider) -> Provider {
    let verifier: Arc<dyn Verifier> = match rp.scheme.as_str() {
        "stripe" => Arc::new(StripeStyleVerifier::new(
            rp.secret,
            Duration::from_secs(rp.tolerance_secs),
        )),
        _ => Arc::new(HmacSha256Verifier::new(rp.secret)),
    };
    Provider {
        verifier,
        store: Arc::new(base.with_queue(rp.queue)),
        id_field: rp.id_field,
        sig_header: rp.sig_header,
    }
}

/// Resolves when the process is asked to stop (SIGINT/Ctrl-C or SIGTERM from the
/// container runtime), letting in-flight requests drain before exit.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl-C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received, draining");
}
