use std::env;
use std::sync::Arc;

use webhook_ingester::config::Config;
use webhook_ingester::signature::HmacSha256Verifier;
use webhook_ingester::store::RedisStore;
use webhook_ingester::{app, AppState};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = Config::from_env();

    let store = Arc::new(
        RedisStore::connect(&cfg.redis_url, cfg.queue.clone())
            .await
            .expect("redis connect failed"),
    );

    let state = AppState {
        verifier: Arc::new(HmacSha256Verifier::new(cfg.secret)),
        dedup: store.clone(),
        queue: store,
        id_field: cfg.id_field,
        dedup_ttl: cfg.dedup_ttl,
    };

    let listener = tokio::net::TcpListener::bind(&cfg.bind).await.unwrap();
    tracing::info!("listening on {}", cfg.bind);
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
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
