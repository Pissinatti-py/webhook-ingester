//! End-to-end tests against a real Redis (the production `RedisStore`).
//!
//! Needs a reachable Redis at `REDIS_URL` (default `redis://127.0.0.1:6379`). When Redis
//! is unreachable the test prints a skip note and passes, so `cargo test` stays green on
//! a laptop without Redis; CI provides a redis service so it runs for real there.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{Request, StatusCode};
use hmac::{Hmac, Mac};
use redis::AsyncCommands;
use sha2::Sha256;
use tower::ServiceExt;
use webhook_ingester::handler::Provider;
use webhook_ingester::metrics::Metrics;
use webhook_ingester::signature::HmacSha256Verifier;
use webhook_ingester::store::RedisStore;
use webhook_ingester::{app, AppState};

const SECRET: &[u8] = b"topsecret";
const ALT_SECRET: &[u8] = b"altsecret";

fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn post_to(state: AppState, path: &str, sig: &str, body: Vec<u8>) -> StatusCode {
    let req = Request::post(path)
        .header("x-signature", sig)
        .body(axum::body::Body::from(body))
        .unwrap();
    app(state).oneshot(req).await.unwrap().status()
}

fn provider(secret: &[u8], store: RedisStore) -> Provider {
    Provider {
        verifier: Arc::new(HmacSha256Verifier::new(secret.to_vec())),
        store: Arc::new(store),
        id_field: "id".into(),
        sig_header: None,
    }
}

#[tokio::test]
async fn full_flow_against_redis() {
    let url = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());

    let base = match RedisStore::connect(&url, String::new()).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SKIP full_flow_against_redis: redis unreachable at {url}: {e}");
            return;
        }
    };

    // unique keys per run so parallel/repeated runs don't collide
    let suffix = format!("{}-{}", std::process::id(), now_nanos());
    let default_queue = format!("test:wh:def:{suffix}");
    let alt_queue = format!("test:wh:alt:{suffix}");

    let mut providers = HashMap::new();
    providers.insert(
        "default".to_string(),
        provider(SECRET, base.with_queue(default_queue.clone())),
    );
    providers.insert(
        "alt".to_string(),
        provider(ALT_SECRET, base.with_queue(alt_queue.clone())),
    );

    let state = AppState {
        providers: Arc::new(providers),
        // tiny TTL so leftover dedup keys expire on their own after the run
        dedup_ttl: Duration::from_secs(30),
        redis_timeout: Duration::from_secs(5),
        max_body: 262_144,
        max_queue_depth: 0,
        metrics: Arc::new(Metrics::default()),
    };

    // unique event id so a previous run's dedup key can't make this a duplicate
    let body = format!(r#"{{"id":"evt-{suffix}"}}"#).into_bytes();

    // --- default provider: the four response paths ---
    assert_eq!(
        post_to(
            state.clone(),
            "/webhook",
            &sign(SECRET, &body),
            body.clone()
        )
        .await,
        StatusCode::ACCEPTED // 202 accepted + queued
    );
    assert_eq!(
        post_to(
            state.clone(),
            "/webhook",
            &sign(SECRET, &body),
            body.clone()
        )
        .await,
        StatusCode::OK // 200 duplicate (idempotent)
    );
    assert_eq!(
        post_to(state.clone(), "/webhook", "sha256=deadbeef", body.clone()).await,
        StatusCode::UNAUTHORIZED // 401 bad signature
    );
    let no_id = br#"{"foo":"bar"}"#.to_vec();
    assert_eq!(
        post_to(state.clone(), "/webhook", &sign(SECRET, &no_id), no_id).await,
        StatusCode::BAD_REQUEST // 400 idless JSON
    );

    // --- named provider: routes to its own queue, with its own secret ---
    let alt_body = format!(r#"{{"id":"alt-{suffix}"}}"#).into_bytes();
    assert_eq!(
        post_to(
            state.clone(),
            "/webhook/alt",
            &sign(ALT_SECRET, &alt_body),
            alt_body.clone()
        )
        .await,
        StatusCode::ACCEPTED
    );
    // unknown provider -> 404
    assert_eq!(
        post_to(
            state.clone(),
            "/webhook/nope",
            &sign(SECRET, &body),
            body.clone()
        )
        .await,
        StatusCode::NOT_FOUND
    );

    // --- readiness probe against the live connection ---
    let ready = Request::get("/ready")
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(
        app(state).oneshot(ready).await.unwrap().status(),
        StatusCode::OK
    );

    // each payload landed on its own queue, exactly once
    let mut conn = redis::Client::open(url)
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let def_items: Vec<Vec<u8>> = conn.lrange(&default_queue, 0, -1).await.unwrap();
    let alt_items: Vec<Vec<u8>> = conn.lrange(&alt_queue, 0, -1).await.unwrap();
    assert_eq!(def_items, vec![body]);
    assert_eq!(alt_items, vec![alt_body]);

    let _: () = conn.del(&default_queue).await.unwrap(); // cleanup
    let _: () = conn.del(&alt_queue).await.unwrap();
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}
