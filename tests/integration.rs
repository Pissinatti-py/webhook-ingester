//! End-to-end tests against a real Redis (the production `RedisStore`).
//!
//! Needs a reachable Redis at `REDIS_URL` (default `redis://127.0.0.1:6379`). When Redis
//! is unreachable the test prints a skip note and passes, so `cargo test` stays green on
//! a laptop without Redis; CI provides a redis service so it runs for real there.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{Request, StatusCode};
use hmac::{Hmac, Mac};
use redis::AsyncCommands;
use sha2::Sha256;
use tower::ServiceExt;
use webhook_ingester::signature::HmacSha256Verifier;
use webhook_ingester::store::RedisStore;
use webhook_ingester::{app, AppState};

const SECRET: &[u8] = b"topsecret";

fn sign(body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn post(state: AppState, sig: &str, body: Vec<u8>) -> StatusCode {
    let req = Request::post("/webhook")
        .header("x-signature", sig)
        .body(axum::body::Body::from(body))
        .unwrap();
    app(state).oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn full_flow_against_redis() {
    let url = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());

    // unique key per run so parallel/repeated runs don't collide
    let suffix = format!("{}-{}", std::process::id(), now_nanos());
    let queue = format!("test:webhooks:{suffix}");

    let store = match RedisStore::connect(&url, queue.clone()).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("SKIP full_flow_against_redis: redis unreachable at {url}: {e}");
            return;
        }
    };

    let state = AppState {
        verifier: Arc::new(HmacSha256Verifier::new(SECRET.to_vec())),
        dedup: store.clone(),
        queue: store,
        // tiny TTL so leftover dedup keys expire on their own after the run
        id_field: "id".into(),
        dedup_ttl: Duration::from_secs(30),
    };

    // unique event id so a previous run's dedup key can't make this a duplicate
    let body = format!(r#"{{"id":"evt-{suffix}"}}"#).into_bytes();

    // 202 accepted + queued
    assert_eq!(
        post(state.clone(), &sign(&body), body.clone()).await,
        StatusCode::ACCEPTED
    );
    // 200 duplicate (idempotent)
    assert_eq!(
        post(state.clone(), &sign(&body), body.clone()).await,
        StatusCode::OK
    );
    // 401 bad signature
    assert_eq!(
        post(state.clone(), "sha256=deadbeef", body.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    // 400 idless JSON
    let no_id = br#"{"foo":"bar"}"#.to_vec();
    assert_eq!(
        post(state, &sign(&no_id), no_id).await,
        StatusCode::BAD_REQUEST
    );

    // the accepted payload actually landed on the Redis list (exactly once)
    let mut conn = redis::Client::open(url)
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let items: Vec<Vec<u8>> = conn.lrange(&queue, 0, -1).await.unwrap();
    assert_eq!(items, vec![body]);

    let _: () = conn.del(&queue).await.unwrap(); // cleanup
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}
