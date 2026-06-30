//! HTTP handlers. Depend only on the trait objects in `AppState` (per-provider `Verifier` +
//! `EventSink`), so they're oblivious to whether storage is Redis or in-memory and how
//! signatures are computed.

use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
    http::StatusCode,
};

use crate::metrics::Metrics;
use crate::signature::Verifier;
use crate::store::{EventSink, Ingest};

/// One webhook source: how to authenticate it, where to queue it, and how to find its id.
pub struct Provider {
    pub verifier: Arc<dyn Verifier>,
    pub store: Arc<dyn EventSink>,
    pub id_field: String,
    /// Header to read the signature from; `None` => `x-signature` / `x-hub-signature-256`.
    pub sig_header: Option<String>,
}

/// Everything the handlers need, injected at startup. `Clone` is cheap (Arc bumps).
#[derive(Clone)]
pub struct AppState {
    pub providers: Arc<HashMap<String, Provider>>,
    pub dedup_ttl: Duration,
    pub redis_timeout: Duration,
    pub max_body: usize,
    pub max_queue_depth: u64,
    pub metrics: Arc<Metrics>,
}

/// `POST /webhook` — the default provider (legacy single-tenant config).
pub async fn ingest_default(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    dispatch(&st, "default", headers, body).await
}

/// `POST /webhook/:provider` — a named provider from `PROVIDERS_JSON`. `404` if unknown.
pub async fn ingest_named(
    State(st): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    dispatch(&st, &name, headers, body).await
}

async fn dispatch(st: &AppState, name: &str, headers: HeaderMap, body: Bytes) -> StatusCode {
    match st.providers.get(name) {
        Some(p) => process(st, p, headers, body).await,
        None => StatusCode::NOT_FOUND,
    }
}

/// verify HMAC → extract dedup id → atomically (backpressure + drop duplicates + enqueue).
///
/// `202` accepted & queued · `200` duplicate (idempotent) · `401` bad signature ·
/// `400` bad/idless JSON · `503` queue full or Redis timeout · `500` storage error.
async fn process(st: &AppState, p: &Provider, headers: HeaderMap, body: Bytes) -> StatusCode {
    let sig = match &p.sig_header {
        Some(h) => header_str(&headers, h),
        None => header_str(&headers, "x-signature")
            .or_else(|| header_str(&headers, "x-hub-signature-256")),
    };

    if !p.verifier.verify(&body, sig.unwrap_or("")) {
        st.metrics.unauthorized.fetch_add(1, Relaxed);
        return StatusCode::UNAUTHORIZED;
    }

    // Extract the dedup id from the JSON payload; reject unparseable/idless bodies.
    let id = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(v) => match v.get(&p.id_field).and_then(value_to_string) {
            Some(id) => id,
            None => {
                st.metrics.bad_request.fetch_add(1, Relaxed);
                return StatusCode::BAD_REQUEST;
            }
        },
        Err(_) => {
            st.metrics.bad_request.fetch_add(1, Relaxed);
            return StatusCode::BAD_REQUEST;
        }
    };

    // Dedup + enqueue commit atomically, time-boxed so a stalled Redis returns 503 (the
    // provider retries) instead of hanging the request.
    let op = p.store.ingest(&id, st.dedup_ttl, &body, st.max_queue_depth);
    match tokio::time::timeout(st.redis_timeout, op).await {
        Ok(Ok(Ingest::Queued)) => {
            st.metrics.accepted.fetch_add(1, Relaxed);
            StatusCode::ACCEPTED
        }
        Ok(Ok(Ingest::Duplicate)) => {
            st.metrics.duplicate.fetch_add(1, Relaxed);
            StatusCode::OK
        }
        Ok(Ok(Ingest::Full)) => {
            st.metrics.queue_full.fetch_add(1, Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        }
        Ok(Err(e)) => {
            tracing::error!("ingest failed: {e}");
            st.metrics.server_error.fetch_add(1, Relaxed);
            StatusCode::INTERNAL_SERVER_ERROR
        }
        Err(_) => {
            tracing::warn!("redis timeout after {:?}", st.redis_timeout);
            st.metrics.timeout.fetch_add(1, Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// `GET /ready` — readiness probe. Pings Redis (all providers share the connection), so k8s
/// pulls the pod from rotation when the backend is unreachable instead of black-holing
/// webhooks. `GET /health` stays a static liveness check.
pub async fn ready(State(st): State<AppState>) -> (StatusCode, &'static str) {
    match st.providers.get("default").map(|p| &p.store) {
        Some(store) if store.ping().await.is_ok() => (StatusCode::OK, "ready"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "not ready"),
    }
}

/// `GET /metrics` — Prometheus exposition of ingest outcome counters.
pub async fn metrics(State(st): State<AppState>) -> String {
    st.metrics.render()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn value_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app;
    use crate::signature::HmacSha256Verifier;
    use crate::store::MemoryStore;
    use axum::http::Request;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use tower::ServiceExt; // oneshot

    const SECRET: &[u8] = b"topsecret";

    fn sign_with(secret: &[u8], body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }
    fn sign(body: &[u8]) -> String {
        sign_with(SECRET, body)
    }

    fn provider(secret: &[u8], store: Arc<MemoryStore>) -> Provider {
        Provider {
            verifier: Arc::new(HmacSha256Verifier::new(secret.to_vec())),
            store,
            id_field: "id".into(),
            sig_header: None,
        }
    }

    fn state_from(providers: HashMap<String, Provider>) -> AppState {
        AppState {
            providers: Arc::new(providers),
            dedup_ttl: Duration::from_secs(60),
            redis_timeout: Duration::from_secs(5),
            max_body: 262_144,
            max_queue_depth: 0,
            metrics: Arc::new(Metrics::default()),
        }
    }

    fn state() -> (AppState, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::new());
        let mut providers = HashMap::new();
        providers.insert("default".into(), provider(SECRET, store.clone()));
        (state_from(providers), store)
    }

    async fn post_to(st: AppState, path: &str, sig: &str, body: &'static [u8]) -> StatusCode {
        let req = Request::post(path)
            .header("x-signature", sig)
            .body(axum::body::Body::from(body))
            .unwrap();
        app(st).oneshot(req).await.unwrap().status()
    }
    async fn post(st: AppState, sig: &str, body: &'static [u8]) -> StatusCode {
        post_to(st, "/webhook", sig, body).await
    }

    #[tokio::test]
    async fn accepts_and_queues() {
        let (st, store) = state();
        let body = br#"{"id":"evt_1"}"#;
        assert_eq!(post(st, &sign(body), body).await, StatusCode::ACCEPTED);
        assert_eq!(store.drain(), vec![body.to_vec()]);
    }

    #[tokio::test]
    async fn duplicate_is_idempotent() {
        let (st, store) = state();
        let body = br#"{"id":"evt_1"}"#;
        assert_eq!(
            post(st.clone(), &sign(body), body).await,
            StatusCode::ACCEPTED
        );
        assert_eq!(post(st, &sign(body), body).await, StatusCode::OK);
        // the duplicate must NOT have been queued a second time
        assert_eq!(store.drain(), vec![body.to_vec()]);
    }

    #[tokio::test]
    async fn bad_signature_rejected() {
        let (st, _) = state();
        let body = br#"{"id":"evt_1"}"#;
        assert_eq!(
            post(st, "sha256=deadbeef", body).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn idless_and_unparseable_rejected() {
        let (st, _) = state();
        let no_id = br#"{"foo":"bar"}"#;
        assert_eq!(
            post(st.clone(), &sign(no_id), no_id).await,
            StatusCode::BAD_REQUEST
        );
        let junk = br#"not json"#;
        assert_eq!(post(st, &sign(junk), junk).await, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn routes_to_named_provider_and_isolates_secrets() {
        let gh = Arc::new(MemoryStore::new());
        let stripe = Arc::new(MemoryStore::new());
        let mut providers = HashMap::new();
        providers.insert("github".into(), provider(b"gh-secret", gh.clone()));
        providers.insert("stripe".into(), provider(b"stripe-secret", stripe.clone()));
        let st = state_from(providers);

        let body = br#"{"id":"evt_1"}"#;
        // signed for github, sent to stripe -> rejected
        assert_eq!(
            post_to(
                st.clone(),
                "/webhook/stripe",
                &sign_with(b"gh-secret", body),
                body
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        // signed for github, sent to github -> accepted, lands on github's queue only
        assert_eq!(
            post_to(
                st.clone(),
                "/webhook/github",
                &sign_with(b"gh-secret", body),
                body
            )
            .await,
            StatusCode::ACCEPTED
        );
        // unknown provider -> 404
        assert_eq!(
            post_to(st, "/webhook/nope", &sign_with(b"gh-secret", body), body).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(gh.drain(), vec![body.to_vec()]);
        assert!(stripe.drain().is_empty());
    }

    #[tokio::test]
    async fn oversized_body_rejected() {
        let (mut st, _) = state();
        st.max_body = 16; // shrink for the test
        let big = vec![b'x'; 1024];
        let req = Request::post("/webhook")
            .header("x-signature", "sha256=00")
            .body(axum::body::Body::from(big))
            .unwrap();
        let status = app(st).oneshot(req).await.unwrap().status();
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn metrics_endpoint_counts_outcomes() {
        let (st, _) = state();
        let body = br#"{"id":"m1"}"#;
        let _ = post(st.clone(), &sign(body), body).await; // accepted
        let _ = post(st.clone(), &sign(body), body).await; // duplicate
        let _ = post(st.clone(), "sha256=bad", body).await; // unauthorized

        let req = Request::get("/metrics")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app(st).oneshot(req).await.unwrap();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains(r#"webhook_ingest_total{result="accepted"} 1"#));
        assert!(text.contains(r#"webhook_ingest_total{result="duplicate"} 1"#));
        assert!(text.contains(r#"webhook_ingest_total{result="unauthorized"} 1"#));
    }

    #[tokio::test]
    async fn ready_ok_with_memory_store() {
        let (st, _) = state();
        let req = Request::get("/ready")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(app(st).oneshot(req).await.unwrap().status(), StatusCode::OK);
    }

    #[test]
    fn value_to_string_handles_string_number_and_rejects_others() {
        use serde_json::json;
        assert_eq!(value_to_string(&json!("abc")), Some("abc".into()));
        assert_eq!(value_to_string(&json!(42)), Some("42".into()));
        assert_eq!(value_to_string(&json!(true)), None);
        assert_eq!(value_to_string(&json!({"k": 1})), None);
    }
}
