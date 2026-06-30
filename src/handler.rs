//! HTTP ingest handler. Depends only on the trait objects in `AppState`, so it's
//! oblivious to whether storage is Redis or in-memory and how signatures are computed.

use std::sync::Arc;
use std::time::Duration;

use axum::{body::Bytes, extract::State, http::HeaderMap, http::StatusCode};

use crate::signature::Verifier;
use crate::store::{DedupStore, EventQueue};

/// Everything the handler needs, injected at startup. `Clone` is cheap (Arc bumps).
#[derive(Clone)]
pub struct AppState {
    pub verifier: Arc<dyn Verifier>,
    pub dedup: Arc<dyn DedupStore>,
    pub queue: Arc<dyn EventQueue>,
    pub id_field: String,
    pub dedup_ttl: Duration,
}

/// `POST /webhook`: verify HMAC → extract dedup id → drop duplicates → enqueue.
///
/// `202` accepted & queued · `200` duplicate (idempotent) · `401` bad signature ·
/// `400` bad/idless JSON · `500` storage error.
pub async fn ingest(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let sig = headers
        .get("x-signature")
        .or_else(|| headers.get("x-hub-signature-256"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !st.verifier.verify(&body, sig) {
        return StatusCode::UNAUTHORIZED;
    }

    // Extract the dedup id from the JSON payload; reject unparseable/idless bodies.
    let id = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(v) => match v.get(&st.id_field).and_then(value_to_string) {
            Some(id) => id,
            None => return StatusCode::BAD_REQUEST,
        },
        Err(_) => return StatusCode::BAD_REQUEST,
    };

    match st.dedup.first_seen(&id, st.dedup_ttl).await {
        Ok(false) => return StatusCode::OK, // already seen, idempotent
        Ok(true) => {}
        Err(e) => {
            tracing::error!("dedup check failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    }

    match st.queue.enqueue(&body).await {
        Ok(()) => StatusCode::ACCEPTED,
        Err(e) => {
            tracing::error!("enqueue failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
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

    fn sign(body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(SECRET).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    fn state() -> (AppState, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::new());
        let st = AppState {
            verifier: Arc::new(HmacSha256Verifier::new(SECRET.to_vec())),
            dedup: store.clone(),
            queue: store.clone(),
            id_field: "id".into(),
            dedup_ttl: Duration::from_secs(60),
        };
        (st, store)
    }

    async fn post(st: AppState, sig: &str, body: &'static [u8]) -> StatusCode {
        let req = Request::post("/webhook")
            .header("x-signature", sig)
            .body(axum::body::Body::from(body))
            .unwrap();
        app(st).oneshot(req).await.unwrap().status()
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
        let (st, _) = state();
        let body = br#"{"id":"evt_1"}"#;
        assert_eq!(
            post(st.clone(), &sign(body), body).await,
            StatusCode::ACCEPTED
        );
        assert_eq!(post(st, &sign(body), body).await, StatusCode::OK);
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

    #[test]
    fn value_to_string_handles_string_number_and_rejects_others() {
        use serde_json::json;
        assert_eq!(value_to_string(&json!("abc")), Some("abc".into()));
        assert_eq!(value_to_string(&json!(42)), Some("42".into()));
        assert_eq!(value_to_string(&json!(true)), None);
        assert_eq!(value_to_string(&json!({"k": 1})), None);
    }
}
