//! Runtime configuration, loaded once from the environment (Single Responsibility).
//!
//! Config here is pure data — no axum/store/verifier types. `main.rs` turns each
//! [`RawProvider`] into a live `Provider` (connection + verifier). Keeps this module
//! dependency-light and unit-testable.

use std::env;
use std::time::Duration;

/// One configured webhook source: its own secret, queue, id field, signature header and
/// scheme. The `default` provider is built from the legacy single-tenant env vars; extra
/// named providers come from `PROVIDERS_JSON`.
pub struct RawProvider {
    pub name: String,
    pub secret: Vec<u8>,
    pub queue: String,
    pub id_field: String,
    /// Header to read the signature from. `None` => the default `x-signature` /
    /// `x-hub-signature-256` fallback.
    pub sig_header: Option<String>,
    /// `"hmac"` (default) or `"stripe"` (timestamp-tolerant replay protection).
    pub scheme: String,
    /// Replay window for the `stripe` scheme, in seconds.
    pub tolerance_secs: u64,
}

pub struct Config {
    pub redis_url: String,
    pub dedup_ttl: Duration,
    pub bind: String,
    pub max_body: usize,
    pub redis_timeout: Duration,
    pub max_queue_depth: u64,
    pub providers: Vec<RawProvider>,
}

impl Config {
    /// Reads config from env. Panics on a missing `WEBHOOK_SECRET` or malformed
    /// `PROVIDERS_JSON` — everything else has a sensible default.
    pub fn from_env() -> Self {
        let mut providers = vec![RawProvider {
            name: "default".into(),
            secret: env::var("WEBHOOK_SECRET")
                .expect("WEBHOOK_SECRET must be set")
                .into_bytes(),
            queue: env::var("QUEUE_KEY").unwrap_or_else(|_| "webhooks:incoming".into()),
            id_field: env::var("EVENT_ID_FIELD").unwrap_or_else(|_| "id".into()),
            sig_header: None,
            scheme: "hmac".into(),
            tolerance_secs: 300,
        }];
        if let Ok(json) = env::var("PROVIDERS_JSON") {
            providers.extend(parse_providers(&json));
        }

        Self {
            redis_url: env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into()),
            dedup_ttl: Duration::from_secs(parse_or("DEDUP_TTL_SECS", 86_400)),
            bind: env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into()),
            max_body: parse_or("MAX_BODY_BYTES", 262_144) as usize,
            redis_timeout: Duration::from_millis(parse_or("REDIS_TIMEOUT_MS", 2_000)),
            max_queue_depth: parse_or("MAX_QUEUE_DEPTH", 0),
            providers,
        }
    }
}

fn parse_or(key: &str, default: u64) -> u64 {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Manual parse of `PROVIDERS_JSON` (a JSON object of name -> provider). `serde_json` is
/// already a dependency; hand-parsing ~5 fields avoids pulling in serde-derive. Panics on
/// malformed input so a bad deploy fails fast at startup.
fn parse_providers(json: &str) -> Vec<RawProvider> {
    let obj = serde_json::from_str::<serde_json::Value>(json)
        .expect("PROVIDERS_JSON must be valid JSON")
        .as_object()
        .cloned()
        .expect("PROVIDERS_JSON must be a JSON object");

    obj.into_iter()
        .map(|(name, v)| {
            let str_field = |k: &str| v.get(k).and_then(|s| s.as_str());
            let secret = str_field("secret")
                .unwrap_or_else(|| panic!("provider {name:?}: missing string \"secret\""))
                .as_bytes()
                .to_vec();
            let queue = str_field("queue")
                .unwrap_or_else(|| panic!("provider {name:?}: missing string \"queue\""))
                .to_string();
            RawProvider {
                name,
                secret,
                queue,
                id_field: str_field("id_field").unwrap_or("id").to_string(),
                sig_header: str_field("sig_header").map(String::from),
                scheme: str_field("scheme").unwrap_or("hmac").to_string(),
                tolerance_secs: v
                    .get("tolerance_secs")
                    .and_then(|s| s.as_u64())
                    .unwrap_or(300),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_providers_with_defaults() {
        let json = r#"{
            "github": {"secret":"s1","queue":"q1"},
            "stripe": {"secret":"s2","queue":"q2","id_field":"event_id","sig_header":"stripe-signature","scheme":"stripe","tolerance_secs":120}
        }"#;
        let mut ps = parse_providers(json);
        ps.sort_by(|a, b| a.name.cmp(&b.name));

        assert_eq!(ps[0].name, "github");
        assert_eq!(ps[0].queue, "q1");
        assert_eq!(ps[0].id_field, "id"); // default
        assert_eq!(ps[0].scheme, "hmac"); // default
        assert!(ps[0].sig_header.is_none());

        assert_eq!(ps[1].name, "stripe");
        assert_eq!(ps[1].id_field, "event_id");
        assert_eq!(ps[1].sig_header.as_deref(), Some("stripe-signature"));
        assert_eq!(ps[1].scheme, "stripe");
        assert_eq!(ps[1].tolerance_secs, 120);
    }
}
