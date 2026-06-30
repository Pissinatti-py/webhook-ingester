//! Runtime configuration, loaded once from the environment (Single Responsibility).

use std::env;
use std::time::Duration;

pub struct Config {
    pub redis_url: String,
    pub secret: Vec<u8>,
    pub queue: String,
    pub id_field: String,
    pub dedup_ttl: Duration,
    pub bind: String,
}

impl Config {
    /// Reads config from env. Panics only on a missing `WEBHOOK_SECRET` — everything
    /// else has a sensible default.
    pub fn from_env() -> Self {
        Self {
            redis_url: env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into()),
            secret: env::var("WEBHOOK_SECRET")
                .expect("WEBHOOK_SECRET must be set")
                .into_bytes(),
            queue: env::var("QUEUE_KEY").unwrap_or_else(|_| "webhooks:incoming".into()),
            id_field: env::var("EVENT_ID_FIELD").unwrap_or_else(|_| "id".into()),
            dedup_ttl: Duration::from_secs(
                env::var("DEDUP_TTL_SECS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(86_400),
            ),
            bind: env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into()),
        }
    }
}
