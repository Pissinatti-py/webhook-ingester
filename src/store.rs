//! Storage seams. Two narrow traits (Interface Segregation) so a backend can implement
//! only what it needs, and the handler depends on the traits — not on Redis directly
//! (Dependency Inversion). `RedisStore` is production; `MemoryStore` is a real second
//! implementation that proves the abstraction and lets unit tests run without Redis.
//!
//! ponytail: these traits are a deliberate demo/SOLID choice, kept honest by having two
//! implementations and the Redis-free test path. Don't add a third backend speculatively.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use redis::AsyncCommands;

/// Idempotency gate: returns `true` the first time an event id is seen within `ttl`,
/// `false` for duplicates inside the window.
#[async_trait]
pub trait DedupStore: Send + Sync {
    async fn first_seen(&self, id: &str, ttl: Duration) -> anyhow::Result<bool>;
}

/// Durable hand-off to the downstream worker.
#[async_trait]
pub trait EventQueue: Send + Sync {
    async fn enqueue(&self, payload: &[u8]) -> anyhow::Result<()>;
}

/// Redis-backed store: `SET dedup:<id> NX EX ttl` for dedup, `LPUSH queue` for the queue.
/// Shares one multiplexed connection (it pipelines concurrent requests fine).
#[derive(Clone)]
pub struct RedisStore {
    conn: redis::aio::MultiplexedConnection,
    queue: String,
}

impl RedisStore {
    pub async fn connect(url: &str, queue: String) -> anyhow::Result<Self> {
        let conn = redis::Client::open(url)?
            .get_multiplexed_async_connection()
            .await?;
        Ok(Self { conn, queue })
    }
}

#[async_trait]
impl DedupStore for RedisStore {
    async fn first_seen(&self, id: &str, ttl: Duration) -> anyhow::Result<bool> {
        // SET dedup:<id> 1 NX EX ttl — first writer gets Some("OK"), duplicates get nil.
        let res: Option<String> = redis::cmd("SET")
            .arg(format!("dedup:{id}"))
            .arg(1)
            .arg("NX")
            .arg("EX")
            .arg(ttl.as_secs())
            .query_async(&mut self.conn.clone())
            .await?;
        Ok(res.is_some())
    }
}

#[async_trait]
impl EventQueue for RedisStore {
    async fn enqueue(&self, payload: &[u8]) -> anyhow::Result<()> {
        self.conn
            .clone()
            .lpush::<_, _, ()>(&self.queue, payload)
            .await?;
        Ok(())
    }
}

/// In-memory store for tests. Ignores TTL (process-lifetime dedup is enough for a test).
#[derive(Default)]
pub struct MemoryStore {
    seen: Mutex<HashSet<String>>,
    queue: Mutex<Vec<Vec<u8>>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test helper: payloads enqueued so far, newest last.
    pub fn drain(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.queue.lock().unwrap())
    }
}

#[async_trait]
impl DedupStore for MemoryStore {
    async fn first_seen(&self, id: &str, _ttl: Duration) -> anyhow::Result<bool> {
        Ok(self.seen.lock().unwrap().insert(id.to_string()))
    }
}

#[async_trait]
impl EventQueue for MemoryStore {
    async fn enqueue(&self, payload: &[u8]) -> anyhow::Result<()> {
        self.queue.lock().unwrap().push(payload.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_dedup_and_enqueue() {
        let s = MemoryStore::new();
        let ttl = Duration::from_secs(60);
        assert!(s.first_seen("a", ttl).await.unwrap()); // first time
        assert!(!s.first_seen("a", ttl).await.unwrap()); // duplicate
        assert!(s.first_seen("b", ttl).await.unwrap()); // different id

        s.enqueue(b"payload").await.unwrap();
        assert_eq!(s.drain(), vec![b"payload".to_vec()]);
        assert!(s.drain().is_empty()); // drained
    }
}
