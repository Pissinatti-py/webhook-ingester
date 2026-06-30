//! Storage seam. One narrow trait — `EventSink` — that depends on the trait, not on Redis
//! directly (Dependency Inversion). `RedisStore` is production; `MemoryStore` is a real
//! second implementation that proves the abstraction and lets unit tests run without Redis.
//!
//! Why one trait and not separate dedup/enqueue traits: the two must commit *atomically*.
//! If the "seen" mark committed but the enqueue didn't (a crash or Redis error between
//! them), the event would be marked seen yet never queued — lost forever, since the
//! provider's retry now reads as a duplicate. You can't make two independent backends
//! atomic, so the operation that must be atomic *is* the interface.
//!
//! ponytail: one trait, two impls. Don't add a third backend speculatively.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use redis::Script;

/// Outcome of an ingest attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Ingest {
    /// Fresh event, pushed onto the queue.
    Queued,
    /// Already seen within the dedup window — not re-queued.
    Duplicate,
    /// Queue is at/over `max_depth` (worker fell behind) — rejected, provider should retry.
    Full,
}

/// Atomic ingest: optionally reject when the queue is full, then mark `id` seen for `ttl`
/// and — only if it was fresh — enqueue `payload`.
#[async_trait]
pub trait EventSink: Send + Sync {
    async fn ingest(
        &self,
        id: &str,
        ttl: Duration,
        payload: &[u8],
        max_depth: u64,
    ) -> anyhow::Result<Ingest>;

    /// Liveness of the backing store, for the readiness probe.
    async fn ping(&self) -> anyhow::Result<()>;
}

/// Redis-backed store. Shares one multiplexed connection (it pipelines concurrent requests
/// fine). Dedup + enqueue run as one Lua script so they commit atomically (see module docs).
#[derive(Clone)]
pub struct RedisStore {
    conn: redis::aio::MultiplexedConnection,
    queue: String,
}

/// Backpressure + dedup + enqueue, atomically:
/// `-1` queue full · `1` fresh+queued · `0` duplicate. One round-trip.
static INGEST: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r#"
        if tonumber(ARGV[3]) > 0 and redis.call('LLEN', KEYS[2]) >= tonumber(ARGV[3]) then
            return -1
        end
        if redis.call('SET', KEYS[1], 1, 'NX', 'EX', ARGV[1]) then
            redis.call('LPUSH', KEYS[2], ARGV[2])
            return 1
        end
        return 0
        "#,
    )
});

impl RedisStore {
    pub async fn connect(url: &str, queue: String) -> anyhow::Result<Self> {
        let conn = redis::Client::open(url)?
            .get_multiplexed_async_connection()
            .await?;
        Ok(Self { conn, queue })
    }

    /// Cheap clone bound to a different queue (shares the multiplexed connection). Used to
    /// give each provider its own queue without opening a connection per provider.
    pub fn with_queue(&self, queue: String) -> Self {
        Self {
            conn: self.conn.clone(),
            queue,
        }
    }
}

#[async_trait]
impl EventSink for RedisStore {
    async fn ingest(
        &self,
        id: &str,
        ttl: Duration,
        payload: &[u8],
        max_depth: u64,
    ) -> anyhow::Result<Ingest> {
        let code: i64 = INGEST
            .key(format!("dedup:{id}"))
            .key(&self.queue)
            .arg(ttl.as_secs())
            .arg(payload)
            .arg(max_depth)
            .invoke_async(&mut self.conn.clone())
            .await?;
        Ok(match code {
            1 => Ingest::Queued,
            -1 => Ingest::Full,
            _ => Ingest::Duplicate,
        })
    }

    async fn ping(&self) -> anyhow::Result<()> {
        let _: () = redis::cmd("PING")
            .query_async(&mut self.conn.clone())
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
impl EventSink for MemoryStore {
    async fn ingest(
        &self,
        id: &str,
        _ttl: Duration,
        payload: &[u8],
        max_depth: u64,
    ) -> anyhow::Result<Ingest> {
        // Hold the queue lock across the dedup check so the whole op is atomic, mirroring
        // the Lua script. ponytail: simple coarse lock; a test backend has no throughput
        // concern that would justify finer locking.
        let mut queue = self.queue.lock().unwrap();
        if max_depth > 0 && queue.len() as u64 >= max_depth {
            return Ok(Ingest::Full);
        }
        if self.seen.lock().unwrap().insert(id.to_string()) {
            queue.push(payload.to_vec());
            Ok(Ingest::Queued)
        } else {
            Ok(Ingest::Duplicate)
        }
    }

    async fn ping(&self) -> anyhow::Result<()> {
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
        assert_eq!(
            s.ingest("a", ttl, b"a-body", 0).await.unwrap(),
            Ingest::Queued
        );
        assert_eq!(
            s.ingest("a", ttl, b"a-body", 0).await.unwrap(),
            Ingest::Duplicate // dup -> NOT queued
        );
        assert_eq!(
            s.ingest("b", ttl, b"b-body", 0).await.unwrap(),
            Ingest::Queued
        );

        // only the two fresh events are on the queue; the duplicate added nothing
        assert_eq!(s.drain(), vec![b"a-body".to_vec(), b"b-body".to_vec()]);
        assert!(s.drain().is_empty()); // drained
    }

    #[tokio::test]
    async fn memory_backpressure_rejects_when_full() {
        let s = MemoryStore::new();
        let ttl = Duration::from_secs(60);
        // cap of 1: first fresh event queues, the next is rejected as Full
        assert_eq!(s.ingest("a", ttl, b"x", 1).await.unwrap(), Ingest::Queued);
        assert_eq!(s.ingest("b", ttl, b"y", 1).await.unwrap(), Ingest::Full);
        assert_eq!(s.drain(), vec![b"x".to_vec()]);
    }
}
