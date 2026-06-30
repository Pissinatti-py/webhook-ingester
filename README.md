# webhook-ingester

A tiny, high-throughput webhook front-end in Rust (axum + Redis). It sits in front of a
slower app (e.g. a FastAPI worker), **authenticates** each webhook, **drops duplicates**,
and **queues** the raw payload onto Redis for a worker to process at its own pace — so
provider retry storms and traffic spikes never hit your app server directly.

## Why

Webhook providers fan out bursts and retry aggressively. If they POST straight to your
application, a spike (or a provider replaying events) can knock it over. This service
absorbs the burst: it does the cheap, fast work synchronously (verify + dedup + enqueue,
all O(1)) and returns immediately, leaving the expensive processing to a downstream worker
that drains a Redis queue whenever it can.

## Architecture

```
                         ┌──────────────── webhook-ingester ────────────────┐
provider --POST /webhook-->  verify HMAC-SHA256  →  dedup (SET NX, TTL)  →  LPUSH  ──> Redis list ──> worker (BRPOP)
                         └───────────────────────────────────────────────────┘
                              401 bad sig        200 duplicate           202 queued
```

The code is split along SOLID seams so it's easy to extend and test:

| Module | Responsibility |
|--------|----------------|
| `signature.rs` | `Verifier` trait + `HmacSha256Verifier`. New signing scheme = new impl, no handler change. |
| `store.rs` | `DedupStore` + `EventQueue` traits, with `RedisStore` (prod) and `MemoryStore` (tests). |
| `handler.rs` | `ingest` handler — depends only on the traits, never on Redis directly. |
| `config.rs` | Environment config loading. |
| `lib.rs` | `app(state)` router builder, shared by `main.rs` and the tests. |
| `main.rs` | Bootstrap + graceful shutdown. |

Dependencies are injected into the handler via `AppState`, so swapping Redis for another
backend — or running the whole flow in-memory for a test — needs no change to the handler.

## Quickstart (Docker)

```bash
cp .env.example .env          # set WEBHOOK_SECRET to something real
docker compose up --build     # starts redis + ingester on :8080
```

The image is multi-stage and ships on `distroless/cc` (no shell, runs as nonroot, ~20MB).

## Run natively

```bash
export WEBHOOK_SECRET=topsecret          # required
export REDIS_URL=redis://127.0.0.1:6379  # optional
cargo run --release
```

## API

### `POST /webhook`
Body: the raw provider payload (JSON). Signature header: `x-signature` **or**
`x-hub-signature-256`, value `sha256=<hex>` (the bare hex form is also accepted). The
HMAC-SHA256 is computed over the raw request body with `WEBHOOK_SECRET`.

| Status | Meaning |
|--------|---------|
| `202 Accepted` | Verified, fresh, pushed onto the queue. |
| `200 OK` | Duplicate within the dedup window — accepted idempotently, not re-queued. |
| `401 Unauthorized` | Missing or invalid signature. |
| `400 Bad Request` | Body isn't JSON, or has no `EVENT_ID_FIELD`. |
| `500` | Redis error (check logs). |

### `GET /health`
Returns `200 ok`. Use it for load-balancer / k8s probes.

## Configuration

| Env | Default | Purpose |
|-----|---------|---------|
| `WEBHOOK_SECRET` | — (required) | HMAC key |
| `REDIS_URL` | `redis://127.0.0.1:6379` | Redis connection |
| `QUEUE_KEY` | `webhooks:incoming` | list payloads are pushed to |
| `EVENT_ID_FIELD` | `id` | JSON field used for dedup |
| `DEDUP_TTL_SECS` | `86400` | dedup window (seconds) |
| `BIND_ADDR` | `0.0.0.0:8080` | listen address |
| `RUST_LOG` | `info` | tracing filter |

## Consume from Python

```python
import json, redis
r = redis.Redis()
while True:
    _, payload = r.brpop("webhooks:incoming")   # blocking pop
    event = json.loads(payload)
    ...  # your existing handler
```

## Testing

```bash
cargo test            # unit tests run with NO Redis (in-memory backend);
                      # integration test uses REDIS_URL when reachable, else skips
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

- **Unit** (`src/*.rs`): HMAC verify, the four response paths driven through the real
  router against `MemoryStore` — no external services needed.
- **Integration** (`tests/integration.rs`): the same paths against a live `RedisStore`,
  asserting the payload lands on the list. Skips cleanly if Redis is down; CI provides one.

### Manual check

```bash
SECRET=topsecret BODY='{"id":"evt_1"}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | sed 's/.* //')
curl -i localhost:8080/webhook -H "x-signature: sha256=$SIG" -d "$BODY"   # 202
curl -i localhost:8080/webhook -H "x-signature: sha256=$SIG" -d "$BODY"   # 200 (duplicate)
```

### Load / stress

A self-contained harness (no `hey`/`wrk` needed) fires concurrent signed requests and
reports throughput:

```bash
WEBHOOK_SECRET=topsecret cargo run --release --example stress
# knobs: STRESS_URL, STRESS_N (default 20000), STRESS_CONCURRENCY (default 64)
```

Sample output:

```
firing 20000 requests @ concurrency 64 -> http://localhost:8080/webhook
done in 1.42s  (14085 req/s)
status histogram:
  202: 20000
```

## Design notes

- Redis **list** (`LPUSH`/`BRPOP`), not Streams — simplest durable queue. Switch to
  Streams/consumer-groups only if you need multiple competing consumers with acks.
- Dedup is best-effort within a TTL window, not exactly-once. Good enough for webhooks
  (providers already retry); add a permanent ledger only if a long replay is unacceptable.
- A single multiplexed Redis connection (no pool) — it pipelines concurrent requests fine.
- **Graceful shutdown**: on `SIGTERM`/`SIGINT` the server stops accepting and drains
  in-flight requests, so container rollouts don't drop a request mid-flight.
