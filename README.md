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
provider --POST /webhook-->  verify HMAC-SHA256  →  dedup + LPUSH (one atomic Lua script)  ──> Redis list ──> worker (BRPOP)
                         └───────────────────────────────────────────────────┘
                              401 bad sig        200 duplicate           202 queued
```

The code is split along SOLID seams so it's easy to extend and test:

| Module | Responsibility |
|--------|----------------|
| `signature.rs` | `Verifier` trait + `HmacSha256Verifier` and `StripeStyleVerifier`. New signing scheme = new impl, no handler change. |
| `store.rs` | `EventSink` trait (atomic backpressure+dedup+enqueue), with `RedisStore` (prod) and `MemoryStore` (tests). |
| `handler.rs` | ingest/`ready`/`metrics` handlers + per-provider routing — depend only on the traits, never on Redis directly. |
| `metrics.rs` | Hand-rolled Prometheus counters (zero deps). |
| `config.rs` | Environment config loading + `PROVIDERS_JSON` parsing. |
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

### `POST /webhook` · `POST /webhook/<provider>`
`/webhook` is the **default** provider (the `WEBHOOK_SECRET`/`QUEUE_KEY` config).
`/webhook/<provider>` selects a named provider from `PROVIDERS_JSON` (see below).

Body: the raw provider payload (JSON). Signature header: `x-signature` **or**
`x-hub-signature-256` (or a provider's own `sig_header`), value `sha256=<hex>` (the bare hex
form is also accepted). The HMAC-SHA256 is computed over the raw request body with the
provider's secret.

| Status | Meaning |
|--------|---------|
| `202 Accepted` | Verified, fresh, pushed onto the queue. |
| `200 OK` | Duplicate within the dedup window — accepted idempotently, not re-queued. |
| `401 Unauthorized` | Missing or invalid signature. |
| `400 Bad Request` | Body isn't JSON, or has no id field. |
| `404 Not Found` | Unknown provider name. |
| `413 Payload Too Large` | Body exceeds `MAX_BODY_BYTES`. |
| `503` | Queue full (`MAX_QUEUE_DEPTH`) or Redis timed out — retry later. |
| `500` | Redis error (check logs). |

### Multiple providers

Serve several sources (each with its own secret, queue, id field, signature header, and
scheme) from one process via `PROVIDERS_JSON`:

```json
{
  "github": {"secret": "...", "queue": "wh:gh", "sig_header": "x-hub-signature-256"},
  "stripe": {"secret": "whsec_...", "queue": "wh:stripe", "scheme": "stripe",
             "sig_header": "stripe-signature", "tolerance_secs": 300}
}
```

`scheme` is `hmac` (default) or `stripe` — the latter parses a `t=<unix>,v1=<hex>` header and
rejects timestamps outside `tolerance_secs`, which stops replays once the dedup window has
expired. All providers share one Redis connection; only the queue differs.

### `GET /health` · `GET /ready`
`/health` is a static liveness check (`200 ok`). `/ready` pings Redis: `200 ready` when the
backend is reachable, `503 not ready` otherwise — so k8s pulls the pod from rotation instead
of black-holing webhooks. Use `/ready` for the readiness probe, `/health` for liveness.

### `GET /metrics`
Prometheus text exposition of ingest outcome counters
(`webhook_ingest_total{result="accepted|duplicate|unauthorized|bad_request|server_error|timeout|queue_full"}`).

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
| `MAX_BODY_BYTES` | `262144` | request body cap (413 over limit) |
| `REDIS_TIMEOUT_MS` | `2000` | per-request Redis time-box (503 on stall) |
| `MAX_QUEUE_DEPTH` | `0` (off) | reject (503) when the queue is at/over this length |
| `PROVIDERS_JSON` | — (optional) | extra named providers (see [Multiple providers](#multiple-providers)) |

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
- Dedup + enqueue run as **one atomic Lua script** (`SET NX EX`, then `LPUSH` only if
  fresh). A fresh event can't be marked seen without also being queued, so there's no
  crash/error window that silently drops it — and it's a single round-trip, not two.
- A single multiplexed Redis connection (no pool) — it pipelines concurrent requests fine.
- **Graceful shutdown**: on `SIGTERM`/`SIGINT` the server stops accepting and drains
  in-flight requests, so container rollouts don't drop a request mid-flight.
- **Multi-provider** is config, not code: each provider is a `(Verifier, queue, id_field,
  sig_header)` tuple sharing the one Redis connection. A new signing scheme is a new
  `impl Verifier` (`StripeStyleVerifier` is the worked example) — the handler never changes.
- **Backpressure** (`MAX_QUEUE_DEPTH`) and the dedup/enqueue gate live in the *same* Lua
  script, so the length check is atomic with the push — no thundering-herd overshoot.
- **DoS guards**: `MAX_BODY_BYTES` caps buffering before the body is read; `REDIS_TIMEOUT_MS`
  keeps a stalled backend from turning the fast front door into the bottleneck (returns 503).
- **Observability**: `/metrics` counters are hand-rolled `AtomicU64`s — a metrics/exporter
  crate is a large dependency tree for ~7 counters. `413`s rejected by the body-limit layer
  bypass the handler and aren't counted (known blind spot).
