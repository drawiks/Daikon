# Daikon

High-performance Redis-compatible in-memory key-value store written in Rust.

## Status (Phase 1 — Core Engine)

- RESP2 protocol: parser + encoder, inline commands, pipelining
- Sharded concurrent storage (DashMap) with lazy + active expiration
- Commands: `PING`, `ECHO`, `SET` (NX/XX/EX/PX/KEEPTTL), `GET`, `DEL`, `EXISTS`, `EXPIRE`, `PEXPIRE`, `TTL`, `PTTL`, `PERSIST`, `TYPE`, `INCR`, `DECR`, `INCRBY`, `DECRBY`, `DBSIZE`, `FLUSHDB`, `FLUSHALL`
- jemalloc, tokio multi-threaded runtime
- Docker image (distroless), CI

## Run

```bash
cargo run --release --bin daikon-server -- --port 6379
# or
docker build -t daikon . && docker run -p 6379:6379 daikon
```

Connect with any Redis client:

```bash
printf 'SET key value\r\nGET key\r\n' | nc localhost 6379
```

## CLI / Env

| Option | Env | Default |
|--------|-----|---------|
| `--bind` | `DAIKON_BIND` | `0.0.0.0` |
| `--port` | `DAIKON_PORT` | `6379` |
| `--log-level` | `DAIKON_LOG_LEVEL` | `info` |

## Workspace

- `daikon-protocol` — RESP2/RESP3 frames, streaming parser, encoder
- `daikon-core` — sharded storage engine, values, TTL/expiry
- `daikon-server` — binary: TCP listener, connection handling, command dispatch

## Roadmap

1. ~~Core engine: strings + TTL~~ (in progress)
2. Data types: lists, sets, hashes, sorted sets, streams
3. Persistence: forkless RDB snapshots + AOF with fsync policies
4. Pub/Sub, transactions (MULTI/EXEC), Lua
5. TLS, ACL, eviction policies, cluster mode
6. Unique features: vector search, tiered storage, WASM scripting