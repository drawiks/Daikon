# Daikon

[![CI](https://github.com/drawiks/Daikon/actions/workflows/ci.yml/badge.svg)](https://github.com/drawiks/Daikon/actions/workflows/ci.yml)

High-performance Redis-compatible in-memory key-value store written in Rust.

## Status (Phase 6 — Unique Features)

- RESP2 protocol: parser + encoder, inline commands, pipelining
- Sharded concurrent storage (DashMap) with lazy + active expiration
- Strict typing: `WRONGTYPE` on cross-type access, empty-container keys auto-removed
- Strings: `PING`, `ECHO`, `SET` (NX/XX/EX/PX/KEEPTTL), `GET`, `STRLEN`, `DEL`, `EXISTS`, `EXPIRE`, `PEXPIRE`, `TTL`, `PTTL`, `PERSIST`, `TYPE`, `INCR`, `DECR`, `INCRBY`, `DECRBY`, `DBSIZE`, `FLUSHDB`, `FLUSHALL`
- Lists: `LPUSH`, `RPUSH`, `LPOP`, `RPOP`, `LLEN`, `LRANGE`, `LINDEX`, `LSET`, `LTRIM`, `LPOS`, `LMOVE`, `RPOPLPUSH`
- Hashes: `HSET`, `HSETNX`, `HGET`, `HMGET`, `HDEL`, `HEXISTS`, `HLEN`, `HGETALL`, `HKEYS`, `HVALS`, `HSTRLEN`, `HINCRBY`, `HINCRBYFLOAT`
- Sets: `SADD`, `SREM`, `SMEMBERS`, `SISMEMBER`, `SMISMEMBER`, `SCARD`, `SRANDMEMBER`, `SPOP`, `SUNION`, `SINTER`, `SDIFF`, `SUNIONSTORE`, `SINTERSTORE`, `SDIFFSTORE`
- Sorted sets: `ZADD` (NX/XX/GT/LT/CH/INCR), `ZSCORE`, `ZMSCORE`, `ZRANK`, `ZREVRANK`, `ZCARD`, `ZREM`, `ZINCRBY`, `ZPOPMIN`, `ZPOPMAX`, `ZCOUNT`, `ZRANGE`, `ZREVRANGE`, `ZRANGEBYSCORE`
- Bitmaps: `SETBIT`, `GETBIT`, `BITCOUNT` (BYTE/BIT), `BITOP`, `BITPOS` (BYTE/BIT)
- Streams (minimal): `XADD` (explicit/`*`/`ms-*` IDs, MAXLEN/MINID), `XLEN`, `XRANGE`, `XREVRANGE`, `XREAD` (non-blocking, COUNT), `XDEL`, `XTRIM`
- Persistence: forkless RDB v2 (`SAVE`/`BGSAVE`/`LASTSAVE`, save-points, CRC32 records, corrupt snapshot refuses startup) + AOF (`appendfsync` always/everysec/no, relative TTLs journaled as absolute `PEXPIREAT`, torn tail truncated, `BGREWRITEAOF` + auto-rewrite)
- Crash recovery: SIGKILL-tested (201 keys + TTL survive `kill -9` + restart)
- Concurrency: per-command atomicity via sharded entry guards (no lost
  updates under parallel INCRBY — stress-tested); global RwLock makes
  `MULTI`/`EXEC` and Lua/WASM scripts atomic without a transaction manager
- Pub/Sub: `SUBSCRIBE`, `UNSUBSCRIBE`, `PSUBSCRIBE`, `PUNSUBSCRIBE`, `PUBLISH`, `PUBSUB`, `QUIT`, array-form `PING` in subscribe mode
- Transactions: `MULTI`, `EXEC` (incl. `EXECABORT` on queue-time errors), `DISCARD`, `WATCH`/`UNWATCH` (fingerprint-based, zero hot-path cost)
- Blocking: `BLPOP`, `BRPOP`, `BLMOVE`, `BRPOPLPUSH`, `BZPOPMIN`, `BZPOPMAX`, `XREAD` with `BLOCK` (missed-wakeup-free registry, empty timeout → nil array like Valkey)
- Lua 5.4 (vendored): `EVAL`, `EVALSHA`, `SCRIPT LOAD/EXISTS/FLUSH`, `redis.call`/`redis.pcall`, `redis.status_reply`, `KEYS`/`ARGV`, SHA1 auto-cache, instruction budget against infinite loops
- Observability: `INFO`, `SLOWLOG`, `CLIENT`, `CONFIG`, `SELECT`, `RESET`, `HELLO`, `KEYS`
- Security: TLS listener (rustls), `AUTH`/`ACL` users, `requirepass`, aclfile, protected mode
- Cluster (minimal): static slots, `CLUSTER INFO/NODES/SLOTS/SHARDS`, `MOVED`/`CROSSSLOT`
- **Vector search**: `VADD`/`VSIM`/`VDEL`/`VDIM`/`VCARD` (cosine, HNSW index for large sets, exact rerank)
- **JSON**: `JSON.SET`/`JSON.GET`/`JSON.DEL`/`JSON.TYPE` (single-path: `$`, `$.a.b`, `$[0]`, `$["a b"]`)
- **Time-series**: `TS.CREATE`/`TS.ADD`/`TS.RANGE`/`TS.MRANGE` (AVG/MIN/MAX/SUM/COUNT downsampling, label filter)
- **Secondary indexes**: `INDEX.CREATE`/`DROP`/`SEARCH`/`LIST` (hash field → keys, live-maintained)
- **PITR**: `BACKUP`/`RESTORE` (named or timestamped, rollback on corrupt file)
- **WASM**: `EVALWASM` (wasmi, fuel-metered, `env.db_get`/`env.db_set` host ABI)
- **Modules**: `MODULE LIST` (built-in feature modules), `MODULE LOAD` honestly refused
- jemalloc, tokio multi-threaded runtime, mold linker
- Docker image (distroless), CI

## Benchmarks (valkey-benchmark, 20 conns, no pipeline, release)

| Command | rps |
|---|---|
| SET / GET | ~137K / ~145K |
| LPUSH / RPUSH / LPOP | ~148K / ~148K / ~142K |
| HSET | ~154K |
| SADD / SPOP | ~155K / ~146K |
| ZADD | ~150K |
| LRANGE_100 / _500 | ~87K / ~27K |
| SET/GET pipelined (Python client) | ~1.2M / ~1.1M |

## Persistence benchmarks (SET, 20 conns, release)

| `appendfsync` | rps | overhead |
|---|---|---|
| `no` | ~140K | — |
| `everysec` (default) | ~146K | ~0 |
| `always` | ~108K | −25% (fsync per write) |

## Persistence model

- RDB (`dump.rdb`): versioned envelope, bincode records, CRC32 per record,
  tmp + fsync + atomic rename. Fuzzy snapshot (concurrent writes may
  interleave) — no fork, no CoW stalls.
- AOF (`appendonly.aof`): canonical RESP journal, background writer task,
  group commit on `everysec`. Restart order: RDB base, then AOF tail.
- Differences from Redis (deliberate): torn AOF tail is truncated with a
  warning instead of refusing startup; RDB format is Daikon-specific
  (protocol-level compatibility only).

LRANGE scales with reply bytes (per-element rate rises 7.9M → 12.5M els/s and
plateaus) — at parity with Valkey 8.1 on the same hardware (within ±5%).
The single-threaded benchmark client saturates its own core parsing large
replies; two parallel clients double total throughput.

## CI

Every push/PR runs 12 jobs (`.github/workflows/ci.yml`); all data lands in the
run's job summary and as artifacts:

| Job | What it produces |
|---|---|
| `fmt`, `clippy`, `doc` | `rustfmt --check`, `-D warnings` lints, rustdoc `-D warnings` |
| `test` (stable + MSRV 1.88) | unit, integration, proptest (256 cases/property), concurrency stress |
| `coverage` | line coverage % + `coverage-lcov` artifact (currently ~81%) |
| `build` | release binary artifact reused by the data jobs |
| `bench` | Daikon vs Valkey rps / p99 / ratio tables, plain and pipelined (`-P 16`), JSON artifact |
| `memory` | RSS per key vs Valkey for strings, 100-byte strings, hashes, lists, sets |
| `differential` | 163-command corpus compared byte-exactly against Valkey 8.1 (built from source, cached) |
| `size` | binary size + `cargo-bloat` top crates |
| `audit` | RustSec advisories (`cargo audit`) |
| `docker` | image build + `AUTH`/`PING` smoke test |

Nightly (`.github/workflows/nightly.yml`): `cargo-fuzz` targets (`fuzz_parse`,
`fuzz_rdb`, `fuzz_aof`, 10 min each, crash artifacts), the whole test suite
under AddressSanitizer, and 3-iteration benchmark medians kept as 90-day
artifacts. The first nightly run found a real DoS: RESP3 null `_` parsed
without consuming bytes, so `%<huge>\r\n_` looped forever — see
`resp3_null_consumes_and_cannot_stall`.

Benchmarks are ratios against Valkey measured in the same job, on the same
runner: absolute rps varies with runner load (57K–130K observed), the ratio
stays in the 0.7–1.0 range. Run `scripts/bench-suite.sh` locally for your own
numbers.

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

1. ~~Core engine: strings + TTL~~ (done)
2. ~~Data types: lists, sets, hashes, sorted sets, streams~~ (done; deferred: consumer groups, ZUNIONSTORE/ZINTERSTORE, ZRANDMEMBER, geospatial, SCAN family)
3. ~~Persistence: forkless RDB + AOF~~ (done; deferred: hybrid RDB+AOF manifest, point-in-time BGSAVE, zstd)
4. ~~Pub/Sub, transactions (MULTI/EXEC), Lua, blocking ops~~ (done; deferred: keyspace notifications, `redis.error_reply`, `redis.replicate_commands`, stream consumer groups)
5. ~~TLS, ACL, eviction policies~~ (done; deferred: ACL key/channel patterns — users without key rules can access keys, `CONFIG GET requirepass` reports `<set>`), cluster mode (minimal: static sharding with `CLUSTER INFO/NODES/SLOTS/SHARDS` + `MOVED`/`CROSSSLOT`; no gossip/failover/migration, SCAN/KEYS/FLUSH stay node-local)
6. ~~Unique features~~ (done: vector search with HNSW, JSON, time-series, secondary indexes, PITR, WASM scripts, modules API. Deferred: HNSW tuning, full JSONPath, series retention, composite indexes, WASI/module cache, tiered storage, Redis Modules C API)
7. Future: replication (master/replica), tiered storage, multi-shard cluster with gossip