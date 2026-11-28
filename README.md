# Daikon

[![CI](https://github.com/drawiks/Daikon/actions/workflows/ci.yml/badge.svg)](https://github.com/drawiks/Daikon/actions/workflows/ci.yml)

Redis-compatible in-memory key-value store. Single binary, no external services.

## Build and run

```bash
cargo build --release --bin daikon-server
./target/release/daikon-server --port 6379
```

```bash
docker build -t daikon .
docker run -p 6379:6379 daikon --requirepass secret
```

Protected mode is on by default: without `--requirepass` or a loopback
`--bind`, remote connections are refused.

Toolchain is pinned in `rust-toolchain.toml` (nightly-2026-11-26,
1.102.0-nightly). Stable Rust is not supported.

## Configuration

CLI flags, or the matching `DAIKON_*` environment variables. `--help` lists all.

| Flag | Default |
|---|---|
| `--bind` | `0.0.0.0` |
| `--port` | `6379` |
| `--dir` | `./` |
| `--dbfilename` | `dump.rdb` |
| `--save` | `3600:1,300:100,60:10000` (`""` disables) |
| `--appendonly` | off |
| `--appendfsync` | `everysec` (`always`, `no`) |
| `--maxmemory` | `0` (unlimited) |
| `--maxmemory-policy` | `noeviction` |
| `--requirepass` | empty |
| `--aclfile` | empty |
| `--tls-port`, `--tls-cert-file`, `--tls-key-file` | off |
| `--cluster-enabled`, `--cluster-slots`, `--cluster-peers` | off, `0-16383`, empty |

## Commands

129 commands, RESP2 (RESP3 `%` maps for `HELLO`).

| Group | Commands |
|---|---|
| Strings | `SET` `GET` `STRLEN` `INCR` `DECR` `INCRBY` `DECRBY` |
| Generic | `DEL` `EXISTS` `EXPIRE` `PEXPIRE` `EXPIREAT` `PEXPIREAT` `TTL` `PTTL` `PERSIST` `TYPE` `KEYS` `DBSIZE` `FLUSHDB` `FLUSHALL` |
| Lists | `LPUSH` `RPUSH` `LPOP` `RPOP` `LLEN` `LRANGE` `LINDEX` `LSET` `LTRIM` `LPOS` `LMOVE` `RPOPLPUSH` `BLPOP` `BRPOP` `BLMOVE` `BRPOPLPUSH` |
| Hashes | `HSET` `HSETNX` `HGET` `HMGET` `HDEL` `HEXISTS` `HLEN` `HGETALL` `HKEYS` `HVALS` `HSTRLEN` `HINCRBY` `HINCRBYFLOAT` |
| Sets | `SADD` `SREM` `SMEMBERS` `SISMEMBER` `SMISMEMBER` `SCARD` `SRANDMEMBER` `SPOP` `SUNION` `SINTER` `SDIFF` `SUNIONSTORE` `SINTERSTORE` `SDIFFSTORE` |
| Sorted sets | `ZADD` `ZSCORE` `ZMSCORE` `ZRANK` `ZREVRANK` `ZCARD` `ZREM` `ZINCRBY` `ZPOPMIN` `ZPOPMAX` `ZCOUNT` `ZRANGE` `ZREVRANGE` `ZRANGEBYSCORE` `BZPOPMIN` `BZPOPMAX` |
| Bitmaps | `SETBIT` `GETBIT` `BITCOUNT` `BITOP` `BITPOS` |
| Streams | `XADD` `XLEN` `XRANGE` `XREVRANGE` `XREAD` `XDEL` `XTRIM` |
| Pub/Sub | `SUBSCRIBE` `UNSUBSCRIBE` `PSUBSCRIBE` `PUNSUBSCRIBE` `PUBLISH` `PUBSUB` |
| Transactions | `MULTI` `EXEC` `DISCARD` `WATCH` `UNWATCH` |
| Scripting | `EVAL` `EVALSHA` `SCRIPT` `EVALWASM` |
| Server | `PING` `ECHO` `INFO` `SLOWLOG` `CLIENT` `CONFIG` `SELECT` `RESET` `HELLO` `COMMAND` `MEMORY` `MODULE` |
| Persistence | `SAVE` `BGSAVE` `BGREWRITEAOF` `LASTSAVE` `BACKUP` `RESTORE` |
| Security | `AUTH` `ACL` |
| Cluster | `CLUSTER` |
| Vector | `VADD` `VSIM` `VDEL` `VDIM` `VCARD` |
| JSON | `JSON.SET` `JSON.GET` `JSON.DEL` `JSON.TYPE` |
| Time series | `TS.CREATE` `TS.ADD` `TS.RANGE` `TS.MRANGE` |
| Indexes | `INDEX` (`CREATE`, `DROP`, `SEARCH`, `LIST`) |

## Persistence

- RDB v2 (`dump.rdb`): `SAVE`/`BGSAVE`/`LASTSAVE`, save points, CRC32 per record, atomic replace. The snapshot is fuzzy: concurrent writes may interleave (no fork).
- AOF (`appendonly.aof`): canonical RESP commands, `appendfsync always|everysec|no`, relative TTLs written as absolute `PEXPIREAT`, `BGREWRITEAOF` plus auto-rewrite.
- `BACKUP [name]` writes `backup-<name>.rdb`; `RESTORE <name|timestamp>` restores the newest backup at or before a timestamp. Refused while AOF is enabled.

## Deviations from Redis

1. RDB files are Daikon-specific. Redis cannot load them, Daikon cannot load Redis RDB files.
2. A torn AOF tail is truncated with a warning. Redis refuses to start instead.
3. `RESTORE` is the point-in-time restore. Redis `DUMP`/`RESTORE` are not implemented.
4. Not implemented: `SCAN`/`HSCAN`/`SSCAN`/`ZSCAN`, `MSET`/`MGET`, `ZUNION*`/`ZINTER*`/`ZDIFF`, `ZRANDMEMBER`, `SORT`, `DUMP`, consumer groups, geospatial, keyspace notifications.
5. Cluster mode is static: slot ranges are configured, peers are configured, redirects are `MOVED`/`CROSSSLOT`. No gossip, failover, migration or `ASK`. `KEYS`/`FLUSH*`/pub-sub are node-local.
6. ACL supports users, passwords and command allowlists. Key and channel patterns (`~`, `&`) are rejected. `CONFIG GET requirepass` returns `<set>`.
7. `SELECT` accepts 0-15, but all indexes share one keyspace.
8. No replication.
9. `maxmemory` and `INFO memory used_memory` use jemalloc's allocated bytes. `used_bytes_model` (`INFO`, `MEMORY USAGE`) is an estimate. Small containers use more memory than Redis.
10. Lua has a script budget and no `redis.error_reply`/`redis.replicate_commands`. `EVALWASM` uses a custom ABI: `env.db_get`, `env.db_set`, exported `run() -> i32`, 1e6 fuel.
11. Custom types are additive: `TYPE` returns `vector`, `json` or `series`. `V*`, `JSON.*`, `TS.*`, `INDEX`, `EVALWASM`, `BACKUP`, `MEMORY` and `MODULE` do not exist in Redis.

## Benchmarks

Ratios against Valkey 8.1, same runner, CI artifacts (nightly medians):

| Workload | Daikon / Valkey |
|---|---|
| `set` `get` `incr` `lpush` `rpop` `hset` `sadd` `zadd` | 0.91-0.98 |
| `lrange_100` | 0.91 |
| pipelined `set`/`get` (`-P 16`) | 0.75-0.86 |

RSS per key against Valkey: strings 6.5x, 100-byte strings 3.4x, 10-field hashes 11.9x, 10-element lists 7.3x, 10-member sets 9.6x.

## CI

Every push runs `.github/workflows/ci.yml`: fmt, clippy, tests (incl. proptest and concurrency stress), coverage, byte-exact differential corpus against Valkey, throughput and memory comparisons, binary size, `cargo audit`, rustdoc, Docker smoke. Nightly runs fuzzing, AddressSanitizer and repeated benchmark medians.

## Limitations

Not implemented yet: `SCAN` family, `MSET`/`MGET`, ACL key patterns, connection limits (`maxclients`, `CLIENT KILL`/`PAUSE`), graceful shutdown, TLS certificate reload and client certificates, replication.
