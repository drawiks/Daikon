use crate::app::App;
use crate::cluster::cluster_cmd;
use crate::session::ConnState;
use bytes::Bytes;
use daikon_core::{DbError, SetOpts, Value};
use daikon_protocol::Frame;
use std::sync::Arc;

/// Execute one command frame, returning reply frames plus optional AOF
/// Execute one command frame: reply frames plus AOF journal chunks
/// (one per applied mutation).
pub fn execute(app: &Arc<App>, state: &mut ConnState, frame: Frame) -> (Vec<Frame>, Vec<Bytes>) {
    let args = match frame {
        Frame::Array(items) => items,
        Frame::Bulk(b) => vec![Frame::Bulk(b)],
        other => return (vec![other], vec![]), // inline commands (PING as simple string etc.)
    };
    if args.is_empty() {
        return (vec![Frame::Error("ERR empty command".into())], vec![]);
    }
    let cmd = match args.first() {
        Some(Frame::Bulk(b)) => b.clone(),
        _ => return (vec![Frame::Error("ERR bad command format".into())], vec![]),
    };
    let name = cmd.to_ascii_uppercase();
    // Subscribed mode: only the (P)SUBSCRIBE family, PING, QUIT and RESET.
    if state.subscribed()
        && !matches!(
            name.as_slice(),
            b"SUBSCRIBE"
                | b"UNSUBSCRIBE"
                | b"PSUBSCRIBE"
                | b"PUNSUBSCRIBE"
                | b"PING"
                | b"QUIT"
                | b"RESET"
        )
    {
        return (
            vec![Frame::Error(format!(
                "Can't execute '{}': only (P|SUBSCRIBE) / (P|UNSUBSCRIBE) / PING / QUIT / RESET are allowed in this context",
                String::from_utf8_lossy(&cmd).to_lowercase()
            ))],
            vec![],
        );
    }

    // Auth gate: when the default user has a password, everything except the
    // handshake commands requires prior AUTH (matches Redis NOAUTH behavior).
    {
        let need_auth = match app.users.get("default") {
            Some(u) => !u.nopass && !u.pass_hashes.is_empty(),
            None => false,
        };
        let authed = state.user.is_some();
        if need_auth
            && !authed
            && !matches!(
                name.as_slice(),
                b"AUTH" | b"HELLO" | b"QUIT" | b"RESET" | b"CLIENT"
            )
        {
            return (
                vec![Frame::Error("NOAUTH Authentication required.".into())],
                vec![],
            );
        }
    }

    // Transaction control (never queued, never journaled). AUTH/ACL go
    // through the table below so arity, MULTI queueing, subscribed-mode
    // rejection, and AOF translation all apply uniformly.
    match name.as_slice() {
        b"MULTI" => return multi(state, &args[1..]),
        b"EXEC" => return exec_txn(app, state),
        b"DISCARD" => return discard(state),
        b"WATCH" => return watch(app, state, &args[1..]),
        b"UNWATCH" => return unwatch(state),
        _ => {}
    }

    // Permission check (AUTH/ACL/HELLO/QUIT/RESET/CLIENT bypass by design).
    if !matches!(
        name.as_slice(),
        b"AUTH" | b"ACL" | b"HELLO" | b"QUIT" | b"RESET" | b"CLIENT"
    ) {
        let user = match state.user.clone() {
            Some(u) => u,
            None => match app.users.get("default") {
                Some(u) => u.clone(),
                None => std::sync::Arc::new(crate::acl::AclUser::default_open()),
            },
        };
        if !user.may_run(&name) {
            let who = match state.user.as_ref() {
                Some(u) => u.name.clone(),
                None => "default".to_string(),
            };
            return (
                vec![Frame::Error(format!(
                    "NOPERM User {who} has no permissions to run the '{}' command",
                    String::from_utf8_lossy(&cmd).to_lowercase()
                ))],
                vec![],
            );
        }
    }

    // Table lookup: unknown commands fail fast and poison an open MULTI.
    // Redis 7 text: ERR unknown command 'X', with args beginning with: 'a' 'b'
    let Some(def) = lookup(&name) else {
        let mut args_tail = String::new();
        for a in args.iter().skip(1) {
            if args_tail.len() > 128 {
                break; // Redis truncates long argument lists the same way
            }
            if let Frame::Bulk(b) = a {
                args_tail.push('\'');
                args_tail.push_str(&String::from_utf8_lossy(b));
                args_tail.push_str("' ");
            }
        }
        let err = Frame::Error(format!(
            "ERR unknown command '{}', with args beginning with: {}",
            String::from_utf8_lossy(&cmd),
            args_tail
        ));
        if state.in_multi() {
            state.txn_dirty = true;
        }
        return (vec![err], vec![]);
    };
    if args.len() - 1 < def.min || def.max.is_some_and(|m| args.len() - 1 > m) {
        let err = Frame::Error(format!(
            "ERR wrong number of arguments for '{}' command",
            String::from_utf8_lossy(&name).to_lowercase()
        ));
        if state.in_multi() {
            state.txn_dirty = true;
        }
        return (vec![err], vec![]);
    }

    // Queue everything else while MULTI is active.
    if let Some(cl) = app.cluster.as_ref() {
        // Cluster slot gate before queueing (MOVED/CROSSSLOT fire at queue
        // time, like Redis).
        if let Some(err) = crate::cluster::gate(cl, &name, &args[1..]) {
            if state.in_multi() {
                state.txn_dirty = true;
            }
            return (vec![err], vec![]);
        }
    }
    if state.in_multi() {
        state.txn_queue.as_mut().unwrap().push(args);
        return (vec![Frame::Simple("QUEUED".into())], vec![]);
    }

    // Scripts run exclusively (atomicity); everything else shares the guard.
    // (EXEC already holds the exclusive guard across its drain.)
    if matches!(name.as_slice(), b"EVAL" | b"EVALSHA" | b"EVALWASM") {
        let _guard = app.atomic_lock.write();
        dispatch_frame(app, state, args)
    } else {
        let _guard = app.atomic_lock.read();
        dispatch_frame(app, state, args)
    }
}

/// Dispatch one validated command frame: run the handler, translate the AOF
/// journal bytes. No locking here — callers hold the appropriate guard
/// (shared for normal commands, exclusive for EXEC/EVAL drains).
pub(crate) fn dispatch_frame(
    app: &Arc<App>,
    state: &mut ConnState,
    args: Vec<Frame>,
) -> (Vec<Frame>, Vec<Bytes>) {
    let Some((upper, rest)) = split_args(&args) else {
        return (vec![Frame::Error("ERR bad command format".into())], vec![]);
    };
    let Some(def) = lookup(&upper) else {
        // Same Redis 7 text as the outer gate (reached via redis.call).
        let original = match &args[0] {
            Frame::Bulk(b) => b.clone(),
            _ => Bytes::new(),
        };
        let mut args_tail = String::new();
        for a in args.iter().skip(1) {
            if args_tail.len() > 128 {
                break;
            }
            if let Frame::Bulk(b) = a {
                args_tail.push('\'');
                args_tail.push_str(&String::from_utf8_lossy(b));
                args_tail.push_str("' ");
            }
        }
        return (
            vec![Frame::Error(format!(
                "ERR unknown command '{}', with args beginning with: {}",
                String::from_utf8_lossy(&original),
                args_tail
            ))],
            vec![],
        );
    };
    if rest.len() < def.min || def.max.is_some_and(|m| rest.len() > m) {
        return (
            vec![Frame::Error(format!(
                "ERR wrong number of arguments for '{}' command",
                String::from_utf8_lossy(&upper).to_lowercase()
            ))],
            vec![],
        );
    }
    // Memory enforcement before mutating (DEL/FLUSH free memory: exempt).
    // Evicted keys are journaled as DEL so AOF stays exact.
    let mut evict_logs = Vec::new();
    if daikon_persistence::is_mutating(&upper)
        && !matches!(upper.as_slice(), b"DEL" | b"FLUSHDB" | b"FLUSHALL")
    {
        use std::sync::atomic::Ordering::Relaxed;
        let max = app.maxmemory.load(Relaxed);
        if max > 0 {
            let policy =
                daikon_core::EvictionPolicy::from_discriminant(app.maxmemory_policy.load(Relaxed));
            let samples = app.maxmemory_samples.load(Relaxed).max(1) as usize;
            while app.db.used() > max {
                match app.db.evict_one(policy, samples) {
                    Some(k) => {
                        let frame = Frame::Array(vec![
                            Frame::Bulk(Bytes::from_static(b"DEL")),
                            Frame::Bulk(k),
                        ]);
                        let mut out = bytes::BytesMut::new();
                        daikon_protocol::encode(&frame, &mut out);
                        evict_logs.push(out.freeze());
                    }
                    None => break,
                }
            }
            if app.db.used() > max {
                return (
                    vec![Frame::Error(
                        "OOM command not allowed when used memory > 'maxmemory'".into(),
                    )],
                    vec![],
                );
            }
        }
    }
    let t0 = std::time::Instant::now();
    let (replies, mut logs) = (def.run)(app, state, rest);
    let micros = t0.elapsed().as_micros() as u64;
    // Stats + slowlog for every executed command (incl. EXEC/Lua inner calls).
    app.total_commands
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if micros
        >= app
            .slowlog
            .slower_than
            .load(std::sync::atomic::Ordering::Relaxed)
    {
        let peer = state.peer.clone();
        let cname = state
            .client
            .as_ref()
            .map(|c| c.name.lock().clone())
            .unwrap_or_default();
        app.slowlog
            .push(micros, crate::app::now_unix(), &args, &peer, &cname);
    }
    if let Some(c) = state.client.as_ref() {
        if let Frame::Bulk(cmd) = &args[0] {
            *c.last_cmd.lock() = String::from_utf8_lossy(cmd).to_lowercase();
        }
        c.idle_since
            .store(crate::app::now_unix(), std::sync::atomic::Ordering::Relaxed);
    }
    logs.extend(evict_logs);
    // AOF journal: handler-provided chunks (EVAL effects) plus the standard
    // translation for mutating commands.
    if let Some(r) = replies.first() {
        if let Some(b) = daikon_persistence::translate(&args, r) {
            logs.push(b);
        }
    }
    (replies, logs)
}

/// Split a command frame into (UPPERCASED name, rest).
fn split_args(args: &[Frame]) -> Option<(Vec<u8>, &[Frame])> {
    let Frame::Bulk(cmd) = args.first()? else {
        return None;
    };
    Some((cmd.to_ascii_uppercase(), &args[1..]))
}

/// Command table lookup by UPPERCASED name.
fn lookup(upper: &[u8]) -> Option<&'static CommandDef> {
    std::str::from_utf8(upper)
        .ok()
        .and_then(|s| COMMANDS.get(s))
}

type Handler = fn(&Arc<App>, &mut ConnState, &[Frame]) -> (Vec<Frame>, Vec<Bytes>);

struct CommandDef {
    min: usize,
    max: Option<usize>,
    run: Handler,
}

macro_rules! h {
    ($f:ident) => {
        (|app: &Arc<App>, _st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
            (vec![$f(app, a)], vec![])
        }) as Handler
    };
    ($f:ident, $($flag:expr),+) => {
        (|app: &Arc<App>, _st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
            (vec![$f(app, a, $($flag),+)], vec![])
        }) as Handler
    };
    (state $f:ident) => {
        (|app: &Arc<App>, st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
            ($f(app, st, a), vec![])
        }) as Handler
    };
    (state $f:ident, $($flag:expr),+) => {
        (|app: &Arc<App>, st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
            (vec![$f(app, st, a, $($flag),+)], vec![])
        }) as Handler
    };
    // Stateful handlers returning a single Frame.
    (state1 $f:ident) => {
        (|app: &Arc<App>, st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
            (vec![$f(app, st, a)], vec![])
        }) as Handler
    };
    // Stateful handlers returning replies + journal directly.
    (logstate $f:ident) => {
        (|app: &Arc<App>, st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
            $f(app, st, a)
        }) as Handler
    };
    // Handlers that produce journal chunks themselves (EVAL family).
    (log $f:ident) => {
        (|app: &Arc<App>, _st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
            $f(app, a)
        }) as Handler
    };
}

/// Single source of truth for command names + arity. Unknown commands and
/// arity violations are rejected here — including at MULTI queue time, which
/// is what makes EXECABORT exact.
static COMMANDS: std::sync::LazyLock<std::collections::HashMap<&'static str, CommandDef>> =
    std::sync::LazyLock::new(|| {
        let mut m = std::collections::HashMap::new();
        let mut def = |name: &'static str, min: usize, max: Option<usize>, run: Handler| {
            m.insert(name, CommandDef { min, max, run });
        };
        def(
            "PING",
            0,
            Some(1),
            (|_app: &Arc<App>, st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
                (vec![ping(a, st.subscribed())], vec![])
            }) as Handler,
        );
        def(
            "ECHO",
            1,
            Some(1),
            (|_app: &Arc<App>, _st: &mut ConnState, a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
                (vec![echo(a)], vec![])
            }) as Handler,
        );
        def("SET", 2, None, h!(set));
        def("GET", 1, Some(1), h!(get));
        def("STRLEN", 1, Some(1), h!(strlen));
        def("DEL", 1, None, h!(del));
        def("EXISTS", 1, None, h!(exists));
        def("EXPIRE", 2, Some(2), h!(expire, false));
        def("PEXPIRE", 2, Some(2), h!(expire, true));
        def("EXPIREAT", 2, Some(2), h!(expireat, false));
        def("PEXPIREAT", 2, Some(2), h!(expireat, true));
        def("TTL", 1, Some(1), h!(ttl, false));
        def("PTTL", 1, Some(1), h!(ttl, true));
        def("PERSIST", 1, Some(1), h!(persist));
        def("TYPE", 1, Some(1), h!(type_cmd));
        def("INCR", 1, Some(1), h!(incr, 1));
        def("DECR", 1, Some(1), h!(incr, -1));
        def("INCRBY", 2, Some(2), h!(incrby, true));
        def("DECRBY", 2, Some(2), h!(incrby, false));
        def("LPUSH", 2, None, h!(push_list, true));
        def("RPUSH", 2, None, h!(push_list, false));
        def("LPOP", 1, Some(2), h!(pop_list, true));
        def("RPOP", 1, Some(2), h!(pop_list, false));
        def("LLEN", 1, Some(1), h!(llen));
        def("LRANGE", 3, Some(3), h!(lrange));
        def("LINDEX", 2, Some(2), h!(lindex));
        def("LSET", 3, Some(3), h!(lset));
        def("LTRIM", 3, Some(3), h!(ltrim));
        def("LPOS", 2, Some(8), h!(lpos));
        def("LMOVE", 4, Some(4), h!(lmove));
        def("RPOPLPUSH", 2, Some(2), h!(rpoplpush));
        def("BLPOP", 2, None, h!(blpop_sync, true));
        def("BRPOP", 2, None, h!(blpop_sync, false));
        def("BLMOVE", 5, Some(5), h!(blmove_sync));
        def("BRPOPLPUSH", 3, Some(3), h!(brpoplpush_sync));
        def("BZPOPMIN", 2, None, h!(bzpop_sync, true));
        def("BZPOPMAX", 2, None, h!(bzpop_sync, false));
        def("HSET", 3, None, h!(hset));
        def("HSETNX", 3, Some(3), h!(hsetnx));
        def("HGET", 2, Some(2), h!(hget));
        def("HMGET", 2, None, h!(hmget));
        def("HDEL", 2, None, h!(hdel));
        def("HEXISTS", 2, Some(2), h!(hexists));
        def("HLEN", 1, Some(1), h!(hlen));
        def("HGETALL", 1, Some(1), h!(hgetall));
        def("HKEYS", 1, Some(1), h!(hkeys));
        def("HVALS", 1, Some(1), h!(hvals));
        def("HSTRLEN", 2, Some(2), h!(hstrlen));
        def("HINCRBY", 3, Some(3), h!(hincrby));
        def("HINCRBYFLOAT", 3, Some(3), h!(hincrbyfloat));
        def("SADD", 2, None, h!(sadd));
        def("SREM", 2, None, h!(srem));
        def("SMEMBERS", 1, Some(1), h!(smembers));
        def("SISMEMBER", 2, Some(2), h!(sismember));
        def("SMISMEMBER", 2, None, h!(smismember));
        def("SCARD", 1, Some(1), h!(scard));
        def("SRANDMEMBER", 1, Some(2), h!(srandmember));
        def("SPOP", 1, Some(2), h!(spop));
        def("SUNION", 1, None, h!(set_op, daikon_core::SetOp::Union));
        def("SINTER", 1, None, h!(set_op, daikon_core::SetOp::Inter));
        def("SDIFF", 1, None, h!(set_op, daikon_core::SetOp::Diff));
        def(
            "SUNIONSTORE",
            2,
            None,
            h!(set_op_store, daikon_core::SetOp::Union),
        );
        def(
            "SINTERSTORE",
            2,
            None,
            h!(set_op_store, daikon_core::SetOp::Inter),
        );
        def(
            "SDIFFSTORE",
            2,
            None,
            h!(set_op_store, daikon_core::SetOp::Diff),
        );
        def("ZADD", 3, None, h!(zadd));
        def("ZSCORE", 2, Some(2), h!(zscore));
        def("ZMSCORE", 2, None, h!(zmscore));
        def("ZRANK", 2, Some(2), h!(zrank, false));
        def("ZREVRANK", 2, Some(2), h!(zrank, true));
        def("ZCARD", 1, Some(1), h!(zcard));
        def("ZREM", 2, None, h!(zrem));
        def("ZINCRBY", 3, Some(3), h!(zincrby));
        def("ZPOPMIN", 1, Some(2), h!(zpop, true));
        def("ZPOPMAX", 1, Some(2), h!(zpop, false));
        def("ZCOUNT", 3, Some(3), h!(zcount));
        def("ZRANGE", 3, Some(4), h!(zrange, false));
        def("ZREVRANGE", 3, Some(4), h!(zrange, true));
        def("ZRANGEBYSCORE", 3, Some(7), h!(zrangebyscore));
        def("SETBIT", 3, Some(3), h!(setbit));
        def("GETBIT", 2, Some(2), h!(getbit));
        def("BITCOUNT", 1, Some(4), h!(bitcount));
        def("BITOP", 3, None, h!(bitop));
        def("BITPOS", 2, Some(5), h!(bitpos));
        def("XADD", 2, None, h!(xadd));
        def("XLEN", 1, Some(1), h!(xlen));
        def("XRANGE", 3, Some(5), h!(xrange, false));
        def("XREVRANGE", 3, Some(5), h!(xrange, true));
        def("XREAD", 2, None, h!(xread));
        def("XDEL", 2, None, h!(xdel));
        def("XTRIM", 2, None, h!(xtrim));
        def("VADD", 2, None, h!(vadd));
        def("VSIM", 2, Some(4), h!(vsim));
        def("VDEL", 2, None, h!(vdel));
        def("VDIM", 1, Some(1), h!(vdim));
        def("VCARD", 1, Some(1), h!(vcard));
        def("JSON.SET", 3, Some(3), h!(json_set));
        def("JSON.GET", 1, Some(2), h!(json_get));
        def("JSON.DEL", 1, Some(2), h!(json_del));
        def("JSON.TYPE", 1, Some(2), h!(json_type));
        def("TS.CREATE", 1, None, h!(ts_create));
        def("TS.ADD", 3, Some(3), h!(ts_add));
        def("TS.RANGE", 3, Some(6), h!(ts_range));
        def("TS.MRANGE", 2, None, h!(ts_mrange));
        def("INDEX", 1, None, h!(index_cmd));
        def("BACKUP", 0, Some(1), h!(backup));
        def("RESTORE", 1, Some(1), h!(restore));
        def("SAVE", 0, Some(0), h!(save));
        def("BGSAVE", 0, Some(0), h!(bgsave));
        def("BGREWRITEAOF", 0, Some(0), h!(bgrewriteaof));
        def("LASTSAVE", 0, Some(0), h!(lastsave));
        def("SUBSCRIBE", 1, None, h!(state subscribe_cmd));
        def("UNSUBSCRIBE", 0, None, h!(state unsubscribe_cmd));
        def("PSUBSCRIBE", 1, None, h!(state psubscribe_cmd));
        def("PUNSUBSCRIBE", 0, None, h!(state punsubscribe_cmd));
        def("PUBLISH", 2, Some(2), h!(publish));
        def("PUBSUB", 1, None, h!(pubsub_cmd));
        def("INFO", 0, Some(1), h!(info));
        def("SLOWLOG", 1, None, h!(slowlog));
        def("CLIENT", 1, None, h!(state client_cmd));
        def("CONFIG", 2, Some(3), h!(config_cmd));
        def("SELECT", 1, Some(1), h!(state1 select_cmd));
        def("RESET", 0, Some(0), h!(state1 reset_cmd));
        def("HELLO", 0, Some(5), h!(state1 hello));
        def("KEYS", 1, Some(1), h!(keys_cmd));
        def("SCRIPT", 1, None, h!(script_cmd));
        def("AUTH", 1, None, h!(logstate auth_cmd));
        def("ACL", 1, None, h!(logstate acl_cmd));
        def("CLUSTER", 1, None, h!(cluster_cmd));
        def("EVAL", 2, None, h!(log eval_cmd));
        def("EVALSHA", 2, None, h!(log evalsha_cmd));
        def("EVALWASM", 2, None, h!(log evalwasm_cmd));
        def(
            "DBSIZE",
            0,
            Some(0),
            (|app: &Arc<App>, _st: &mut ConnState, _a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
                (vec![Frame::Integer(app.db.dbsize() as i64)], vec![])
            }) as Handler,
        );
        def(
            "FLUSHDB",
            0,
            Some(0),
            (|app: &Arc<App>, _st: &mut ConnState, _a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
                app.db.flush();
                (vec![Frame::Simple("OK".into())], vec![])
            }) as Handler,
        );
        def(
            "FLUSHALL",
            0,
            Some(0),
            (|app: &Arc<App>, _st: &mut ConnState, _a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
                app.db.flush();
                (vec![Frame::Simple("OK".into())], vec![])
            }) as Handler,
        );
        let stub =
            (|_app: &Arc<App>, _st: &mut ConnState, _a: &[Frame]| -> (Vec<Frame>, Vec<Bytes>) {
                (vec![Frame::Array(vec![])], vec![])
            }) as Handler;
        def("COMMAND", 0, None, stub);
        def("MODULE", 1, None, h!(module_cmd));
        def("MEMORY", 1, None, h!(memory_cmd));
        m
    });

// ---------- Transactions (MULTI/EXEC/DISCARD/WATCH) ----------

fn multi(state: &mut ConnState, args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    if !args.is_empty() {
        return (
            vec![Frame::Error(
                "ERR wrong number of arguments for 'multi' command".into(),
            )],
            vec![],
        );
    }
    if state.in_multi() {
        return (
            vec![Frame::Error("MULTI calls can not be nested".into())],
            vec![],
        );
    }
    state.txn_queue = Some(Vec::new());
    state.txn_dirty = false;
    (vec![Frame::Simple("OK".into())], vec![])
}

fn discard(state: &mut ConnState) -> (Vec<Frame>, Vec<Bytes>) {
    if !state.in_multi() {
        return (
            vec![Frame::Error("ERR DISCARD without MULTI".into())],
            vec![],
        );
    }
    state.txn_queue = None;
    state.txn_dirty = false;
    state.watched.clear();
    (vec![Frame::Simple("OK".into())], vec![])
}

fn watch(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    if args.is_empty() {
        return (
            vec![Frame::Error(
                "ERR wrong number of arguments for 'watch' command".into(),
            )],
            vec![],
        );
    }
    if state.in_multi() {
        return (
            vec![Frame::Error("WATCH inside MULTI is not allowed".into())],
            vec![],
        );
    }
    for f in args {
        let Some(key) = (match f {
            Frame::Bulk(b) => Some(b.clone()),
            _ => None,
        }) else {
            return (
                vec![Frame::Error(
                    "ERR wrong number of arguments for 'watch' command".into(),
                )],
                vec![],
            );
        };
        let fp = app.db.fingerprint(&key);
        if let Some(pos) = state.watched.iter().position(|(k, _)| k == &key) {
            state.watched[pos].1 = fp;
        } else {
            state.watched.push((key, fp));
        }
    }
    (vec![Frame::Simple("OK".into())], vec![])
}

fn unwatch(state: &mut ConnState) -> (Vec<Frame>, Vec<Bytes>) {
    state.watched.clear();
    (vec![Frame::Simple("OK".into())], vec![])
}

fn exec_txn(app: &Arc<App>, state: &mut ConnState) -> (Vec<Frame>, Vec<Bytes>) {
    let Some(queue) = state.txn_queue.take() else {
        return (vec![Frame::Error("ERR EXEC without MULTI".into())], vec![]);
    };
    if state.txn_dirty {
        state.txn_dirty = false;
        state.watched.clear();
        return (
            vec![Frame::Error(
                "EXECABORT Transaction discarded because of previous errors.".into(),
            )],
            vec![],
        );
    }
    // Atomic drain under the exclusive guard: no other writer (or script)
    // can interleave, and WATCH fingerprints are checked inside.
    let _guard = app.atomic_lock.write();
    for (key, recorded) in &state.watched {
        if app.db.fingerprint(key) != *recorded {
            state.watched.clear();
            return (vec![Frame::NullArray], vec![]);
        }
    }
    state.watched.clear();
    let mut replies = Vec::with_capacity(queue.len());
    let mut logs = Vec::new();
    for args in queue {
        let (mut r, mut l) = dispatch_frame(app, state, args);
        replies.append(&mut r);
        logs.append(&mut l);
    }
    (vec![Frame::Array(replies)], logs)
}

pub(crate) fn arg_bulk(f: &Frame) -> Option<Bytes> {
    match f {
        Frame::Bulk(b) => Some(b.clone()),
        Frame::Simple(s) | Frame::Error(s) => Some(Bytes::from(s.clone().into_bytes())),
        Frame::Integer(n) => Some(Bytes::from(n.to_string().into_bytes())),
        _ => None,
    }
}

fn ping(args: &[Frame], subscribed: bool) -> Frame {
    if !subscribed {
        return match args.first() {
            None => Frame::Simple("PONG".into()),
            Some(m) => m.clone(), // PING <msg> echoes the message
        };
    }
    // Subscribed mode: array form ["pong", msg-or-empty].
    let msg = match args.first() {
        Some(Frame::Bulk(b)) => Frame::Bulk(b.clone()),
        _ => Frame::Bulk(Bytes::new()),
    };
    Frame::Array(vec![Frame::Bulk(Bytes::from_static(b"pong")), msg])
}

fn echo(args: &[Frame]) -> Frame {
    match args.first() {
        Some(m) => m.clone(),
        None => Frame::Error("ERR wrong number of arguments for 'echo' command".into()),
    }
}

/// SET key value [EX s|PX ms|EXAT ts|PXAT ts|KEEPTTL] [NX|XX]
/// Supports Redis option grammar minimally (Phase 1): NX, XX, EX, PX, KEEPTTL.
fn set(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(val)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'set' command".into());
    };
    let mut opts = SetOpts::default();
    let mut i = 2;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => return Frame::Error("ERR syntax error".into()),
        };
        match &*flag {
            b"NX" => opts.nx = true,
            b"XX" => opts.xx = true,
            b"KEEPTTL" => opts.keep_ttl = true,
            b"EX" | b"PX" => {
                let Some(raw) = args.get(i + 1).and_then(arg_bulk) else {
                    return Frame::Error("ERR syntax error".into());
                };
                let Some(ttl) = parse_u64(&raw) else {
                    return Frame::Error("ERR value is not an integer or out of range".into());
                };
                opts.ttl_ms = Some(if flag == b"EX" { ttl * 1000 } else { ttl });
                i += 1; // consumed the value too
            }
            _ => return Frame::Error("ERR syntax error".into()),
        }
        i += 1;
    }
    if opts.nx && opts.xx {
        return Frame::Error("ERR syntax error".into());
    }
    match app.db.set(key, Value::Str(val), opts) {
        Some(true) => Frame::Simple("OK".into()),
        Some(false) => Frame::Null,
        None => Frame::Error("ERR syntax error".into()),
    }
}

pub(crate) fn parse_u64(b: &Bytes) -> Option<u64> {
    std::str::from_utf8(b).ok()?.trim().parse().ok()
}

pub(crate) fn parse_i64(b: &Bytes) -> Option<i64> {
    std::str::from_utf8(b).ok()?.trim().parse().ok()
}

pub(crate) fn db_err(e: DbError) -> Frame {
    Frame::Error(e.to_string())
}

fn strlen(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'strlen' command".into());
    };
    match app.db.get(&key) {
        Some(v) => match v.as_bytes() {
            Some(b) => Frame::Integer(b.len() as i64),
            None => db_err(DbError::WrongType),
        },
        None => Frame::Integer(0),
    }
}

fn get(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'get' command".into());
    };
    match app.db.get(&key) {
        Some(v) => match v.as_bytes() {
            Some(b) => Frame::Bulk(b),
            None => db_err(DbError::WrongType),
        },
        None => Frame::Null,
    }
}

fn del(app: &Arc<App>, args: &[Frame]) -> Frame {
    let keys: Vec<Bytes> = args.iter().filter_map(arg_bulk).collect();
    if keys.is_empty() {
        return Frame::Error("ERR wrong number of arguments for 'del' command".into());
    }
    Frame::Integer(app.db.del(&keys))
}

fn exists(app: &Arc<App>, args: &[Frame]) -> Frame {
    let keys: Vec<Bytes> = args.iter().filter_map(arg_bulk).collect();
    if keys.is_empty() {
        return Frame::Error("ERR wrong number of arguments for 'exists' command".into());
    }
    Frame::Integer(app.db.exists(&keys))
}

fn expire(app: &Arc<App>, args: &[Frame], ms: bool) -> Frame {
    let (Some(key), Some(raw)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'expire' command".into());
    };
    let Some(ttl) = parse_u64(&raw) else {
        return Frame::Error("ERR value is not an integer or out of range".into());
    };
    let ttl_ms = if ms { ttl } else { ttl * 1000 };
    Frame::Integer(app.db.expire(&key, ttl_ms))
}

/// EXPIREAT key seconds | PEXPIREAT key ms (absolute Unix time).
fn expireat(app: &Arc<App>, args: &[Frame], ms: bool) -> Frame {
    let (Some(key), Some(ts)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
    ) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    if ts < 0 {
        return Frame::Error("ERR value is not an integer or out of range".into());
    }
    let abs_ms = if ms { ts as u64 } else { ts as u64 * 1000 };
    Frame::Integer(app.db.expire_at(&key, abs_ms))
}

fn ttl(app: &Arc<App>, args: &[Frame], ms: bool) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'ttl' command".into());
    };
    let v = app.db.pttl(&key);
    let v = if ms {
        v
    } else if v > 0 {
        (v + 999) / 1000
    } else {
        v
    }; // seconds, round up like Redis
    Frame::Integer(v)
}

fn persist(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'persist' command".into());
    };
    Frame::Integer(app.db.persist(&key))
}

fn save(app: &Arc<App>, args: &[Frame]) -> Frame {
    if !args.is_empty() {
        return Frame::Error("ERR wrong number of arguments for 'save' command".into());
    }
    match daikon_persistence::save(&app.db, &app.cfg.rdb_path()) {
        Ok(_) => {
            app.last_save
                .store(crate::app::now_unix(), std::sync::atomic::Ordering::Relaxed);
            app.dirty.store(0, std::sync::atomic::Ordering::Relaxed);
            Frame::Simple("OK".into())
        }
        Err(e) => Frame::Error(format!("ERR failed to save: {e}")),
    }
}

fn bgsave(app: &Arc<App>, args: &[Frame]) -> Frame {
    if !args.is_empty() {
        return Frame::Error("ERR wrong number of arguments for 'bgsave' command".into());
    }
    if app.start_bgsave() {
        Frame::Simple("Background saving started".into())
    } else {
        Frame::Error("Background saving already in progress".into())
    }
}

fn lastsave(app: &Arc<App>, args: &[Frame]) -> Frame {
    if !args.is_empty() {
        return Frame::Error("ERR wrong number of arguments for 'lastsave' command".into());
    };
    Frame::Integer(app.last_save.load(std::sync::atomic::Ordering::Relaxed) as i64)
}

fn bgrewriteaof(app: &Arc<App>, args: &[Frame]) -> Frame {
    if !args.is_empty() {
        return Frame::Error("ERR wrong number of arguments for 'bgrewriteaof' command".into());
    }
    if !app.cfg.appendonly {
        return Frame::Error(
            "ERR Background append-only file rewriting only works when appendonly is enabled"
                .into(),
        );
    }
    if app.start_bgrewrite() {
        Frame::Simple("Background append only file rewriting started".into())
    } else {
        Frame::Error("Background append only file rewriting already in progress".into())
    }
}

fn type_cmd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'type' command".into());
    };
    Frame::Simple(app.db.type_of(&key).unwrap_or("none").into())
}

fn incr(app: &Arc<App>, args: &[Frame], delta: i64) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    match app.db.incr_by(&key, delta) {
        Ok(n) => Frame::Integer(n),
        Err(e) => db_err(e),
    }
}

fn incrby(app: &Arc<App>, args: &[Frame], positive: bool) -> Frame {
    let (Some(key), Some(by)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    let Some(by) = parse_i64(&by) else {
        return Frame::Error("ERR value is not an integer or out of range".into());
    };
    let by = if positive { by } else { -by };
    match app.db.incr_by(&key, by) {
        Ok(n) => Frame::Integer(n),
        Err(e) => db_err(e),
    }
}

// ---------- Lists ----------

fn push_list(app: &Arc<App>, args: &[Frame], left: bool) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments".into());
    }
    let (Some(key), vals) = (
        args.first().and_then(arg_bulk),
        args[1..].iter().filter_map(arg_bulk).collect::<Vec<_>>(),
    ) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    let pushed = vals.len();
    match app.db.push_list(key.clone(), vals, left) {
        Ok(n) => {
            app.blockers
                .wake(crate::blockers::WaitKind::List, &key, pushed);
            Frame::Integer(n as i64)
        }
        Err(e) => db_err(e),
    }
}

fn pop_list(app: &Arc<App>, args: &[Frame], left: bool) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    match args.get(1) {
        None => match app.db.pop_list(&key, left, 1) {
            Ok(Some(mut v)) => v.pop().map(Frame::Bulk).unwrap_or(Frame::Null),
            Ok(None) => Frame::Null,
            Err(e) => db_err(e),
        },
        Some(c) => {
            let Some(c) = arg_bulk(c).and_then(|b| parse_i64(&b)).filter(|c| *c >= 0) else {
                return Frame::Error("ERR value is not an integer or out of range".into());
            };
            match app.db.pop_list(&key, left, c as usize) {
                Ok(Some(v)) => Frame::Array(v.into_iter().map(Frame::Bulk).collect()),
                Ok(None) => Frame::Null,
                Err(e) => db_err(e),
            }
        }
    }
}

// ---------- Blocking commands, synchronous non-blocking form ----------
// Used when blocking commands run where waiting is impossible (inside MULTI
// drain): single pop attempt, empty -> NullArray (matches Redis/Valkey).

fn parse_block_timeout(args: &[Frame]) -> Option<()> {
    let raw = args.last().and_then(arg_bulk)?;
    let s = std::str::from_utf8(&raw).ok()?.trim();
    let secs: f64 = s.parse().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    Some(())
}

fn timeout_float_err(args: &[Frame]) -> Frame {
    let raw = args.last().and_then(arg_bulk);
    let bad_float = raw
        .as_ref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(|s| s.trim().parse::<f64>().is_err())
        .unwrap_or(true);
    if bad_float {
        Frame::Error("ERR timeout is not a float or out of range".into())
    } else {
        Frame::Error("ERR timeout is negative".into())
    }
}

fn blpop_sync(app: &Arc<App>, args: &[Frame], left: bool) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments".into());
    }
    let keys: Vec<Bytes> = args[..args.len() - 1].iter().filter_map(arg_bulk).collect();
    if keys.len() + 1 != args.len() || parse_block_timeout(&args[args.len() - 1..]).is_none() {
        // Distinguish arity from bad timeout like the async path does.
        if keys.len() + 1 != args.len() {
            return Frame::Error("ERR wrong number of arguments".into());
        }
        return timeout_float_err(&args[args.len() - 1..]);
    }
    for k in &keys {
        match app.db.pop_list(k, left, 1) {
            Ok(Some(mut v)) => {
                let el = v.pop().unwrap();
                return Frame::Array(vec![Frame::Bulk(k.clone()), Frame::Bulk(el)]);
            }
            Ok(None) => continue,
            Err(e) => return db_err(e),
        }
    }
    Frame::NullArray
}

fn blmove_sync(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() != 5 {
        return Frame::Error("ERR wrong number of arguments for 'blmove' command".into());
    }
    let (Some(src), Some(dst), Some(from), Some(to)) = (
        arg_bulk(&args[0]),
        arg_bulk(&args[1]),
        parse_side(&args[2]),
        parse_side(&args[3]),
    ) else {
        return Frame::Error("ERR syntax error".into());
    };
    if parse_block_timeout(&args[4..]).is_none() {
        return timeout_float_err(&args[4..]);
    }
    match app.db.lmove(&src, &dst, from, to) {
        Ok(Some(b)) => Frame::Bulk(b),
        Ok(None) => Frame::NullArray,
        Err(e) => db_err(e),
    }
}

fn brpoplpush_sync(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() != 3 {
        return Frame::Error("ERR wrong number of arguments for 'brpoplpush' command".into());
    }
    let (Some(src), Some(dst)) = (arg_bulk(&args[0]), arg_bulk(&args[1])) else {
        return Frame::Error("ERR syntax error".into());
    };
    if parse_block_timeout(&args[2..]).is_none() {
        return timeout_float_err(&args[2..]);
    }
    match app.db.lmove(&src, &dst, false, true) {
        Ok(Some(b)) => Frame::Bulk(b),
        Ok(None) => Frame::NullArray,
        Err(e) => db_err(e),
    }
}

fn bzpop_sync(app: &Arc<App>, args: &[Frame], min: bool) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments".into());
    }
    let keys: Vec<Bytes> = args[..args.len() - 1].iter().filter_map(arg_bulk).collect();
    if keys.len() + 1 != args.len() || parse_block_timeout(&args[args.len() - 1..]).is_none() {
        if keys.len() + 1 != args.len() {
            return Frame::Error("ERR wrong number of arguments".into());
        }
        return timeout_float_err(&args[args.len() - 1..]);
    }
    for k in &keys {
        match app.db.zpop(k, min, 1) {
            Ok(v) if !v.is_empty() => {
                let (m, s) = v.into_iter().next().unwrap();
                return Frame::Array(vec![
                    Frame::Bulk(k.clone()),
                    Frame::Bulk(m),
                    Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes())),
                ]);
            }
            Ok(_) => continue,
            Err(e) => return db_err(e),
        }
    }
    Frame::NullArray
}

fn llen(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'llen' command".into());
    };
    match app.db.llen(&key) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn lrange(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(start), Some(stop)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
        args.get(2).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'lrange' command".into());
    };
    match app.db.lrange(&key, start, stop) {
        Ok(v) => Frame::Array(v.into_iter().map(Frame::Bulk).collect()),
        Err(e) => db_err(e),
    }
}

fn lindex(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(idx)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'lindex' command".into());
    };
    match app.db.lindex(&key, idx) {
        Ok(Some(b)) => Frame::Bulk(b),
        Ok(None) => Frame::Null,
        Err(e) => db_err(e),
    }
}

fn lset(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(idx), Some(val)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
        args.get(2).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'lset' command".into());
    };
    match app.db.lset(&key, idx, val) {
        Ok(()) => Frame::Simple("OK".into()),
        Err(e) => db_err(e),
    }
}

fn ltrim(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(start), Some(stop)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
        args.get(2).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'ltrim' command".into());
    };
    match app.db.ltrim(&key, start, stop) {
        Ok(()) => Frame::Simple("OK".into()),
        Err(e) => db_err(e),
    }
}

/// LPOS key element [RANK rank] [COUNT num-matches] [MAXLEN len]
fn lpos(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(elem)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'lpos' command".into());
    };
    let mut rank: i64 = 1;
    let mut count: Option<usize> = None;
    let mut maxlen: usize = 0;
    let mut i = 2;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => return Frame::Error("ERR syntax error".into()),
        };
        match flag.as_slice() {
            b"RANK" => {
                let Some(v) = args
                    .get(i + 1)
                    .and_then(arg_bulk)
                    .and_then(|b| parse_i64(&b))
                else {
                    return Frame::Error("ERR value is not an integer or out of range".into());
                };
                if v == 0 {
                    return Frame::Error("ERR RANK can't be zero: use 1 to start from the first element from head to tail or -1 to start from the first element from tail to head".into());
                }
                rank = v;
                i += 1;
            }
            b"COUNT" => {
                let Some(v) = args
                    .get(i + 1)
                    .and_then(arg_bulk)
                    .and_then(|b| parse_i64(&b))
                else {
                    return Frame::Error("ERR value is not an integer or out of range".into());
                };
                if v < 0 {
                    return Frame::Error("ERR COUNT can't be negative".into());
                }
                count = Some(v as usize);
                i += 1;
            }
            b"MAXLEN" => {
                let Some(v) = args
                    .get(i + 1)
                    .and_then(arg_bulk)
                    .and_then(|b| parse_i64(&b))
                else {
                    return Frame::Error("ERR value is not an integer or out of range".into());
                };
                if v < 0 {
                    return Frame::Error("ERR MAXLEN can't be negative".into());
                }
                maxlen = v as usize;
                i += 1;
            }
            _ => return Frame::Error("ERR syntax error".into()),
        }
        i += 1;
    }
    match app.db.lpos(&key, &elem, rank, count, maxlen) {
        Ok(v) => match count {
            None => v
                .into_iter()
                .next()
                .map(Frame::Integer)
                .unwrap_or(Frame::Null),
            Some(_) => Frame::Array(v.into_iter().map(Frame::Integer).collect()),
        },
        Err(e) => db_err(e),
    }
}

pub(crate) fn parse_side(f: &Frame) -> Option<bool> {
    match f {
        Frame::Bulk(b) if b.eq_ignore_ascii_case(b"LEFT") => Some(true),
        Frame::Bulk(b) if b.eq_ignore_ascii_case(b"RIGHT") => Some(false),
        _ => None,
    }
}

/// LMOVE source destination LEFT|RIGHT LEFT|RIGHT
fn lmove(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() != 4 {
        return Frame::Error("ERR wrong number of arguments for 'lmove' command".into());
    }
    let (Some(src), Some(dst), Some(from), Some(to)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
        args.get(2).and_then(parse_side),
        args.get(3).and_then(parse_side),
    ) else {
        return Frame::Error("ERR syntax error".into());
    };
    match app.db.lmove(&src, &dst, from, to) {
        Ok(Some(b)) => {
            app.blockers.wake(crate::blockers::WaitKind::List, &dst, 1);
            Frame::Bulk(b)
        }
        Ok(None) => Frame::Null,
        Err(e) => db_err(e),
    }
}

/// RPOPLPUSH source destination == LMOVE source destination RIGHT LEFT
fn rpoplpush(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() != 2 {
        return Frame::Error("ERR wrong number of arguments for 'rpoplpush' command".into());
    }
    let (Some(src), Some(dst)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'rpoplpush' command".into());
    };
    match app.db.lmove(&src, &dst, false, true) {
        Ok(Some(b)) => {
            app.blockers.wake(crate::blockers::WaitKind::List, &dst, 1);
            Frame::Bulk(b)
        }
        Ok(None) => Frame::Null,
        Err(e) => db_err(e),
    }
}

// ---------- Hashes ----------

fn hset(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 3 || args.len().is_multiple_of(2) {
        return Frame::Error("ERR wrong number of arguments for 'hset' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'hset' command".into());
    };
    let mut pairs = Vec::with_capacity(args.len() / 2);
    for w in args[1..].as_chunks::<2>().0 {
        let (Some(f), Some(v)) = (arg_bulk(&w[0]), arg_bulk(&w[1])) else {
            return Frame::Error("ERR wrong number of arguments for 'hset' command".into());
        };
        pairs.push((f, v));
    }
    match app.db.hset(key, pairs) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn hsetnx(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(field), Some(val)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
        args.get(2).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'hsetnx' command".into());
    };
    match app.db.hsetnx(key, field, val) {
        Ok(true) => Frame::Integer(1),
        Ok(false) => Frame::Integer(0),
        Err(e) => db_err(e),
    }
}

fn hget(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(field)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'hget' command".into());
    };
    match app.db.hget(&key, &field) {
        Ok(Some(b)) => Frame::Bulk(b),
        Ok(None) => Frame::Null,
        Err(e) => db_err(e),
    }
}

fn hmget(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'hmget' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'hmget' command".into());
    };
    let fields: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    match app.db.hmget(&key, &fields) {
        Ok(v) => Frame::Array(
            v.into_iter()
                .map(|o| o.map(Frame::Bulk).unwrap_or(Frame::Null))
                .collect(),
        ),
        Err(e) => db_err(e),
    }
}

fn hdel(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'hdel' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'hdel' command".into());
    };
    let fields: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    match app.db.hdel(&key, &fields) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn hexists(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(field)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'hexists' command".into());
    };
    match app.db.hexists(&key, &field) {
        Ok(true) => Frame::Integer(1),
        Ok(false) => Frame::Integer(0),
        Err(e) => db_err(e),
    }
}

fn hlen(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'hlen' command".into());
    };
    match app.db.hlen(&key) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn hgetall(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'hgetall' command".into());
    };
    match app.db.hgetall(&key) {
        Ok(pairs) => Frame::Array(
            pairs
                .into_iter()
                .flat_map(|(k, v)| [Frame::Bulk(k), Frame::Bulk(v)])
                .collect(),
        ),
        Err(e) => db_err(e),
    }
}

fn hkeys(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'hkeys' command".into());
    };
    match app.db.hgetall(&key) {
        Ok(pairs) => Frame::Array(pairs.into_iter().map(|(k, _)| Frame::Bulk(k)).collect()),
        Err(e) => db_err(e),
    }
}

fn hvals(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'hvals' command".into());
    };
    match app.db.hgetall(&key) {
        Ok(pairs) => Frame::Array(pairs.into_iter().map(|(_, v)| Frame::Bulk(v)).collect()),
        Err(e) => db_err(e),
    }
}

fn hstrlen(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(field)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'hstrlen' command".into());
    };
    match app.db.hget(&key, &field) {
        Ok(Some(b)) => Frame::Integer(b.len() as i64),
        Ok(None) => Frame::Integer(0),
        Err(e) => db_err(e),
    }
}

fn hincrby(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(field)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'hincrby' command".into());
    };
    let Some(by) = args.get(2).and_then(arg_bulk).and_then(|b| parse_i64(&b)) else {
        return Frame::Error("ERR value is not an integer or out of range".into());
    };
    match app.db.hincrby(&key, &field, by) {
        Ok(n) => Frame::Integer(n),
        Err(e) => db_err(e),
    }
}

fn hincrbyfloat(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(field)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'hincrbyfloat' command".into());
    };
    let Some(by) = args
        .get(2)
        .and_then(arg_bulk)
        .and_then(|b| std::str::from_utf8(&b).ok()?.trim().parse::<f64>().ok())
    else {
        return Frame::Error("ERR value is not a valid float".into());
    };
    match app.db.hincrbyfloat(&key, &field, by) {
        Ok(b) => Frame::Bulk(b),
        Err(e) => db_err(e),
    }
}

// ---------- Sets ----------

fn sadd(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'sadd' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'sadd' command".into());
    };
    let members: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    match app.db.sadd(key, members) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn srem(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'srem' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'srem' command".into());
    };
    let members: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    match app.db.srem(&key, &members) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn smembers(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'smembers' command".into());
    };
    match app.db.smembers(&key) {
        Ok(v) => Frame::Array(v.into_iter().map(Frame::Bulk).collect()),
        Err(e) => db_err(e),
    }
}

fn sismember(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(member)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'sismember' command".into());
    };
    match app.db.sismember(&key, &member) {
        Ok(true) => Frame::Integer(1),
        Ok(false) => Frame::Integer(0),
        Err(e) => db_err(e),
    }
}

fn smismember(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'smismember' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'smismember' command".into());
    };
    let members: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    let mut out = Vec::with_capacity(members.len());
    for m in members {
        match app.db.sismember(&key, &m) {
            Ok(true) => out.push(Frame::Integer(1)),
            Ok(false) => out.push(Frame::Integer(0)),
            Err(e) => return db_err(e),
        }
    }
    Frame::Array(out)
}

fn scard(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'scard' command".into());
    };
    match app.db.scard(&key) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn srandmember(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'srandmember' command".into());
    };
    let count = match args.get(1) {
        None => None,
        Some(c) => match arg_bulk(c).and_then(|b| parse_i64(&b)) {
            Some(n) => Some(n),
            None => {
                return Frame::Error("ERR value is not an integer or out of range".into());
            }
        },
    };
    match app.db.srandmember(&key, count) {
        Ok(v) => match count {
            None => v
                .into_iter()
                .next()
                .flatten()
                .map(Frame::Bulk)
                .unwrap_or(Frame::Null),
            Some(_) => Frame::Array(
                v.into_iter()
                    .map(|o| o.map(Frame::Bulk).unwrap_or(Frame::Null))
                    .collect(),
            ),
        },
        Err(e) => db_err(e),
    }
}

fn spop(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'spop' command".into());
    };
    match args.get(1) {
        None => match app.db.spop(&key, 1) {
            Ok(Some(mut v)) => v.pop().map(Frame::Bulk).unwrap_or(Frame::Null),
            Ok(None) => Frame::Null,
            Err(e) => db_err(e),
        },
        Some(c) => {
            let Some(c) = arg_bulk(c).and_then(|b| parse_i64(&b)).filter(|c| *c >= 0) else {
                return Frame::Error("ERR value is not an integer or out of range".into());
            };
            match app.db.spop(&key, c as usize) {
                Ok(Some(v)) => Frame::Array(v.into_iter().map(Frame::Bulk).collect()),
                Ok(None) => Frame::Null,
                Err(e) => db_err(e),
            }
        }
    }
}

fn set_op(app: &Arc<App>, args: &[Frame], op: daikon_core::SetOp) -> Frame {
    if args.is_empty() {
        return Frame::Error("ERR wrong number of arguments".into());
    }
    let keys: Vec<Bytes> = args.iter().filter_map(arg_bulk).collect();
    match app.db.set_op(&keys, op) {
        Ok(s) => Frame::Array(s.into_iter().map(Frame::Bulk).collect()),
        Err(e) => db_err(e),
    }
}

fn set_op_store(app: &Arc<App>, args: &[Frame], op: daikon_core::SetOp) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments".into());
    }
    let Some(dest) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    let keys: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    match app.db.set_op_store(dest, &keys, op) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

// ---------- Sorted sets ----------

pub(crate) fn parse_score(b: &Bytes) -> Option<f64> {
    let s = std::str::from_utf8(b).ok()?.trim().parse::<f64>().ok()?;
    if s.is_nan() {
        None
    } else {
        Some(s)
    }
}

/// Score bound: "-inf", "+inf"/"inf", plain float, "(x" exclusive.
fn parse_score_bound(b: &Bytes) -> Option<(f64, bool)> {
    let t = std::str::from_utf8(b).ok()?.trim();
    let (excl, t) = match t.strip_prefix('(') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let v = match t.to_ascii_lowercase().as_str() {
        "inf" | "+inf" => f64::INFINITY,
        "-inf" => f64::NEG_INFINITY,
        x => x.parse::<f64>().ok()?,
    };
    if v.is_nan() {
        None
    } else {
        Some((v, excl))
    }
}

fn withscores_frame(pairs: Vec<(Bytes, f64)>, withscores: bool) -> Frame {
    if withscores {
        Frame::Array(
            pairs
                .into_iter()
                .flat_map(|(m, s)| {
                    [
                        Frame::Bulk(m),
                        Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes())),
                    ]
                })
                .collect(),
        )
    } else {
        Frame::Array(pairs.into_iter().map(|(m, _)| Frame::Bulk(m)).collect())
    }
}

/// ZADD key [NX|XX|GT|LT|CH|INCR] score member [score member ...]
fn zadd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'zadd' command".into());
    };
    let mut opts = daikon_core::ZAddOpts::default();
    let mut i = 1;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => break, // start of score/member pairs
        };
        match flag.as_slice() {
            b"NX" => opts.nx = true,
            b"XX" => opts.xx = true,
            b"GT" => opts.gt = true,
            b"LT" => opts.lt = true,
            b"CH" => opts.ch = true,
            b"INCR" => opts.incr = true,
            _ => break,
        }
        i += 1;
    }
    if (opts.nx && opts.xx) || (opts.gt && opts.lt) || (opts.gt && opts.nx) || (opts.lt && opts.nx)
    {
        return Frame::Error("ERR syntax error".into());
    }
    let tail = &args[i..];
    if tail.is_empty() || !tail.len().is_multiple_of(2) {
        return Frame::Error("ERR syntax error".into());
    }
    if opts.incr && tail.len() != 2 {
        return Frame::Error("ERR INCR option supports a single increment-element pair".into());
    }
    let mut members = Vec::with_capacity(tail.len() / 2);
    for w in tail.as_chunks::<2>().0 {
        let (Some(s), Some(m)) = (
            arg_bulk(&w[0]).and_then(|b| parse_score(&b)),
            arg_bulk(&w[1]),
        ) else {
            return Frame::Error("ERR value is not a valid float".into());
        };
        members.push((s, m));
    }
    match app.db.zadd(key.clone(), members, opts) {
        Ok(daikon_core::ZAddOut::Count(n)) => {
            app.blockers
                .wake(crate::blockers::WaitKind::ZSet, &key, n.max(1));
            Frame::Integer(n as i64)
        }
        Ok(daikon_core::ZAddOut::Score(s)) => {
            app.blockers.wake(crate::blockers::WaitKind::ZSet, &key, 1);
            Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes()))
        }
        Err(e) => db_err(e),
    }
}

fn zscore(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(member)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'zscore' command".into());
    };
    match app.db.zscore(&key, &member) {
        Ok(Some(s)) => Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes())),
        Ok(None) => Frame::Null,
        Err(e) => db_err(e),
    }
}

fn zmscore(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'zmscore' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'zmscore' command".into());
    };
    let members: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    match app.db.zmscore(&key, &members) {
        Ok(v) => Frame::Array(
            v.into_iter()
                .map(|o| {
                    o.map(|s| Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes())))
                        .unwrap_or(Frame::Null)
                })
                .collect(),
        ),
        Err(e) => db_err(e),
    }
}

fn zrank(app: &Arc<App>, args: &[Frame], rev: bool) -> Frame {
    let (Some(key), Some(member)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    match app.db.zrank(&key, &member, rev) {
        Ok(Some(r)) => Frame::Integer(r as i64),
        Ok(None) => Frame::Null,
        Err(e) => db_err(e),
    }
}

fn zcard(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'zcard' command".into());
    };
    match app.db.zcard(&key) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn zrem(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'zrem' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'zrem' command".into());
    };
    let members: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    match app.db.zrem(&key, &members) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn zincrby(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(member)) = (
        args.first().and_then(arg_bulk),
        args.get(2).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'zincrby' command".into());
    };
    // ZINCRBY key increment member
    let Some(by) = args.get(1).and_then(arg_bulk).and_then(|b| parse_score(&b)) else {
        return Frame::Error("ERR value is not a valid float".into());
    };
    let opts = daikon_core::ZAddOpts {
        incr: true,
        ..Default::default()
    };
    match app.db.zadd(key, vec![(by, member)], opts) {
        Ok(daikon_core::ZAddOut::Score(s)) => {
            Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes()))
        }
        Ok(_) => Frame::Error("ERR internal error".into()),
        Err(e) => db_err(e),
    }
}

fn zpop(app: &Arc<App>, args: &[Frame], min: bool) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    let count = match args.get(1) {
        None => 1,
        Some(c) => match arg_bulk(c).and_then(|b| parse_i64(&b)).filter(|c| *c >= 0) {
            Some(n) => n as usize,
            None => {
                return Frame::Error("ERR value is not an integer or out of range".into());
            }
        },
    };
    match app.db.zpop(&key, min, count) {
        Ok(v) => withscores_frame(v, true), // ZPOP always returns member+score pairs
        Err(e) => db_err(e),
    }
}

fn zcount(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'zcount' command".into());
    };
    let (min, max) = match (
        args.get(1).and_then(arg_bulk),
        args.get(2).and_then(arg_bulk),
    ) {
        (Some(a), Some(b)) => (a, b),
        _ => return Frame::Error("ERR wrong number of arguments for 'zcount' command".into()),
    };
    let (Some(min), Some(max)) = (parse_score_bound(&min), parse_score_bound(&max)) else {
        return Frame::Error("ERR min or max is not a float".into());
    };
    let min = daikon_core::ScoreBound {
        val: min.0,
        exclusive: min.1,
    };
    let max = daikon_core::ScoreBound {
        val: max.0,
        exclusive: max.1,
    };
    match app.db.zcount(&key, min, max) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

/// ZRANGE/ZREVRANGE key start stop [WITHSCORES]
fn zrange(app: &Arc<App>, args: &[Frame], rev: bool) -> Frame {
    let (Some(key), Some(start), Some(stop)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
        args.get(2).and_then(arg_bulk).and_then(|b| parse_i64(&b)),
    ) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    let mut withscores = false;
    let mut i = 3;
    while i < args.len() {
        match &args[i] {
            Frame::Bulk(b) if b.eq_ignore_ascii_case(b"WITHSCORES") => withscores = true,
            _ => return Frame::Error("ERR syntax error".into()),
        }
        i += 1;
    }
    match app.db.zrange(&key, start, stop, rev) {
        Ok(v) => withscores_frame(v, withscores),
        Err(e) => db_err(e),
    }
}

/// ZRANGEBYSCORE key min max [WITHSCORES] [LIMIT offset count]
fn zrangebyscore(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'zrangebyscore' command".into());
    };
    let (min, max) = match (
        args.get(1).and_then(arg_bulk),
        args.get(2).and_then(arg_bulk),
    ) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            return Frame::Error("ERR wrong number of arguments for 'zrangebyscore' command".into())
        }
    };
    let (Some(min), Some(max)) = (parse_score_bound(&min), parse_score_bound(&max)) else {
        return Frame::Error("ERR min or max is not a float".into());
    };
    let mut withscores = false;
    let mut offset = 0usize;
    let mut count: Option<usize> = None;
    let mut i = 3;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => return Frame::Error("ERR syntax error".into()),
        };
        match flag.as_slice() {
            b"WITHSCORES" => withscores = true,
            b"LIMIT" => {
                let (Some(o), Some(c)) = (
                    args.get(i + 1)
                        .and_then(arg_bulk)
                        .and_then(|b| parse_i64(&b)),
                    args.get(i + 2)
                        .and_then(arg_bulk)
                        .and_then(|b| parse_i64(&b)),
                ) else {
                    return Frame::Error("ERR syntax error".into());
                };
                if o < 0 || c < -1 {
                    return Frame::Error("ERR value is not an integer or out of range".into());
                }
                // LIMIT <offset> -1 means "all from offset" in Redis.
                offset = o as usize;
                count = if c == -1 { None } else { Some(c as usize) };
                i += 2;
            }
            _ => return Frame::Error("ERR syntax error".into()),
        }
        i += 1;
    }
    match app.db.zrangebyscore(
        &key,
        daikon_core::ScoreBound {
            val: min.0,
            exclusive: min.1,
        },
        daikon_core::ScoreBound {
            val: max.0,
            exclusive: max.1,
        },
        offset,
        count,
    ) {
        Ok(v) => withscores_frame(v, withscores),
        Err(e) => db_err(e),
    }
}

// ---------- Bitmaps ----------

fn parse_bit_offset(b: &Bytes) -> Option<u64> {
    // Non-negative only (Redis rejects negatives as out of range).
    let s = std::str::from_utf8(b).ok()?.trim();
    if s.starts_with('-') || s.starts_with('+') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn setbit(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(off), Some(val)) = (
        args.first().and_then(arg_bulk),
        args.get(1)
            .and_then(arg_bulk)
            .and_then(|b| parse_bit_offset(&b)),
        args.get(2).and_then(arg_bulk),
    ) else {
        // Distinguish missing args from bad offset/value like Redis does.
        if args.len() < 3 {
            return Frame::Error("ERR wrong number of arguments for 'setbit' command".into());
        }
        return Frame::Error("ERR bit offset is not an integer or out of range".into());
    };
    let on = match val.as_ref() {
        b"0" => false,
        b"1" => true,
        _ => return Frame::Error("ERR bit is not an integer or out of range".into()),
    };
    match app.db.setbit(key, off, on) {
        Ok(prev) => Frame::Integer(prev as i64),
        Err(e) => db_err(e),
    }
}

fn getbit(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(off)) = (
        args.first().and_then(arg_bulk),
        args.get(1)
            .and_then(arg_bulk)
            .and_then(|b| parse_bit_offset(&b)),
    ) else {
        if args.len() < 2 {
            return Frame::Error("ERR wrong number of arguments for 'getbit' command".into());
        }
        return Frame::Error("ERR bit offset is not an integer or out of range".into());
    };
    match app.db.getbit(&key, off) {
        Ok(b) => Frame::Integer(b as i64),
        Err(e) => db_err(e),
    }
}

/// BITCOUNT key [start stop [BIT|BYTE]]
fn bitcount(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'bitcount' command".into());
    };
    let (mut start, mut stop, mut by_bit) = (None, None, false);
    match args.len() {
        1 => {}
        3 => {
            start = Some(
                match args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)) {
                    Some(n) => n,
                    None => {
                        return Frame::Error("ERR value is not an integer or out of range".into());
                    }
                },
            );
            stop = Some(
                match args.get(2).and_then(arg_bulk).and_then(|b| parse_i64(&b)) {
                    Some(n) => n,
                    None => {
                        return Frame::Error("ERR value is not an integer or out of range".into());
                    }
                },
            );
        }
        4 => {
            start = Some(
                match args.get(1).and_then(arg_bulk).and_then(|b| parse_i64(&b)) {
                    Some(n) => n,
                    None => {
                        return Frame::Error("ERR value is not an integer or out of range".into());
                    }
                },
            );
            stop = Some(
                match args.get(2).and_then(arg_bulk).and_then(|b| parse_i64(&b)) {
                    Some(n) => n,
                    None => {
                        return Frame::Error("ERR value is not an integer or out of range".into());
                    }
                },
            );
            match &args[3] {
                Frame::Bulk(b) if b.eq_ignore_ascii_case(b"BIT") => by_bit = true,
                Frame::Bulk(b) if b.eq_ignore_ascii_case(b"BYTE") => {}
                _ => return Frame::Error("ERR syntax error".into()),
            }
        }
        _ => return Frame::Error("ERR syntax error".into()),
    }
    match app.db.bitcount(&key, start, stop, by_bit) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

/// BITOP operation destkey key [key ...]
fn bitop(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 3 {
        return Frame::Error("ERR wrong number of arguments for 'bitop' command".into());
    }
    let op = match &args[0] {
        Frame::Bulk(b) if b.eq_ignore_ascii_case(b"AND") => daikon_core::BitOp::And,
        Frame::Bulk(b) if b.eq_ignore_ascii_case(b"OR") => daikon_core::BitOp::Or,
        Frame::Bulk(b) if b.eq_ignore_ascii_case(b"XOR") => daikon_core::BitOp::Xor,
        Frame::Bulk(b) if b.eq_ignore_ascii_case(b"NOT") => daikon_core::BitOp::Not,
        _ => return Frame::Error("ERR syntax error".into()),
    };
    let Some(dest) = args.get(1).and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'bitop' command".into());
    };
    let keys: Vec<Bytes> = args[2..].iter().filter_map(arg_bulk).collect();
    if op == daikon_core::BitOp::Not && keys.len() != 1 {
        return Frame::Error("ERR BITOP NOT must be called with a single source key.".into());
    }
    match app.db.bitop(op, dest, &keys) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

/// BITPOS key bit [start [stop [BIT|BYTE]]]
fn bitpos(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(bit)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'bitpos' command".into());
    };
    let bit = match bit.as_ref() {
        b"0" => false,
        b"1" => true,
        _ => return Frame::Error("ERR The bit argument must be 1 or 0.".into()),
    };
    let mut start: Option<i64> = None;
    let mut stop: Option<i64> = None;
    let mut by_bit = false;
    if args.len() >= 3 {
        start = Some(
            match args.get(2).and_then(arg_bulk).and_then(|b| parse_i64(&b)) {
                Some(n) => n,
                None => return Frame::Error("ERR value is not an integer or out of range".into()),
            },
        );
    }
    if args.len() >= 4 {
        stop = Some(
            match args.get(3).and_then(arg_bulk).and_then(|b| parse_i64(&b)) {
                Some(n) => n,
                None => return Frame::Error("ERR value is not an integer or out of range".into()),
            },
        );
    }
    if args.len() >= 5 {
        match &args[4] {
            Frame::Bulk(b) if b.eq_ignore_ascii_case(b"BIT") => by_bit = true,
            Frame::Bulk(b) if b.eq_ignore_ascii_case(b"BYTE") => {}
            _ => return Frame::Error("ERR syntax error".into()),
        }
    }
    if args.len() > 5 {
        return Frame::Error("ERR syntax error".into());
    }
    match app.db.bitpos(&key, bit, start, stop, by_bit) {
        Ok(n) => Frame::Integer(n),
        Err(e) => db_err(e),
    }
}

// ---------- Streams (minimal: no consumer groups, no BLOCK) ----------

fn format_stream_id(id: (u64, u64)) -> Bytes {
    Bytes::from(format!("{}-{}", id.0, id.1).into_bytes())
}

/// Parse "ms-seq" or "ms" (seq defaults per `end_default_max`).
pub(crate) fn parse_stream_id_part(b: &Bytes, end_default_max: bool) -> Option<(u64, u64)> {
    let t = std::str::from_utf8(b).ok()?.trim();
    if t == "-" {
        return Some((0, 0));
    }
    if t == "+" {
        return Some((u64::MAX, u64::MAX));
    }
    match t.split_once('-') {
        Some((ms, seq)) => {
            let ms: u64 = ms.parse().ok()?;
            if seq == "*" {
                return None; // only valid in XADD, handled separately
            }
            Some((ms, seq.parse().ok()?))
        }
        None => {
            let ms: u64 = t.parse().ok()?;
            Some((ms, if end_default_max { u64::MAX } else { 0 }))
        }
    }
}

fn parse_xadd_id(b: &Bytes) -> Option<daikon_core::NewId> {
    let t = std::str::from_utf8(b).ok()?.trim();
    if t == "*" {
        return Some(daikon_core::NewId::Auto);
    }
    match t.split_once('-') {
        Some((ms, "*")) => Some(daikon_core::NewId::MsTime(ms.parse().ok()?)),
        Some((ms, seq)) => Some(daikon_core::NewId::Exact(
            ms.parse().ok()?,
            seq.parse().ok()?,
        )),
        None => None,
    }
}

pub(crate) fn stream_entry_frame(id: (u64, u64), fields: Vec<(Bytes, Bytes)>) -> Frame {
    Frame::Array(vec![
        Frame::Bulk(format_stream_id(id)),
        Frame::Array(
            fields
                .into_iter()
                .flat_map(|(k, v)| [Frame::Bulk(k), Frame::Bulk(v)])
                .collect(),
        ),
    ])
}

/// XADD key [MAXLEN [~|=] N | MINID [~|=] id] ID field [value ...]
fn xadd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'xadd' command".into());
    };
    let mut trim: Option<daikon_core::StreamTrim> = None;
    let mut i = 1;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => break,
        };
        match flag.as_slice() {
            b"MAXLEN" => {
                let (Some(mode), Some(n)) = (
                    args.get(i + 1).and_then(arg_bulk),
                    args.get(i + 2)
                        .and_then(arg_bulk)
                        .and_then(|b| parse_u64(&b)),
                ) else {
                    // MAXLEN N without ~/= is also valid Redis syntax
                    let Some(n) = args
                        .get(i + 1)
                        .and_then(arg_bulk)
                        .and_then(|b| parse_u64(&b))
                    else {
                        return Frame::Error("ERR syntax error".into());
                    };
                    trim = Some(daikon_core::StreamTrim::MaxLen(n));
                    i += 1;
                    i += 1;
                    continue;
                };
                if mode.as_ref() != b"~" && mode.as_ref() != b"=" {
                    return Frame::Error("ERR syntax error".into());
                }
                trim = Some(daikon_core::StreamTrim::MaxLen(n));
                i += 2;
            }
            b"MINID" => {
                let (Some(mode), Some(id)) = (
                    args.get(i + 1).and_then(arg_bulk),
                    args.get(i + 2)
                        .and_then(arg_bulk)
                        .and_then(|b| parse_stream_id_part(&b, false)),
                ) else {
                    return Frame::Error("ERR syntax error".into());
                };
                if mode.as_ref() != b"~" && mode.as_ref() != b"=" {
                    return Frame::Error("ERR syntax error".into());
                }
                trim = Some(daikon_core::StreamTrim::MinId(id.0, id.1));
                i += 2;
            }
            b"LIMIT" => {
                return Frame::Error(
                    "ERR LIMIT option for trim is not supported, remove it".into(),
                );
            }
            _ => break,
        }
        i += 1;
    }
    let rest = &args[i..];
    if rest.len() < 3 || rest.len().is_multiple_of(2) {
        return Frame::Error("ERR wrong number of arguments for 'xadd' command".into());
    }
    let Some(id) = arg_bulk(&rest[0]).and_then(|b| parse_xadd_id(&b)) else {
        return Frame::Error("ERR syntax error".into());
    };
    let mut fields = Vec::with_capacity(rest.len() / 2);
    for w in rest[1..].as_chunks::<2>().0 {
        let (Some(f), Some(v)) = (arg_bulk(&w[0]), arg_bulk(&w[1])) else {
            return Frame::Error("ERR wrong number of arguments for 'xadd' command".into());
        };
        fields.push((f, v));
    }
    match app.db.xadd(key.clone(), id, fields, trim) {
        Ok(new_id) => {
            app.blockers
                .wake(crate::blockers::WaitKind::Stream, &key, 1);
            Frame::Bulk(format_stream_id(new_id))
        }
        Err(e) => db_err(e),
    }
}

fn xlen(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'xlen' command".into());
    };
    match app.db.xlen(&key) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

/// XRANGE/XREVRANGE key start end [COUNT n]
fn xrange(app: &Arc<App>, args: &[Frame], rev: bool) -> Frame {
    let (Some(key), Some(start), Some(stop)) = (
        args.first().and_then(arg_bulk),
        args.get(1)
            .and_then(arg_bulk)
            .and_then(|b| parse_stream_id_part(&b, false)),
        args.get(2)
            .and_then(arg_bulk)
            .and_then(|b| parse_stream_id_part(&b, true)),
    ) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    let mut count: Option<usize> = None;
    let mut i = 3;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => return Frame::Error("ERR syntax error".into()),
        };
        match flag.as_slice() {
            b"COUNT" => {
                let Some(n) = args
                    .get(i + 1)
                    .and_then(arg_bulk)
                    .and_then(|b| parse_i64(&b))
                else {
                    return Frame::Error("ERR syntax error".into());
                };
                if n < 0 {
                    return Frame::Error("ERR value is not an integer or out of range".into());
                }
                count = Some(n as usize);
                i += 1;
            }
            _ => return Frame::Error("ERR syntax error".into()),
        }
        i += 1;
    }
    match app.db.xrange(&key, start, stop, rev, count) {
        Ok(v) => Frame::Array(
            v.into_iter()
                .map(|(id, f)| stream_entry_frame(id, f))
                .collect(),
        ),
        Err(e) => db_err(e),
    }
}

/// XREAD [COUNT n] STREAMS key [key ...] id [id ...] (non-blocking only)
/// Parsed XREAD arguments, shared by the sync handler and blocking flow.
pub(crate) struct XReadArgs {
    pub count: Option<usize>,
    pub block_ms: Option<u64>,
    pub queries: Vec<(Bytes, (u64, u64))>,
}

pub(crate) fn parse_xread(app: &Arc<App>, args: &[Frame]) -> Result<XReadArgs, Frame> {
    let mut count: Option<usize> = None;
    let mut block_ms: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => return Err(Frame::Error("ERR syntax error".into())),
        };
        match flag.as_slice() {
            b"COUNT" => {
                let Some(n) = args
                    .get(i + 1)
                    .and_then(arg_bulk)
                    .and_then(|b| parse_i64(&b))
                else {
                    return Err(Frame::Error("ERR syntax error".into()));
                };
                if n < 0 {
                    return Err(Frame::Error(
                        "ERR value is not an integer or out of range".into(),
                    ));
                }
                count = Some(n as usize);
                i += 1;
            }
            b"BLOCK" => {
                let Some(ms) = args
                    .get(i + 1)
                    .and_then(arg_bulk)
                    .and_then(|b| parse_i64(&b))
                else {
                    return Err(Frame::Error("ERR syntax error".into()));
                };
                if ms < 0 {
                    return Err(Frame::Error(
                        "ERR value is not an integer or out of range".into(),
                    ));
                }
                block_ms = Some(ms as u64);
                i += 1;
            }
            b"STREAMS" => {
                i += 1;
                break;
            }
            _ => return Err(Frame::Error("ERR syntax error".into())),
        }
        i += 1;
    }
    let rest = &args[i..];
    if rest.is_empty() || !rest.len().is_multiple_of(2) {
        return Err(Frame::Error(
            "ERR Unbalanced XREAD list of streams: for each stream key an ID must be specified."
                .into(),
        ));
    }
    let half = rest.len() / 2;
    let mut queries = Vec::with_capacity(half);
    for (k, idf) in rest[..half].iter().zip(rest[half..].iter()) {
        let (Some(k), Some(idf)) = (arg_bulk(k), arg_bulk(idf)) else {
            return Err(Frame::Error("ERR syntax error".into()));
        };
        // "$" = only entries added after this call: resolve to current top.
        let id = if idf.as_ref() == b"$" {
            match app.db.xlast(&k) {
                Ok(top) => top.unwrap_or((0, 0)),
                Err(e) => return Err(db_err(e)),
            }
        } else {
            match parse_stream_id_part(&idf, false) {
                Some(id) => id,
                None => return Err(Frame::Error("ERR syntax error".into())),
            }
        };
        queries.push((k, id));
    }
    Ok(XReadArgs {
        count,
        block_ms,
        queries,
    })
}

pub(crate) fn format_xread(v: Vec<(Bytes, Vec<daikon_core::StreamEntry>)>) -> Frame {
    if v.is_empty() {
        return Frame::NullArray;
    }
    Frame::Array(
        v.into_iter()
            .map(|(k, entries)| {
                Frame::Array(vec![
                    Frame::Bulk(k),
                    Frame::Array(
                        entries
                            .into_iter()
                            .map(|(id, f)| stream_entry_frame(id, f))
                            .collect(),
                    ),
                ])
            })
            .collect(),
    )
}

fn xread(app: &Arc<App>, args: &[Frame]) -> Frame {
    let parsed = match parse_xread(app, args) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if parsed.block_ms.is_some() {
        // Blocking reads run through the async path in connection.rs;
        // the sync dispatcher only serves the non-blocking form.
        return Frame::Error("ERR BLOCK option is not supported, use non-blocking XREAD".into());
    }
    match app.db.xread(&parsed.queries, parsed.count) {
        Ok(v) => format_xread(v),
        Err(e) => db_err(e),
    }
}

fn xdel(app: &Arc<App>, args: &[Frame]) -> Frame {
    if args.len() < 2 {
        return Frame::Error("ERR wrong number of arguments for 'xdel' command".into());
    }
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'xdel' command".into());
    };
    let mut ids = Vec::with_capacity(args.len() - 1);
    for f in &args[1..] {
        let Some(id) = arg_bulk(f).and_then(|b| parse_stream_id_part(&b, false)) else {
            return Frame::Error("ERR syntax error".into());
        };
        ids.push(id);
    }
    match app.db.xdel(&key, &ids) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

/// XTRIM key MAXLEN [=|~] N
fn xtrim(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'xtrim' command".into());
    };
    let flag = match args.get(1) {
        Some(Frame::Bulk(b)) if b.eq_ignore_ascii_case(b"MAXLEN") => true,
        _ => return Frame::Error("ERR syntax error".into()),
    };
    let _ = flag;
    // MAXLEN [~|=] N
    let (mode_idx, n) = match args.get(2).and_then(arg_bulk) {
        Some(m) if m.as_ref() == b"~" || m.as_ref() == b"=" => {
            let Some(n) = args.get(3).and_then(arg_bulk).and_then(|b| parse_u64(&b)) else {
                return Frame::Error("ERR syntax error".into());
            };
            (3, n)
        }
        _ => {
            let Some(n) = args.get(2).and_then(arg_bulk).and_then(|b| parse_u64(&b)) else {
                return Frame::Error("ERR syntax error".into());
            };
            (2, n)
        }
    };
    if args.len() != mode_idx + 1 {
        return Frame::Error("ERR syntax error".into());
    }
    match app.db.xtrim(&key, n) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

// ---------- Pub/Sub ----------

fn sub_confirm(kind: &'static str, name: Bytes, count: usize) -> Frame {
    Frame::Array(vec![
        Frame::Bulk(Bytes::from_static(kind.as_bytes())),
        Frame::Bulk(name),
        Frame::Integer(count as i64),
    ])
}

fn subscribe_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Vec<Frame> {
    subscribe(app, state, args, false)
}

fn psubscribe_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Vec<Frame> {
    subscribe(app, state, args, true)
}

fn unsubscribe_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Vec<Frame> {
    unsubscribe(app, state, args, false)
}

fn punsubscribe_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Vec<Frame> {
    unsubscribe(app, state, args, true)
}

/// SUBSCRIBE / PSUBSCRIBE: one confirm frame per channel, like Redis.
fn subscribe(app: &Arc<App>, state: &mut ConnState, args: &[Frame], pattern: bool) -> Vec<Frame> {
    let cmd = if pattern { "psubscribe" } else { "subscribe" };
    if args.is_empty() {
        return vec![Frame::Error(format!(
            "ERR wrong number of arguments for '{cmd}' command"
        ))];
    }
    let mut out = Vec::with_capacity(args.len());
    for f in args {
        let Some(name) = arg_bulk(f) else {
            return vec![Frame::Error(format!(
                "ERR wrong number of arguments for '{cmd}' command"
            ))];
        };
        if pattern {
            if !state.psubs.contains(&name) {
                state.psubs.push(name.clone());
            }
            app.pubsub.psubscribe(state.id, &state.tx, &name);
            out.push(sub_confirm("psubscribe", name, state.sub_count()));
        } else {
            if !state.subs.contains(&name) {
                state.subs.push(name.clone());
            }
            app.pubsub.subscribe(state.id, &state.tx, &name);
            out.push(sub_confirm("subscribe", name, state.sub_count()));
        }
    }
    out
}

/// UNSUBSCRIBE / PUNSUBSCRIBE: no args unsubscribes from all of that kind.
fn unsubscribe(app: &Arc<App>, state: &mut ConnState, args: &[Frame], pattern: bool) -> Vec<Frame> {
    let (cmd, kind) = if pattern {
        ("punsubscribe", "punsubscribe")
    } else {
        ("unsubscribe", "unsubscribe")
    };
    let names: Vec<Bytes> = if args.is_empty() {
        if pattern {
            std::mem::take(&mut state.psubs)
        } else {
            std::mem::take(&mut state.subs)
        }
    } else {
        let mut v = Vec::with_capacity(args.len());
        for f in args {
            let Some(name) = arg_bulk(f) else {
                return vec![Frame::Error(format!(
                    "ERR wrong number of arguments for '{cmd}' command"
                ))];
            };
            v.push(name);
        }
        v
    };
    let mut out = Vec::with_capacity(names.len().max(1));
    for name in names {
        if pattern {
            state.psubs.retain(|s| s != &name);
            app.pubsub.punsubscribe(state.id, &name);
        } else {
            state.subs.retain(|s| s != &name);
            app.pubsub.unsubscribe(state.id, &name);
        }
        out.push(sub_confirm(kind, name, state.sub_count()));
    }
    // Redis still replies (nil channel, count 0) when nothing was subscribed.
    if out.is_empty() {
        out.push(Frame::Array(vec![
            Frame::Bulk(Bytes::from_static(kind.as_bytes())),
            Frame::Null,
            Frame::Integer(0),
        ]));
    }
    out
}

fn publish(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(channel), Some(payload)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'publish' command".into());
    };
    Frame::Integer(app.pubsub.publish(&channel, &payload) as i64)
}

/// PUBSUB CHANNELS [pattern] | NUMSUB [channel ...] | NUMPAT
fn pubsub_cmd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'pubsub' command".into());
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"CHANNELS" => {
            let pattern = args.get(1).and_then(arg_bulk);
            if args.len() > 2 {
                return Frame::Error("ERR wrong number of arguments for 'pubsub' command".into());
            }
            let mut chans = app.pubsub.list_channels(pattern.as_deref());
            chans.sort();
            Frame::Array(chans.into_iter().map(Frame::Bulk).collect())
        }
        b"NUMSUB" => {
            let keys: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
            Frame::Array(
                app.pubsub
                    .numsub(&keys)
                    .into_iter()
                    .flat_map(|(k, n)| [Frame::Bulk(k), Frame::Integer(n as i64)])
                    .collect(),
            )
        }
        b"NUMPAT" => Frame::Integer(app.pubsub.numpat() as i64),
        _ => Frame::Error("ERR Unknown PUBSUB subcommand. Try CHANNELS, NUMSUB or NUMPAT.".into()),
    }
}

// ---------- Lua scripting ----------

fn sha1_hex(s: &[u8]) -> String {
    sha1_smol::Sha1::from(s).digest().to_string()
}

fn eval_cmd(app: &Arc<App>, args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    eval_run(app, b"EVAL", args)
}

fn evalsha_cmd(app: &Arc<App>, args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    eval_run(app, b"EVALSHA", args)
}

/// EVAL / EVALSHA. Caller holds the global write guard (atomicity).
fn eval_run(app: &Arc<App>, name: &[u8], args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    let cmd_name = if name == b"EVAL" { "eval" } else { "evalsha" };
    if args.len() < 2 {
        return (
            vec![Frame::Error(format!(
                "ERR wrong number of arguments for '{cmd_name}' command"
            ))],
            vec![],
        );
    }
    let Some(src_or_sha) = arg_bulk(&args[0]) else {
        return (
            vec![Frame::Error(format!(
                "ERR wrong number of arguments for '{cmd_name}' command"
            ))],
            vec![],
        );
    };
    let Some(numkeys) = arg_bulk(&args[1]).and_then(|b| parse_i64(&b)) else {
        return (
            vec![Frame::Error(
                "ERR value is not an integer or out of range".into(),
            )],
            vec![],
        );
    };
    if numkeys < 0 || args.len() < 2 + numkeys as usize {
        return (
            vec![Frame::Error(format!(
                "ERR wrong number of arguments for '{cmd_name}' command"
            ))],
            vec![],
        );
    }
    let n = numkeys as usize;
    let keys: Vec<Bytes> = args[2..2 + n].iter().filter_map(arg_bulk).collect();
    let argv: Vec<Bytes> = args[2 + n..].iter().filter_map(arg_bulk).collect();
    if keys.len() != n || keys.len() + argv.len() + 2 != args.len() {
        // Non-bulk frames smuggled in (only possible via crafted input).
        return (
            vec![Frame::Error(format!(
                "ERR wrong number of arguments for '{cmd_name}' command"
            ))],
            vec![],
        );
    }
    let source = if name == b"EVALSHA" {
        let sha = String::from_utf8_lossy(&src_or_sha).to_lowercase();
        match app.scripts.get(&sha) {
            Some(src) => src.clone(),
            None => {
                return (
                    vec![Frame::Error(
                        "NOSCRIPT No matching script. Please use EVAL.".into(),
                    )],
                    vec![],
                );
            }
        }
    } else {
        let sha = sha1_hex(&src_or_sha);
        app.scripts
            .entry(sha)
            .or_insert_with(|| String::from_utf8_lossy(&src_or_sha).into_owned());
        String::from_utf8_lossy(&src_or_sha).into_owned()
    };
    match crate::scripting::run_script(app, &source, keys, argv) {
        Ok((frame, logs)) => (vec![frame], logs),
        Err(msg) => (vec![Frame::Error(msg)], vec![]),
    }
}

fn script_cmd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'script' command".into());
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"LOAD" => {
            let Some(src) = args.get(1).and_then(arg_bulk) else {
                return Frame::Error("ERR wrong number of arguments for 'script' command".into());
            };
            let sha = sha1_hex(&src);
            app.scripts
                .entry(sha.clone())
                .or_insert_with(|| String::from_utf8_lossy(&src).into_owned());
            Frame::Bulk(Bytes::from(sha.into_bytes()))
        }
        b"EXISTS" => {
            if args.len() < 2 {
                return Frame::Error("ERR wrong number of arguments for 'script' command".into());
            }
            Frame::Array(
                args[1..]
                    .iter()
                    .map(|f| match arg_bulk(f) {
                        Some(s) => {
                            let sha = String::from_utf8_lossy(&s).to_lowercase();
                            Frame::Integer(app.scripts.contains_key(&sha) as i64)
                        }
                        None => Frame::Integer(0),
                    })
                    .collect(),
            )
        }
        b"FLUSH" => {
            app.scripts.clear();
            Frame::Simple("OK".into())
        }
        _ => Frame::Error("ERR unknown subcommand, try SCRIPT HELP".into()),
    }
}

// ---------- Observability & connection (5a) ----------

fn info(app: &Arc<App>, args: &[Frame]) -> Frame {
    let section = args
        .first()
        .and_then(arg_bulk)
        .map(|b| String::from_utf8_lossy(&b).to_lowercase())
        .unwrap_or_default();
    let want = |name: &str| section.is_empty() || section == "all" || section == name;
    let mut out = String::new();
    if want("server") {
        out.push_str(&format!(
            "# Server\r\nredis_version:8.1.0-daikon\r\nredis_mode:standalone\r\nos:Linux\r\narch_bits:64\r\nprocess_id:{}\r\nuptime_in_seconds:{}\r\nuptime_in_days:{}\r\n",
            std::process::id(),
            crate::app::uptime_secs(),
            crate::app::uptime_secs() / 86400,
        ));
    }
    if want("clients") {
        out.push_str(&format!(
            "# Clients\r\nconnected_clients:{}\r\n",
            app.clients.len(),
        ));
    }
    if want("memory") {
        out.push_str(&format!(
            "# Memory\r\nused_bytes:{}\r\nmaxmemory:{}\r\nmaxmemory_policy:{}\r\n",
            app.db.used(),
            app.maxmemory.load(std::sync::atomic::Ordering::Relaxed),
            daikon_core::EvictionPolicy::from_discriminant(
                app.maxmemory_policy
                    .load(std::sync::atomic::Ordering::Relaxed)
            )
            .as_str(),
        ));
    }
    if want("persistence") {
        out.push_str(&format!(
            "# Persistence\r\nrdb_changes_since_last_save:{}\r\nrdb_last_save_time:{}\r\naof_enabled:{}\r\n",
            app.dirty.load(std::sync::atomic::Ordering::Relaxed),
            app.last_save.load(std::sync::atomic::Ordering::Relaxed),
            if app.cfg.appendonly { 1 } else { 0 },
        ));
    }
    if want("stats") {
        out.push_str(&format!(
            "# Stats\r\ntotal_commands_processed:{}\r\ninstantaneous_ops_per_sec:{}\r\n",
            app.total_commands
                .load(std::sync::atomic::Ordering::Relaxed),
            app.inst_ops.load(std::sync::atomic::Ordering::Relaxed),
        ));
    }
    if want("replication") {
        out.push_str("# Replication\r\nrole:master\r\nconnected_slaves:0\r\n");
    }
    if want("keyspace") {
        out.push_str(&format!(
            "# Keyspace\r\ndb0:keys={},expires={}\r\n",
            app.db.dbsize(),
            app.db.expires(),
        ));
    }
    Frame::Bulk(Bytes::from(out.into_bytes()))
}

fn slowlog(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'slowlog' command".into());
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"GET" => {
            let n = args
                .get(1)
                .and_then(arg_bulk)
                .and_then(|b| parse_i64(&b))
                .unwrap_or(128)
                .max(0) as usize;
            Frame::Array(
                app.slowlog
                    .get(n)
                    .into_iter()
                    .map(|e| {
                        Frame::Array(vec![
                            Frame::Integer(e.id as i64),
                            Frame::Integer(e.timestamp as i64),
                            Frame::Integer(e.micros as i64),
                            Frame::Array(e.args.into_iter().map(Frame::Bulk).collect()),
                            Frame::Array(vec![
                                Frame::Bulk(Bytes::copy_from_slice(e.peer.as_bytes())),
                                Frame::Bulk(Bytes::copy_from_slice(e.client_name.as_bytes())),
                            ]),
                        ])
                    })
                    .collect(),
            )
        }
        b"LEN" => Frame::Integer(app.slowlog.len() as i64),
        b"RESET" => {
            app.slowlog.reset();
            Frame::Simple("OK".into())
        }
        _ => Frame::Error("ERR unknown subcommand. Try SLOWLOG HELP.".into()),
    }
}

fn client_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Vec<Frame> {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return vec![Frame::Error(
            "ERR wrong number of arguments for 'client' command".into(),
        )];
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"ID" => {
            if !args[1..].is_empty() {
                return vec![Frame::Error(
                    "ERR wrong number of arguments for 'client|id' command".into(),
                )];
            }
            vec![Frame::Integer(state.id as i64)]
        }
        b"SETNAME" => {
            let Some(name) = args.get(1).and_then(arg_bulk) else {
                return vec![Frame::Error(
                    "ERR wrong number of arguments for 'client|setname' command".into(),
                )];
            };
            if let Some(c) = state.client.as_ref() {
                *c.name.lock() = String::from_utf8_lossy(&name).into_owned();
            }
            vec![Frame::Simple("OK".into())]
        }
        b"GETNAME" => {
            if !args[1..].is_empty() {
                return vec![Frame::Error(
                    "ERR wrong number of arguments for 'client|getname' command".into(),
                )];
            }
            match state.client.as_ref() {
                Some(c) => {
                    let n = c.name.lock().clone();
                    if n.is_empty() {
                        vec![Frame::Null]
                    } else {
                        vec![Frame::Bulk(Bytes::from(n.into_bytes()))]
                    }
                }
                None => vec![Frame::Null],
            }
        }
        b"SETINFO" => {
            // Library identification (redis-py etc.): accept, ignore details.
            if args.len() != 3 {
                return vec![Frame::Error(
                    "ERR wrong number of arguments for 'client|setinfo' command".into(),
                )];
            }
            vec![Frame::Simple("OK".into())]
        }
        b"LIST" => {
            if !args[1..].is_empty() {
                return vec![Frame::Error(
                    "ERR wrong number of arguments for 'client|list' command".into(),
                )];
            }
            let now = crate::app::now_unix();
            let mut lines: Vec<(u64, String)> = app
                .clients
                .iter()
                .map(|e| {
                    let c = e.value();
                    use std::sync::atomic::Ordering::Relaxed;
                    let age = now.saturating_sub(c.connected_at);
                    let idle = now.saturating_sub(c.idle_since.load(Relaxed));
                    let sub = c.subs.load(Relaxed);
                    let psub = c.psubs.load(Relaxed);
                    let multi = c.multi.load(Relaxed);
                    let mut flags = String::from("N");
                    if sub + psub > 0 {
                        flags.push('S');
                    }
                    if multi >= 0 {
                        flags.push('M');
                    }
                    (
                        c.id,
                        format!(
                            "id={} addr={} name={} age={} idle={} flags={} db={} sub={} psub={} multi={} qbuf=0 cmd={}",
                            c.id,
                            c.addr,
                            c.name.lock(),
                            age,
                            idle,
                            flags,
                            0,
                            sub,
                            psub,
                            multi,
                            c.last_cmd(),
                        ),
                    )
                })
                .collect();
            lines.sort_by_key(|(id, _)| *id);
            let body = lines.into_iter().map(|(_, l)| l + "\n").collect::<String>();
            vec![Frame::Bulk(Bytes::from(body.into_bytes()))]
        }
        _ => vec![Frame::Error(
            "ERR unknown subcommand. Try CLIENT HELP.".into(),
        )],
    }
}

fn config_cmd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'config' command".into());
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"GET" => {
            let Some(pat) = args.get(1).and_then(arg_bulk) else {
                return Frame::Error(
                    "ERR wrong number of arguments for 'config|get' command".into(),
                );
            };
            if args.len() != 2 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'config|get' command".into(),
                );
            }
            let all = config_all(app);
            let mut out = Vec::new();
            for (k, v) in &all {
                if crate::pubsub::glob_match(&pat, k.as_bytes()) {
                    out.push(Frame::Bulk(Bytes::from(k.clone().into_bytes())));
                    out.push(Frame::Bulk(Bytes::from(v.clone().into_bytes())));
                }
            }
            Frame::Array(out)
        }
        b"SET" => {
            if args.len() != 3 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'config|set' command".into(),
                );
            }
            let (Some(k), Some(v)) = (arg_bulk(&args[1]), arg_bulk(&args[2])) else {
                return Frame::Error(
                    "ERR wrong number of arguments for 'config|set' command".into(),
                );
            };
            match config_set(app, &k, &v) {
                Ok(()) => Frame::Simple("OK".into()),
                Err(e) => Frame::Error(e),
            }
        }
        _ => Frame::Error("ERR unknown subcommand. Try CONFIG HELP.".into()),
    }
}

fn config_all(app: &Arc<App>) -> Vec<(String, String)> {
    use std::sync::atomic::Ordering::Relaxed;
    vec![
        ("bind".into(), app.cfg.bind.clone()),
        ("port".into(), app.cfg.port.to_string()),
        ("loglevel".into(), app.cfg.log_level.clone()),
        ("dir".into(), app.cfg.dir.clone()),
        ("dbfilename".into(), app.cfg.dbfilename.clone()),
        ("save".into(), app.cfg.save.clone()),
        (
            "appendonly".into(),
            if app.cfg.appendonly {
                "yes".into()
            } else {
                "no".into()
            },
        ),
        ("appendfilename".into(), app.cfg.appendfilename.clone()),
        ("appendfsync".into(), app.cfg.appendfsync.clone()),
        ("maxmemory".into(), app.maxmemory.load(Relaxed).to_string()),
        (
            "maxmemory-policy".into(),
            daikon_core::EvictionPolicy::from_discriminant(app.maxmemory_policy.load(Relaxed))
                .as_str()
                .into(),
        ),
        (
            "maxmemory-samples".into(),
            app.maxmemory_samples.load(Relaxed).to_string(),
        ),
        ("slowlog-log-slower-than".into(), {
            let t = app.slowlog.slower_than.load(Relaxed);
            if t == u64::MAX {
                "-1".into()
            } else {
                t.to_string()
            }
        }),
        (
            "slowlog-max-len".into(),
            app.slowlog.max_len.load(Relaxed).to_string(),
        ),
        (
            "lfu-log-factor".into(),
            app.db.lfu_log_factor.load(Relaxed).to_string(),
        ),
        (
            "lfu-decay-time".into(),
            app.db.lfu_decay_minutes.load(Relaxed).to_string(),
        ),
        (
            "requirepass".into(),
            match app.users.get("default") {
                Some(u) if !u.nopass && !u.pass_hashes.is_empty() => {
                    // Redis-compatible: password readable via CONFIG (needs
                    // CONFIG permission, which locked-down users lack). The
                    // hash is not reversible; report that auth is set.
                    "<set>".into()
                }
                _ => "".into(),
            },
        ),
    ]
}

fn config_set(app: &Arc<App>, key: &Bytes, val: &Bytes) -> Result<(), String> {
    use std::sync::atomic::Ordering::Relaxed;
    let v = String::from_utf8_lossy(val);
    match key.to_ascii_uppercase().as_slice() {
        b"MAXMEMORY" => {
            let n = crate::config::parse_mem_size(&v)
                .ok_or_else(|| "ERR value is not an integer or out of range".to_string())?;
            app.maxmemory.store(n, Relaxed);
            Ok(())
        }
        b"MAXMEMORY-POLICY" => {
            let p = daikon_core::EvictionPolicy::parse(&v).ok_or_else(|| {
                "ERR Invalid argument for CONFIG SET 'maxmemory-policy'".to_string()
            })?;
            app.maxmemory_policy.store(p.discriminant(), Relaxed);
            Ok(())
        }
        b"MAXMEMORY-SAMPLES" => {
            let n: u64 = v
                .trim()
                .parse()
                .map_err(|_| "ERR value is not an integer or out of range".to_string())?;
            app.maxmemory_samples.store(n.max(1), Relaxed);
            Ok(())
        }
        b"SLOWLOG-LOG-SLOWER-THAN" => {
            let n: i64 = v
                .trim()
                .parse()
                .map_err(|_| "ERR value is not an integer or out of range".to_string())?;
            app.slowlog
                .slower_than
                .store(if n < 0 { u64::MAX } else { n as u64 }, Relaxed);
            Ok(())
        }
        b"SLOWLOG-MAX-LEN" => {
            let n: u64 = v
                .trim()
                .parse()
                .map_err(|_| "ERR value is not an integer or out of range".to_string())?;
            app.slowlog.max_len.store(n, Relaxed);
            Ok(())
        }
        b"LFU-LOG-FACTOR" => {
            let n: u8 = v
                .trim()
                .parse()
                .map_err(|_| "ERR value is not an integer or out of range".to_string())?;
            app.db.lfu_log_factor.store(n, Relaxed);
            Ok(())
        }
        b"LFU-DECAY-TIME" => {
            let n: u16 = v
                .trim()
                .parse()
                .map_err(|_| "ERR value is not an integer or out of range".to_string())?;
            app.db.lfu_decay_minutes.store(n, Relaxed);
            Ok(())
        }
        b"APPENDFSYNC" => {
            let p = daikon_persistence::FsyncPolicy::parse(&v)
                .ok_or_else(|| "ERR Invalid argument for CONFIG SET 'appendfsync'".to_string())?;
            match app.aof.lock().unwrap().as_ref() {
                Some(aof) => {
                    aof.set_policy(p);
                    Ok(())
                }
                None => Err("ERR appendonly is not enabled".to_string()),
            }
        }
        b"REQUIREPASS" => {
            // Live-update the default-user password (empty clears it).
            match app.users.get_mut("default") {
                Some(mut u) => {
                    let mut next = (**u).clone();
                    if v.is_empty() {
                        next.nopass = true;
                        next.pass_hashes.clear();
                    } else {
                        next.nopass = false;
                        next.pass_hashes = vec![crate::acl::sha256(v.as_bytes())];
                    }
                    *u = std::sync::Arc::new(next);
                    Ok(())
                }
                None => Err("ERR default user is missing".to_string()),
            }
        }
        _ => Err(format!(
            "ERR unknown configuration parameter '{}'",
            String::from_utf8_lossy(key)
        )),
    }
}

fn select_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Frame {
    let Some(idx) = args.first().and_then(arg_bulk).and_then(|b| parse_i64(&b)) else {
        return Frame::Error("ERR wrong number of arguments for 'select' command".into());
    };
    if !(0..16).contains(&idx) {
        return Frame::Error("ERR DB index is out of range".into());
    }
    if idx != 0 && app.cluster.is_some() {
        return Frame::Error("ERR SELECT is not allowed in cluster mode".into());
    }
    // Single shared database (documented simplification).
    state.db_index = idx as u64;
    Frame::Simple("OK".into())
}

fn reset_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Frame {
    if !args.is_empty() {
        return Frame::Error("ERR wrong number of arguments for 'reset' command".into());
    }
    // Leave subscribed mode, drop the transaction, forget watches.
    let subs = std::mem::take(&mut state.subs);
    let psubs = std::mem::take(&mut state.psubs);
    app.pubsub.remove_conn(state.id, &subs, &psubs);
    state.txn_queue = None;
    state.txn_dirty = false;
    state.watched.clear();
    state.db_index = 0;
    state.user = None;
    Frame::Simple("RESET".into())
}

fn hello(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> Frame {
    let mut proto: u64 = 2;
    let mut i = 0;
    let mut auth: Option<(Option<bytes::Bytes>, bytes::Bytes)> = None;
    while i < args.len() {
        let flag = match &args[i] {
            Frame::Bulk(b) => b.to_ascii_uppercase(),
            _ => return Frame::Error("ERR syntax error".into()),
        };
        match flag.as_slice() {
            b"SETNAME" => {
                let Some(name) = args.get(i + 1).and_then(arg_bulk) else {
                    return Frame::Error("ERR syntax error".into());
                };
                if let Some(c) = state.client.as_ref() {
                    *c.name.lock() = String::from_utf8_lossy(&name).into_owned();
                }
                i += 2;
                continue;
            }
            _ if flag.as_slice() == b"AUTH" => {
                // HELLO ... AUTH user pass | AUTH pass (default user). A
                // following SETNAME flag disambiguates the single-pass form.
                let Some(a) = args.get(i + 1).and_then(arg_bulk) else {
                    return Frame::Error("ERR syntax error".into());
                };
                match args.get(i + 2).and_then(arg_bulk) {
                    Some(b) if b.to_ascii_uppercase().as_slice() != b"SETNAME" => {
                        auth = Some((Some(a), b));
                        i += 3;
                    }
                    _ => {
                        auth = Some((None, a));
                        i += 2;
                    }
                }
                continue;
            }
            _ => {
                // Bare version number (HELLO 2 / HELLO 3).
                match std::str::from_utf8(&flag)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    Some(2) => proto = 2,
                    Some(3) => {
                        // Truthful downgrade: we speak RESP2 only.
                        proto = 2;
                    }
                    _ => return Frame::Error("NOPROTO unsupported protocol version".into()),
                }
            }
        }
        i += 1;
    }
    let _ = (proto,);
    if let Some((user, pass)) = auth {
        let name = match user {
            Some(u) => String::from_utf8_lossy(&u).into_owned(),
            None => "default".to_string(),
        };
        match app.users.get(&name) {
            Some(u) if u.check_password(&pass) => state.user = Some(u.clone()),
            _ => {
                return Frame::Error(
                    "WRONGPASS invalid username-password pair or user is disabled.".into(),
                );
            }
        }
    }
    let _ = app;
    Frame::Map(vec![
        (
            Frame::Bulk(Bytes::from_static(b"server")),
            Frame::Bulk(Bytes::from_static(b"daikon")),
        ),
        (
            Frame::Bulk(Bytes::from_static(b"version")),
            Frame::Bulk(Bytes::from(env!("CARGO_PKG_VERSION").as_bytes())),
        ),
        (Frame::Bulk(Bytes::from_static(b"proto")), Frame::Integer(2)),
        (
            Frame::Bulk(Bytes::from_static(b"id")),
            Frame::Integer(state.id as i64),
        ),
        (
            Frame::Bulk(Bytes::from_static(b"mode")),
            Frame::Bulk(Bytes::from_static(b"standalone")),
        ),
        (
            Frame::Bulk(Bytes::from_static(b"role")),
            Frame::Bulk(Bytes::from_static(b"master")),
        ),
        (
            Frame::Bulk(Bytes::from_static(b"modules")),
            Frame::Array(vec![]),
        ),
    ])
}

fn keys_cmd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(pat) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'keys' command".into());
    };
    let keys = app.db.keys_matching(|k| crate::pubsub::glob_match(&pat, k));
    Frame::Array(keys.into_iter().map(Frame::Bulk).collect())
}

// ---------- ACL (5b MVP) ----------

fn auth_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    let (username, password) = match args.len() {
        1 => {
            let Some(p) = arg_bulk(&args[0]) else {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'auth' command".into(),
                    )],
                    vec![],
                );
            };
            ("default".to_string(), p)
        }
        2 => {
            let (Some(u), Some(p)) = (arg_bulk(&args[0]), arg_bulk(&args[1])) else {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'auth' command".into(),
                    )],
                    vec![],
                );
            };
            (String::from_utf8_lossy(&u).into_owned(), p)
        }
        _ => {
            // Matches Redis: excess AUTH arguments are a syntax error
            // (bare AUTH is still caught by the table arity check).
            return (vec![Frame::Error("ERR syntax error".into())], vec![]);
        }
    };
    match app.users.get(&username) {
        Some(u) if u.check_password(&password) => {
            state.user = Some(u.clone());
            (vec![Frame::Simple("OK".into())], vec![])
        }
        _ => (
            vec![Frame::Error(
                "WRONGPASS invalid username-password pair or user is disabled.".into(),
            )],
            vec![],
        ),
    }
}

fn acl_cmd(app: &Arc<App>, state: &mut ConnState, args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return (
            vec![Frame::Error(
                "ERR wrong number of arguments for 'acl' command".into(),
            )],
            vec![],
        );
    };
    // ACL command itself requires the acl privilege... MVP: any authenticated
    // (or open-mode) connection may manage users; NOPERM gate above already
    // enforces command allowlists. WHOAMI works pre-auth (needed for probing).
    match sub.to_ascii_uppercase().as_slice() {
        b"WHOAMI" => {
            if !args[1..].is_empty() {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|whoami' command".into(),
                    )],
                    vec![],
                );
            }
            let name = match state.user.as_ref() {
                Some(u) => u.name.clone(),
                None => "default".to_string(),
            };
            (vec![Frame::Bulk(Bytes::from(name.into_bytes()))], vec![])
        }
        b"SETUSER" => {
            if args.len() < 2 {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|setuser' command".into(),
                    )],
                    vec![],
                );
            }
            let Some(name) = arg_bulk(&args[1]) else {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|setuser' command".into(),
                    )],
                    vec![],
                );
            };
            let name = String::from_utf8_lossy(&name).into_owned();
            let rules: Vec<Vec<u8>> = args[2..]
                .iter()
                .filter_map(arg_bulk)
                .map(|b| b.to_vec())
                .collect();
            if rules.len() + 2 != args.len() {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|setuser' command".into(),
                    )],
                    vec![],
                );
            }
            let mut user = match app.users.get(&name) {
                Some(u) => (**u).clone(),
                None => crate::acl::AclUser {
                    name: name.clone(),
                    enabled: false,
                    nopass: false,
                    pass_hashes: Vec::new(),
                    allow_all: false,
                    allowed: std::collections::HashSet::new(),
                    denied: std::collections::HashSet::new(),
                },
            };
            match crate::acl::apply_rules(&mut user, &rules) {
                Ok(()) => {
                    app.users.insert(name, std::sync::Arc::new(user));
                    (vec![Frame::Simple("OK".into())], vec![])
                }
                Err(e) => (vec![Frame::Error(e)], vec![]),
            }
        }
        b"DELUSER" => {
            if args.len() < 2 {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|deluser' command".into(),
                    )],
                    vec![],
                );
            }
            let mut n = 0;
            for f in &args[1..] {
                let Some(name) = arg_bulk(f) else {
                    return (
                        vec![Frame::Error(
                            "ERR wrong number of arguments for 'acl|deluser' command".into(),
                        )],
                        vec![],
                    );
                };
                let name = String::from_utf8_lossy(&name);
                if name == "default" {
                    return (
                        vec![Frame::Error(
                            "ERR The 'default' user cannot be removed".into(),
                        )],
                        vec![],
                    );
                }
                if app.users.remove(name.as_ref()).is_some() {
                    n += 1;
                }
            }
            (vec![Frame::Integer(n)], vec![])
        }
        b"GETUSER" => {
            if args.len() != 2 {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|getuser' command".into(),
                    )],
                    vec![],
                );
            }
            let Some(name) = arg_bulk(&args[1]) else {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|getuser' command".into(),
                    )],
                    vec![],
                );
            };
            let name = String::from_utf8_lossy(&name);
            match app.users.get(name.as_ref()) {
                None => (vec![Frame::Null], vec![]),
                Some(u) => {
                    let mut cmds = String::new();
                    if u.allow_all {
                        cmds.push_str("+@all ");
                    } else {
                        cmds.push_str("-@all ");
                    }
                    let mut allow: Vec<&Vec<u8>> = u.allowed.iter().collect();
                    allow.sort();
                    for c in allow {
                        cmds.push('+');
                        cmds.push_str(&String::from_utf8_lossy(c));
                        cmds.push(' ');
                    }
                    let mut denied: Vec<&Vec<u8>> = u.denied.iter().collect();
                    denied.sort();
                    for c in denied {
                        cmds.push('-');
                        cmds.push_str(&String::from_utf8_lossy(c));
                        cmds.push(' ');
                    }
                    let cmds = cmds.trim_end().to_string();
                    let hashes: Vec<Frame> = u
                        .pass_hashes
                        .iter()
                        .map(|h| {
                            Frame::Bulk(Bytes::from(
                                h.iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect::<String>()
                                    .into_bytes(),
                            ))
                        })
                        .collect();
                    (
                        vec![Frame::Map(vec![
                            (
                                Frame::Bulk(Bytes::from_static(b"flags")),
                                Frame::Array(vec![
                                    if u.enabled {
                                        Frame::Bulk(Bytes::from_static(b"on"))
                                    } else {
                                        Frame::Bulk(Bytes::from_static(b"off"))
                                    },
                                    if u.nopass {
                                        Frame::Bulk(Bytes::from_static(b"nopass"))
                                    } else {
                                        Frame::Bulk(Bytes::from_static(b"resetpass"))
                                    },
                                ]),
                            ),
                            (
                                Frame::Bulk(Bytes::from_static(b"passwords")),
                                Frame::Array(hashes),
                            ),
                            (
                                Frame::Bulk(Bytes::from_static(b"commands")),
                                Frame::Bulk(Bytes::from(cmds.into_bytes())),
                            ),
                            (
                                Frame::Bulk(Bytes::from_static(b"keys")),
                                Frame::Bulk(Bytes::from_static(b"")),
                            ),
                        ])],
                        vec![],
                    )
                }
            }
        }
        b"LIST" => {
            if !args[1..].is_empty() {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|list' command".into(),
                    )],
                    vec![],
                );
            }
            (
                vec![Frame::Array(
                    crate::acl::render_aclfile(
                        &app.users
                            .iter()
                            .map(|e| (e.key().clone(), e.value().clone()))
                            .collect(),
                    )
                    .lines()
                    .map(|l| Frame::Bulk(Bytes::copy_from_slice(l.as_bytes())))
                    .collect(),
                )],
                vec![],
            )
        }
        b"USERS" => {
            if !args[1..].is_empty() {
                return (
                    vec![Frame::Error(
                        "ERR wrong number of arguments for 'acl|users' command".into(),
                    )],
                    vec![],
                );
            }
            let mut names: Vec<String> = app.users.iter().map(|e| e.key().clone()).collect();
            names.sort();
            (
                vec![Frame::Array(
                    names
                        .into_iter()
                        .map(|n| Frame::Bulk(Bytes::from(n.into_bytes())))
                        .collect(),
                )],
                vec![],
            )
        }
        _ => (
            vec![Frame::Error("ERR unknown subcommand. Try ACL HELP.".into())],
            vec![],
        ),
    }
}

// ---------- Vectors (6a, flat) ----------

/// Raw f32 LE bytes -> embedding. Rejects empty, ragged, and non-finite.
fn parse_vector(raw: &[u8]) -> Option<Vec<f32>> {
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return None;
    }
    let emb: Vec<f32> = raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes(*c))
        .collect();
    if emb.iter().any(|f| !f.is_finite()) {
        return None;
    }
    Some(emb)
}

fn vadd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'vadd' command".into());
    };
    let tail = &args[1..];
    if tail.is_empty() || !tail.len().is_multiple_of(2) {
        return Frame::Error("ERR syntax error".into());
    }
    let mut pairs = Vec::with_capacity(tail.len() / 2);
    for w in tail.as_chunks::<2>().0 {
        let (Some(v), Some(m)) = (arg_bulk(&w[0]), arg_bulk(&w[1])) else {
            return Frame::Error("ERR syntax error".into());
        };
        let Some(emb) = parse_vector(&v) else {
            return Frame::Error("ERR invalid vector (want raw f32 LE bytes)".into());
        };
        pairs.push((m, emb));
    }
    match app.db.vadd(key, pairs) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

fn vsim(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'vsim' command".into());
    };
    let Some(raw) = args.get(1).and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'vsim' command".into());
    };
    let Some(query) = parse_vector(&raw) else {
        return Frame::Error("ERR invalid vector (want raw f32 LE bytes)".into());
    };
    let mut count: Option<usize> = None;
    if args.len() > 2 {
        let (Some(flag), Some(n)) = (
            args.get(2).and_then(arg_bulk),
            args.get(3).and_then(arg_bulk),
        ) else {
            return Frame::Error("ERR syntax error".into());
        };
        if !flag.eq_ignore_ascii_case(b"COUNT") {
            return Frame::Error("ERR syntax error".into());
        }
        let Some(n) = std::str::from_utf8(&n)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&n| n >= 0)
        else {
            return Frame::Error("ERR value is not an integer or out of range".into());
        };
        count = Some(n as usize);
    }
    match app.db.vsim(&key, &query, count) {
        Ok(hits) => Frame::Array(
            hits.into_iter()
                .map(|(m, s)| {
                    Frame::Array(vec![
                        Frame::Bulk(m),
                        Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes())),
                    ])
                })
                .collect(),
        ),
        Err(e) => db_err(e),
    }
}

fn vdel(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'vdel' command".into());
    };
    let members: Vec<Bytes> = args[1..].iter().filter_map(arg_bulk).collect();
    if members.len() + 1 != args.len() {
        return Frame::Error("ERR wrong number of arguments for 'vdel' command".into());
    }
    match app.db.vdel(&key, &members) {
        Ok(n) => Frame::Integer(n),
        Err(e) => db_err(e),
    }
}

fn vdim(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'vdim' command".into());
    };
    match app.db.vdim(&key) {
        Ok(Some(d)) => Frame::Integer(d as i64),
        Ok(None) => Frame::Null,
        Err(e) => db_err(e),
    }
}

fn vcard(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'vcard' command".into());
    };
    match app.db.vcard(&key) {
        Ok(n) => Frame::Integer(n as i64),
        Err(e) => db_err(e),
    }
}

// ---------- JSON (6b, single-path subset) ----------

fn json_path_err(e: daikon_core::DbError) -> Frame {
    match e {
        daikon_core::DbError::NotInt => {
            Frame::Error("ERR invalid JSON path (want $, $.a, $[0])".into())
        }
        daikon_core::DbError::OutOfRange => {
            Frame::Error("ERR path does not exist or cannot be created".into())
        }
        other => db_err(other),
    }
}

fn json_path_arg(args: &[Frame], cmd: &str) -> Result<Bytes, Frame> {
    match args.get(1) {
        None => Ok(Bytes::from_static(b"$")),
        Some(f) => arg_bulk(f).ok_or_else(|| {
            Frame::Error(format!("ERR wrong number of arguments for '{cmd}' command"))
        }),
    }
}

fn json_set(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(path), Some(raw)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
        args.get(2).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'json.set' command".into());
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Frame::Error("ERR invalid JSON".into());
    };
    match app.db.json_set(key, &path, val) {
        Ok(()) => Frame::Simple("OK".into()),
        Err(e) => json_path_err(e),
    }
}

fn json_get(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'json.get' command".into());
    };
    let path = match json_path_arg(args, "json.get") {
        Ok(p) => p,
        Err(e) => return e,
    };
    match app.db.json_get(&key, &path) {
        Ok(Some(v)) => Frame::Bulk(Bytes::from(
            serde_json::to_vec(&v).unwrap_or_else(|_| b"null".to_vec()),
        )),
        Ok(None) => Frame::Null,
        Err(e) => json_path_err(e),
    }
}

fn json_del(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'json.del' command".into());
    };
    let path = match json_path_arg(args, "json.del") {
        Ok(p) => p,
        Err(e) => return e,
    };
    match app.db.json_del(&key, &path) {
        Ok(n) => Frame::Integer(n),
        Err(e) => json_path_err(e),
    }
}

fn json_type(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'json.type' command".into());
    };
    let path = match json_path_arg(args, "json.type") {
        Ok(p) => p,
        Err(e) => return e,
    };
    match app.db.json_type(&key, &path) {
        Ok(Some(t)) => Frame::Bulk(Bytes::from_static(t.as_bytes())),
        Ok(None) => Frame::Null,
        Err(e) => json_path_err(e),
    }
}

// ---------- Time series (6c) ----------

/// "-" / "+" (unbounded) or integer. None = invalid.
fn ts_bound(b: &Bytes) -> Option<Option<i64>> {
    if b.as_ref() == b"-" || b.as_ref() == b"+" {
        return Some(None);
    }
    std::str::from_utf8(b)
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()
        .map(Some)
}

fn ts_agg_flag(args: &[Frame], i: &mut usize) -> Result<Option<(daikon_core::TsAgg, u64)>, Frame> {
    let Some(flag) = args.get(*i).and_then(arg_bulk) else {
        return Ok(None);
    };
    if !flag.eq_ignore_ascii_case(b"AGGREGATION") {
        return Err(Frame::Error("ERR syntax error".into()));
    }
    let (Some(t), Some(b)) = (
        args.get(*i + 1).and_then(arg_bulk),
        args.get(*i + 2).and_then(arg_bulk),
    ) else {
        return Err(Frame::Error("ERR syntax error".into()));
    };
    let agg = match t.to_ascii_uppercase().as_slice() {
        b"AVG" => daikon_core::TsAgg::Avg,
        b"MIN" => daikon_core::TsAgg::Min,
        b"MAX" => daikon_core::TsAgg::Max,
        b"SUM" => daikon_core::TsAgg::Sum,
        b"COUNT" => daikon_core::TsAgg::Count,
        _ => return Err(Frame::Error("ERR invalid aggregation type".into())),
    };
    let Ok(bucket) = std::str::from_utf8(&b).unwrap_or("").trim().parse::<u64>() else {
        return Err(Frame::Error(
            "ERR value is not an integer or out of range".into(),
        ));
    };
    if bucket == 0 {
        return Err(Frame::Error("ERR bucket must be positive".into()));
    }
    *i += 3;
    Ok(Some((agg, bucket)))
}

fn ts_samples(frames: Vec<(i64, f64)>) -> Frame {
    Frame::Array(
        frames
            .into_iter()
            .map(|(t, v)| {
                Frame::Array(vec![
                    Frame::Integer(t),
                    Frame::Bulk(Bytes::from(daikon_core::format_float(v).into_bytes())),
                ])
            })
            .collect(),
    )
}

fn ts_create(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'ts.create' command".into());
    };
    let mut labels = Vec::new();
    if args.len() > 1 {
        let Some(kw) = args.get(1).and_then(arg_bulk) else {
            return Frame::Error("ERR syntax error".into());
        };
        if !kw.eq_ignore_ascii_case(b"LABELS") {
            return Frame::Error("ERR syntax error".into());
        }
        let tail = &args[2..];
        if tail.is_empty() || !tail.len().is_multiple_of(2) {
            return Frame::Error("ERR syntax error".into());
        }
        for w in tail.as_chunks::<2>().0 {
            let (Some(l), Some(v)) = (arg_bulk(&w[0]), arg_bulk(&w[1])) else {
                return Frame::Error("ERR syntax error".into());
            };
            labels.push((l, v));
        }
    }
    match app.db.ts_create(key, labels) {
        Ok(()) => Frame::Simple("OK".into()),
        Err(e) => db_err(e),
    }
}

fn ts_add(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(ts), Some(val)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
        args.get(2).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'ts.add' command".into());
    };
    let ts = if ts.as_ref() == b"*" {
        daikon_core::now_ms() as i64
    } else {
        let Some(n) = std::str::from_utf8(&ts)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
        else {
            return Frame::Error("ERR invalid timestamp".into());
        };
        n
    };
    let Some(val) = std::str::from_utf8(&val)
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
    else {
        return Frame::Error("ERR value is not a valid float".into());
    };
    match app.db.ts_add(key, ts, val) {
        Ok(t) => Frame::Integer(t),
        Err(e) => db_err(e),
    }
}

fn ts_range(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(key), Some(from), Some(to)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
        args.get(2).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'ts.range' command".into());
    };
    let (Some(from), Some(to)) = (ts_bound(&from), ts_bound(&to)) else {
        return Frame::Error("ERR invalid timestamp".into());
    };
    let mut i = 3;
    let agg = match ts_agg_flag(args, &mut i) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if i != args.len() {
        return Frame::Error("ERR syntax error".into());
    }
    match app.db.ts_range(&key, from, to, agg) {
        Ok(pts) => ts_samples(pts),
        Err(e) => db_err(e),
    }
}

fn ts_mrange(app: &Arc<App>, args: &[Frame]) -> Frame {
    let (Some(from), Some(to)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'ts.mrange' command".into());
    };
    let (Some(from), Some(to)) = (ts_bound(&from), ts_bound(&to)) else {
        return Frame::Error("ERR invalid timestamp".into());
    };
    let mut i = 2;
    let mut filter: Option<(Bytes, Bytes)> = None;
    let mut agg = None;
    while i < args.len() {
        let Some(flag) = args.get(i).and_then(arg_bulk) else {
            return Frame::Error("ERR syntax error".into());
        };
        if flag.eq_ignore_ascii_case(b"FILTER") {
            if filter.is_some() {
                return Frame::Error("ERR syntax error".into());
            }
            let (Some(l), Some(v)) = (
                args.get(i + 1).and_then(arg_bulk),
                args.get(i + 2).and_then(arg_bulk),
            ) else {
                return Frame::Error("ERR syntax error".into());
            };
            filter = Some((l, v));
            i += 3;
        } else if flag.eq_ignore_ascii_case(b"AGGREGATION") {
            match ts_agg_flag(args, &mut i) {
                Ok(a) => agg = a,
                Err(e) => return e,
            }
        } else {
            return Frame::Error("ERR syntax error".into());
        }
    }
    Frame::Array(
        app.db
            .ts_mrange(filter, from, to, agg)
            .into_iter()
            .map(|(k, pts)| Frame::Array(vec![Frame::Bulk(k), ts_samples(pts)]))
            .collect(),
    )
}

// ---------- Secondary indexes (6d) ----------

fn index_cmd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'index' command".into());
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"CREATE" => {
            // INDEX.CREATE name FIELD field
            let (Some(name), Some(kw), Some(field)) = (
                args.get(1).and_then(arg_bulk),
                args.get(2).and_then(arg_bulk),
                args.get(3).and_then(arg_bulk),
            ) else {
                return Frame::Error(
                    "ERR wrong number of arguments for 'index|create' command".into(),
                );
            };
            if args.len() != 4 || !kw.eq_ignore_ascii_case(b"FIELD") {
                return Frame::Error("ERR syntax error".into());
            }
            let Ok(name) = String::from_utf8(name.to_vec()) else {
                return Frame::Error("ERR invalid index name".into());
            };
            if app.db.index_create(name, field) {
                Frame::Simple("OK".into())
            } else {
                Frame::Error("ERR index already exists".into())
            }
        }
        b"DROP" => {
            if args.len() != 2 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'index|drop' command".into(),
                );
            }
            let Some(name) = args.get(1).and_then(arg_bulk) else {
                return Frame::Error(
                    "ERR wrong number of arguments for 'index|drop' command".into(),
                );
            };
            let name = String::from_utf8_lossy(&name);
            Frame::Integer(i64::from(app.db.index_drop(&name)))
        }
        b"SEARCH" => {
            if args.len() != 3 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'index|search' command".into(),
                );
            }
            let (Some(name), Some(val)) = (
                args.get(1).and_then(arg_bulk),
                args.get(2).and_then(arg_bulk),
            ) else {
                return Frame::Error(
                    "ERR wrong number of arguments for 'index|search' command".into(),
                );
            };
            let name = String::from_utf8_lossy(&name);
            match app.db.index_search(&name, &val) {
                Some(keys) => Frame::Array(keys.into_iter().map(Frame::Bulk).collect()),
                None => Frame::Error("ERR no such index".into()),
            }
        }
        b"LIST" => {
            if args.len() != 1 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'index|list' command".into(),
                );
            }
            Frame::Array(
                app.db
                    .index_list()
                    .into_iter()
                    .map(|n| Frame::Bulk(Bytes::from(n.into_bytes())))
                    .collect(),
            )
        }
        _ => Frame::Error("ERR unknown subcommand. Try INDEX HELP.".into()),
    }
}

// ---------- PITR (6e): BACKUP / RESTORE ----------

/// Backup names double as timestamps (default: unix seconds). Strict
/// charset: the name becomes a filename, traversal is not negotiable.
fn backup_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    if !raw
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_' || *c == b'.')
    {
        return None;
    }
    String::from_utf8(raw.to_vec()).ok()
}

fn backup_path(dir: &str, name: &str) -> std::path::PathBuf {
    std::path::Path::new(dir).join(format!("backup-{name}.rdb"))
}

fn backup(app: &Arc<App>, args: &[Frame]) -> Frame {
    let name = match args.first().and_then(arg_bulk) {
        Some(raw) => match backup_name(&raw) {
            Some(n) => n,
            None => return Frame::Error("ERR invalid backup name".into()),
        },
        None => crate::app::now_unix().to_string(),
    };
    let path = backup_path(&app.cfg.dir, &name);
    match daikon_persistence::save(&app.db, &path) {
        Ok(_) => Frame::Bulk(Bytes::from(name.into_bytes())),
        Err(e) => Frame::Error(format!("ERR backup failed: {e}")),
    }
}

fn restore(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(spec) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'restore' command".into());
    };
    if app.cfg.appendonly {
        // The AOF journal would replay newer writes on top of the restore.
        return Frame::Error("ERR RESTORE requires appendonly no".into());
    }
    let spec = String::from_utf8_lossy(&spec).into_owned();
    let path = match backup_name(spec.as_bytes()).map(|n| backup_path(&app.cfg.dir, &n)) {
        Some(p) if p.exists() => p,
        _ => match spec.trim().parse::<u64>() {
            Ok(ts) => match newest_backup_at_or_before(&app.cfg.dir, ts) {
                Some(p) => p,
                None => return Frame::Error("ERR no backup at or before timestamp".into()),
            },
            Err(_) => return Frame::Error("ERR no such backup".into()),
        },
    };
    // Full switch: definitions from the file win (stale ones dropped).
    // Snapshot first: a corrupt backup must not vaporize live data.
    let snap = app.db.snapshot();
    let defs: Vec<(String, Bytes)> = app
        .db
        .indexes
        .iter()
        .map(|e| (e.key().clone(), e.value().field.clone()))
        .collect();
    app.db.indexes.clear();
    app.db.flush();
    match daikon_persistence::load(&app.db, &path) {
        Ok(_) => {
            use std::sync::atomic::Ordering::Relaxed;
            app.dirty.store(0, Relaxed);
            app.last_save.store(crate::app::now_unix(), Relaxed);
            Frame::Simple("OK".into())
        }
        Err(e) => {
            for s in snap {
                app.db.load_entry(s.key, s.value, s.ttl_ms);
            }
            for (n, f) in defs {
                app.db.index_create(n, f);
            }
            Frame::Error(format!("ERR restore failed: {e}"))
        }
    }
}

/// Newest backup-<ts>.rdb with numeric ts <= `ts`.
fn newest_backup_at_or_before(dir: &str, ts: u64) -> Option<std::path::PathBuf> {
    let rd = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(u64, std::path::PathBuf)> = None;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(stem) = name
            .strip_prefix("backup-")
            .and_then(|s| s.strip_suffix(".rdb"))
        else {
            continue;
        };
        let Ok(n) = stem.parse::<u64>() else { continue };
        if n <= ts && best.as_ref().is_none_or(|(b, _)| n > *b) {
            best = Some((n, e.path()));
        }
    }
    best.map(|(_, p)| p)
}

/// EVALWASM blob numkeys [key ...] [arg ...]. Caller holds the write guard.
fn evalwasm_cmd(app: &Arc<App>, args: &[Frame]) -> (Vec<Frame>, Vec<Bytes>) {
    let Some(blob) = args.first().and_then(arg_bulk) else {
        return (
            vec![Frame::Error(
                "ERR wrong number of arguments for 'evalwasm' command".into(),
            )],
            vec![],
        );
    };
    // numkeys is validated for shape only (the WASM ABI addresses keys
    // through guest memory, not through a KEYS table).
    let Some(nk) = args.get(1).and_then(arg_bulk) else {
        return (
            vec![Frame::Error(
                "ERR wrong number of arguments for 'evalwasm' command".into(),
            )],
            vec![],
        );
    };
    let Ok(nkeys) = std::str::from_utf8(&nk)
        .unwrap_or("")
        .trim()
        .parse::<usize>()
    else {
        return (
            vec![Frame::Error(
                "ERR value is not an integer or out of range".into(),
            )],
            vec![],
        );
    };
    if args.len() < 2 + nkeys {
        return (
            vec![Frame::Error(
                "ERR wrong number of arguments for 'evalwasm' command".into(),
            )],
            vec![],
        );
    }
    match crate::wasm::run_wasm(app, &blob) {
        Ok((n, logs)) => (vec![Frame::Integer(n as i64)], logs),
        Err(e) => (vec![Frame::Error(e)], vec![]),
    }
}

// ---------- Modules API (6g, minimal subset) ----------

/// Built-in feature modules: the Phase 6 data types, each a "module" in
/// the Redis MODULE LIST sense. Dynamic .so loading is not supported in
/// this build (honest error, no fake load).
fn builtin_modules() -> Vec<(&'static str, u64)> {
    vec![
        ("vector", 1),
        ("json", 1),
        ("timeseries", 1),
        ("index", 1),
        ("wasm", 1),
    ]
}

fn module_cmd(_app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'module' command".into());
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"LIST" => Frame::Array(
            builtin_modules()
                .into_iter()
                .map(|(name, ver)| {
                    Frame::Map(vec![
                        (
                            Frame::Bulk(Bytes::from_static(b"name")),
                            Frame::Bulk(Bytes::from(name.as_bytes())),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"ver")),
                            Frame::Integer(ver as i64),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"path")),
                            Frame::Bulk(Bytes::from_static(b"built-in")),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"args")),
                            Frame::Array(vec![]),
                        ),
                    ])
                })
                .collect(),
        ),
        b"LOAD" => Frame::Error(
            "ERR module loading from shared objects is not supported in this build \
             (built-in modules are listed by MODULE LIST)"
                .into(),
        ),
        b"UNLOAD" => {
            let name = args
                .get(1)
                .and_then(arg_bulk)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            Frame::Error(format!("ERR no such module with name '{name}'"))
        }
        _ => Frame::Error("ERR unknown subcommand. Try MODULE HELP.".into()),
    }
}

// ---------- Memory introspection (7.4) ----------

/// MEMORY USAGE key | MEMORY STATS
fn memory_cmd(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(sub) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'memory' command".into());
    };
    match sub.to_ascii_uppercase().as_slice() {
        b"STATS" => {
            let snap = crate::memory::snapshot(app.db.used(), app.db.dbsize());
            Frame::Bulk(Bytes::from(crate::memory::stats_text(&snap).into_bytes()))
        }
        b"USAGE" => {
            let Some(key) = args.get(1).and_then(arg_bulk) else {
                return Frame::Error(
                    "ERR wrong number of arguments for 'memory|usage' command".into(),
                );
            };
            if args.len() != 2 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'memory|usage' command".into(),
                );
            }
            match app.db.get(&key) {
                Some(v) => {
                    let est = app.db.estimate_entry_bytes(&key, &v);
                    Frame::Integer(est as i64)
                }
                None => Frame::Null,
            }
        }
        _ => Frame::Error("ERR unknown subcommand. Try MEMORY HELP.".into()),
    }
}
