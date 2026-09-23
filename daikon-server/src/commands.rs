use crate::app::App;
use bytes::Bytes;
use daikon_core::{DbError, SetOpts, Value};
use daikon_protocol::Frame;
use std::sync::Arc;

/// Execute one command frame, returning the RESP reply plus optional AOF
/// journal bytes (present only for successful mutating commands).
pub fn execute(app: &Arc<App>, frame: Frame) -> (Frame, Option<Bytes>) {
    let args = match frame {
        Frame::Array(items) => items,
        Frame::Bulk(b) => vec![Frame::Bulk(b)],
        other => return (other, None), // inline commands (PING as simple string etc.)
    };
    if args.is_empty() {
        return (Frame::Error("ERR empty command".into()), None);
    }
    let cmd = match args.first() {
        Some(Frame::Bulk(b)) => b.clone(),
        _ => return (Frame::Error("ERR bad command format".into()), None),
    };
    let name = cmd.to_ascii_uppercase();
    let write = is_write_command(&name);
    // Clone args for AOF translation before dispatch consumes them
    // (only for mutating commands; Bytes clones are refcount bumps).
    let log_src: Option<Vec<Frame>> = if write { Some(args.clone()) } else { None };
    let mut it = args.into_iter();
    it.next(); // skip command name
    let rest: Vec<Frame> = it.collect();

    let reply = match name.as_slice() {
        b"PING" => ping(&rest),
        b"ECHO" => echo(&rest),
        b"SET" => set(app, &rest),
        b"GET" => get(app, &rest),
        b"STRLEN" => strlen(app, &rest),
        b"DEL" => del(app, &rest),
        b"EXISTS" => exists(app, &rest),
        b"EXPIRE" | b"PEXPIRE" => expire(app, &rest, /*ms*/ &*name == b"PEXPIRE"),
        b"EXPIREAT" | b"PEXPIREAT" => expireat(app, &rest, /*ms*/ &*name == b"PEXPIREAT"),
        b"TTL" | b"PTTL" => ttl(app, &rest, /*ms*/ &*name == b"PTTL"),
        b"PERSIST" => persist(app, &rest),
        b"TYPE" => type_cmd(app, &rest),
        b"INCR" => incr(app, &rest, 1),
        b"DECR" => incr(app, &rest, -1),
        b"INCRBY" | b"DECRBY" => incrby(app, &rest, &*name == b"INCRBY"),
        b"LPUSH" => push_list(app, &rest, true),
        b"RPUSH" => push_list(app, &rest, false),
        b"LPOP" => pop_list(app, &rest, true),
        b"RPOP" => pop_list(app, &rest, false),
        b"LLEN" => llen(app, &rest),
        b"LRANGE" => lrange(app, &rest),
        b"LINDEX" => lindex(app, &rest),
        b"LSET" => lset(app, &rest),
        b"LTRIM" => ltrim(app, &rest),
        b"LPOS" => lpos(app, &rest),
        b"LMOVE" => lmove(app, &rest),
        b"RPOPLPUSH" => rpoplpush(app, &rest),
        b"HSET" => hset(app, &rest),
        b"HSETNX" => hsetnx(app, &rest),
        b"HGET" => hget(app, &rest),
        b"HMGET" => hmget(app, &rest),
        b"HDEL" => hdel(app, &rest),
        b"HEXISTS" => hexists(app, &rest),
        b"HLEN" => hlen(app, &rest),
        b"HGETALL" => hgetall(app, &rest),
        b"HKEYS" => hkeys(app, &rest),
        b"HVALS" => hvals(app, &rest),
        b"HSTRLEN" => hstrlen(app, &rest),
        b"HINCRBY" => hincrby(app, &rest),
        b"HINCRBYFLOAT" => hincrbyfloat(app, &rest),
        b"SADD" => sadd(app, &rest),
        b"SREM" => srem(app, &rest),
        b"SMEMBERS" => smembers(app, &rest),
        b"SISMEMBER" => sismember(app, &rest),
        b"SMISMEMBER" => smismember(app, &rest),
        b"SCARD" => scard(app, &rest),
        b"SRANDMEMBER" => srandmember(app, &rest),
        b"SPOP" => spop(app, &rest),
        b"SUNION" => set_op(app, &rest, daikon_core::SetOp::Union),
        b"SINTER" => set_op(app, &rest, daikon_core::SetOp::Inter),
        b"SDIFF" => set_op(app, &rest, daikon_core::SetOp::Diff),
        b"SUNIONSTORE" => set_op_store(app, &rest, daikon_core::SetOp::Union),
        b"SINTERSTORE" => set_op_store(app, &rest, daikon_core::SetOp::Inter),
        b"SDIFFSTORE" => set_op_store(app, &rest, daikon_core::SetOp::Diff),
        b"ZADD" => zadd(app, &rest),
        b"ZSCORE" => zscore(app, &rest),
        b"ZMSCORE" => zmscore(app, &rest),
        b"ZRANK" => zrank(app, &rest, false),
        b"ZREVRANK" => zrank(app, &rest, true),
        b"ZCARD" => zcard(app, &rest),
        b"ZREM" => zrem(app, &rest),
        b"ZINCRBY" => zincrby(app, &rest),
        b"ZPOPMIN" => zpop(app, &rest, true),
        b"ZPOPMAX" => zpop(app, &rest, false),
        b"ZCOUNT" => zcount(app, &rest),
        b"ZRANGE" => zrange(app, &rest, false),
        b"ZREVRANGE" => zrange(app, &rest, true),
        b"ZRANGEBYSCORE" => zrangebyscore(app, &rest),
        b"SETBIT" => setbit(app, &rest),
        b"GETBIT" => getbit(app, &rest),
        b"BITCOUNT" => bitcount(app, &rest),
        b"BITOP" => bitop(app, &rest),
        b"BITPOS" => bitpos(app, &rest),
        b"XADD" => xadd(app, &rest),
        b"XLEN" => xlen(app, &rest),
        b"XRANGE" => xrange(app, &rest, false),
        b"XREVRANGE" => xrange(app, &rest, true),
        b"XREAD" => xread(app, &rest),
        b"XDEL" => xdel(app, &rest),
        b"XTRIM" => xtrim(app, &rest),
        b"SAVE" => save(app, &rest),
        b"BGSAVE" => bgsave(app, &rest),
        b"BGREWRITEAOF" => bgrewriteaof(app, &rest),
        b"LASTSAVE" => lastsave(app, &rest),
        b"DBSIZE" => Frame::Integer(app.db.dbsize() as i64),
        b"FLUSHDB" | b"FLUSHALL" => {
            app.db.flush();
            Frame::Simple("OK".into())
        }
        b"COMMAND" | b"CONFIG" | b"CLIENT" => Frame::Array(vec![]), // handshake noise from clients
        _ => Frame::Error(format!(
            "ERR unknown command '{}'",
            String::from_utf8_lossy(&name)
        )),
    };
    let log = log_src.and_then(|a| daikon_persistence::translate(&a, &reply));
    (reply, log)
}

/// Mutating commands: bump the dirty counter (and feed AOF) on success.
pub fn is_write_command(name: &[u8]) -> bool {
    matches!(
        name,
        b"SET"
            | b"DEL"
            | b"EXPIRE"
            | b"PEXPIRE"
            | b"EXPIREAT"
            | b"PEXPIREAT"
            | b"PERSIST"
            | b"INCR"
            | b"DECR"
            | b"INCRBY"
            | b"DECRBY"
            | b"LPUSH"
            | b"RPUSH"
            | b"LPOP"
            | b"RPOP"
            | b"LSET"
            | b"LTRIM"
            | b"LMOVE"
            | b"RPOPLPUSH"
            | b"HSET"
            | b"HSETNX"
            | b"HDEL"
            | b"HINCRBY"
            | b"HINCRBYFLOAT"
            | b"SADD"
            | b"SREM"
            | b"SPOP"
            | b"SUNIONSTORE"
            | b"SINTERSTORE"
            | b"SDIFFSTORE"
            | b"ZADD"
            | b"ZREM"
            | b"ZINCRBY"
            | b"ZPOPMIN"
            | b"ZPOPMAX"
            | b"SETBIT"
            | b"BITOP"
            | b"XADD"
            | b"XDEL"
            | b"XTRIM"
            | b"FLUSHDB"
            | b"FLUSHALL"
    )
}

fn arg_bulk(f: &Frame) -> Option<Bytes> {
    match f {
        Frame::Bulk(b) => Some(b.clone()),
        Frame::Simple(s) | Frame::Error(s) => Some(Bytes::from(s.clone().into_bytes())),
        Frame::Integer(n) => Some(Bytes::from(n.to_string().into_bytes())),
        _ => None,
    }
}

fn ping(args: &[Frame]) -> Frame {
    match args.first() {
        None => Frame::Simple("PONG".into()),
        Some(m) => m.clone(), // PING <msg> echoes the message
    }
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

fn parse_u64(b: &Bytes) -> Option<u64> {
    std::str::from_utf8(b).ok()?.trim().parse().ok()
}

fn parse_i64(b: &Bytes) -> Option<i64> {
    std::str::from_utf8(b).ok()?.trim().parse().ok()
}

fn db_err(e: DbError) -> Frame {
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
    match app.db.push_list(key, vals, left) {
        Ok(n) => Frame::Integer(n as i64),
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

fn parse_side(f: &Frame) -> Option<bool> {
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
        Ok(Some(b)) => Frame::Bulk(b),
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
        Ok(Some(b)) => Frame::Bulk(b),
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

fn parse_score(b: &Bytes) -> Option<f64> {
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
    match app.db.zadd(key, members, opts) {
        Ok(daikon_core::ZAddOut::Count(n)) => Frame::Integer(n as i64),
        Ok(daikon_core::ZAddOut::Score(s)) => {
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
    let (Some(key), Some(min), Some(max)) = (
        args.first().and_then(arg_bulk),
        args.get(1)
            .and_then(arg_bulk)
            .and_then(|b| parse_score_bound(&b)),
        args.get(2)
            .and_then(arg_bulk)
            .and_then(|b| parse_score_bound(&b)),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'zcount' command".into());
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
    let (Some(key), Some(min), Some(max)) = (
        args.first().and_then(arg_bulk),
        args.get(1)
            .and_then(arg_bulk)
            .and_then(|b| parse_score_bound(&b)),
        args.get(2)
            .and_then(arg_bulk)
            .and_then(|b| parse_score_bound(&b)),
    ) else {
        return Frame::Error("ERR wrong number of arguments for 'zrangebyscore' command".into());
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
fn parse_stream_id_part(b: &Bytes, end_default_max: bool) -> Option<(u64, u64)> {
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

fn stream_entry_frame(id: (u64, u64), fields: Vec<(Bytes, Bytes)>) -> Frame {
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
    match app.db.xadd(key, id, fields, trim) {
        Ok(new_id) => Frame::Bulk(format_stream_id(new_id)),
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
fn xread(app: &Arc<App>, args: &[Frame]) -> Frame {
    let mut count: Option<usize> = None;
    let mut i = 0;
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
            b"BLOCK" => {
                return Frame::Error(
                    "ERR BLOCK option is not supported, use non-blocking XREAD".into(),
                );
            }
            b"STREAMS" => {
                i += 1;
                break;
            }
            _ => return Frame::Error("ERR syntax error".into()),
        }
        i += 1;
    }
    let rest = &args[i..];
    if rest.is_empty() || !rest.len().is_multiple_of(2) {
        return Frame::Error(
            "ERR Unbalanced XREAD list of streams: for each stream key an ID must be specified."
                .into(),
        );
    }
    let half = rest.len() / 2;
    let mut queries = Vec::with_capacity(half);
    for (k, idf) in rest[..half].iter().zip(rest[half..].iter()) {
        let (Some(k), Some(idf)) = (arg_bulk(k), arg_bulk(idf)) else {
            return Frame::Error("ERR syntax error".into());
        };
        // "$" = only entries added after this call: resolve to current top.
        let id = if idf.as_ref() == b"$" {
            match app.db.xlast(&k) {
                Ok(top) => top.unwrap_or((0, 0)),
                Err(e) => return db_err(e),
            }
        } else {
            match parse_stream_id_part(&idf, false) {
                Some(id) => id,
                None => return Frame::Error("ERR syntax error".into()),
            }
        };
        queries.push((k, id));
    }
    match app.db.xread(&queries, count) {
        Ok(v) if v.is_empty() => Frame::NullArray,
        Ok(v) => Frame::Array(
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
        ),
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
