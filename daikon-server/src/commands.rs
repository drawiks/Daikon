use crate::app::App;
use bytes::Bytes;
use daikon_core::{DbError, SetOpts, Value};
use daikon_protocol::Frame;
use std::sync::Arc;

/// Execute one command frame, returning the RESP reply.
pub fn execute(app: &Arc<App>, frame: Frame) -> Frame {
    let args = match frame {
        Frame::Array(items) => items,
        Frame::Bulk(b) => vec![Frame::Bulk(b)],
        other => return other, // inline commands (PING as simple string etc.)
    };
    if args.is_empty() {
        return Frame::Error("ERR empty command".into());
    }
    let mut it = args.into_iter();
    let cmd = match it.next() {
        Some(Frame::Bulk(b)) => b,
        _ => return Frame::Error("ERR bad command format".into()),
    };
    let rest: Vec<Frame> = it.collect();
    let name = cmd.to_ascii_uppercase();

    match name.as_slice() {
        b"PING" => ping(&rest),
        b"ECHO" => echo(&rest),
        b"SET" => set(app, &rest),
        b"GET" => get(app, &rest),
        b"DEL" => del(app, &rest),
        b"EXISTS" => exists(app, &rest),
        b"EXPIRE" | b"PEXPIRE" => expire(app, &rest, /*ms*/ &*name == b"PEXPIRE"),
        b"TTL" | b"PTTL" => ttl(app, &rest, /*ms*/ &*name == b"PTTL"),
        b"PERSIST" => persist(app, &rest),
        b"TYPE" => type_cmd(app, &rest),
        b"INCR" => incr(app, &rest, 1),
        b"DECR" => incr(app, &rest, -1),
        b"INCRBY" | b"DECRBY" => incrby(app, &rest, &*name == b"INCRBY"),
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
    }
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

fn get(app: &Arc<App>, args: &[Frame]) -> Frame {
    let Some(key) = args.first().and_then(arg_bulk) else {
        return Frame::Error("ERR wrong number of arguments for 'get' command".into());
    };
    match app.db.get(&key) {
        Some(v) => Frame::Bulk(v.as_bytes()),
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
        Err(DbError::NotInt) => Frame::Error("ERR value is not an integer or out of range".into()),
    }
}

fn incrby(app: &Arc<App>, args: &[Frame], positive: bool) -> Frame {
    let (Some(key), Some(by)) = (
        args.first().and_then(arg_bulk),
        args.get(1).and_then(arg_bulk),
    ) else {
        return Frame::Error("ERR wrong number of arguments".into());
    };
    let Some(by) = parse_u64(&by) else {
        return Frame::Error("ERR value is not an integer or out of range".into());
    };
    let by = by as i64;
    let by = if positive { by } else { -by };
    match app.db.incr_by(&key, by) {
        Ok(n) => Frame::Integer(n),
        Err(DbError::NotInt) => Frame::Error("ERR value is not an integer or out of range".into()),
    }
}
