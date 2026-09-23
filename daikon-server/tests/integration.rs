//! Integration tests: real TCP server + RESP client roundtrips.

use bytes::{Bytes, BytesMut};
use daikon_protocol::{encode, Frame, Parser};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Spawn a server with an isolated data dir (auto-removed). Save points off
/// so tests never trigger background saves unexpectedly.
async fn spawn_server() -> (u16, tempfile::TempDir) {
    spawn_server_with_cfg(|cfg| cfg).await
}

async fn spawn_server_with_cfg(
    tweak: impl FnOnce(daikon_server::config::Config) -> daikon_server::config::Config,
) -> (u16, tempfile::TempDir) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let cfg = tweak(daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
        dir: dir.path().to_string_lossy().into_owned(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: false,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "everysec".into(),
        auto_aof_rewrite_min_size: 64 * 1024 * 1024,
        auto_aof_rewrite_percentage: 100,
    });
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(cfg),
    ));
    (port, dir)
}

async fn exec(
    conn: &mut (
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
    ),
    args: &[&str],
) -> Frame {
    let frame = Frame::Array(
        args.iter()
            .map(|s| Frame::Bulk(Bytes::copy_from_slice(s.as_bytes())))
            .collect(),
    );
    let mut out = BytesMut::new();
    encode(&frame, &mut out);
    conn.1.write_all(&out).await.unwrap();
    let mut parser = Parser::new();
    loop {
        if let Some(f) = parser.next_frame().unwrap() {
            return f;
        }
        let read = conn.0.read_buf(parser.buffer_mut()).await.unwrap();
        assert!(read > 0, "server closed connection");
    }
}

fn s(f: &Frame) -> String {
    match f {
        Frame::Simple(s) => s.clone(),
        Frame::Error(e) => format!("ERR: {e}"),
        other => panic!("unexpected frame {other:?}"),
    }
}

fn bulk(f: &Frame) -> Option<Vec<u8>> {
    match f {
        Frame::Bulk(b) => Some(b.to_vec()),
        Frame::Null => None,
        other => panic!("unexpected frame {other:?}"),
    }
}

fn int(f: &Frame) -> i64 {
    match f {
        Frame::Integer(n) => *n,
        other => panic!("unexpected frame {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_command_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    assert_eq!(s(&exec(&mut conn, &["PING"]).await), "PONG");
    assert_eq!(s(&exec(&mut conn, &["SET", "k", "v"]).await), "OK");
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );
    assert_eq!(bulk(&exec(&mut conn, &["GET", "missing"]).await), None);

    // NX on existing key -> nil; XX on missing key -> nil
    assert_eq!(bulk(&exec(&mut conn, &["SET", "k", "x", "NX"]).await), None);
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["SET", "nope", "x", "XX"]).await),
        None
    );

    assert_eq!(int(&exec(&mut conn, &["INCR", "n"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["INCRBY", "n", "41"]).await), 42);
    assert_eq!(
        int(&exec(&mut conn, &["EXISTS", "n", "k", "nope"]).await),
        2
    );
    assert_eq!(s(&exec(&mut conn, &["TYPE", "n"]).await), "string");
    assert_eq!(s(&exec(&mut conn, &["TYPE", "nope"]).await), "none");
    assert_eq!(int(&exec(&mut conn, &["DBSIZE"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["DEL", "k", "n"]).await), 2);

    // TTL semantics
    assert_eq!(
        s(&exec(&mut conn, &["SET", "t", "1", "EX", "100"]).await),
        "OK"
    );
    assert!(int(&exec(&mut conn, &["TTL", "t"]).await) > 0);
    assert_eq!(int(&exec(&mut conn, &["PERSIST", "t"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["TTL", "t"]).await), -1);
    assert_eq!(int(&exec(&mut conn, &["TTL", "missing"]).await), -2);

    // unknown command -> error
    assert!(s(&exec(&mut conn, &["BOGUS"]).await).starts_with("ERR:"));

    // pipelining: two commands in one write produce two replies
    let mut out = BytesMut::new();
    encode(
        &Frame::Array(vec![Frame::Bulk(Bytes::from_static(b"PING"))]),
        &mut out,
    );
    encode(
        &Frame::Array(vec![Frame::Bulk(Bytes::from_static(b"DBSIZE"))]),
        &mut out,
    );
    conn.1.write_all(&out).await.unwrap();
    let mut parser = Parser::new();
    let mut replies = Vec::new();
    while replies.len() < 2 {
        if let Some(f) = parser.next_frame().unwrap() {
            replies.push(f);
            continue;
        }
        let read = conn.0.read_buf(parser.buffer_mut()).await.unwrap();
        assert!(read > 0);
    }
    assert_eq!(replies[0], Frame::Simple("PONG".into()));
    assert_eq!(int(&replies[1]), 1);
}

fn arr(f: &Frame) -> Vec<Option<Vec<u8>>> {
    match f {
        Frame::Array(items) => items
            .iter()
            .map(|i| match i {
                Frame::Bulk(b) => Some(b.to_vec()),
                Frame::Null => None,
                other => panic!("unexpected item {other:?}"),
            })
            .collect(),
        other => panic!("unexpected frame {other:?}"),
    }
}

fn arr_int(f: &Frame) -> Vec<i64> {
    match f {
        Frame::Array(items) => items.iter().map(int).collect(),
        other => panic!("unexpected frame {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    // LPUSH k a b c -> [c, b, a]
    assert_eq!(
        int(&exec(&mut conn, &["LPUSH", "l", "a", "b", "c"]).await),
        3
    );
    assert_eq!(s(&exec(&mut conn, &["TYPE", "l"]).await), "list");
    assert_eq!(
        arr(&exec(&mut conn, &["LRANGE", "l", "0", "-1"]).await),
        vec![
            Some(b"c".to_vec()),
            Some(b"b".to_vec()),
            Some(b"a".to_vec())
        ]
    );
    assert_eq!(int(&exec(&mut conn, &["RPUSH", "l", "d"]).await), 4);
    assert_eq!(int(&exec(&mut conn, &["LLEN", "l"]).await), 4);
    assert_eq!(int(&exec(&mut conn, &["LLEN", "missing"]).await), 0);
    assert_eq!(
        arr(&exec(&mut conn, &["LRANGE", "l", "1", "2"]).await),
        vec![Some(b"b".to_vec()), Some(b"a".to_vec())]
    );

    // LPOP / RPOP single
    assert_eq!(
        bulk(&exec(&mut conn, &["LPOP", "l"]).await),
        Some(b"c".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["RPOP", "l"]).await),
        Some(b"d".to_vec())
    );
    // POP with count -> array
    assert_eq!(
        arr(&exec(&mut conn, &["LPOP", "l", "2"]).await),
        vec![Some(b"b".to_vec()), Some(b"a".to_vec())]
    );
    // key removed when emptied
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "l"]).await), 0);
    assert_eq!(bulk(&exec(&mut conn, &["LPOP", "l"]).await), None);

    // LINDEX / LSET / LTRIM
    assert_eq!(
        int(&exec(&mut conn, &["RPUSH", "t", "a", "b", "c"]).await),
        3
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["LINDEX", "t", "1"]).await),
        Some(b"b".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["LINDEX", "t", "-1"]).await),
        Some(b"c".to_vec())
    );
    assert_eq!(bulk(&exec(&mut conn, &["LINDEX", "t", "9"]).await), None);
    assert_eq!(s(&exec(&mut conn, &["LSET", "t", "0", "A"]).await), "OK");
    assert!(s(&exec(&mut conn, &["LSET", "t", "9", "x"]).await).starts_with("ERR:"));
    assert_eq!(s(&exec(&mut conn, &["LTRIM", "t", "0", "1"]).await), "OK");
    assert_eq!(
        arr(&exec(&mut conn, &["LRANGE", "t", "0", "-1"]).await),
        vec![Some(b"A".to_vec()), Some(b"b".to_vec())]
    );

    // LPOS
    assert_eq!(
        int(&exec(&mut conn, &["RPUSH", "p", "a", "b", "a", "c", "a"]).await),
        5
    );
    assert_eq!(int(&exec(&mut conn, &["LPOS", "p", "a"]).await), 0);
    assert_eq!(
        int(&exec(&mut conn, &["LPOS", "p", "a", "RANK", "2"]).await),
        2
    );
    assert_eq!(
        int(&exec(&mut conn, &["LPOS", "p", "a", "RANK", "-1"]).await),
        4
    );
    assert_eq!(
        arr_int(&exec(&mut conn, &["LPOS", "p", "a", "COUNT", "0"]).await),
        vec![0, 2, 4]
    );
    assert_eq!(bulk(&exec(&mut conn, &["LPOS", "p", "zz"]).await), None);

    // LMOVE / RPOPLPUSH
    assert_eq!(int(&exec(&mut conn, &["RPUSH", "src", "1", "2"]).await), 2);
    assert_eq!(
        bulk(&exec(&mut conn, &["LMOVE", "src", "dst", "LEFT", "RIGHT"]).await),
        Some(b"1".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["RPOPLPUSH", "src", "dst"]).await),
        Some(b"2".to_vec())
    );
    assert_eq!(
        arr(&exec(&mut conn, &["LRANGE", "dst", "0", "-1"]).await),
        vec![Some(b"2".to_vec()), Some(b"1".to_vec())]
    );
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "src"]).await), 0);

    // WRONGTYPE: list commands on strings and vice versa
    assert_eq!(s(&exec(&mut conn, &["SET", "str", "v"]).await), "OK");
    assert!(s(&exec(&mut conn, &["LPUSH", "str", "x"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["LLEN", "str"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["GET", "dst"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["INCR", "dst"]).await).contains("WRONGTYPE"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hash_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    // HSET returns new-field count
    assert_eq!(
        int(&exec(&mut conn, &["HSET", "h", "f1", "v1", "f2", "v2"]).await),
        2
    );
    assert_eq!(int(&exec(&mut conn, &["HSET", "h", "f1", "v1b"]).await), 0);
    assert_eq!(s(&exec(&mut conn, &["TYPE", "h"]).await), "hash");
    assert_eq!(
        bulk(&exec(&mut conn, &["HGET", "h", "f1"]).await),
        Some(b"v1b".to_vec())
    );
    assert_eq!(bulk(&exec(&mut conn, &["HGET", "h", "nope"]).await), None);
    assert_eq!(int(&exec(&mut conn, &["HEXISTS", "h", "f1"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["HEXISTS", "h", "nope"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["HLEN", "h"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["HLEN", "missing"]).await), 0);

    // HSETNX
    assert_eq!(int(&exec(&mut conn, &["HSETNX", "h", "f1", "x"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["HSETNX", "h", "f3", "v3"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["HLEN", "h"]).await), 3);

    // HMGET (nil for missing)
    assert_eq!(
        arr(&exec(&mut conn, &["HMGET", "h", "f1", "nope"]).await),
        vec![Some(b"v1b".to_vec()), None]
    );
    assert_eq!(
        arr(&exec(&mut conn, &["HMGET", "missing", "f"]).await),
        vec![None]
    );

    // HGETALL flat pairs (order-insensitive check via sort)
    let mut all: Vec<Vec<u8>> = arr(&exec(&mut conn, &["HGETALL", "h"]).await)
        .into_iter()
        .map(|o| o.unwrap())
        .collect();
    all.sort();
    assert_eq!(all.len(), 6);

    // HSTRLEN / HINCRBY / HINCRBYFLOAT
    assert_eq!(int(&exec(&mut conn, &["HSTRLEN", "h", "f1"]).await), 3);
    assert_eq!(int(&exec(&mut conn, &["HSTRLEN", "h", "nope"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["HINCRBY", "h", "n", "5"]).await), 5);
    assert_eq!(int(&exec(&mut conn, &["HINCRBY", "h", "n", "-2"]).await), 3);
    assert_eq!(
        bulk(&exec(&mut conn, &["HINCRBYFLOAT", "h", "f", "1.5"]).await),
        Some(b"1.5".to_vec())
    );

    // HDEL + key removal when empty
    assert_eq!(int(&exec(&mut conn, &["HDEL", "h", "f1", "nope"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["HDEL", "missing", "f"]).await), 0);
    assert_eq!(
        int(&exec(&mut conn, &["HDEL", "h", "f2", "f3", "n", "f"]).await),
        4
    );
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "h"]).await), 0);

    // WRONGTYPE both directions
    assert_eq!(s(&exec(&mut conn, &["SET", "s", "v"]).await), "OK");
    assert!(s(&exec(&mut conn, &["HSET", "s", "f", "v"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["HGET", "s", "f"]).await).contains("WRONGTYPE"));
    assert_eq!(int(&exec(&mut conn, &["RPUSH", "l", "x"]).await), 1);
    assert!(s(&exec(&mut conn, &["HGET", "l", "f"]).await).contains("WRONGTYPE"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    assert_eq!(
        int(&exec(&mut conn, &["SADD", "s", "a", "b", "a"]).await),
        2
    );
    assert_eq!(s(&exec(&mut conn, &["TYPE", "s"]).await), "set");
    assert_eq!(int(&exec(&mut conn, &["SCARD", "s"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["SCARD", "missing"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["SISMEMBER", "s", "a"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["SISMEMBER", "s", "zz"]).await), 0);
    assert_eq!(
        arr_int(&exec(&mut conn, &["SMISMEMBER", "s", "a", "zz"]).await),
        vec![1, 0]
    );

    // SMEMBERS content (order-insensitive)
    let mut m: Vec<Vec<u8>> = arr(&exec(&mut conn, &["SMEMBERS", "s"]).await)
        .into_iter()
        .map(|o| o.unwrap())
        .collect();
    m.sort();
    assert_eq!(m, vec![b"a".to_vec(), b"b".to_vec()]);

    // SRANDMEMBER
    assert_eq!(
        bulk(&exec(&mut conn, &["SRANDMEMBER", "s"]).await).map(|v| v.len()),
        Some(1)
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["SRANDMEMBER", "missing"]).await),
        None
    );
    assert_eq!(
        arr(&exec(&mut conn, &["SRANDMEMBER", "s", "2"]).await).len(),
        2
    );
    assert_eq!(
        arr(&exec(&mut conn, &["SRANDMEMBER", "s", "99"]).await).len(),
        2
    );
    assert_eq!(
        arr(&exec(&mut conn, &["SRANDMEMBER", "s", "-3"]).await).len(),
        3
    );

    // SREM + empty removal
    assert_eq!(int(&exec(&mut conn, &["SREM", "s", "a", "zz"]).await), 1);
    assert_eq!(
        bulk(&exec(&mut conn, &["SPOP", "s"]).await).map(|v| v.len()),
        Some(1)
    );
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "s"]).await), 0);
    assert_eq!(bulk(&exec(&mut conn, &["SPOP", "s"]).await), None);
    assert_eq!(bulk(&exec(&mut conn, &["SPOP", "s", "5"]).await), None); // missing -> nil

    // set ops
    assert_eq!(
        int(&exec(&mut conn, &["SADD", "a", "1", "2", "3"]).await),
        3
    );
    assert_eq!(
        int(&exec(&mut conn, &["SADD", "b", "2", "3", "4"]).await),
        3
    );
    let mut u: Vec<Vec<u8>> = arr(&exec(&mut conn, &["SUNION", "a", "b"]).await)
        .into_iter()
        .map(|o| o.unwrap())
        .collect();
    u.sort();
    assert_eq!(u.len(), 4);
    let mut i: Vec<Vec<u8>> = arr(&exec(&mut conn, &["SINTER", "a", "b"]).await)
        .into_iter()
        .map(|o| o.unwrap())
        .collect();
    i.sort();
    assert_eq!(i.len(), 2);
    assert_eq!(arr(&exec(&mut conn, &["SDIFF", "a", "b"]).await).len(), 1);
    assert_eq!(
        arr(&exec(&mut conn, &["SINTER", "a", "missing"]).await).len(),
        0
    );
    assert_eq!(
        int(&exec(&mut conn, &["SINTERSTORE", "d", "a", "b"]).await),
        2
    );
    assert_eq!(int(&exec(&mut conn, &["SCARD", "d"]).await), 2);
    assert_eq!(
        int(&exec(&mut conn, &["SDIFFSTORE", "d", "missing"]).await),
        0
    );
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "d"]).await), 0);

    // WRONGTYPE
    assert_eq!(s(&exec(&mut conn, &["SET", "str", "v"]).await), "OK");
    assert!(s(&exec(&mut conn, &["SADD", "str", "x"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["SMEMBERS", "str"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["SUNION", "a", "str"]).await).contains("WRONGTYPE"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zset_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    assert_eq!(
        int(&exec(&mut conn, &["ZADD", "z", "1", "a", "2", "b", "3", "c"]).await),
        3
    );
    assert_eq!(s(&exec(&mut conn, &["TYPE", "z"]).await), "zset");
    assert_eq!(
        bulk(&exec(&mut conn, &["ZSCORE", "z", "b"]).await),
        Some(b"2".to_vec())
    );
    assert_eq!(bulk(&exec(&mut conn, &["ZSCORE", "z", "nope"]).await), None);
    assert_eq!(
        arr(&exec(&mut conn, &["ZMSCORE", "z", "a", "nope"]).await),
        vec![Some(b"1".to_vec()), None]
    );
    assert_eq!(int(&exec(&mut conn, &["ZRANK", "z", "a"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["ZRANK", "z", "c"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["ZREVRANK", "z", "a"]).await), 2);
    assert_eq!(bulk(&exec(&mut conn, &["ZRANK", "z", "nope"]).await), None);
    assert_eq!(int(&exec(&mut conn, &["ZCARD", "z"]).await), 3);
    assert_eq!(int(&exec(&mut conn, &["ZCARD", "missing"]).await), 0);

    // ZRANGE / ZREVRANGE
    assert_eq!(
        arr(&exec(&mut conn, &["ZRANGE", "z", "0", "-1"]).await)
            .into_iter()
            .map(|o| o.unwrap())
            .collect::<Vec<_>>(),
        vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
    );
    assert_eq!(
        arr(&exec(&mut conn, &["ZREVRANGE", "z", "0", "1"]).await)
            .into_iter()
            .map(|o| o.unwrap())
            .collect::<Vec<_>>(),
        vec![b"c".to_vec(), b"b".to_vec()]
    );
    assert_eq!(
        arr(&exec(&mut conn, &["ZRANGE", "z", "0", "-1", "WITHSCORES"]).await)
            .into_iter()
            .map(|o| o.unwrap())
            .collect::<Vec<_>>(),
        vec![
            b"a".to_vec(),
            b"1".to_vec(),
            b"b".to_vec(),
            b"2".to_vec(),
            b"c".to_vec(),
            b"3".to_vec(),
        ]
    );

    // ZCOUNT / ZRANGEBYSCORE
    assert_eq!(int(&exec(&mut conn, &["ZCOUNT", "z", "1", "2"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["ZCOUNT", "z", "(1", "2"]).await), 1);
    assert_eq!(
        int(&exec(&mut conn, &["ZCOUNT", "z", "-inf", "+inf"]).await),
        3
    );
    assert_eq!(
        arr(&exec(&mut conn, &["ZRANGEBYSCORE", "z", "1", "2"]).await)
            .into_iter()
            .map(|o| o.unwrap())
            .collect::<Vec<_>>(),
        vec![b"a".to_vec(), b"b".to_vec()]
    );
    assert_eq!(
        arr(&exec(
            &mut conn,
            &["ZRANGEBYSCORE", "z", "(1", "3", "LIMIT", "0", "1"]
        )
        .await)
        .into_iter()
        .map(|o| o.unwrap())
        .collect::<Vec<_>>(),
        vec![b"b".to_vec()]
    );

    // ZINCRBY / ZADD INCR / ZADD options
    assert_eq!(
        bulk(&exec(&mut conn, &["ZINCRBY", "z", "10", "a"]).await),
        Some(b"11".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["ZADD", "z", "INCR", "1", "a"]).await),
        Some(b"12".to_vec())
    );
    assert_eq!(
        int(&exec(&mut conn, &["ZADD", "z", "NX", "99", "a", "99", "new"]).await),
        1
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["ZSCORE", "z", "a"]).await),
        Some(b"12".to_vec())
    );
    assert_eq!(
        int(&exec(&mut conn, &["ZADD", "z", "CH", "12", "a", "13", "b"]).await),
        1
    );
    assert!(s(&exec(&mut conn, &["ZADD", "z", "nan", "x"]).await).contains("valid float"));

    // ZREM / ZPOPMIN / ZPOPMAX + key removal
    assert_eq!(
        int(&exec(&mut conn, &["ZREM", "z", "new", "nope"]).await),
        1
    );
    assert_eq!(
        arr(&exec(&mut conn, &["ZPOPMIN", "z"]).await)
            .into_iter()
            .map(|o| o.unwrap())
            .collect::<Vec<_>>(),
        vec![b"c".to_vec(), b"3".to_vec()]
    );
    assert_eq!(
        arr(&exec(&mut conn, &["ZPOPMAX", "z", "5"]).await)
            .into_iter()
            .map(|o| o.unwrap())
            .collect::<Vec<_>>(),
        vec![b"b".to_vec(), b"13".to_vec(), b"a".to_vec(), b"12".to_vec()]
    );
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "z"]).await), 0);

    // WRONGTYPE
    assert_eq!(s(&exec(&mut conn, &["SET", "s", "v"]).await), "OK");
    assert!(s(&exec(&mut conn, &["ZADD", "s", "1", "m"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["ZSCORE", "s", "m"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["ZRANGE", "s", "0", "-1"]).await).contains("WRONGTYPE"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bitmap_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    assert_eq!(int(&exec(&mut conn, &["SETBIT", "b", "7", "1"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["SETBIT", "b", "7", "1"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["GETBIT", "b", "7"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["GETBIT", "b", "0"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["GETBIT", "missing", "5"]).await), 0);
    assert_eq!(s(&exec(&mut conn, &["TYPE", "b"]).await), "string");
    assert!(s(&exec(&mut conn, &["SETBIT", "b", "7", "2"]).await).starts_with("ERR:"));
    assert!(s(&exec(&mut conn, &["SETBIT", "b", "-1", "1"]).await).contains("out of range"));

    assert_eq!(int(&exec(&mut conn, &["SETBIT", "c", "0", "1"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["BITCOUNT", "c"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["BITCOUNT", "c", "0", "0"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["BITCOUNT", "missing"]).await), 0);

    assert_eq!(int(&exec(&mut conn, &["SETBIT", "a", "1", "1"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["SETBIT", "a", "2", "1"]).await), 0);
    assert_eq!(
        int(&exec(&mut conn, &["BITOP", "AND", "d", "a", "c"]).await),
        1
    );
    assert_eq!(int(&exec(&mut conn, &["BITCOUNT", "d"]).await), 0); // 0x60 & 0x80 = 0
    assert_eq!(
        int(&exec(&mut conn, &["BITOP", "OR", "d", "a", "c"]).await),
        1
    );
    assert_eq!(int(&exec(&mut conn, &["BITCOUNT", "d"]).await), 3);
    assert_eq!(int(&exec(&mut conn, &["BITOP", "NOT", "d", "a"]).await), 1);

    assert_eq!(int(&exec(&mut conn, &["BITPOS", "c", "1"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["BITPOS", "c", "0"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["BITPOS", "missing", "1"]).await), -1);
    assert_eq!(int(&exec(&mut conn, &["BITPOS", "missing", "0"]).await), 0);

    // WRONGTYPE on containers
    assert_eq!(int(&exec(&mut conn, &["RPUSH", "l", "x"]).await), 1);
    assert!(s(&exec(&mut conn, &["GETBIT", "l", "0"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["BITCOUNT", "l"]).await).contains("WRONGTYPE"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    // explicit IDs
    assert_eq!(
        bulk(&exec(&mut conn, &["XADD", "s", "1-1", "f", "v"]).await),
        Some(b"1-1".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["XADD", "s", "1-2", "f", "v"]).await),
        Some(b"1-2".to_vec())
    );
    assert_eq!(s(&exec(&mut conn, &["TYPE", "s"]).await), "stream");
    assert_eq!(int(&exec(&mut conn, &["XLEN", "s"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["XLEN", "missing"]).await), 0);
    // ordering + 0-0 enforced
    assert!(s(&exec(&mut conn, &["XADD", "s", "0-0", "f", "v"]).await).contains("greater than 0-0"));
    assert!(s(&exec(&mut conn, &["XADD", "s", "1-1", "f", "v"]).await).contains("equal or smaller"));
    // ms-auto seq bump
    assert_eq!(
        bulk(&exec(&mut conn, &["XADD", "s", "1-*", "f", "v"]).await),
        Some(b"1-3".to_vec())
    );

    // XRANGE / XREVRANGE
    let r = exec(&mut conn, &["XRANGE", "s", "-", "+"]).await;
    let ids: Vec<String> = match &r {
        Frame::Array(items) => items
            .iter()
            .map(|e| match e {
                Frame::Array(pair) => match &pair[0] {
                    Frame::Bulk(id) => String::from_utf8_lossy(id).into_owned(),
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            })
            .collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(ids, vec!["1-1", "1-2", "1-3"]);
    let r = exec(&mut conn, &["XREVRANGE", "s", "+", "-", "COUNT", "1"]).await;
    let ids: Vec<String> = match &r {
        Frame::Array(items) => items
            .iter()
            .map(|e| match e {
                Frame::Array(pair) => match &pair[0] {
                    Frame::Bulk(id) => String::from_utf8_lossy(id).into_owned(),
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            })
            .collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(ids, vec!["1-3"]);

    // XREAD from 0-0 returns all; from top returns nil
    let r = exec(&mut conn, &["XREAD", "STREAMS", "s", "0-0"]).await;
    match &r {
        Frame::Array(streams) => {
            assert_eq!(streams.len(), 1);
            match &streams[0] {
                Frame::Array(pair) => match (&pair[0], &pair[1]) {
                    (Frame::Bulk(k), Frame::Array(entries)) => {
                        assert_eq!(k, &Bytes::from_static(b"s"));
                        assert_eq!(entries.len(), 3);
                    }
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        exec(&mut conn, &["XREAD", "STREAMS", "s", "1-3"]).await,
        Frame::NullArray
    );
    let r = exec(&mut conn, &["XREAD", "COUNT", "1", "STREAMS", "s", "0-0"]).await;
    let first_id = match &r {
        Frame::Array(streams) => match &streams[0] {
            Frame::Array(pair) => match &pair[1] {
                Frame::Array(entries) => match &entries[0] {
                    Frame::Array(entry) => match &entry[0] {
                        Frame::Bulk(id) => id.clone(),
                        other => panic!("{other:?}"),
                    },
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    assert_eq!(first_id, Bytes::from_static(b"1-1"));

    // XDEL / XTRIM / MAXLEN
    assert_eq!(int(&exec(&mut conn, &["XDEL", "s", "1-1", "9-9"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["XLEN", "s"]).await), 2);
    assert_eq!(
        int(&exec(&mut conn, &["XTRIM", "s", "MAXLEN", "1"]).await),
        1
    );
    assert_eq!(int(&exec(&mut conn, &["XLEN", "s"]).await), 1);
    assert_eq!(
        bulk(
            &exec(
                &mut conn,
                &["XADD", "s", "MAXLEN", "~", "5", "9-9", "f", "v"]
            )
            .await
        ),
        Some(b"9-9".to_vec())
    );

    // WRONGTYPE
    assert_eq!(s(&exec(&mut conn, &["SET", "str", "v"]).await), "OK");
    assert!(s(&exec(&mut conn, &["XADD", "str", "*", "f", "v"]).await).contains("WRONGTYPE"));
    assert!(s(&exec(&mut conn, &["XLEN", "str"]).await).contains("WRONGTYPE"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistence_save_restart() {
    use tokio::net::TcpListener;

    // Server 1: write mixed data + TTL, SAVE, verify LASTSAVE moves.
    let dir = tempfile::tempdir().unwrap();
    let dir_path = dir.path().to_string_lossy().into_owned();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    let mkcfg = || daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
        dir: dir_path.clone(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: false,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "everysec".into(),
        auto_aof_rewrite_min_size: 64 * 1024 * 1024,
        auto_aof_rewrite_percentage: 100,
    };
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    let before = int(&exec(&mut conn, &["LASTSAVE"]).await);
    assert_eq!(s(&exec(&mut conn, &["SET", "k", "v"]).await), "OK");
    assert_eq!(int(&exec(&mut conn, &["RPUSH", "l", "a", "b"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["SADD", "s", "x"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["HSET", "h", "f", "v"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["ZADD", "z", "1", "m"]).await), 1);
    assert_eq!(
        s(&exec(&mut conn, &["SET", "t", "1", "EX", "100"]).await),
        "OK"
    );
    // BGSAVE (async) then SAVE (sync) — SAVE guarantees durability point.
    assert_eq!(
        s(&exec(&mut conn, &["BGSAVE"]).await),
        "Background saving started"
    );
    assert_eq!(s(&exec(&mut conn, &["SAVE"]).await), "OK");
    let after = int(&exec(&mut conn, &["LASTSAVE"]).await);
    assert!(after >= before);
    drop(conn);

    // Server 2 on the same dir: data + TTL survive the restart.
    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let stream2 = tokio::net::TcpStream::connect(("127.0.0.1", port2))
        .await
        .unwrap();
    let (r2, w2) = stream2.into_split();
    let mut conn2 = (r2, w2);
    assert_eq!(
        bulk(&exec(&mut conn2, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );
    assert_eq!(int(&exec(&mut conn2, &["LLEN", "l"]).await), 2);
    assert_eq!(int(&exec(&mut conn2, &["SCARD", "s"]).await), 1);
    assert_eq!(
        bulk(&exec(&mut conn2, &["HGET", "h", "f"]).await),
        Some(b"v".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn2, &["ZSCORE", "z", "m"]).await),
        Some(b"1".to_vec())
    );
    assert!(int(&exec(&mut conn2, &["TTL", "t"]).await) > 0);
    // RDB file actually exists in the data dir.
    assert!(dir.path().join("dump.rdb").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aof_journal_restart() {
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let dir_path = dir.path().to_string_lossy().into_owned();
    let mkcfg = || daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
        dir: dir_path.clone(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: true,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "no".into(), // fast in tests; 100ms flush still applies
        auto_aof_rewrite_min_size: 64 * 1024 * 1024,
        auto_aof_rewrite_percentage: 100,
    };

    // Server 1: writes incl. TTL and a FAILED conditional write.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);
    assert_eq!(s(&exec(&mut conn, &["SET", "k", "v"]).await), "OK");
    assert_eq!(
        bulk(&exec(&mut conn, &["SET", "k", "WRONG", "NX"]).await),
        None
    );
    assert_eq!(int(&exec(&mut conn, &["RPUSH", "l", "a"]).await), 1);
    assert_eq!(
        s(&exec(&mut conn, &["SET", "t", "1", "EX", "100"]).await),
        "OK"
    );
    assert_eq!(int(&exec(&mut conn, &["EXPIRE", "k", "100"]).await), 1);
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // writer flush

    // AOF file holds canonical frames incl. absolute TTL.
    let aof = std::fs::read(dir.path().join("appendonly.aof")).unwrap();
    assert!(aof.windows(9).any(|w| w == b"PEXPIREAT"));

    // Server 2 on the same dir replays the journal (server 1 is idle; only reads here).
    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let stream2 = tokio::net::TcpStream::connect(("127.0.0.1", port2))
        .await
        .unwrap();
    let (r2, w2) = stream2.into_split();
    let mut conn2 = (r2, w2);
    // Failed SET NX was never journaled: original value intact.
    assert_eq!(
        bulk(&exec(&mut conn2, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );
    assert_eq!(int(&exec(&mut conn2, &["LLEN", "l"]).await), 1);
    assert!(int(&exec(&mut conn2, &["TTL", "t"]).await) > 0);
    assert!(int(&exec(&mut conn2, &["TTL", "k"]).await) > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bgrewriteaof_compacts_and_keeps_serving() {
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let dir_path = dir.path().to_string_lossy().into_owned();
    let mkcfg = || daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
        dir: dir_path.clone(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: true,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "no".into(),
        auto_aof_rewrite_min_size: u64::MAX, // disable auto-rewrite in this test
        auto_aof_rewrite_percentage: 100,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    // Redundant history: overwrite the same key many times.
    for i in 0..50 {
        let v = format!("v{i}");
        assert_eq!(s(&exec(&mut conn, &["SET", "k", &v]).await), "OK");
    }
    assert_eq!(int(&exec(&mut conn, &["RPUSH", "l", "a", "b"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["ZADD", "z", "1", "m"]).await), 1);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let before = std::fs::metadata(dir.path().join("appendonly.aof"))
        .unwrap()
        .len();
    assert!(before > 500, "journal should hold redundant history");

    assert_eq!(
        s(&exec(&mut conn, &["BGREWRITEAOF"]).await),
        "Background append only file rewriting started"
    );
    // Second call while running (or just finished) is also fine; poll until compact.
    let mut after = before;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        after = std::fs::metadata(dir.path().join("appendonly.aof"))
            .unwrap()
            .len();
        if after < before / 2 {
            break;
        }
    }
    assert!(
        after < before / 2,
        "rewrite should compact 50x SET k (before={before}, after={after})"
    );

    // Server kept serving throughout (no lost writes around the swap).
    assert_eq!(
        s(&exec(&mut conn, &["SET", "after", "rewrite"]).await),
        "OK"
    );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "k"]).await),
        Some(b"v49".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "after"]).await),
        Some(b"rewrite".to_vec())
    );
    assert_eq!(int(&exec(&mut conn, &["LLEN", "l"]).await), 2);
    assert_eq!(
        bulk(&exec(&mut conn, &["ZSCORE", "z", "m"]).await),
        Some(b"1".to_vec())
    );
}

/// Real crash recovery: real server binary, SIGKILL mid-traffic, restart on
/// the same dir, data must survive (AOF everysec + flushed tail).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill9_crash_recovery() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_daikon-server");
    let dir = tempfile::tempdir().unwrap();

    // Find a free port without binding it (small race accepted in tests).
    let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port: u16 = probe.local_addr().unwrap().port();
    drop(probe);

    let mut child = Command::new(bin)
        .args([
            "--port",
            &port.to_string(),
            "--dir",
            &dir.path().to_string_lossy(),
            "--appendonly",
            "--appendfsync",
            "everysec",
            "--log-level",
            "error",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Write load.
    let stream = loop {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(s) => break s,
            Err(_) => {
                assert!(child.try_wait().unwrap().is_none(), "server died early");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    };
    let (r, w) = stream.into_split();
    let mut conn = (r, w);
    for i in 0..200 {
        let k = format!("k{i:03}");
        assert_eq!(s(&exec(&mut conn, &["SET", &k, "v"]).await), "OK");
    }
    assert_eq!(
        s(&exec(&mut conn, &["SET", "ttl", "1", "EX", "600"]).await),
        "OK"
    );
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await; // everysec fsync

    // SIGKILL: no Drop handlers, no flush — like a power loss.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGKILL);
    }
    let status = child.wait().unwrap();
    assert!(!status.success());

    // Restart on the same dir.
    let mut child2 = Command::new(bin)
        .args([
            "--port",
            &port.to_string(),
            "--dir",
            &dir.path().to_string_lossy(),
            "--appendonly",
            "--appendfsync",
            "everysec",
            "--log-level",
            "error",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stream2 = loop {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(s) => break s,
            Err(_) => {
                assert!(
                    child2.try_wait().unwrap().is_none(),
                    "server died on restart"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    };
    let (r2, w2) = stream2.into_split();
    let mut conn2 = (r2, w2);
    for i in [0, 1, 99, 199] {
        let k = format!("k{i:03}");
        assert_eq!(
            bulk(&exec(&mut conn2, &["GET", &k]).await),
            Some(b"v".to_vec()),
            "key {k} lost after kill -9"
        );
    }
    assert_eq!(int(&exec(&mut conn2, &["DBSIZE"]).await), 201);
    assert!(int(&exec(&mut conn2, &["TTL", "ttl"]).await) > 0);
    drop(conn2);
    child2.kill().unwrap();
    child2.wait().unwrap();
}
