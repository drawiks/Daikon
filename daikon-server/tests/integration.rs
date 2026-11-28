//! Integration tests: real TCP server + RESP client roundtrips.

use bytes::{Bytes, BytesMut};
use daikon_protocol::{Frame, Parser, encode};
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
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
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
    let raws: Vec<&[u8]> = args.iter().map(|s| s.as_bytes()).collect();
    exec_bin(conn, &raws).await
}

async fn exec_bin(
    conn: &mut (
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
    ),
    args: &[&[u8]],
) -> Frame {
    let frame = Frame::Array(
        args.iter()
            .map(|s| Frame::Bulk(Bytes::copy_from_slice(s)))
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
    assert!(
        s(&exec(&mut conn, &["XADD", "s", "0-0", "f", "v"]).await).contains("greater than 0-0")
    );
    assert!(
        s(&exec(&mut conn, &["XADD", "s", "1-1", "f", "v"]).await).contains("equal or smaller")
    );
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
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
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
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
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

/// Stateful RESP client: keeps one parser across calls so interleaved push
/// messages are never lost between a command reply and the next read.
struct Client {
    r: tokio::net::tcp::OwnedReadHalf,
    w: tokio::net::tcp::OwnedWriteHalf,
    parser: Parser,
}

impl Client {
    async fn connect(port: u16) -> Self {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (r, w) = stream.into_split();
        Self {
            r,
            w,
            parser: Parser::new(),
        }
    }

    async fn cmd(&mut self, args: &[&str]) -> Frame {
        let frame = Frame::Array(
            args.iter()
                .map(|s| Frame::Bulk(Bytes::copy_from_slice(s.as_bytes())))
                .collect(),
        );
        let mut out = BytesMut::new();
        encode(&frame, &mut out);
        self.w.write_all(&out).await.unwrap();
        self.next().await
    }

    async fn next(&mut self) -> Frame {
        loop {
            if let Some(f) = self.parser.next_frame().unwrap() {
                return f;
            }
            let read = self.r.read_buf(self.parser.buffer_mut()).await.unwrap();
            assert!(read > 0, "server closed connection");
        }
    }
}

fn push_parts(f: &Frame) -> Vec<Vec<u8>> {
    match f {
        Frame::Array(items) => items
            .iter()
            .map(|i| match i {
                Frame::Bulk(b) => b.to_vec(),
                Frame::Integer(n) => n.to_string().into_bytes(),
                Frame::Null => b"$-1".to_vec(),
                other => panic!("unexpected item {other:?}"),
            })
            .collect(),
        other => panic!("unexpected frame {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pubsub_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut sub = Client::connect(port).await;
    let mut pubc = Client::connect(port).await;

    // SUBSCRIBE to two channels: one confirm per channel.
    assert_eq!(
        push_parts(&sub.cmd(&["SUBSCRIBE", "news", "tech"]).await),
        vec![b"subscribe".to_vec(), b"news".to_vec(), b"1".to_vec()]
    );
    assert_eq!(
        push_parts(&sub.next().await),
        vec![b"subscribe".to_vec(), b"tech".to_vec(), b"2".to_vec()]
    );

    // PUBLISH reaches the subscriber; count = receivers.
    assert_eq!(int(&pubc.cmd(&["PUBLISH", "news", "hello"]).await), 1);
    assert_eq!(
        push_parts(&sub.next().await),
        vec![b"message".to_vec(), b"news".to_vec(), b"hello".to_vec()]
    );
    // Nobody listens here.
    assert_eq!(int(&pubc.cmd(&["PUBLISH", "void", "x"]).await), 0);

    // Pattern subscription: channel + pattern match = two deliveries.
    assert_eq!(
        push_parts(&sub.cmd(&["PSUBSCRIBE", "t*"]).await),
        vec![b"psubscribe".to_vec(), b"t*".to_vec(), b"3".to_vec()]
    );
    assert_eq!(int(&pubc.cmd(&["PUBLISH", "tech", "world"]).await), 2);
    assert_eq!(
        push_parts(&sub.next().await),
        vec![b"message".to_vec(), b"tech".to_vec(), b"world".to_vec()]
    );
    assert_eq!(
        push_parts(&sub.next().await),
        vec![
            b"pmessage".to_vec(),
            b"t*".to_vec(),
            b"tech".to_vec(),
            b"world".to_vec()
        ]
    );

    // UNSUBSCRIBE one channel; pattern still delivers pmessage only.
    assert_eq!(
        push_parts(&sub.cmd(&["UNSUBSCRIBE", "news"]).await),
        vec![b"unsubscribe".to_vec(), b"news".to_vec(), b"2".to_vec()]
    );
    assert_eq!(int(&pubc.cmd(&["PUBLISH", "tech", "again"]).await), 2);
    assert_eq!(
        push_parts(&sub.next().await),
        vec![b"message".to_vec(), b"tech".to_vec(), b"again".to_vec()]
    );
    assert_eq!(
        push_parts(&sub.next().await),
        vec![
            b"pmessage".to_vec(),
            b"t*".to_vec(),
            b"tech".to_vec(),
            b"again".to_vec()
        ]
    );

    // PING in subscribed mode uses the array form.
    assert_eq!(
        push_parts(&sub.cmd(&["PING"]).await),
        vec![b"pong".to_vec(), b"".to_vec()]
    );
    assert_eq!(
        push_parts(&sub.cmd(&["PING", "hey"]).await),
        vec![b"pong".to_vec(), b"hey".to_vec()]
    );

    // Regular commands are rejected in subscribed mode.
    assert!(s(&sub.cmd(&["GET", "k"]).await).contains("only (P|SUBSCRIBE)"));

    // PUBSUB introspection from the publishing connection.
    let chans: Vec<Vec<u8>> = push_parts(&pubc.cmd(&["PUBSUB", "CHANNELS"]).await);
    assert!(chans.contains(&b"tech".to_vec()));
    assert!(!chans.contains(&b"news".to_vec()));
    assert_eq!(
        push_parts(&pubc.cmd(&["PUBSUB", "NUMSUB", "tech", "news"]).await),
        vec![
            b"tech".to_vec(),
            b"1".to_vec(),
            b"news".to_vec(),
            b"0".to_vec()
        ]
    );
    assert_eq!(int(&pubc.cmd(&["PUBSUB", "NUMPAT"]).await), 1);

    // Unsubscribe everything; PING falls back to simple form.
    assert_eq!(
        push_parts(&sub.cmd(&["UNSUBSCRIBE"]).await),
        vec![b"unsubscribe".to_vec(), b"tech".to_vec(), b"1".to_vec()]
    );
    assert_eq!(
        push_parts(&sub.cmd(&["PUNSUBSCRIBE"]).await),
        vec![b"punsubscribe".to_vec(), b"t*".to_vec(), b"0".to_vec()]
    );
    assert_eq!(s(&sub.cmd(&["PING"]).await), "PONG");
    assert_eq!(s(&sub.cmd(&["SET", "k", "v"]).await), "OK");

    // QUIT closes with +OK.
    assert_eq!(s(&sub.cmd(&["QUIT"]).await), "OK");
    let mut buf = [0u8; 8];
    use tokio::io::AsyncReadExt as _;
    assert_eq!(sub.r.read(&mut buf).await.unwrap(), 0);

    // Disconnect cleanup: dropped subscriber stops receiving.
    drop(pubc);
    let mut sub2 = Client::connect(port).await;
    assert_eq!(
        push_parts(&sub2.cmd(&["SUBSCRIBE", "solo"]).await),
        vec![b"subscribe".to_vec(), b"solo".to_vec(), b"1".to_vec()]
    );
    drop(sub2);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut pubc2 = Client::connect(port).await;
    assert_eq!(int(&pubc2.cmd(&["PUBLISH", "solo", "x"]).await), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_exec_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut c = Client::connect(port).await;

    // Basic MULTI/EXEC collects replies in order.
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["SET", "a", "1"]).await), "QUEUED");
    assert_eq!(s(&c.cmd(&["INCR", "a"]).await), "QUEUED");
    assert_eq!(s(&c.cmd(&["GET", "a"]).await), "QUEUED");
    match c.cmd(&["EXEC"]).await {
        Frame::Array(items) => {
            assert_eq!(items.len(), 3);
            assert!(matches!(&items[0], Frame::Simple(s) if s == "OK"));
            assert_eq!(items[1], Frame::Integer(2));
            assert_eq!(items[2], Frame::Bulk(Bytes::from_static(b"2")));
        }
        other => panic!("unexpected {other:?}"),
    }

    // Runtime errors surface per-command, no abort.
    assert_eq!(s(&c.cmd(&["SET", "s", "v"]).await), "OK");
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["INCR", "s"]).await), "QUEUED");
    assert_eq!(s(&c.cmd(&["PING"]).await), "QUEUED");
    match c.cmd(&["EXEC"]).await {
        Frame::Array(items) => {
            assert_eq!(items.len(), 2);
            assert!(matches!(&items[0], Frame::Error(_)));
            assert_eq!(items[1], Frame::Simple("PONG".into()));
        }
        other => panic!("unexpected {other:?}"),
    }

    // Unknown command poisons the transaction -> EXECABORT.
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["SET", "x", "1"]).await), "QUEUED");
    assert!(s(&c.cmd(&["BOGUS"]).await).starts_with("ERR"));
    assert!(s(&c.cmd(&["EXEC"]).await).contains("EXECABORT"));
    assert_eq!(bulk(&c.cmd(&["GET", "x"]).await), None); // rolled back (never ran)

    // Arity error poisons too.
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["SET", "y", "1"]).await), "QUEUED");
    assert!(s(&c.cmd(&["GET"]).await).starts_with("ERR"));
    assert!(s(&c.cmd(&["EXEC"]).await).contains("EXECABORT"));
    assert_eq!(bulk(&c.cmd(&["GET", "y"]).await), None);

    // Errors without MULTI.
    assert!(s(&c.cmd(&["EXEC"]).await).contains("without MULTI"));
    assert!(s(&c.cmd(&["DISCARD"]).await).contains("without MULTI"));
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert!(s(&c.cmd(&["MULTI"]).await).contains("nested"));
    assert_eq!(s(&c.cmd(&["DISCARD"]).await), "OK");
    assert_eq!(bulk(&c.cmd(&["GET", "y"]).await), None);

    // Empty EXEC.
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(c.cmd(&["EXEC"]).await, Frame::Array(vec![]));

    // WATCH success path.
    assert_eq!(s(&c.cmd(&["SET", "w", "1"]).await), "OK");
    assert_eq!(s(&c.cmd(&["WATCH", "w"]).await), "OK");
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["INCR", "w"]).await), "QUEUED");
    match c.cmd(&["EXEC"]).await {
        Frame::Array(items) => assert_eq!(items, vec![Frame::Integer(2)]),
        other => panic!("unexpected {other:?}"),
    }

    // WATCH abort path: concurrent write between WATCH and EXEC.
    let mut c2 = Client::connect(port).await;
    assert_eq!(s(&c.cmd(&["WATCH", "w"]).await), "OK");
    assert_eq!(s(&c2.cmd(&["SET", "w", "100"]).await), "OK");
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["INCR", "w"]).await), "QUEUED");
    assert_eq!(c.cmd(&["EXEC"]).await, Frame::NullArray);
    assert_eq!(bulk(&c.cmd(&["GET", "w"]).await), Some(b"100".to_vec()));

    // UNWATCH clears.
    assert_eq!(s(&c.cmd(&["WATCH", "w"]).await), "OK");
    assert_eq!(s(&c.cmd(&["UNWATCH"]).await), "OK");
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["INCR", "w"]).await), "QUEUED");
    match c.cmd(&["EXEC"]).await {
        Frame::Array(items) => assert_eq!(items, vec![Frame::Integer(101)]),
        other => panic!("unexpected {other:?}"),
    }

    // WATCH inside MULTI / WATCH arity.
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert!(s(&c.cmd(&["WATCH", "w"]).await).contains("inside MULTI"));
    assert_eq!(s(&c.cmd(&["DISCARD"]).await), "OK");
    assert!(s(&c.cmd(&["WATCH"]).await).starts_with("ERR"));

    // Subscribed connections reject MULTI.
    let mut sub = Client::connect(port).await;
    assert_eq!(
        push_parts(&sub.cmd(&["SUBSCRIBE", "ch"]).await),
        vec![b"subscribe".to_vec(), b"ch".to_vec(), b"1".to_vec()]
    );
    assert!(s(&sub.cmd(&["MULTI"]).await).contains("only (P|SUBSCRIBE)"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;

    // Immediate pop when data is present (no blocking).
    let mut c = Client::connect(port).await;
    assert_eq!(int(&c.cmd(&["RPUSH", "l", "a", "b"]).await), 2);
    assert_eq!(
        push_parts(&c.cmd(&["BLPOP", "l", "5"]).await),
        vec![b"l".to_vec(), b"a".to_vec()]
    );
    assert_eq!(
        push_parts(&c.cmd(&["BRPOP", "l", "5"]).await),
        vec![b"l".to_vec(), b"b".to_vec()]
    );

    // Timeout on empty list returns nil array (matches Valkey).
    let t0 = std::time::Instant::now();
    assert_eq!(c.cmd(&["BLPOP", "empty", "1"]).await, Frame::NullArray);
    assert!(t0.elapsed() >= std::time::Duration::from_millis(900));

    // A concurrent push wakes the blocked client with the value.
    let mut waiter = Client::connect(port).await;
    let mut waker = Client::connect(port).await;
    let waiter_task = tokio::spawn(async move {
        let r = waiter.cmd(&["BLPOP", "wlist", "10"]).await;
        (waiter, r)
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(int(&waker.cmd(&["RPUSH", "wlist", "v"]).await), 1);
    let (_waiter, r) = tokio::time::timeout(std::time::Duration::from_secs(5), waiter_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(push_parts(&r), vec![b"wlist".to_vec(), b"v".to_vec()]);

    // BLMOVE + BRPOPLPUSH.
    assert_eq!(int(&c.cmd(&["RPUSH", "src", "1", "2"]).await), 2);
    assert_eq!(
        bulk(&c.cmd(&["BLMOVE", "src", "dst", "LEFT", "RIGHT", "5"]).await),
        Some(b"1".to_vec())
    );
    assert_eq!(
        bulk(&c.cmd(&["BRPOPLPUSH", "src", "dst", "5"]).await),
        Some(b"2".to_vec())
    );
    assert_eq!(
        c.cmd(&["BLMOVE", "nosuch", "dst", "LEFT", "RIGHT", "1"])
            .await,
        Frame::NullArray
    );

    // BZPOPMIN / BZPOPMAX.
    assert_eq!(int(&c.cmd(&["ZADD", "z", "1", "a", "2", "b"]).await), 2);
    assert_eq!(
        push_parts(&c.cmd(&["BZPOPMIN", "z", "5"]).await),
        vec![b"z".to_vec(), b"a".to_vec(), b"1".to_vec()]
    );
    assert_eq!(
        push_parts(&c.cmd(&["BZPOPMAX", "z", "5"]).await),
        vec![b"z".to_vec(), b"b".to_vec(), b"2".to_vec()]
    );
    assert_eq!(c.cmd(&["BZPOPMIN", "z", "1"]).await, Frame::NullArray);

    // XREAD BLOCK: woken by XADD, nil on timeout.
    assert_eq!(
        bulk(&c.cmd(&["XADD", "s", "1-1", "f", "v"]).await),
        Some(b"1-1".to_vec())
    );
    let mut xwaiter = Client::connect(port).await;
    let xwaiter_task = tokio::spawn(async move {
        let r = xwaiter
            .cmd(&["XREAD", "BLOCK", "5000", "STREAMS", "s", "1-1"])
            .await;
        (xwaiter, r)
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        bulk(&c.cmd(&["XADD", "s", "2-2", "f", "w"]).await),
        Some(b"2-2".to_vec())
    );
    let (_xwaiter, r) = tokio::time::timeout(std::time::Duration::from_secs(8), xwaiter_task)
        .await
        .unwrap()
        .unwrap();
    match &r {
        Frame::Array(streams) => {
            assert_eq!(streams.len(), 1);
            match &streams[0] {
                Frame::Array(pair) => {
                    assert!(matches!(&pair[0], Frame::Bulk(k) if k.as_ref() == b"s"))
                }
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        c.cmd(&["XREAD", "BLOCK", "200", "STREAMS", "s", "2-2"])
            .await,
        Frame::NullArray
    );

    // Validation errors don't block.
    assert!(s(&c.cmd(&["BLPOP", "l"]).await).starts_with("ERR"));
    assert!(s(&c.cmd(&["BLPOP", "l", "-1"]).await).contains("timeout"));
    assert!(s(&c.cmd(&["BLMOVE", "a", "b", "LEFT", "RIGHT"]).await).starts_with("ERR"));

    // Blocking commands queue inside MULTI and run non-blocking at EXEC.
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(s(&c.cmd(&["BLPOP", "l", "1"]).await), "QUEUED");
    assert_eq!(s(&c.cmd(&["RPUSH", "ml", "x"]).await), "QUEUED");
    assert_eq!(
        c.cmd(&["EXEC"]).await,
        Frame::Array(vec![
            Frame::NullArray, // empty l: non-blocking nil
            Frame::Integer(1),
        ])
    );
    // ...but unknown commands still poison.
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert!(s(&c.cmd(&["BOGUSBLPOP", "l", "1"]).await).starts_with("ERR"));
    assert!(s(&c.cmd(&["EXEC"]).await).contains("EXECABORT"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lua_scripting_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut c = Client::connect(port).await;

    // Basic EVAL with KEYS/ARGV (table return -> array).
    let r = c
        .cmd(&["EVAL", "return {KEYS[1],ARGV[1]}", "1", "k", "v"])
        .await;
    match &r {
        Frame::Array(items) => {
            assert_eq!(items.len(), 2);
            assert_eq!(items[0], Frame::Bulk(Bytes::from_static(b"k")));
            assert_eq!(items[1], Frame::Bulk(Bytes::from_static(b"v")));
        }
        other => panic!("{other:?}"),
    }

    // redis.call writes + returns; effects visible afterwards.
    assert_eq!(
        bulk(
            &c.cmd(&[
                "EVAL",
                "return redis.call('SET', KEYS[1], ARGV[1])",
                "1",
                "sk",
                "sv"
            ])
            .await
        ),
        Some(b"OK".to_vec())
    );
    assert_eq!(bulk(&c.cmd(&["GET", "sk"]).await), Some(b"sv".to_vec()));

    // Numbers: integer passthrough, float truncation, true->1, false/nil->null.
    assert_eq!(int(&c.cmd(&["EVAL", "return 41+1", "0"]).await), 42);
    assert_eq!(int(&c.cmd(&["EVAL", "return 3.9", "0"]).await), 3);
    assert_eq!(int(&c.cmd(&["EVAL", "return true", "0"]).await), 1);
    assert_eq!(bulk(&c.cmd(&["EVAL", "return false", "0"]).await), None);
    assert_eq!(bulk(&c.cmd(&["EVAL", "return nil", "0"]).await), None);

    // redis.pcall captures errors as {err=...}, which converts to an error reply.
    assert!(
        s(&c.cmd(&["EVAL", "return redis.pcall('INCR', 'sk')", "0"])
            .await)
        .contains("not an integer")
    );
    // redis.call raises: script fails with error.
    assert!(
        s(&c.cmd(&["EVAL", "return redis.call('INCR', 'sk')", "0"])
            .await)
        .starts_with("ERR:")
    );

    // status_reply helper.
    assert_eq!(
        s(&c.cmd(&["EVAL", "return redis.status_reply('OK')", "0"])
            .await),
        "OK"
    );

    // EVALSHA / NOSCRIPT / SCRIPT LOAD / EXISTS / FLUSH.
    assert!(
        s(
            &c.cmd(&["EVALSHA", "0000000000000000000000000000000000000000", "0"])
                .await
        )
        .contains("NOSCRIPT")
    );
    assert_eq!(
        bulk(&c.cmd(&["SCRIPT", "LOAD", "return 1"]).await),
        Some(b"e0e1f9fabfc9d4800c877a703b823ac0578ff8db".to_vec())
    );
    assert_eq!(
        int(&c
            .cmd(&["EVALSHA", "e0e1f9fabfc9d4800c877a703b823ac0578ff8db", "0"])
            .await),
        1
    );
    // EVAL auto-caches for EVALSHA.
    assert_eq!(int(&c.cmd(&["EVAL", "return 7", "0"]).await), 7);
    assert_eq!(
        int(&c
            .cmd(&["EVALSHA", "59b6ab2fbe0ee4b25733de0f62e6cda4899ef8e9", "0"])
            .await),
        7
    );
    assert_eq!(
        arr_int(
            &c.cmd(&[
                "SCRIPT",
                "EXISTS",
                "59b6ab2fbe0ee4b25733de0f62e6cda4899ef8e9",
                "0000000000000000000000000000000000000000"
            ])
            .await
        ),
        vec![1, 0]
    );
    assert_eq!(s(&c.cmd(&["SCRIPT", "FLUSH"]).await), "OK");
    assert!(
        s(
            &c.cmd(&["EVALSHA", "59b6ab2fbe0ee4b25733de0f62e6cda4899ef8e9", "0"])
                .await
        )
        .contains("NOSCRIPT")
    );

    // Arity errors.
    assert!(s(&c.cmd(&["EVAL", "return 1"]).await).starts_with("ERR"));
    assert!(s(&c.cmd(&["EVAL", "return 1", "1"]).await).starts_with("ERR"));
    assert!(s(&c.cmd(&["EVAL", "return 1", "nope"]).await).starts_with("ERR"));

    // EVAL inside MULTI queues and runs atomically at EXEC (Valkey parity).
    assert_eq!(s(&c.cmd(&["MULTI"]).await), "OK");
    assert_eq!(
        s(&c.cmd(&["EVAL", "return redis.call('INCR','m')", "0"]).await),
        "QUEUED"
    );
    match c.cmd(&["EXEC"]).await {
        Frame::Array(items) => assert_eq!(items, vec![Frame::Integer(1)]),
        other => panic!("{other:?}"),
    }
    assert_eq!(bulk(&c.cmd(&["GET", "m"]).await), Some(b"1".to_vec()));

    // Infinite loop is killed by the instruction budget (fast, not hanging).
    let t0 = std::time::Instant::now();
    assert!(s(&c.cmd(&["EVAL", "while true do end", "0"]).await).contains("budget"));
    assert!(t0.elapsed() < std::time::Duration::from_secs(10));
    // Server still alive afterwards.
    assert_eq!(s(&c.cmd(&["PING"]).await), "PONG");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observability_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut c = Client::connect(port).await;

    // SELECT: 0-15 accepted (shared DB), others rejected.
    assert_eq!(s(&c.cmd(&["SELECT", "0"]).await), "OK");
    assert_eq!(s(&c.cmd(&["SELECT", "15"]).await), "OK");
    assert!(s(&c.cmd(&["SELECT", "16"]).await).starts_with("ERR"));
    assert_eq!(s(&c.cmd(&["SET", "k", "v"]).await), "OK");

    // HELLO negotiates down to RESP2 with a map reply.
    match c.cmd(&["HELLO", "3"]).await {
        Frame::Map(pairs) => {
            let get = |k: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| key == &Frame::Bulk(Bytes::copy_from_slice(k.as_bytes())))
                    .map(|(_, v)| v.clone())
            };
            assert_eq!(get("proto"), Some(Frame::Integer(2)));
            assert_eq!(
                get("server"),
                Some(Frame::Bulk(Bytes::from_static(b"daikon")))
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(s(&c.cmd(&["HELLO", "99"]).await).contains("NOPROTO"));

    // KEYS with glob.
    assert_eq!(s(&c.cmd(&["SET", "user:1", "a"]).await), "OK");
    assert_eq!(s(&c.cmd(&["SET", "user:2", "b"]).await), "OK");
    assert_eq!(s(&c.cmd(&["SET", "other", "c"]).await), "OK");
    let mut keys: Vec<Vec<u8>> = arr(&c.cmd(&["KEYS", "user:*"]).await)
        .into_iter()
        .map(|o| o.unwrap())
        .collect();
    keys.sort();
    assert_eq!(keys, vec![b"user:1".to_vec(), b"user:2".to_vec()]);

    // INFO contains the key sections.
    let info = match c.cmd(&["INFO"]).await {
        Frame::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
        other => panic!("{other:?}"),
    };
    for section in [
        "# Server",
        "# Clients",
        "# Memory",
        "# Persistence",
        "# Stats",
        "# Replication",
        "# Keyspace",
    ] {
        assert!(info.contains(section), "missing {section}");
    }
    assert!(info.contains("used_bytes:"));
    let info_mem = match c.cmd(&["INFO", "memory"]).await {
        Frame::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
        other => panic!("{other:?}"),
    };
    assert!(info_mem.contains("# Memory"));
    assert!(!info_mem.contains("# Server"));

    // SLOWLOG: force-capture everything, then reset.
    assert_eq!(
        s(&c.cmd(&["CONFIG", "SET", "slowlog-log-slower-than", "0"])
            .await),
        "OK"
    );
    assert_eq!(s(&c.cmd(&["PING"]).await), "PONG");
    let len = int(&c.cmd(&["SLOWLOG", "LEN"]).await);
    assert!(len >= 1, "len={len}");
    match c.cmd(&["SLOWLOG", "GET", "1"]).await {
        Frame::Array(entries) => {
            assert_eq!(entries.len(), 1);
            match &entries[0] {
                Frame::Array(e) => {
                    assert_eq!(e.len(), 5); // id, ts, micros, argv, client
                    assert!(matches!(&e[3], Frame::Array(_)));
                }
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(s(&c.cmd(&["SLOWLOG", "RESET"]).await), "OK");
    // Restore the threshold first: with threshold 0 even RESET itself is logged.
    assert_eq!(
        s(
            &c.cmd(&["CONFIG", "SET", "slowlog-log-slower-than", "10000"])
                .await
        ),
        "OK"
    );
    assert_eq!(s(&c.cmd(&["SLOWLOG", "RESET"]).await), "OK");
    assert_eq!(int(&c.cmd(&["SLOWLOG", "LEN"]).await), 0);

    // CLIENT commands.
    let id = int(&c.cmd(&["CLIENT", "ID"]).await);
    assert!(id > 0);
    assert_eq!(s(&c.cmd(&["CLIENT", "SETNAME", "test-conn"]).await), "OK");
    assert_eq!(
        bulk(&c.cmd(&["CLIENT", "GETNAME"]).await),
        Some(b"test-conn".to_vec())
    );
    assert_eq!(
        s(&c.cmd(&["CLIENT", "SETINFO", "LIB-NAME", "test"]).await),
        "OK"
    );
    let list = match c.cmd(&["CLIENT", "LIST"]).await {
        Frame::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
        other => panic!("{other:?}"),
    };
    assert!(list.contains(&format!("id={id}")), "{list}");
    assert!(list.contains("name=test-conn"), "{list}");
    assert!(list.contains("cmd=client"), "{list}");

    // CONFIG GET with glob + roundtrip SET.
    let cfg = match c.cmd(&["CONFIG", "GET", "maxmemory*"]).await {
        Frame::Array(items) => items,
        other => panic!("{other:?}"),
    };
    assert!(!cfg.is_empty());
    assert_eq!(
        s(&c.cmd(&["CONFIG", "SET", "maxmemory-samples", "10"]).await),
        "OK"
    );
    assert!(s(&c.cmd(&["CONFIG", "SET", "maxmemory-policy", "bogus"]).await).starts_with("ERR"));
    assert!(s(&c.cmd(&["CONFIG", "SET", "bogus-param", "1"]).await).contains("unknown"));

    // RESET clears subscriptions and transactions.
    assert_eq!(
        push_parts(&c.cmd(&["SUBSCRIBE", "ch"]).await)[0],
        b"subscribe".to_vec()
    );
    assert_eq!(s(&c.cmd(&["RESET"]).await), "RESET");
    // Back in normal mode: regular commands work, sub count is 0.
    assert_eq!(s(&c.cmd(&["SET", "after", "reset"]).await), "OK");
    let chans: Vec<Vec<u8>> = push_parts(&c.cmd(&["PUBSUB", "CHANNELS"]).await);
    assert!(!chans.contains(&b"ch".to_vec()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eviction_policies() {
    use tokio::net::TcpListener;

    // Tiny memory budget so eviction triggers fast.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let cfg = daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
        dir: dir.path().to_string_lossy().into_owned(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: false,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "everysec".into(),
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "2kb".into(),
        maxmemory_policy: "allkeys-lru".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(cfg),
    ));
    let mut c = Client::connect(port).await;

    // Fill past the budget with big values; eviction keeps size bounded.
    for i in 0..30 {
        let k = format!("k{i:02}");
        let v = "x".repeat(200);
        assert_eq!(s(&c.cmd(&["SET", &k, &v]).await), "OK");
    }
    let size: usize = {
        let info = match c.cmd(&["INFO", "memory"]).await {
            Frame::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
            other => panic!("{other:?}"),
        };
        info.lines()
            .find(|l| l.starts_with("used_bytes:"))
            .and_then(|l| l["used_bytes:".len()..].parse().ok())
            .unwrap()
    };
    assert!(size < 20_000, "used={size}"); // evicted, not 30 x ~330B
    assert!(int(&c.cmd(&["DBSIZE"]).await) < 30);

    // Reads still work under pressure.
    assert_eq!(s(&c.cmd(&["PING"]).await), "PONG");

    // noeviction errors instead.
    assert_eq!(
        s(&c.cmd(&["CONFIG", "SET", "maxmemory-policy", "noeviction"])
            .await),
        "OK"
    );
    let mut oom = false;
    for i in 30..60 {
        let k = format!("n{i:02}");
        let v = "y".repeat(200);
        if s(&c.cmd(&["SET", &k, &v]).await).starts_with("ERR:") {
            oom = true;
            break;
        }
    }
    assert!(oom, "expected OOM under noeviction");
    // DEL still allowed under OOM.
    assert!(int(&c.cmd(&["DEL", "n30"]).await) >= 0);
}

/// TLS roundtrip with a self-signed test certificate (rcgen).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_roundtrip() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Self-signed cert for 127.0.0.1.
    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cert.pem"), cert.pem()).unwrap();
    std::fs::write(dir.path().join("key.pem"), key.serialize_pem()).unwrap();

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    let cfg = daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
        dir: dir.path().to_string_lossy().into_owned(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: false,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "everysec".into(),
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0, // unused: pre-bound listener below
        tls_cert_file: dir.path().join("cert.pem").to_string_lossy().into_owned(),
        tls_key_file: dir.path().join("key.pem").to_string_lossy().into_owned(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    tokio::spawn(daikon_server::app::serve_tls_on(
        listener,
        daikon_server::app::build_app(cfg),
    ));
    // Give the listener a moment (serve_tls_on validates certs first).
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // TLS client that trusts anything (test only).
    #[derive(Debug)]
    struct NoVerify;
    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ]
        }
    }
    let provider = rustls::crypto::ring::default_provider();
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    client_cfg
        .dangerous()
        .set_certificate_verifier(std::sync::Arc::new(NoVerify));
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();

    // Plain RESP over the encrypted channel.
    tls.write_all(b"*1\r\n$4\r\nPING\r\n").await.unwrap();
    let mut parser = Parser::new();
    let reply = loop {
        if let Some(f) = parser.next_frame().unwrap() {
            break f;
        }
        let n = tls.read_buf(parser.buffer_mut()).await.unwrap();
        assert!(n > 0);
    };
    assert_eq!(reply, Frame::Simple("PONG".into()));

    tls.write_all(b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n")
        .await
        .unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        if let Some(f) = parser.next_frame().unwrap() {
            got.push(f);
            continue;
        }
        let n = tls.read_buf(parser.buffer_mut()).await.unwrap();
        assert!(n > 0);
    }
    assert_eq!(got[0], Frame::Simple("OK".into()));
    assert_eq!(got[1], Frame::Bulk(Bytes::from_static(b"v")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acl_auth_flow() {
    let (port, _dir) = spawn_server_with_cfg(|mut cfg| {
        cfg.requirepass = "secret".into();
        cfg
    })
    .await;
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, w) = stream.into_split();
    let mut conn = (r, w);

    // Everything except the handshake requires AUTH.
    assert_eq!(
        s(&exec(&mut conn, &["PING"]).await),
        "ERR: NOAUTH Authentication required."
    );
    assert_eq!(
        s(&exec(&mut conn, &["AUTH", "nope"]).await),
        "ERR: WRONGPASS invalid username-password pair or user is disabled."
    );
    assert_eq!(s(&exec(&mut conn, &["AUTH", "secret"]).await), "OK");
    assert_eq!(s(&exec(&mut conn, &["PING"]).await), "PONG");
    assert_eq!(
        bulk(&exec(&mut conn, &["ACL", "WHOAMI"]).await),
        Some(b"default".to_vec())
    );
    assert_eq!(s(&exec(&mut conn, &["SET", "k", "v"]).await), "OK");

    // Locked-down user: GET allowed, SET denied.
    assert_eq!(
        s(&exec(
            &mut conn,
            &[
                "ACL",
                "SETUSER",
                "alice",
                "on",
                ">wonderland",
                "-@all",
                "+GET"
            ]
        )
        .await),
        "OK"
    );
    assert_eq!(
        s(&exec(&mut conn, &["AUTH", "alice", "wonderland"]).await),
        "OK"
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["ACL", "WHOAMI"]).await),
        Some(b"alice".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );
    assert_eq!(
        s(&exec(&mut conn, &["SET", "k", "x"]).await),
        "ERR: NOPERM User alice has no permissions to run the 'set' command"
    );

    // RESET drops back to the (password-protected) default user.
    assert_eq!(s(&exec(&mut conn, &["RESET"]).await), "RESET");
    assert_eq!(
        s(&exec(&mut conn, &["PING"]).await),
        "ERR: NOAUTH Authentication required."
    );

    // HELLO ... AUTH authenticates inline.
    match exec(&mut conn, &["HELLO", "3", "AUTH", "alice", "wonderland"]).await {
        Frame::Map(_) => {}
        other => panic!("unexpected HELLO reply {other:?}"),
    }
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );

    // Clearing requirepass opens the server (new connection needs no AUTH).
    assert_eq!(s(&exec(&mut conn, &["AUTH", "secret"]).await), "OK");
    assert_eq!(
        s(&exec(&mut conn, &["CONFIG", "SET", "requirepass", ""]).await),
        "OK"
    );
    let stream2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r2, w2) = stream2.into_split();
    let mut conn2 = (r2, w2);
    assert_eq!(s(&exec(&mut conn2, &["PING"]).await), "PONG");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acl_aclfile_and_aof_survive_restart() {
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("users.acl"), "user bob on >bobpass +@all\n").unwrap();
    let dir_path = dir.path().to_string_lossy().into_owned();
    let acl_path = dir.path().join("users.acl").to_string_lossy().into_owned();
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: acl_path.clone(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };

    // Server 1: aclfile user works; runtime SETUSER is journaled to AOF.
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
    assert_eq!(s(&exec(&mut conn, &["AUTH", "bob", "bobpass"]).await), "OK");
    assert_eq!(
        s(&exec(
            &mut conn,
            &["ACL", "SETUSER", "carol", "on", ">carolpass", "+@all"]
        )
        .await),
        "OK"
    );
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // writer flush
    let aof = std::fs::read(dir.path().join("appendonly.aof")).unwrap();
    assert!(aof.windows(7).any(|w| w == b"SETUSER"));

    // Server 2 replays: aclfile user AND journaled user both authenticate.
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
        s(&exec(&mut conn2, &["AUTH", "carol", "carolpass"]).await),
        "OK"
    );
    assert_eq!(
        s(&exec(&mut conn2, &["AUTH", "bob", "bobpass"]).await),
        "OK"
    );
}

#[test]
fn protected_mode_guard() {
    use std::net::SocketAddr;

    let dir = tempfile::tempdir().unwrap();
    let mkcfg = |bind: &str, pass: &str| daikon_server::config::Config {
        bind: bind.into(),
        port: 0,
        log_level: "error".into(),
        dir: dir.path().to_string_lossy().into_owned(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: false,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "everysec".into(),
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: pass.into(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let remote: SocketAddr = "192.168.1.50:6379".parse().unwrap();
    let lo: SocketAddr = "127.0.0.1:6379".parse().unwrap();

    // Open + wildcard bind: loopback passes, remote denied.
    let open = daikon_server::app::build_app(mkcfg("0.0.0.0", ""));
    assert!(daikon_server::app::protected_deny(&open, &lo).is_none());
    let msg = daikon_server::app::protected_deny(&open, &remote).expect("remote denied");
    assert!(msg.starts_with("DENIED"));
    // Password set: remote allowed. Loopback-only bind: nothing to deny.
    let authed = daikon_server::app::build_app(mkcfg("0.0.0.0", "secret"));
    assert!(daikon_server::app::protected_deny(&authed, &remote).is_none());
    let local = daikon_server::app::build_app(mkcfg("127.0.0.1", ""));
    assert!(daikon_server::app::protected_deny(&local, &remote).is_none());
}

fn cluster_cfg(
    dir: &std::path::Path,
    port: u16,
    slots: &str,
    peers: &str,
) -> daikon_server::config::Config {
    daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port,
        log_level: "error".into(),
        dir: dir.to_string_lossy().into_owned(),
        dbfilename: "dump.rdb".into(),
        save: String::new(),
        appendonly: false,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "everysec".into(),
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: true,
        cluster_node_id: "0123456789abcdef0123456789abcdef01234567".into(),
        cluster_announce_ip: "127.0.0.1".into(),
        cluster_slots: slots.into(),
        cluster_peers: peers.into(),
    }
}

async fn connect_to(
    port: u16,
) -> (
    tokio::net::tcp::OwnedReadHalf,
    tokio::net::tcp::OwnedWriteHalf,
) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream.into_split()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_disabled_errors() {
    let (port, _dir) = spawn_server().await;
    let mut conn = connect_to(port).await;
    assert_eq!(
        s(&exec(&mut conn, &["CLUSTER", "INFO"]).await),
        "ERR: ERR This instance has cluster support disabled"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_single_node() {
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(cluster_cfg(dir.path(), port, "0-16383", "")),
    ));
    let mut conn = connect_to(port).await;

    let info = bulk(&exec(&mut conn, &["CLUSTER", "INFO"]).await).unwrap();
    let info = String::from_utf8(info).unwrap();
    assert!(info.contains("cluster_state:ok"), "{info}");
    assert!(info.contains("cluster_slots_assigned:16384"), "{info}");

    let nodes = bulk(&exec(&mut conn, &["CLUSTER", "NODES"]).await).unwrap();
    let nodes = String::from_utf8(nodes).unwrap();
    assert!(
        nodes.contains("0123456789abcdef0123456789abcdef01234567"),
        "{nodes}"
    );
    assert!(nodes.contains("myself,master"), "{nodes}");
    assert!(nodes.contains("0-16383"), "{nodes}");

    match exec(&mut conn, &["CLUSTER", "SLOTS"]).await {
        Frame::Array(ranges) => {
            assert_eq!(ranges.len(), 1);
            match &ranges[0] {
                Frame::Array(r) => {
                    assert_eq!(r[0], Frame::Integer(0));
                    assert_eq!(r[1], Frame::Integer(16383));
                }
                other => panic!("unexpected SLOTS entry {other:?}"),
            }
        }
        other => panic!("unexpected SLOTS reply {other:?}"),
    }

    // All slots owned: plain ops work, cross-slot multis fail, SELECT 1 fails.
    assert_eq!(s(&exec(&mut conn, &["SET", "foo", "v"]).await), "OK");
    assert_eq!(
        s(&exec(&mut conn, &["DEL", "foo", "bar"]).await),
        "ERR: CROSSSLOT Keys in request don't hash to the same slot"
    );
    assert_eq!(int(&exec(&mut conn, &["DEL", "{u}a", "{u}b"]).await), 0);
    assert_eq!(
        s(&exec(&mut conn, &["SELECT", "1"]).await),
        "ERR: ERR SELECT is not allowed in cluster mode"
    );
    assert_eq!(s(&exec(&mut conn, &["SELECT", "0"]).await), "OK");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_moved_two_nodes() {
    use tokio::net::TcpListener;

    // foo -> 12182 (upper half), bar -> 5061 (lower half).
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let la = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let lb = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let pa: u16 = la.local_addr().unwrap().port();
    let pb: u16 = lb.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        la,
        daikon_server::app::build_app(cluster_cfg(
            dir_a.path(),
            pa,
            "0-8191",
            &format!("8192-16383=127.0.0.1:{pb}"),
        )),
    ));
    tokio::spawn(daikon_server::app::serve_on(
        lb,
        daikon_server::app::build_app(cluster_cfg(
            dir_b.path(),
            pb,
            "8192-16383",
            &format!("0-8191=127.0.0.1:{pa}"),
        )),
    ));
    let mut a = connect_to(pa).await;
    let mut b = connect_to(pb).await;

    assert_eq!(s(&exec(&mut a, &["SET", "bar", "v"]).await), "OK");
    assert_eq!(
        s(&exec(&mut a, &["SET", "foo", "v"]).await),
        format!("ERR: MOVED 12182 127.0.0.1:{pb}")
    );
    assert_eq!(s(&exec(&mut b, &["SET", "foo", "v"]).await), "OK");
    assert_eq!(
        s(&exec(&mut b, &["GET", "bar"]).await),
        format!("ERR: MOVED 5061 127.0.0.1:{pa}")
    );
    // Blocking path goes through the same gate.
    assert_eq!(
        s(&exec(&mut a, &["BLPOP", "foo", "0"]).await),
        format!("ERR: MOVED 12182 127.0.0.1:{pb}")
    );
}

fn f32le(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|f| f.to_le_bytes()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vector_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut conn = connect_to(port).await;
    let (a, b, c) = (f32le(&[1.0, 0.0]), f32le(&[0.0, 1.0]), f32le(&[1.0, 1.0]));

    assert_eq!(
        int(&exec_bin(&mut conn, &[b"VADD", b"v", &a, b"a", &b, b"b", &c, b"c"]).await),
        3
    );
    assert_eq!(int(&exec(&mut conn, &["VDIM", "v"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["VCARD", "v"]).await), 3);
    assert_eq!(s(&exec(&mut conn, &["TYPE", "v"]).await), "vector");

    // Identical first (1), then diagonal, then orthogonal (0).
    match exec_bin(&mut conn, &[b"VSIM", b"v", &a]).await {
        Frame::Array(hits) => {
            assert_eq!(hits.len(), 3);
            match &hits[0] {
                Frame::Array(pair) => {
                    assert_eq!(pair[0], Frame::Bulk(Bytes::from_static(b"a")));
                    assert_eq!(pair[1], Frame::Bulk(Bytes::from_static(b"1")));
                }
                other => panic!("unexpected pair {other:?}"),
            }
            match hits.last().unwrap() {
                Frame::Array(pair) => {
                    assert_eq!(pair[0], Frame::Bulk(Bytes::from_static(b"b")));
                    assert_eq!(pair[1], Frame::Bulk(Bytes::from_static(b"0")));
                }
                other => panic!("unexpected pair {other:?}"),
            }
        }
        other => panic!("unexpected VSIM reply {other:?}"),
    }
    match exec_bin(&mut conn, &[b"VSIM", b"v", &a, b"COUNT", b"1"]).await {
        Frame::Array(hits) => assert_eq!(hits.len(), 1),
        other => panic!("unexpected VSIM reply {other:?}"),
    }

    // Errors: dim mismatch, ragged bytes, odd args, wrong type.
    assert_eq!(
        s(&exec_bin(&mut conn, &[b"VADD", b"v", &f32le(&[1.0]), b"d"]).await),
        "ERR: ERR vector dimension mismatch"
    );
    assert_eq!(
        s(&exec_bin(&mut conn, &[b"VADD", b"v", b"\x01\x02\x03", b"d"]).await),
        "ERR: ERR invalid vector (want raw f32 LE bytes)"
    );
    assert_eq!(
        s(&exec_bin(&mut conn, &[b"VADD", b"v", &a]).await),
        "ERR: ERR syntax error"
    );
    assert_eq!(
        s(&exec_bin(&mut conn, &[b"VSIM", b"v", &f32le(&[1.0, 0.0, 0.0])]).await),
        "ERR: ERR vector dimension mismatch"
    );
    assert_eq!(s(&exec(&mut conn, &["SET", "s", "x"]).await), "OK");
    assert_eq!(
        s(&exec_bin(&mut conn, &[b"VADD", b"s", &a, b"a"]).await),
        "ERR: WRONGTYPE Operation against a key holding the wrong kind of value"
    );
    match exec_bin(&mut conn, &[b"VSIM", b"missing", &a]).await {
        Frame::Array(hits) => assert!(hits.is_empty()),
        other => panic!("unexpected VSIM reply {other:?}"),
    }

    // VDEL removes the key when empty.
    assert_eq!(int(&exec(&mut conn, &["VDEL", "v", "a", "b"]).await), 2);
    assert_eq!(int(&exec(&mut conn, &["VCARD", "v"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["VDEL", "v", "c"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "v"]).await), 0);
    match exec(&mut conn, &["VDIM", "v"]).await {
        Frame::Null => {}
        other => panic!("unexpected VDIM reply {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vector_aof_restart() {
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn = connect_to(port).await;
    let a = f32le(&[1.0, 0.0]);
    assert_eq!(
        int(&exec_bin(&mut conn, &[b"VADD", b"v", &a, b"a"]).await),
        1
    );
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // writer flush

    // Restart on the same dir: journaled VADD replays, similarity intact.
    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn2 = connect_to(port2).await;
    assert_eq!(int(&exec(&mut conn2, &["VDIM", "v"]).await), 2);
    match exec_bin(&mut conn2, &[b"VSIM", b"v", &a]).await {
        Frame::Array(hits) => assert_eq!(hits.len(), 1),
        other => panic!("unexpected VSIM reply {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_commands_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut conn = connect_to(port).await;

    assert_eq!(
        s(&exec(
            &mut conn,
            &["JSON.SET", "j", "$", r#"{"a":{"b":[1,2]},"s":"x"}"#]
        )
        .await),
        "OK"
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["JSON.GET", "j", "$.a.b[1]"]).await),
        Some(b"2".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["JSON.GET", "j"]).await),
        Some(br#"{"a":{"b":[1,2]},"s":"x"}"#.to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["JSON.TYPE", "j", "$.a"]).await),
        Some(b"object".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["JSON.TYPE", "j", "$.s"]).await),
        Some(b"string".to_vec())
    );
    // Nested set + delete.
    assert_eq!(
        s(&exec(&mut conn, &["JSON.SET", "j", "$.a.c", "true"]).await),
        "OK"
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["JSON.GET", "j", "$.a.c"]).await),
        Some(b"true".to_vec())
    );
    assert_eq!(int(&exec(&mut conn, &["JSON.DEL", "j", "$.a.c"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["JSON.DEL", "j", "$.a.c"]).await), 0);
    assert_eq!(s(&exec(&mut conn, &["TYPE", "j"]).await), "json");
    // Errors: bad JSON, bad path, missing path -> nil, whole-key delete.
    assert_eq!(
        s(&exec(&mut conn, &["JSON.SET", "j", "$", "{oops"]).await),
        "ERR: ERR invalid JSON"
    );
    assert_eq!(
        s(&exec(&mut conn, &["JSON.GET", "j", "a.b"]).await),
        "ERR: ERR invalid JSON path (want $, $.a, $[0])"
    );
    match exec(&mut conn, &["JSON.GET", "j", "$.nope"]).await {
        Frame::Null => {}
        other => panic!("unexpected reply {other:?}"),
    }
    assert_eq!(int(&exec(&mut conn, &["JSON.DEL", "j"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "j"]).await), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_aof_restart() {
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn = connect_to(port).await;
    assert_eq!(
        s(&exec(&mut conn, &["JSON.SET", "j", "$", r#"{"n":1}"#]).await),
        "OK"
    );
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // writer flush

    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn2 = connect_to(port2).await;
    assert_eq!(
        bulk(&exec(&mut conn2, &["JSON.GET", "j", "$.n"]).await),
        Some(b"1".to_vec())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeseries_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut conn = connect_to(port).await;

    assert_eq!(
        s(&exec(&mut conn, &["TS.CREATE", "t", "LABELS", "host", "a"]).await),
        "OK"
    );
    // Idempotent re-create; other types still refuse.
    assert_eq!(s(&exec(&mut conn, &["TS.CREATE", "t"]).await), "OK");
    assert_eq!(s(&exec(&mut conn, &["SET", "s", "x"]).await), "OK");
    assert_eq!(
        s(&exec(&mut conn, &["TS.CREATE", "s"]).await),
        "ERR: WRONGTYPE Operation against a key holding the wrong kind of value"
    );
    assert_eq!(int(&exec(&mut conn, &["TS.ADD", "t", "0", "1"]).await), 0);
    assert_eq!(int(&exec(&mut conn, &["TS.ADD", "t", "10", "2"]).await), 10);
    assert_eq!(int(&exec(&mut conn, &["TS.ADD", "t", "20", "3"]).await), 20);
    // "*" stamps server time (positive, non-decreasing).
    let t1 = int(&exec(&mut conn, &["TS.ADD", "t", "*", "4"]).await);
    assert!(t1 > 20);
    assert_eq!(s(&exec(&mut conn, &["TYPE", "t"]).await), "series");

    // Range + aggregation.
    match exec(&mut conn, &["TS.RANGE", "t", "5", "25"]).await {
        Frame::Array(pts) => {
            assert_eq!(pts.len(), 2);
            assert_eq!(
                pts[0],
                Frame::Array(vec![
                    Frame::Integer(10),
                    Frame::Bulk(Bytes::from_static(b"2")),
                ])
            );
        }
        other => panic!("unexpected RANGE reply {other:?}"),
    }
    match exec(
        &mut conn,
        &["TS.RANGE", "t", "-", "+", "AGGREGATION", "SUM", "1000"],
    )
    .await
    {
        Frame::Array(pts) => {
            assert_eq!(pts.len(), 2); // [old samples] + [*-stamped]
            assert_eq!(
                pts[0],
                Frame::Array(vec![
                    Frame::Integer(0),
                    Frame::Bulk(Bytes::from_static(b"6")),
                ])
            );
        }
        other => panic!("unexpected RANGE reply {other:?}"),
    }
    // MRANGE with and without label filter.
    assert_eq!(
        s(&exec(&mut conn, &["TS.CREATE", "u", "LABELS", "host", "b"]).await),
        "OK"
    );
    assert_eq!(int(&exec(&mut conn, &["TS.ADD", "u", "5", "5"]).await), 5);
    match exec(&mut conn, &["TS.MRANGE", "-", "+", "FILTER", "host", "a"]).await {
        Frame::Array(series) => {
            assert_eq!(series.len(), 1);
            match &series[0] {
                Frame::Array(pair) => assert_eq!(pair[0], Frame::Bulk(Bytes::from_static(b"t"))),
                other => panic!("unexpected pair {other:?}"),
            }
        }
        other => panic!("unexpected MRANGE reply {other:?}"),
    }
    match exec(&mut conn, &["TS.MRANGE", "-", "+"]).await {
        Frame::Array(series) => assert_eq!(series.len(), 2),
        other => panic!("unexpected MRANGE reply {other:?}"),
    }
    // Errors.
    assert_eq!(
        s(&exec(&mut conn, &["TS.ADD", "t", "-1", "1"]).await),
        "ERR: ERR invalid timestamp or value"
    );
    assert_eq!(
        s(&exec(&mut conn, &["TS.ADD", "t", "30", "nan"]).await),
        "ERR: ERR value is not a valid float"
    );
    assert_eq!(
        s(&exec(
            &mut conn,
            &["TS.RANGE", "t", "-", "+", "AGGREGATION", "MEDIAN", "10"]
        )
        .await),
        "ERR: ERR invalid aggregation type"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeseries_aof_restart() {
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn = connect_to(port).await;
    assert_eq!(s(&exec(&mut conn, &["TS.CREATE", "t"]).await), "OK");
    assert_eq!(
        int(&exec(&mut conn, &["TS.ADD", "t", "100", "1.5"]).await),
        100
    );
    let stamped = int(&exec(&mut conn, &["TS.ADD", "t", "*", "2.5"]).await);
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // writer flush
    // Journal holds the absolutized stamp, not "*".
    let aof = std::fs::read(dir.path().join("appendonly.aof")).unwrap();
    assert!(
        aof.windows(stamped.to_string().len())
            .any(|w| w == stamped.to_string().as_bytes())
    );

    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn2 = connect_to(port2).await;
    match exec(&mut conn2, &["TS.RANGE", "t", "-", "+"]).await {
        Frame::Array(pts) => {
            assert_eq!(pts.len(), 2);
            assert_eq!(
                pts[1],
                Frame::Array(vec![
                    Frame::Integer(stamped),
                    Frame::Bulk(Bytes::from_static(b"2.5")),
                ])
            );
        }
        other => panic!("unexpected RANGE reply {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn index_roundtrip() {
    let (port, _dir) = spawn_server().await;
    let mut conn = connect_to(port).await;

    assert_eq!(
        int(&exec(&mut conn, &["HSET", "u:1", "age", "30"]).await),
        1
    );
    assert_eq!(
        int(&exec(&mut conn, &["HSET", "u:2", "age", "30"]).await),
        1
    );
    assert_eq!(
        int(&exec(&mut conn, &["HSET", "u:3", "age", "31"]).await),
        1
    );
    assert_eq!(
        s(&exec(&mut conn, &["INDEX", "CREATE", "by_age", "FIELD", "age"]).await),
        "OK"
    );
    assert_eq!(
        s(&exec(&mut conn, &["INDEX", "CREATE", "by_age", "FIELD", "age"]).await),
        "OK"
    );
    match exec(&mut conn, &["INDEX", "LIST"]).await {
        Frame::Array(names) => {
            assert_eq!(names, vec![Frame::Bulk(Bytes::from_static(b"by_age"))]);
        }
        other => panic!("unexpected LIST reply {other:?}"),
    }
    match exec(&mut conn, &["INDEX", "SEARCH", "by_age", "30"]).await {
        Frame::Array(keys) => {
            assert_eq!(
                keys,
                vec![
                    Frame::Bulk(Bytes::from_static(b"u:1")),
                    Frame::Bulk(Bytes::from_static(b"u:2")),
                ]
            );
        }
        other => panic!("unexpected SEARCH reply {other:?}"),
    }
    // Hash writes maintain the index live.
    assert_eq!(
        int(&exec(&mut conn, &["HSET", "u:1", "age", "31"]).await),
        0
    );
    match exec(&mut conn, &["INDEX", "SEARCH", "by_age", "30"]).await {
        Frame::Array(keys) => {
            assert_eq!(keys, vec![Frame::Bulk(Bytes::from_static(b"u:2"))]);
        }
        other => panic!("unexpected SEARCH reply {other:?}"),
    }
    assert_eq!(int(&exec(&mut conn, &["INDEX", "DROP", "by_age"]).await), 1);
    assert_eq!(int(&exec(&mut conn, &["INDEX", "DROP", "by_age"]).await), 0);
    assert_eq!(
        s(&exec(&mut conn, &["INDEX", "SEARCH", "by_age", "30"]).await),
        "ERR: ERR no such index"
    );
    assert_eq!(
        s(&exec(&mut conn, &["INDEX", "CREATE", "by_age", "FIELDS", "age"]).await),
        "ERR: ERR syntax error"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn index_rdb_restart() {
    use tokio::net::TcpListener;

    // RDB v2 trailer carries index definitions; content backfills on load.
    let dir = tempfile::tempdir().unwrap();
    let dir_path = dir.path().to_string_lossy().into_owned();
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn = connect_to(port).await;
    assert_eq!(
        int(&exec(&mut conn, &["HSET", "u:1", "age", "30"]).await),
        1
    );
    assert_eq!(
        s(&exec(&mut conn, &["INDEX", "CREATE", "by_age", "FIELD", "age"]).await),
        "OK"
    );
    assert_eq!(s(&exec(&mut conn, &["SAVE"]).await), "OK");
    drop(conn);

    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn2 = connect_to(port2).await;
    match exec(&mut conn2, &["INDEX", "SEARCH", "by_age", "30"]).await {
        Frame::Array(keys) => {
            assert_eq!(keys, vec![Frame::Bulk(Bytes::from_static(b"u:1"))]);
        }
        other => panic!("unexpected SEARCH reply {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn index_aof_restart() {
    use tokio::net::TcpListener;

    // CREATE journals; replay after restart is idempotent (no fatal error).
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn = connect_to(port).await;
    assert_eq!(
        int(&exec(&mut conn, &["HSET", "u:1", "age", "30"]).await),
        1
    );
    assert_eq!(
        s(&exec(&mut conn, &["INDEX", "CREATE", "by_age", "FIELD", "age"]).await),
        "OK"
    );
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // writer flush

    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn2 = connect_to(port2).await;
    match exec(&mut conn2, &["INDEX", "SEARCH", "by_age", "30"]).await {
        Frame::Array(keys) => {
            assert_eq!(keys, vec![Frame::Bulk(Bytes::from_static(b"u:1"))]);
        }
        other => panic!("unexpected SEARCH reply {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_restore_roundtrip() {
    let (port, dir) = spawn_server().await;
    let mut conn = connect_to(port).await;

    assert_eq!(s(&exec(&mut conn, &["SET", "a", "1"]).await), "OK");
    let name = match exec(&mut conn, &["BACKUP", "n1"]).await {
        Frame::Bulk(b) => String::from_utf8(b.to_vec()).unwrap(),
        other => panic!("unexpected BACKUP reply {other:?}"),
    };
    assert_eq!(name, "n1");
    assert!(dir.path().join("backup-n1.rdb").exists());
    assert_eq!(s(&exec(&mut conn, &["SET", "a", "2"]).await), "OK");
    assert_eq!(s(&exec(&mut conn, &["SET", "b", "3"]).await), "OK");

    // Restore by name: old value back, newer key gone.
    assert_eq!(s(&exec(&mut conn, &["RESTORE", "n1"]).await), "OK");
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "a"]).await),
        Some(b"1".to_vec())
    );
    assert_eq!(int(&exec(&mut conn, &["EXISTS", "b"]).await), 0);

    // Timestamped backup restores by timestamp; bad inputs fail clean.
    let ts_name = match exec(&mut conn, &["BACKUP"]).await {
        Frame::Bulk(b) => String::from_utf8(b.to_vec()).unwrap(),
        other => panic!("unexpected BACKUP reply {other:?}"),
    };
    let ts: u64 = ts_name.parse().unwrap();
    assert!(ts > 0);
    assert_eq!(
        s(&exec(&mut conn, &["RESTORE", &ts.to_string()]).await),
        "OK"
    );
    assert_eq!(
        s(&exec(&mut conn, &["RESTORE", "1"]).await),
        "ERR: ERR no backup at or before timestamp"
    );
    assert_eq!(
        s(&exec(&mut conn, &["RESTORE", "nope"]).await),
        "ERR: ERR no such backup"
    );
    assert_eq!(
        s(&exec(&mut conn, &["BACKUP", "../evil"]).await),
        "ERR: ERR invalid backup name"
    );

    // Corrupt backup: error, live data intact.
    std::fs::write(dir.path().join("backup-bad.rdb"), b"garbage").unwrap();
    assert_eq!(s(&exec(&mut conn, &["SET", "live", "1"]).await), "OK");
    match exec(&mut conn, &["RESTORE", "bad"]).await {
        Frame::Error(e) => assert!(e.starts_with("ERR restore failed"), "{e}"),
        other => panic!("unexpected reply {other:?}"),
    }
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "live"]).await),
        Some(b"1".to_vec())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_refuses_with_aof() {
    let (port, _dir) = spawn_server_with_cfg(|mut cfg| {
        cfg.appendonly = true;
        cfg
    })
    .await;
    let mut conn = connect_to(port).await;
    assert_eq!(
        s(&exec(&mut conn, &["RESTORE", "n1"]).await),
        "ERR: ERR RESTORE requires appendonly no"
    );
}

fn wat2wasm(src: &str) -> Vec<u8> {
    wat::parse_str(src).expect("valid wat")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_eval_runs_and_mutates() {
    let (port, _dir) = spawn_server().await;
    let mut conn = connect_to(port).await;

    // Module: memory 1 page, "k" at 0, value written by db_set, run() returns 7.
    let wasm = wat2wasm(
        r#"(module
  (import "env" "db_set" (func $db_set (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "k")
  (data (i32.const 8) "v")
  (func (export "run") (result i32)
    (drop (call $db_set (i32.const 0) (i32.const 1) (i32.const 8) (i32.const 1)))
    (i32.const 7)))"#,
    );
    let blob = Bytes::from(wasm);
    assert_eq!(
        int(&exec_bin(&mut conn, &[b"EVALWASM", &blob, b"0"]).await),
        7
    );
    assert_eq!(
        bulk(&exec(&mut conn, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );

    // db_get round-trip into guest memory: read "k" and return its length.
    let wasm = wat2wasm(
        r#"(module
  (import "env" "db_get" (func $db_get (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "k")
  (func (export "run") (result i32)
    (call $db_get (i32.const 0) (i32.const 1) (i32.const 16) (i32.const 64))))"#,
    );
    let blob = Bytes::from(wasm);
    assert_eq!(
        int(&exec_bin(&mut conn, &[b"EVALWASM", &blob, b"0"]).await),
        1
    );

    // Errors: garbage module, missing export, fuel exhaustion (infinite loop).
    let bad = s(&exec_bin(&mut conn, &[b"EVALWASM", b"not-wasm", b"0"]).await);
    assert!(bad.starts_with("ERR: ERR invalid wasm module"), "{bad}");
    let wasm = wat2wasm(r#"(module (memory (export "memory") 1))"#);
    let blob = Bytes::from(wasm);
    assert_eq!(
        s(&exec_bin(&mut conn, &[b"EVALWASM", &blob, b"0"]).await),
        "ERR: ERR wasm module must export run() -> i32"
    );
    let wasm = wat2wasm(
        r#"(module
  (memory (export "memory") 1)
  (func (export "run") (result i32)
    (loop $l (br $l))
    (i32.const 1)))"#,
    );
    let blob = Bytes::from(wasm);
    let reply = s(&exec_bin(&mut conn, &[b"EVALWASM", &blob, b"0"]).await);
    assert!(reply.starts_with("ERR: ERR wasm trap"), "{reply}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_effects_are_journaled() {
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
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn = connect_to(port).await;
    let wasm = wat2wasm(
        r#"(module
  (import "env" "db_set" (func $db_set (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "k")
  (data (i32.const 8) "v")
  (func (export "run") (result i32)
    (drop (call $db_set (i32.const 0) (i32.const 1) (i32.const 8) (i32.const 1)))
    (i32.const 1)))"#,
    );
    let blob = Bytes::from(wasm);
    assert_eq!(
        int(&exec_bin(&mut conn, &[b"EVALWASM", &blob, b"0"]).await),
        1
    );
    drop(conn);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await; // writer flush
    // The journal holds the SET effect, not the module.
    let aof = std::fs::read(dir.path().join("appendonly.aof")).unwrap();
    assert!(aof.windows(3).any(|w| w == b"SET"));

    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn2 = connect_to(port2).await;
    assert_eq!(
        bulk(&exec(&mut conn2, &["GET", "k"]).await),
        Some(b"v".to_vec())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn module_list_and_honest_load_error() {
    let (port, _dir) = spawn_server().await;
    let mut conn = connect_to(port).await;

    match exec(&mut conn, &["MODULE", "LIST"]).await {
        Frame::Array(mods) => {
            assert!(mods.len() >= 5);
            match &mods[0] {
                Frame::Map(pairs) => {
                    // Redis 7 shape: map of name/ver/path/args.
                    assert_eq!(pairs.len(), 4);
                    assert_eq!(pairs[0].0, Frame::Bulk(Bytes::from_static(b"name")));
                }
                other => panic!("unexpected module entry {other:?}"),
            }
        }
        other => panic!("unexpected MODULE LIST reply {other:?}"),
    }
    // Dynamic loading is honestly refused, unload names are reported.
    let err = s(&exec(&mut conn, &["MODULE", "LOAD", "/tmp/x.so"]).await);
    assert!(err.contains("not supported"), "{err}");
    assert_eq!(
        s(&exec(&mut conn, &["MODULE", "UNLOAD", "vector"]).await),
        "ERR: ERR no such module with name 'vector'"
    );
    assert_eq!(
        s(&exec(&mut conn, &["MODULE", "FOO"]).await),
        "ERR: ERR unknown subcommand. Try MODULE HELP."
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_key_survives_rdb_restart() {
    // Regression (caught by proptest value_bincode_roundtrip): a bare
    // serde_json::Value inside Value serialized but never loaded back —
    // one JSON key made the whole snapshot unreadable.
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
        appendonly: false,
        appendfilename: "appendonly.aof".into(),
        appendfsync: "everysec".into(),
        auto_aof_rewrite_min_size: u64::MAX,
        auto_aof_rewrite_percentage: 100,
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: 10000,
        slowlog_max_len: 128,
        lfu_log_factor: 10,
        lfu_decay_time: 1,
        tls_port: 0,
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        aclfile: String::new(),
        requirepass: String::new(),
        protected_mode: true,
        cluster_enabled: false,
        cluster_node_id: String::new(),
        cluster_announce_ip: String::new(),
        cluster_slots: "0-16383".into(),
        cluster_peers: String::new(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port: u16 = listener.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn = connect_to(port).await;
    assert_eq!(
        s(&exec(
            &mut conn,
            &["JSON.SET", "j", "$", r#"{"a":[1,2.5,true,null]}"#]
        )
        .await),
        "OK"
    );
    assert_eq!(s(&exec(&mut conn, &["SET", "plain", "v"]).await), "OK");
    assert_eq!(s(&exec(&mut conn, &["SAVE"]).await), "OK");
    drop(conn);

    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2: u16 = listener2.local_addr().unwrap().port();
    tokio::spawn(daikon_server::app::serve_on(
        listener2,
        daikon_server::app::build_app(mkcfg()),
    ));
    let mut conn2 = connect_to(port2).await;
    assert_eq!(
        bulk(&exec(&mut conn2, &["JSON.GET", "j", "$.a[1]"]).await),
        Some(b"2.5".to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn2, &["JSON.GET", "j"]).await),
        Some(br#"{"a":[1,2.5,true,null]}"#.to_vec())
    );
    assert_eq!(
        bulk(&exec(&mut conn2, &["GET", "plain"]).await),
        Some(b"v".to_vec())
    );
}
