//! Integration tests: real TCP server + RESP client roundtrips.

use bytes::{Bytes, BytesMut};
use daikon_protocol::{encode, Frame, Parser};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = daikon_server::config::Config {
        bind: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
    };
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(cfg),
    ));
    port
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
    let port = spawn_server().await;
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
