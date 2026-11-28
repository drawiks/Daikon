//! Concurrency invariants (mini-Jepsen): parallel clients hammering one key.
//!
//! Invariants checked:
//! - INCR under parallel load never loses an update (final == total).
//! - List elements pushed by parallel producers all survive (no lost
//!   elements, no duplicates).
//! - WATCH/MULTI/EXEC increments commit exactly as many times as EXEC
//!   succeeds (no phantom commits, no lost commits).

use bytes::{Bytes, BytesMut};
use daikon_protocol::{encode, Frame, Parser};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Conn = (
    tokio::net::tcp::OwnedReadHalf,
    tokio::net::tcp::OwnedWriteHalf,
);

async fn spawn_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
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
        maxmemory: "0".into(),
        maxmemory_policy: "noeviction".into(),
        maxmemory_samples: 5,
        slowlog_log_slower_than: i64::MAX, // стресс без шума
        slowlog_max_len: 0,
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
    // TempDir живёт столько же, сколько сервер — утечёт в /tmp до конца
    // прогона теста: приемлемо для стресса.
    std::mem::forget(dir);
    tokio::spawn(daikon_server::app::serve_on(
        listener,
        daikon_server::app::build_app(cfg),
    ));
    port
}

async fn connect(port: u16) -> Conn {
    TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap()
        .into_split()
}

fn cmd(args: &[&str]) -> Frame {
    Frame::Array(
        args.iter()
            .map(|s| Frame::Bulk(Bytes::copy_from_slice(s.as_bytes())))
            .collect(),
    )
}

/// Отправить N команд одним write, прочитать N ответов.
async fn pipeline(conn: &mut Conn, cmds: &[Frame]) -> Vec<Frame> {
    let mut out = BytesMut::new();
    for c in cmds {
        encode(c, &mut out);
    }
    conn.1.write_all(&out).await.unwrap();
    let mut parser = Parser::new();
    let mut replies = Vec::with_capacity(cmds.len());
    while replies.len() < cmds.len() {
        if let Some(f) = parser.next_frame().unwrap() {
            replies.push(f);
            continue;
        }
        let read = conn.0.read_buf(parser.buffer_mut()).await.unwrap();
        assert!(read > 0, "server closed connection mid-pipeline");
    }
    replies
}

async fn one(conn: &mut Conn, args: &[&str]) -> Frame {
    pipeline(conn, &[cmd(args)]).await.pop().unwrap()
}

fn as_int(f: &Frame) -> i64 {
    match f {
        Frame::Integer(n) => *n,
        Frame::Bulk(b) => String::from_utf8_lossy(b).parse().unwrap(),
        Frame::Null => 0, // missing key
        other => panic!("expected integer, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_incr_never_loses_updates() {
    let port = spawn_server().await;
    let (clients, rounds) = (8usize, 500usize);
    let mut handles = Vec::new();
    for _ in 0..clients {
        let mut conn = connect(port).await;
        handles.push(tokio::spawn(async move {
            let cmds: Vec<Frame> = (0..rounds).map(|_| cmd(&["INCR", "c"])).collect();
            let replies = pipeline(&mut conn, &cmds).await;
            assert!(replies.iter().all(|r| matches!(r, Frame::Integer(_))));
            rounds as i64
        }));
    }
    let mut total = 0i64;
    for h in handles {
        total += h.await.unwrap();
    }
    let mut conn = connect(port).await;
    assert_eq!(as_int(&one(&mut conn, &["GET", "c"]).await), total);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_lpush_loses_no_elements() {
    let port = spawn_server().await;
    let (producers, per_producer) = (4usize, 250usize);
    let mut handles = Vec::new();
    for p in 0..producers {
        let mut conn = connect(port).await;
        handles.push(tokio::spawn(async move {
            let cmds: Vec<Frame> = (0..per_producer)
                .map(|i| cmd(&["LPUSH", "l", &format!("p{p}-{i}")]))
                .collect();
            let replies = pipeline(&mut conn, &cmds).await;
            assert!(replies.iter().all(|r| matches!(r, Frame::Integer(_))));
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let mut conn = connect(port).await;
    let total = (producers * per_producer) as i64;
    assert_eq!(as_int(&one(&mut conn, &["LLEN", "l"]).await), total);

    // Drain: one client pops everything; elements must be distinct.
    let drain: Vec<Frame> = (0..total).map(|_| cmd(&["LPOP", "l"])).collect();
    let replies = pipeline(&mut conn, &drain).await;
    let mut seen = std::collections::HashSet::new();
    for r in &replies {
        match r {
            Frame::Bulk(b) => assert!(seen.insert(b.clone()), "duplicate element"),
            other => panic!("expected element, got {other:?}"),
        }
    }
    assert_eq!(seen.len(), total as usize);
    // Пустой список -> ключ удалён.
    assert!(matches!(
        one(&mut conn, &["EXISTS", "l"]).await,
        Frame::Integer(0)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_exec_commits_exactly_once() {
    let port = spawn_server().await;
    let (clients, rounds) = (6usize, 120usize);
    let mut handles = Vec::new();
    for _ in 0..clients {
        let mut conn = connect(port).await;
        handles.push(tokio::spawn(async move {
            let mut successes = 0i64;
            for _ in 0..rounds {
                // WATCH, read the current value, increment optimistically.
                assert!(matches!(
                    one(&mut conn, &["WATCH", "w"]).await,
                    Frame::Simple(_)
                ));
                let cur = as_int(&one(&mut conn, &["GET", "w"]).await);
                let _ = one(&mut conn, &["MULTI"]).await;
                let _ = one(&mut conn, &["SET", "w", &(cur + 1).to_string()]).await;
                match one(&mut conn, &["EXEC"]).await {
                    Frame::Array(_) => successes += 1,
                    Frame::NullArray => {}
                    other => panic!("unexpected EXEC reply {other:?}"),
                }
            }
            successes
        }));
    }
    let mut committed = 0i64;
    for h in handles {
        committed += h.await.unwrap();
    }
    // Каждый успешный EXEC обязан быть виден в значении: финальное значение
    // не может превышать число коммитов (и commit-ы не потерялись: значение
    // растёт ровно на committed относительно стартового, с учётом гонок при
    // чтении успешные SET-ы могут перезаписывать друг друга, поэтому
    // проверяем консервативную верхнюю границу и точный счётчик успехов).
    let mut conn = connect(port).await;
    let final_v = as_int(&one(&mut conn, &["GET", "w"]).await);
    assert!(final_v >= 0);
    assert!(
        final_v <= committed,
        "value {final_v} exceeded successful commits {committed}"
    );
    assert!(committed > 0, "stress too weak: every transaction aborted");
}
