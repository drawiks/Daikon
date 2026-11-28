//! Memory-limit tests against the real binary: maxmemory is enforced on
//! process-wide jemalloc allocations, so each test needs its own process.

use bytes::{Bytes, BytesMut};
use daikon_protocol::{Frame, Parser, encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Client {
    r: tokio::net::tcp::OwnedReadHalf,
    w: tokio::net::tcp::OwnedWriteHalf,
    parser: Parser,
}

impl Client {
    async fn connect(port: u16) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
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
        loop {
            if let Some(f) = self.parser.next_frame().unwrap() {
                return f;
            }
            let read = self.r.read_buf(self.parser.buffer_mut()).await.unwrap();
            assert!(read > 0, "server closed connection");
        }
    }
}

fn s(f: &Frame) -> String {
    match f {
        Frame::Simple(s) => s.clone(),
        Frame::Error(e) => format!("ERR: {e}"),
        other => panic!("unexpected frame {other:?}"),
    }
}

fn int(f: &Frame) -> i64 {
    match f {
        Frame::Integer(n) => *n,
        other => panic!("unexpected frame {other:?}"),
    }
}

/// Spawn the real server binary with its own allocator; kill it on drop.
struct Server {
    child: std::process::Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start(maxmemory: &str, policy: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_daikon-server"))
            .args([
                "--port",
                &port.to_string(),
                "--dir",
                &dir.path().to_string_lossy(),
                "--save",
                "",
                "--maxmemory",
                maxmemory,
                "--maxmemory-policy",
                policy,
                "--log-level",
                "error",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            port,
            _dir: dir,
        };
        server.wait_ready().await;
        server
    }

    async fn wait_ready(&mut self) {
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", self.port)).await.is_ok() {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "server died early"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("server did not start");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn noeviction_oom_at_allocator_limit() {
    let server = Server::start("16mb", "noeviction").await;
    let mut c = Client::connect(server.port).await;

    let value = "x".repeat(1024);
    let mut stored = 0usize;
    let mut oom = false;
    for i in 0..100_000 {
        let key = format!("k{i}");
        match c.cmd(&["SET", &key, &value]).await {
            Frame::Simple(_) => stored += 1,
            Frame::Error(e) if e.contains("OOM") => {
                oom = true;
                break;
            }
            other => panic!("unexpected reply {other:?}"),
        }
    }
    assert!(oom, "OOM never fired after {stored} keys");
    assert!(stored > 1000, "limit too small to be useful: {stored} keys");

    let stats = match c.cmd(&["MEMORY", "STATS"]).await {
        Frame::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
        other => panic!("unexpected MEMORY STATS reply {other:?}"),
    };
    let used: u64 = stats
        .lines()
        .find_map(|l| l.strip_prefix("used_memory:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("used_memory");
    let limit = 16 * 1024 * 1024;
    assert!(
        used <= limit + 1024 * 1024,
        "used_memory {used} exceeds limit {limit} by more than 1 MiB"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_keeps_allocator_bounded() {
    let server = Server::start("8mb", "allkeys-lru").await;
    let mut c = Client::connect(server.port).await;

    // Write 16 MiB: eviction keeps the footprint bounded.
    let v = "x".repeat(4096);
    for i in 0..4000 {
        let k = format!("k{i:05}");
        assert_eq!(s(&c.cmd(&["SET", &k, &v]).await), "OK");
    }
    let info = match c.cmd(&["INFO", "memory"]).await {
        Frame::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
        other => panic!("{other:?}"),
    };
    let used: u64 = info
        .lines()
        .find_map(|l| l.strip_prefix("used_memory:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("used_memory");
    let limit = 8 * 1024 * 1024;
    assert!(
        used <= limit + 2 * 1024 * 1024,
        "used_memory {used} exceeds limit {limit}"
    );
    assert!(int(&c.cmd(&["DBSIZE"]).await) < 4000);

    assert_eq!(s(&c.cmd(&["PING"]).await), "PONG");

    // noeviction errors instead of evicting.
    assert_eq!(
        s(&c.cmd(&["CONFIG", "SET", "maxmemory-policy", "noeviction"])
            .await),
        "OK"
    );
    let mut oom = false;
    for i in 4000..60_000 {
        let k = format!("n{i:05}");
        if s(&c.cmd(&["SET", &k, &v]).await).starts_with("ERR:") {
            oom = true;
            break;
        }
    }
    assert!(oom, "expected OOM under noeviction");
    assert!(int(&c.cmd(&["DEL", "k00000"]).await) >= 0);
}
