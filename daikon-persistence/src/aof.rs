//! Append-only file: command journal with configurable fsync.
//!
//! Layout: a flat sequence of canonical RESP arrays (one per mutating command).
//! TTLs are always logged in absolute form (`PEXPIREAT <unix-ms>`) so replay
//! time doesn't stretch expirations.
//!
//! Crash discipline: a torn tail (incomplete final frame) is truncated with a
//! warning — better than refusing startup. Mid-file corruption is fatal.

use bytes::{Bytes, BytesMut};
use daikon_core::now_ms;
use daikon_protocol::{Frame, Parser, encode_array};
use std::io;
use std::path::{Path, PathBuf};
use tokio::sync::{mpsc, oneshot};

/// Fsync policy (`appendfsync`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsyncPolicy {
    Always,
    EverySec,
    No,
}

impl FsyncPolicy {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "always" => Some(FsyncPolicy::Always),
            "everysec" => Some(FsyncPolicy::EverySec),
            "no" => Some(FsyncPolicy::No),
            _ => None,
        }
    }

    pub fn discriminant(&self) -> u8 {
        match self {
            FsyncPolicy::Always => 0,
            FsyncPolicy::EverySec => 1,
            FsyncPolicy::No => 2,
        }
    }

    pub fn from_discriminant(d: u8) -> Self {
        match d {
            0 => FsyncPolicy::Always,
            2 => FsyncPolicy::No,
            _ => FsyncPolicy::EverySec,
        }
    }
}

enum WriterMsg {
    Append {
        data: Bytes,
        ack: Option<oneshot::Sender<io::Result<()>>>,
    },
    /// Flush + fsync current file (server is about to rename a rewrite over the path).
    PrepareSwap {
        ack: oneshot::Sender<io::Result<()>>,
    },
    /// Reopen the path in append mode (after the server renamed the rewrite).
    ResumeSwap {
        ack: oneshot::Sender<io::Result<()>>,
    },
}

/// Handle to the background AOF writer. Cloneable; dropped handle flushes on shutdown.
#[derive(Debug, Clone)]
pub struct AofHandle {
    tx: mpsc::UnboundedSender<WriterMsg>,
    policy: std::sync::Arc<std::sync::atomic::AtomicU8>,
}

impl AofHandle {
    /// Open (append + create) `path` and spawn the writer task.
    pub fn spawn(path: &Path, policy: FsyncPolicy) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(policy.discriminant()));
        tokio::spawn(writer_task(file, rx, shared.clone(), path.to_path_buf()));
        Ok(Self { tx, policy: shared })
    }

    /// Queue bytes for writing. For `Always`, use [`AofHandle::append_sync`] instead.
    pub fn append(&self, data: Bytes) {
        let _ = self.tx.send(WriterMsg::Append { data, ack: None });
    }

    /// Queue bytes and wait until they are fsync'd (for `Always`).
    pub async fn append_sync(&self, data: Bytes) -> io::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        let _ = self.tx.send(WriterMsg::Append {
            data,
            ack: Some(ack_tx),
        });
        ack_rx.await.unwrap_or(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "AOF writer gone",
        )))
    }

    pub fn policy(&self) -> FsyncPolicy {
        FsyncPolicy::from_discriminant(self.policy.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Live-switch the fsync policy (CONFIG SET appendfsync).
    pub fn set_policy(&self, policy: FsyncPolicy) {
        self.policy
            .store(policy.discriminant(), std::sync::atomic::Ordering::Relaxed);
    }

    async fn roundtrip(
        &self,
        mk: impl FnOnce(oneshot::Sender<io::Result<()>>) -> WriterMsg,
    ) -> io::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        let _ = self.tx.send(mk(ack_tx));
        ack_rx.await.unwrap_or(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "AOF writer gone",
        )))
    }

    /// Flush + fsync the current journal (server will rename a rewrite over the path).
    pub async fn prepare_swap(&self) -> io::Result<()> {
        self.roundtrip(|ack| WriterMsg::PrepareSwap { ack }).await
    }

    /// Reopen the journal path after the server renamed the rewrite into place.
    pub async fn resume_swap(&self) -> io::Result<()> {
        self.roundtrip(|ack| WriterMsg::ResumeSwap { ack }).await
    }
}

async fn writer_task(
    file: std::fs::File,
    mut rx: mpsc::UnboundedReceiver<WriterMsg>,
    policy: std::sync::Arc<std::sync::atomic::AtomicU8>,
    path: PathBuf,
) {
    let policy =
        || FsyncPolicy::from_discriminant(policy.load(std::sync::atomic::Ordering::Relaxed));
    use std::io::Write;
    let mut out = std::io::BufWriter::with_capacity(64 * 1024, file);
    let mut flush_tick = tokio::time::interval(std::time::Duration::from_millis(100));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut fsync_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    fsync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some(msg) = msg else {
                    // All handles dropped: final flush + fsync, then exit.
                    let _ = out.flush();
                    let _ = out.get_ref().sync_all();
                    return;
                };
                match msg {
                    WriterMsg::Append { data, ack } => {
                        let mut res: io::Result<()> = out.write_all(&data);
                        if res.is_ok() && (policy() == FsyncPolicy::Always || ack.is_some()) {
                            res = out.flush().and_then(|_| out.get_ref().sync_all());
                        }
                        if let Some(ack) = ack {
                            let _ = ack.send(res);
                        } else if let Err(e) = res {
                            tracing::error!(path = %path.display(), %e, "AOF write failed");
                        }
                    }
                    WriterMsg::PrepareSwap { ack } => {
                        let res = out.flush().and_then(|_| out.get_ref().sync_all());
                        let _ = ack.send(res);
                    }
                    WriterMsg::ResumeSwap { ack } => {
                        // Open the (just-renamed) path; keep the old fd on failure.
                        let res = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&path)
                            .map(|f| {
                                out = std::io::BufWriter::with_capacity(64 * 1024, f);
                            });
                        let _ = ack.send(res);
                    }
                }
            }
            _ = flush_tick.tick() => {
                // Periodic userspace flush for every policy (bounds loss on
                // `no`, keeps tail fresh for readers); fsync only on EverySec.
                if out.flush().is_err() {
                    tracing::error!(path = %path.display(), "AOF flush failed");
                }
            }
            _ = fsync_tick.tick(), if policy() == FsyncPolicy::EverySec => {
                if out.flush().and_then(|_| out.get_ref().sync_all()).is_err() {
                    tracing::error!(path = %path.display(), "AOF everysec fsync failed");
                }
            }
        }
    }
}

/// Decide what (if anything) to journal for an executed command.
/// `args` is the full command array (name first), `reply` its result.
///
/// Rules: errors never logged; conditional-nil writes (failed NX/XX, pops on
/// missing keys) never logged; relative TTLs translated to absolute
/// `PEXPIREAT`; everything else mutating re-encoded canonically.
pub fn translate(args: &[Frame], reply: &Frame) -> Option<Bytes> {
    if matches!(reply, Frame::Error(_)) {
        return None;
    }
    let name = match args.first() {
        Some(Frame::Bulk(b)) => b.to_ascii_uppercase(),
        _ => return None,
    };
    // Conditional writes that report nil changed nothing.
    if matches!(reply, Frame::Null | Frame::NullArray)
        && matches!(
            name.as_slice(),
            b"SET"
                | b"LMOVE"
                | b"RPOPLPUSH"
                | b"LPOP"
                | b"RPOP"
                | b"SPOP"
                | b"BLPOP"
                | b"BRPOP"
                | b"BLMOVE"
                | b"BRPOPLPUSH"
                | b"BZPOPMIN"
                | b"BZPOPMAX"
        )
    {
        return None;
    }
    let mut out = BytesMut::new();
    match name.as_slice() {
        b"EXPIRE" | b"PEXPIRE" => {
            // EXPIRE k s | PEXPIRE k ms  ->  PEXPIREAT k <abs-ms>
            let (key, ttl_ms) = match (&args.get(1), &args.get(2)) {
                (Some(k), Some(t)) => {
                    let (Some(k), Some(t)) = (as_bulk(k), as_bulk(t)) else {
                        return None;
                    };
                    let n: u64 = std::str::from_utf8(&t).ok()?.trim().parse().ok()?;
                    let ms = if name.as_slice() == b"EXPIRE" {
                        n * 1000
                    } else {
                        n
                    };
                    (k, ms)
                }
                _ => return None,
            };
            let abs = now_ms().saturating_add(ttl_ms);
            encode_array(
                &[
                    Frame::Bulk(Bytes::from_static(b"PEXPIREAT")),
                    Frame::Bulk(key),
                    Frame::Bulk(Bytes::from(abs.to_string().into_bytes())),
                ],
                &mut out,
            );
            Some(out.freeze())
        }
        b"SET" => {
            // SET k v [EX s|PX ms|...] -> SET k v [+ PEXPIREAT k <abs>]
            // (NX/XX already filtered via nil replies; KEEPTTL/absolute need no fixup.)
            let mut clean: Vec<Frame> = Vec::with_capacity(args.len());
            clean.push(args[0].clone());
            clean.push(args[1].clone());
            clean.push(args[2].clone());
            let mut abs_ttl: Option<u64> = None;
            let mut i = 3;
            while i < args.len() {
                let flag = match &args[i] {
                    Frame::Bulk(b) => b.to_ascii_uppercase(),
                    _ => return None,
                };
                match flag.as_slice() {
                    b"EX" | b"PX" => {
                        let raw = args.get(i + 1).and_then(as_bulk)?;
                        let n: u64 = std::str::from_utf8(&raw).ok()?.trim().parse().ok()?;
                        abs_ttl = Some(now_ms().saturating_add(if flag.as_slice() == b"EX" {
                            n * 1000
                        } else {
                            n
                        }));
                        i += 1;
                    }
                    b"NX" | b"XX" | b"KEEPTTL" => {
                        clean.push(args[i].clone());
                    }
                    _ => return None, // unknown option: don't guess, skip logging
                }
                i += 1;
            }
            encode_array(&clean, &mut out);
            if let Some(abs) = abs_ttl {
                encode_array(
                    &[
                        Frame::Bulk(Bytes::from_static(b"PEXPIREAT")),
                        args[1].clone(),
                        Frame::Bulk(Bytes::from(abs.to_string().into_bytes())),
                    ],
                    &mut out,
                );
            }
            Some(out.freeze())
        }
        // TS.ADD with "*" must absolutize: replay would otherwise stamp a
        // different server time (same discipline as EXPIRE -> PEXPIREAT).
        b"TS.ADD" => match (args.get(1), args.get(2), args.get(3)) {
            (Some(k), Some(t), Some(v)) => {
                let (Some(k), Some(t), Some(v)) = (as_bulk(k), as_bulk(t), as_bulk(v)) else {
                    return None;
                };
                let stamp = if t.as_ref() == b"*" {
                    now_ms().to_string().into_bytes()
                } else {
                    t.to_vec()
                };
                encode_array(
                    &[
                        Frame::Bulk(Bytes::from_static(b"TS.ADD")),
                        Frame::Bulk(k),
                        Frame::Bulk(Bytes::from(stamp)),
                        Frame::Bulk(v),
                    ],
                    &mut out,
                );
                Some(out.freeze())
            }
            _ => None,
        },
        // Index definitions journal canonically (replay backfills content);
        // SEARCH/LIST are read-only.
        b"INDEX" => match args.get(1).and_then(as_bulk) {
            Some(sub)
                if sub.eq_ignore_ascii_case(b"CREATE") || sub.eq_ignore_ascii_case(b"DROP") =>
            {
                encode_array(args, &mut out);
                Some(out.freeze())
            }
            _ => None,
        },
        // ACL user changes are journaled canonically so AOF replay restores
        // them (Redis persists them via aclfile rewrite; same durability).
        // Only SETUSER/DELUSER mutate; every other subcommand journals nothing.
        b"ACL" => match args.get(1).and_then(as_bulk) {
            Some(sub)
                if sub.eq_ignore_ascii_case(b"SETUSER") || sub.eq_ignore_ascii_case(b"DELUSER") =>
            {
                encode_array(args, &mut out);
                Some(out.freeze())
            }
            _ => None,
        },
        _ if is_mutating(&name) => {
            encode_array(args, &mut out);
            Some(out.freeze())
        }
        // Blocking pops journal as their effective non-blocking op
        // (timeouts already filtered above via nil replies).
        b"BLPOP" | b"BRPOP" => {
            let key = match reply {
                Frame::Array(items) => match items.first() {
                    Some(Frame::Bulk(k)) => k.clone(),
                    _ => return None,
                },
                _ => return None,
            };
            encode_array(
                &[
                    Frame::Bulk(Bytes::from_static(if name.as_slice() == b"BLPOP" {
                        b"LPOP".as_slice()
                    } else {
                        b"RPOP".as_slice()
                    })),
                    Frame::Bulk(key),
                ],
                &mut out,
            );
            Some(out.freeze())
        }
        b"BLMOVE" => {
            // BLMOVE src dst from to timeout -> LMOVE src dst from to
            if args.len() != 6 {
                return None;
            }
            encode_array(
                &[
                    Frame::Bulk(Bytes::from_static(b"LMOVE")),
                    args[1].clone(),
                    args[2].clone(),
                    args[3].clone(),
                    args[4].clone(),
                ],
                &mut out,
            );
            Some(out.freeze())
        }
        b"BRPOPLPUSH" => {
            // BRPOPLPUSH src dst timeout -> RPOPLPUSH src dst
            if args.len() != 4 {
                return None;
            }
            encode_array(
                &[
                    Frame::Bulk(Bytes::from_static(b"RPOPLPUSH")),
                    args[1].clone(),
                    args[2].clone(),
                ],
                &mut out,
            );
            Some(out.freeze())
        }
        b"BZPOPMIN" | b"BZPOPMAX" => {
            let key = match reply {
                Frame::Array(items) => match items.first() {
                    Some(Frame::Bulk(k)) => k.clone(),
                    _ => return None,
                },
                _ => return None,
            };
            encode_array(
                &[
                    Frame::Bulk(Bytes::from_static(if name.as_slice() == b"BZPOPMIN" {
                        b"ZPOPMIN".as_slice()
                    } else {
                        b"ZPOPMAX".as_slice()
                    })),
                    Frame::Bulk(key),
                ],
                &mut out,
            );
            Some(out.freeze())
        }
        _ => None,
    }
}

/// Bulk payload accessor for translation.
fn as_bulk(f: &Frame) -> Option<Bytes> {
    match f {
        Frame::Bulk(b) => Some(b.clone()),
        _ => None,
    }
}

/// Mutating commands (same set as the server dirty-counter, minus
/// save-management commands that change no dataset state).
pub fn is_mutating(name: &[u8]) -> bool {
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
            | b"VADD"
            | b"VDEL"
            | b"JSON.SET"
            | b"JSON.DEL"
            | b"TS.CREATE"
            | b"TS.ADD"
            | b"INDEX"
            | b"FLUSHDB"
            | b"FLUSHALL"
    )
}

#[derive(Debug, Default)]
pub struct ReplayStats {
    pub commands: usize,
    pub truncated_bytes: usize,
}

/// Parse all complete command frames from an AOF file.
/// A torn tail (incomplete final frame) is reported via `truncated_bytes`
/// and skipped; mid-file corruption is an error.
pub fn read_commands(path: &Path) -> io::Result<(Vec<Vec<Frame>>, ReplayStats)> {
    let data = match std::fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok((Vec::new(), ReplayStats::default()));
        }
        Err(e) => return Err(e),
        Ok(d) => d,
    };
    let mut parser = Parser::new();
    parser.buffer_mut().extend_from_slice(&data);
    let mut out = Vec::new();
    let mut stats = ReplayStats::default();
    loop {
        match parser.next_frame() {
            Ok(Some(Frame::Array(cmd))) => {
                stats.commands += 1;
                out.push(cmd);
            }
            Ok(Some(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AOF corrupt: top-level frame is not an array",
                ));
            }
            Ok(None) => break, // clean end or torn tail
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AOF corrupt: protocol error mid-file",
                ));
            }
        }
    }
    // Bytes the parser couldn't complete = torn tail.
    stats.truncated_bytes = parser.buffer_mut().len();
    if stats.truncated_bytes > 0 {
        tracing::warn!(
            path = %path.display(),
            bytes = stats.truncated_bytes,
            "AOF torn tail truncated"
        );
    }
    Ok((out, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr(items: &[&str]) -> Vec<Frame> {
        items
            .iter()
            .map(|s| Frame::Bulk(Bytes::copy_from_slice(s.as_bytes())))
            .collect()
    }

    fn dec(bytes: &Bytes) -> Vec<Vec<Frame>> {
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Ok(Some(Frame::Array(cmd))) = p.next_frame() {
            out.push(cmd);
        }
        out
    }

    #[test]
    fn skips_errors_and_reads() {
        assert!(translate(&arr(&["GET", "k"]), &Frame::Bulk("v".into())).is_none());
        assert!(translate(&arr(&["SET", "k", "v"]), &Frame::Error("ERR boom".into())).is_none());
        assert!(translate(&arr(&["PING"]), &Frame::Simple("PONG".into())).is_none());
    }

    #[test]
    fn conditional_nil_not_logged() {
        for cmd in [
            vec!["SET", "k", "v", "NX"],
            vec!["LMOVE", "a", "b", "LEFT", "RIGHT"],
            vec!["LPOP", "missing"],
            vec!["SPOP", "missing"],
        ] {
            assert!(translate(&arr(&cmd), &Frame::Null).is_none(), "{cmd:?}");
        }
        // ...but successful ones are
        assert!(translate(&arr(&["SET", "k", "v", "NX"]), &Frame::Simple("OK".into())).is_some());
    }

    #[test]
    fn expire_becomes_pexpireat() {
        let before = now_ms();
        let log = translate(&arr(&["EXPIRE", "k", "60"]), &Frame::Integer(1)).unwrap();
        let cmds = dec(&log);
        assert_eq!(cmds.len(), 1);
        let abs: u64 = match &cmds[0][2] {
            Frame::Bulk(b) => std::str::from_utf8(b).unwrap().parse().unwrap(),
            _ => panic!(),
        };
        assert!(abs >= before + 60_000 && abs <= now_ms() + 60_000);
        assert!(matches!(&cmds[0][0], Frame::Bulk(b) if b.as_ref() == b"PEXPIREAT"));
    }

    #[test]
    fn set_with_px_splits() {
        let log = translate(
            &arr(&["SET", "k", "v", "PX", "5000"]),
            &Frame::Simple("OK".into()),
        )
        .unwrap();
        let cmds = dec(&log);
        assert_eq!(cmds.len(), 2); // SET k v  +  PEXPIREAT k <abs>
        assert!(matches!(&cmds[0][0], Frame::Bulk(b) if b.as_ref() == b"SET"));
        assert!(matches!(&cmds[1][0], Frame::Bulk(b) if b.as_ref() == b"PEXPIREAT"));
    }

    #[test]
    fn plain_writes_pass_through() {
        let log = translate(&arr(&["RPUSH", "l", "a", "b"]), &Frame::Integer(2)).unwrap();
        let cmds = dec(&log);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].len(), 4);
    }

    #[test]
    fn torn_tail_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("appendonly.aof");
        let mut full = BytesMut::new();
        encode_array(&arr(&["SET", "a", "1"]), &mut full);
        encode_array(&arr(&["SET", "b", "2"]), &mut full);
        let mut partial = full.to_vec();
        partial.extend_from_slice(b"*3\r\n$3\r\nSET\r\n$1\r\nc");
        std::fs::write(&path, &partial).unwrap();
        let (cmds, stats) = read_commands(&path).unwrap();
        assert_eq!(cmds.len(), 2);
        assert!(stats.truncated_bytes > 0);
    }

    #[test]
    fn corrupt_middle_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("appendonly.aof");
        let mut full = BytesMut::new();
        encode_array(&arr(&["SET", "a", "1"]), &mut full);
        full.extend_from_slice(b"$2\r\nAB\rX"); // bad bulk terminator mid-file
        encode_array(&arr(&["SET", "b", "2"]), &mut full);
        std::fs::write(&path, &full).unwrap();
        assert!(read_commands(&path).is_err());
    }

    #[test]
    fn missing_file_replays_empty() {
        let (cmds, stats) = read_commands(Path::new("/nonexistent-xyz/aof")).unwrap();
        assert!(cmds.is_empty() && stats.commands == 0);
    }
}
