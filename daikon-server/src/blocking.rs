//! Blocking commands: BLPOP/BRPOP/BLMOVE/BRPOPLPUSH/BZPOPMIN/BZPOPMAX and
//! XREAD ... BLOCK. Register-then-pop ordering guarantees no missed wake-ups;
//! spurious wakes just re-pop and re-wait. Every exit path unregisters.
//!
//! Handled in connection.rs *before* the sync dispatcher (which can't await).

use crate::app::App;
use crate::blockers::WaitKind;
use crate::commands::{arg_bulk, parse_side, parse_xread};
use crate::session::ConnState;
use bytes::Bytes;
use daikon_protocol::{Frame, Parser};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

/// True when this frame needs the async blocking path. Callers must skip this
/// while MULTI is active or subscribed (those go through normal dispatch).
pub fn is_blocking(frame: &Frame) -> bool {
    let Frame::Array(items) = frame else {
        return false;
    };
    let Some(Frame::Bulk(cmd)) = items.first() else {
        return false;
    };
    match cmd.to_ascii_uppercase().as_slice() {
        b"BLPOP" | b"BRPOP" | b"BLMOVE" | b"BRPOPLPUSH" | b"BZPOPMIN" | b"BZPOPMAX" => true,
        b"XREAD" => items
            .iter()
            .skip(1)
            .any(|f| matches!(f, Frame::Bulk(b) if b.eq_ignore_ascii_case(b"BLOCK"))),
        _ => false,
    }
}

/// Outcome of a blocking command: replies (+ journal) or connection close.
/// `Done` with empty replies means "resumed with fed bytes, keep looping".
pub enum BlockOut {
    Done(Vec<Frame>, Vec<Bytes>),
    Closed,
}

fn timeout_not_float() -> Frame {
    Frame::Error("ERR timeout is not a float or out of range".into())
}

fn timeout_negative() -> Frame {
    Frame::Error("ERR timeout is negative".into())
}

/// Parse a BLPOP-style timeout (seconds, float allowed).
fn parse_timeout(f: &Frame) -> Result<Option<Instant>, Frame> {
    let b = match arg_bulk(f) {
        Some(b) => b,
        None => return Err(timeout_not_float()),
    };
    let s = match std::str::from_utf8(&b) {
        Ok(s) => s.trim(),
        Err(_) => return Err(timeout_not_float()),
    };
    let secs: f64 = match s.parse() {
        Ok(n) => n,
        Err(_) => return Err(timeout_not_float()),
    };
    if !secs.is_finite() {
        return Err(timeout_not_float());
    }
    if secs < 0.0 {
        return Err(timeout_negative());
    }
    if secs == 0.0 {
        return Ok(None); // block forever
    }
    Ok(Some(Instant::now() + Duration::from_secs_f64(secs)))
}

fn parse_timeout_frame(f: &Frame) -> Result<Option<Instant>, Frame> {
    parse_timeout(f)
}

enum PopAttempt {
    Done(Frame, Vec<Bytes>),
    Err(Frame),
    Empty,
}

enum LoopOut {
    Done(Frame, Vec<Bytes>),
    Resumed,
    Closed,
}

enum WaitEv {
    Woke,
    Timeout,
    Resumed,
    Closed,
}

/// Core register-first blocking loop shared by all blocking commands.
/// `try_pop` attempts the operation; Empty means "nothing available".
/// Shared context for one blocking wait (keeps arg counts small).
struct Ctx<'a, R> {
    app: &'a Arc<App>,
    state: &'a ConnState,
    rd: &'a mut R,
    parser: &'a mut Parser,
}

async fn block_loop<F, R>(
    ctx: Ctx<'_, R>,
    keys: &[Bytes],
    kind: WaitKind,
    deadline: Option<Instant>,
    mut try_pop: F,
) -> LoopOut
where
    F: FnMut() -> PopAttempt,
    R: tokio::io::AsyncRead + Unpin,
{
    let Ctx {
        app,
        state,
        rd,
        parser,
    } = ctx;
    loop {
        // Register FIRST so a concurrent push either lands before the pop
        // (fast path hits) or fires a wake (no missed wake-ups).
        let mut rxs = Vec::with_capacity(keys.len());
        for k in keys {
            rxs.push(app.blockers.wait(kind, state.id, k));
        }
        match try_pop() {
            PopAttempt::Done(reply, log) => {
                for k in keys {
                    app.blockers.unwait(kind, state.id, k);
                }
                return LoopOut::Done(reply, log);
            }
            PopAttempt::Err(reply) => {
                for k in keys {
                    app.blockers.unwait(kind, state.id, k);
                }
                return LoopOut::Done(reply, Vec::new());
            }
            PopAttempt::Empty => {}
        }
        let ev = wait_any(&mut rxs, deadline, rd, parser).await;
        for k in keys {
            app.blockers.unwait(kind, state.id, k);
        }
        match ev {
            WaitEv::Woke => continue,
            WaitEv::Timeout => return LoopOut::Done(Frame::NullArray, Vec::new()),
            WaitEv::Resumed => return LoopOut::Resumed,
            WaitEv::Closed => return LoopOut::Closed,
        }
    }
}

/// Wait for any waiter to fire, the deadline, or socket activity.
async fn wait_any<R>(
    rxs: &mut [tokio::sync::oneshot::Receiver<()>],
    deadline: Option<Instant>,
    rd: &mut R,
    parser: &mut Parser,
) -> WaitEv
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::sync::oneshot::error::TryRecvError;
    // Drain already-fired receivers without awaiting.
    for rx in rxs.iter_mut() {
        match rx.try_recv() {
            Ok(()) | Err(TryRecvError::Closed) => return WaitEv::Woke,
            Err(TryRecvError::Empty) => {}
        }
    }
    if rxs.is_empty() {
        // No keys to wait on (shouldn't happen): fall back to deadline/socket.
        return WaitEv::Timeout;
    }
    let sleep = async {
        match deadline {
            Some(d) => tokio::time::sleep_until(d.into()).await,
            None => std::future::pending().await,
        }
    };
    // Await the first receiver; the rest are re-checked next iteration.
    let [first, ..] = rxs else { unreachable!() };
    tokio::select! {
        _ = &mut *first => WaitEv::Woke,
        _ = sleep => WaitEv::Timeout,
        res = async {
            let mut tmp = bytes::BytesMut::with_capacity(4096);
            match rd.read_buf(&mut tmp).await {
                Ok(0) => WaitEv::Closed,
                Ok(_) => {
                    parser.buffer_mut().extend_from_slice(&tmp);
                    WaitEv::Resumed
                }
                Err(_) => WaitEv::Closed,
            }
        } => res,
    }
}

fn finish(out: LoopOut) -> BlockOut {
    match out {
        LoopOut::Done(reply, log) => BlockOut::Done(vec![reply], log),
        LoopOut::Resumed => BlockOut::Done(vec![], vec![]),
        LoopOut::Closed => BlockOut::Closed,
    }
}

/// Main entry: dispatch a blocking command frame.
pub async fn run<R>(
    app: &Arc<App>,
    state: &mut ConnState,
    rd: &mut R,
    parser: &mut Parser,
    frame: &Frame,
) -> std::io::Result<BlockOut>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Frame::Array(items) = frame else {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR bad command format".into())],
            Vec::new(),
        ));
    };
    let Some(Frame::Bulk(cmd)) = items.first() else {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR bad command format".into())],
            Vec::new(),
        ));
    };
    let args: Vec<Frame> = items[1..].to_vec();
    let upper = cmd.to_ascii_uppercase();
    // Cluster slot gate (blocking commands bypass the normal dispatch path).
    if let Some(cl) = app.cluster.as_ref() {
        if let Some(err) = crate::cluster::gate(cl, &upper, &args) {
            return Ok(BlockOut::Done(vec![err], Vec::new()));
        }
    }
    match upper.as_slice() {
        b"BLPOP" => blpop(app, state, rd, parser, &args, true).await,
        b"BRPOP" => blpop(app, state, rd, parser, &args, false).await,
        b"BLMOVE" => blmove(app, state, rd, parser, &args).await,
        b"BRPOPLPUSH" => brpoplpush(app, state, rd, parser, &args).await,
        b"BZPOPMIN" => bzpop(app, state, rd, parser, &args, true).await,
        b"BZPOPMAX" => bzpop(app, state, rd, parser, &args, false).await,
        b"XREAD" => xread_block(app, state, rd, parser, &args).await,
        _ => Ok(BlockOut::Done(
            vec![Frame::Error("ERR unknown command".into())],
            Vec::new(),
        )),
    }
}

fn journal_of(cmd: Vec<Frame>, reply: &Frame) -> Vec<Bytes> {
    match daikon_persistence::translate(&cmd, reply) {
        Some(b) => vec![b],
        None => Vec::new(),
    }
}

/// BLPOP/BRPOP key [key ...] timeout
async fn blpop<R>(
    app: &Arc<App>,
    state: &mut ConnState,
    rd: &mut R,
    parser: &mut Parser,
    args: &[Frame],
    left: bool,
) -> std::io::Result<BlockOut>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if args.len() < 2 {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR wrong number of arguments".into())],
            Vec::new(),
        ));
    }
    let keys: Vec<Bytes> = args[..args.len() - 1].iter().filter_map(arg_bulk).collect();
    if keys.len() + 1 != args.len() {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR wrong number of arguments".into())],
            Vec::new(),
        ));
    }
    let deadline = match args
        .last()
        .map(parse_timeout_frame)
        .unwrap_or(Err(timeout_not_float()))
    {
        Ok(d) => d,
        Err(e) => return Ok(BlockOut::Done(vec![e], Vec::new())),
    };
    let lpop = if left {
        b"LPOP".as_slice()
    } else {
        b"RPOP".as_slice()
    };
    let out = block_loop(
        Ctx {
            app,
            state,
            rd,
            parser,
        },
        &keys,
        WaitKind::List,
        deadline,
        || {
            for k in &keys {
                match app.db.pop_list(k, left, 1) {
                    Ok(Some(mut v)) => {
                        let el = v.pop().unwrap();
                        let reply =
                            Frame::Array(vec![Frame::Bulk(k.clone()), Frame::Bulk(el.clone())]);
                        let cmd = vec![
                            Frame::Bulk(Bytes::from_static(lpop)),
                            Frame::Bulk(k.clone()),
                        ];
                        let log = journal_of(cmd, &reply);
                        return PopAttempt::Done(reply, log);
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        return PopAttempt::Err(Frame::Error(e.to_string()));
                    }
                }
            }
            PopAttempt::Empty
        },
    )
    .await;
    Ok(finish(out))
}

/// BLMOVE source destination LEFT|RIGHT LEFT|RIGHT timeout
async fn blmove<R>(
    app: &Arc<App>,
    state: &mut ConnState,
    rd: &mut R,
    parser: &mut Parser,
    args: &[Frame],
) -> std::io::Result<BlockOut>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if args.len() != 5 {
        return Ok(BlockOut::Done(
            vec![Frame::Error(
                "ERR wrong number of arguments for 'blmove' command".into(),
            )],
            Vec::new(),
        ));
    }
    let (Some(src), Some(dst), Some(from), Some(to)) = (
        arg_bulk(&args[0]),
        arg_bulk(&args[1]),
        parse_side(&args[2]),
        parse_side(&args[3]),
    ) else {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR syntax error".into())],
            Vec::new(),
        ));
    };
    let deadline = match parse_timeout_frame(&args[4]) {
        Ok(d) => d,
        Err(e) => return Ok(BlockOut::Done(vec![e], Vec::new())),
    };
    let out = block_loop(
        Ctx {
            app,
            state,
            rd,
            parser,
        },
        std::slice::from_ref(&src),
        WaitKind::List,
        deadline,
        || match app.db.lmove(&src, &dst, from, to) {
            Ok(Some(el)) => {
                let reply = Frame::Bulk(el.clone());
                let cmd = vec![
                    Frame::Bulk(Bytes::from_static(b"LMOVE")),
                    Frame::Bulk(src.clone()),
                    Frame::Bulk(dst.clone()),
                    Frame::Bulk(if from {
                        Bytes::from_static(b"LEFT")
                    } else {
                        Bytes::from_static(b"RIGHT")
                    }),
                    Frame::Bulk(if to {
                        Bytes::from_static(b"LEFT")
                    } else {
                        Bytes::from_static(b"RIGHT")
                    }),
                ];
                let log = journal_of(cmd, &reply);
                PopAttempt::Done(reply, log)
            }
            Ok(None) => PopAttempt::Empty,
            Err(e) => PopAttempt::Err(Frame::Error(e.to_string())),
        },
    )
    .await;
    Ok(finish(out))
}

/// BRPOPLPUSH source destination timeout
async fn brpoplpush<R>(
    app: &Arc<App>,
    state: &mut ConnState,
    rd: &mut R,
    parser: &mut Parser,
    args: &[Frame],
) -> std::io::Result<BlockOut>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if args.len() != 3 {
        return Ok(BlockOut::Done(
            vec![Frame::Error(
                "ERR wrong number of arguments for 'brpoplpush' command".into(),
            )],
            Vec::new(),
        ));
    }
    let (Some(src), Some(dst)) = (arg_bulk(&args[0]), arg_bulk(&args[1])) else {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR syntax error".into())],
            Vec::new(),
        ));
    };
    let deadline = match parse_timeout(&args[2]) {
        Ok(d) => d,
        Err(e) => return Ok(BlockOut::Done(vec![e], Vec::new())),
    };
    let out = block_loop(
        Ctx {
            app,
            state,
            rd,
            parser,
        },
        std::slice::from_ref(&src),
        WaitKind::List,
        deadline,
        || match app.db.lmove(&src, &dst, false, true) {
            Ok(Some(el)) => {
                let reply = Frame::Bulk(el.clone());
                let cmd = vec![
                    Frame::Bulk(Bytes::from_static(b"RPOPLPUSH")),
                    Frame::Bulk(src.clone()),
                    Frame::Bulk(dst.clone()),
                ];
                let log = journal_of(cmd, &reply);
                PopAttempt::Done(reply, log)
            }
            Ok(None) => PopAttempt::Empty,
            Err(e) => PopAttempt::Err(Frame::Error(e.to_string())),
        },
    )
    .await;
    Ok(finish(out))
}

/// BZPOPMIN/BZPOPMAX key [key ...] timeout
async fn bzpop<R>(
    app: &Arc<App>,
    state: &mut ConnState,
    rd: &mut R,
    parser: &mut Parser,
    args: &[Frame],
    min: bool,
) -> std::io::Result<BlockOut>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if args.len() < 2 {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR wrong number of arguments".into())],
            Vec::new(),
        ));
    }
    let keys: Vec<Bytes> = args[..args.len() - 1].iter().filter_map(arg_bulk).collect();
    if keys.len() + 1 != args.len() {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR wrong number of arguments".into())],
            Vec::new(),
        ));
    }
    let deadline = match args
        .last()
        .map(parse_timeout_frame)
        .unwrap_or(Err(timeout_not_float()))
    {
        Ok(d) => d,
        Err(e) => return Ok(BlockOut::Done(vec![e], Vec::new())),
    };
    let opname: &'static [u8] = if min { b"ZPOPMIN" } else { b"ZPOPMAX" };
    let out = block_loop(
        Ctx {
            app,
            state,
            rd,
            parser,
        },
        &keys,
        WaitKind::ZSet,
        deadline,
        || {
            for k in &keys {
                match app.db.zpop(k, min, 1) {
                    Ok(v) if !v.is_empty() => {
                        let (m, s) = v.into_iter().next().unwrap();
                        let reply = Frame::Array(vec![
                            Frame::Bulk(k.clone()),
                            Frame::Bulk(m.clone()),
                            Frame::Bulk(Bytes::from(daikon_core::format_float(s).into_bytes())),
                        ]);
                        let cmd = vec![
                            Frame::Bulk(Bytes::from_static(opname)),
                            Frame::Bulk(k.clone()),
                        ];
                        let log = journal_of(cmd, &reply);
                        return PopAttempt::Done(reply, log);
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        return PopAttempt::Err(Frame::Error(e.to_string()));
                    }
                }
            }
            PopAttempt::Empty
        },
    )
    .await;
    Ok(finish(out))
}

/// XREAD ... BLOCK ms ... (non-blocking form never reaches here).
async fn xread_block<R>(
    app: &Arc<App>,
    state: &mut ConnState,
    rd: &mut R,
    parser: &mut Parser,
    args: &[Frame],
) -> std::io::Result<BlockOut>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let parsed = match parse_xread(app, args) {
        Ok(p) => p,
        Err(e) => return Ok(BlockOut::Done(vec![e], Vec::new())),
    };
    let Some(ms) = parsed.block_ms else {
        return Ok(BlockOut::Done(
            vec![Frame::Error("ERR syntax error".into())],
            Vec::new(),
        ));
    };
    let deadline = if ms == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(ms))
    };
    let keys: Vec<Bytes> = parsed.queries.iter().map(|(k, _)| k.clone()).collect();
    let out = block_loop(
        Ctx {
            app,
            state,
            rd,
            parser,
        },
        &keys,
        WaitKind::Stream,
        deadline,
        || {
            let queries: Vec<(Bytes, (u64, u64))> = parsed
                .queries
                .iter()
                .map(|(k, id)| (k.clone(), *id))
                .collect();
            match app.db.xread(&queries, parsed.count) {
                Ok(v) if v.is_empty() => PopAttempt::Empty,
                Ok(v) => {
                    let reply = super::commands::format_xread(v);
                    PopAttempt::Done(reply, Vec::new())
                }
                Err(e) => PopAttempt::Err(Frame::Error(e.to_string())),
            }
        },
    )
    .await;
    Ok(finish(out))
}
