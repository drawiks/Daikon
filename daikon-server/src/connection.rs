use crate::app::App;
use crate::pubsub::{PushKind, PushMsg};
use crate::session::ConnState;
use bytes::BytesMut;
use daikon_protocol::{Frame, Parser, encode};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite}; // trait scope for generic split/read_buf
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Is this frame a bare QUIT (handled at transport level: +OK then close)?
fn is_quit(frame: &Frame) -> bool {
    match frame {
        Frame::Array(items) => {
            items.len() == 1
                && matches!(&items[0], Frame::Bulk(b) if b.eq_ignore_ascii_case(b"QUIT"))
        }
        Frame::Bulk(b) => b.eq_ignore_ascii_case(b"QUIT"),
        Frame::Simple(s) => s.eq_ignore_ascii_case("quit"),
        _ => false,
    }
}

fn encode_push(msg: &PushMsg, out: &mut BytesMut) {
    let frame = match msg.kind {
        PushKind::Message => Frame::Array(vec![
            Frame::Bulk(bytes::Bytes::from_static(b"message")),
            Frame::Bulk(msg.channel.clone()),
            Frame::Bulk(msg.payload.clone()),
        ]),
        PushKind::PMessage => Frame::Array(vec![
            Frame::Bulk(bytes::Bytes::from_static(b"pmessage")),
            Frame::Bulk(msg.pattern.clone().unwrap_or_default()),
            Frame::Bulk(msg.channel.clone()),
            Frame::Bulk(msg.payload.clone()),
        ]),
    };
    encode(&frame, out);
}

/// Per-connection loop: read frames, execute, write responses, deliver pushes.
/// Pipelining works naturally: multiple frames per read batch produce
/// multiple responses written in one syscall.
pub async fn run<S>(stream: S, peer: String, app: Arc<App>) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (rd, wr) = tokio::io::split(stream);
    let mut parser = Parser::new();
    let mut out = BytesMut::with_capacity(16 * 1024);
    let mut state = ConnState::new(app.pubsub.next_conn_id());
    state.peer = peer.clone();
    let info = Arc::new(crate::app::ClientInfo::new(state.id, peer));
    app.clients.insert(state.id, info.clone());
    state.client = Some(info);
    let res = run_loop(rd, wr, &mut parser, &mut out, &mut state, &app).await;
    // Always unregister: subscriptions stop, CLIENT LIST entry removed.
    app.pubsub.remove_conn(state.id, &state.subs, &state.psubs);
    app.clients.remove(&state.id);
    res
}

async fn run_loop<S>(
    mut rd: tokio::io::ReadHalf<S>,
    mut wr: tokio::io::WriteHalf<S>,
    parser: &mut Parser,
    out: &mut BytesMut,
    state: &mut ConnState,
    app: &Arc<App>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Set when QUIT or a protocol error asks to close after flushing.
    let mut close = false;

    while !close {
        // Execute all complete frames currently buffered, then flush once.
        loop {
            match parser.next_frame() {
                Ok(Some(frame)) => {
                    if is_quit(&frame) {
                        encode(&Frame::Simple("OK".into()), out);
                        close = true;
                        break;
                    }
                    // Blocking commands run on the async path (they await);
                    // never while MULTI is active or subscribed (normal dispatch
                    // rejects them there with an error).
                    if !state.in_multi()
                        && !state.subscribed()
                        && crate::blocking::is_blocking(&frame)
                    {
                        match crate::blocking::run(app, state, &mut rd, parser, &frame).await? {
                            crate::blocking::BlockOut::Done(replies, logs) => {
                                for log in logs {
                                    app.dirty.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    let aof = app.aof.lock().unwrap().clone();
                                    if let Some(aof) = aof {
                                        if aof.policy() == daikon_persistence::FsyncPolicy::Always {
                                            if let Err(e) = aof.append_sync(log).await {
                                                tracing::error!(%e, "AOF append_sync failed");
                                            }
                                        } else {
                                            aof.append(log);
                                        }
                                    }
                                }
                                for reply in &replies {
                                    encode(reply, out);
                                }
                            }
                            crate::blocking::BlockOut::Closed => {
                                close = true;
                                break;
                            }
                        }
                        state.sync_client_info();
                        continue;
                    }
                    let (replies, logs) = crate::dispatch::execute(app, state, frame);
                    // Successful mutations bump dirty (save points) and feed
                    // the AOF journal when enabled.
                    for log in logs {
                        app.dirty.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        // Clone the handle so no mutex guard crosses the await.
                        let aof = app.aof.lock().unwrap().clone();
                        if let Some(aof) = aof {
                            if aof.policy() == daikon_persistence::FsyncPolicy::Always {
                                if let Err(e) = aof.append_sync(log).await {
                                    tracing::error!(%e, "AOF append_sync failed");
                                }
                            } else {
                                aof.append(log);
                            }
                        }
                    }
                    for reply in &replies {
                        encode(reply, out);
                    }
                    state.sync_client_info();
                }
                Ok(None) => break,
                Err(_) => {
                    // Unrecoverable framing error: reply and close.
                    encode(&Frame::Error("ERR protocol error".into()), out);
                    close = true;
                    break;
                }
            }
        }
        if !out.is_empty() {
            wr.write_all(out).await?;
            out.clear();
        }
        if close {
            break;
        }
        // Deliver queued push messages without blocking.
        let mut pushed = false;
        while let Ok(msg) = state.rx.try_recv() {
            encode_push(&msg, out);
            pushed = true;
        }
        if pushed {
            wr.write_all(out).await?;
            out.clear();
        }
        // Need more data. read_buf fills only existing spare capacity and
        // returns 0 when the buffer is full — reserve so a full buffer is
        // never mistaken for EOF.
        parser.buffer_mut().reserve(16 * 1024);
        tokio::select! {
            res = rd.read_buf(parser.buffer_mut()) => {
                if res? == 0 {
                    break; // client closed
                }
            }
            msg = state.rx.recv() => {
                match msg {
                    Some(m) => {
                        encode_push(&m, out);
                        wr.write_all(out).await?;
                        out.clear();
                    }
                    None => break, // broker gone (never in practice)
                }
            }
        }
    }

    Ok(())
}
