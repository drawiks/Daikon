use crate::app::App;
use bytes::BytesMut;
use daikon_protocol::{encode, Frame, Parser};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Per-connection loop: read frames, execute, write responses.
/// Pipelining works naturally: multiple frames per read batch produce
/// multiple responses written in one syscall.
pub async fn run(mut socket: tokio::net::TcpStream, app: Arc<App>) -> std::io::Result<()> {
    socket.set_nodelay(true).ok();
    let mut parser = Parser::new();
    let (mut rd, mut wr) = socket.split();
    let mut out = BytesMut::with_capacity(16 * 1024);

    loop {
        // Execute all complete frames currently buffered, then flush once.
        loop {
            match parser.next_frame() {
                Ok(Some(frame)) => {
                    let (reply, log) = crate::dispatch::execute(&app, frame);
                    // Successful mutations bump dirty (save points) and feed
                    // the AOF journal when enabled.
                    if let Some(log) = log {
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
                    encode(&reply, &mut out);
                }
                Ok(None) => break,
                Err(_) => {
                    // Unrecoverable framing error: reply and close.
                    encode(&Frame::Error("ERR protocol error".into()), &mut out);
                    let _ = wr.write_all(&out).await;
                    return Ok(());
                }
            }
        }
        if !out.is_empty() {
            wr.write_all(&out).await?;
            out.clear();
        }
        // Need more data. read_buf fills only existing spare capacity and
        // returns 0 when the buffer is full — reserve so a full buffer is
        // never mistaken for EOF.
        parser.buffer_mut().reserve(16 * 1024);
        let read = rd.read_buf(parser.buffer_mut()).await?;
        if read == 0 {
            return Ok(()); // client closed
        }
    }
}
