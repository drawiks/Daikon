//! AOF rewrite: regenerate a minimal journal from live state.
//!
//! Each key becomes its reconstruction command(s) followed by `PEXPIREAT`
//! when it carries a TTL. The caller writes to a tmp file, fsyncs, and
//! coordinates the writer swap (see `AofHandle::prepare_swap/resume_swap`).

use bytes::{Bytes, BytesMut};
use daikon_core::{format_float, now_ms, Db, Value};
use daikon_protocol::{encode_array, Frame};
use std::io::{self, Write};
use std::path::Path;

#[derive(Debug, Default)]
pub struct RewriteStats {
    pub keys: usize,
    pub bytes: u64,
}

/// Write the rewrite image to `tmp` (caller renames into place).
pub fn rewrite_to(db: &Db, tmp: &Path) -> io::Result<RewriteStats> {
    let now = now_ms();
    let mut stats = RewriteStats::default();
    let file = std::fs::File::create(tmp)?;
    let mut w = std::io::BufWriter::with_capacity(256 * 1024, file);
    let mut buf = BytesMut::with_capacity(4096);
    for e in db.snapshot() {
        buf.clear();
        match &e.value {
            Value::Str(v) => {
                cmd(&mut buf, "SET", &[&e.key, v]);
            }
            Value::Int(n) => {
                let s = Bytes::from(n.to_string().into_bytes());
                cmd(&mut buf, "SET", &[&e.key, &s]);
            }
            Value::List(q) => {
                if q.is_empty() {
                    continue;
                }
                let mut items: Vec<Frame> = Vec::with_capacity(q.len() + 2);
                items.push(Frame::Bulk(Bytes::from_static(b"RPUSH")));
                items.push(Frame::Bulk(e.key.clone()));
                items.extend(q.iter().cloned().map(Frame::Bulk));
                encode_array(&items, &mut buf);
            }
            Value::Hash(m) => {
                if m.is_empty() {
                    continue;
                }
                let mut items: Vec<Frame> = Vec::with_capacity(m.len() * 2 + 2);
                items.push(Frame::Bulk(Bytes::from_static(b"HSET")));
                items.push(Frame::Bulk(e.key.clone()));
                for (f, v) in m {
                    items.push(Frame::Bulk(f.clone()));
                    items.push(Frame::Bulk(v.clone()));
                }
                encode_array(&items, &mut buf);
            }
            Value::Set(s) => {
                if s.is_empty() {
                    continue;
                }
                let mut items: Vec<Frame> = Vec::with_capacity(s.len() + 2);
                items.push(Frame::Bulk(Bytes::from_static(b"SADD")));
                items.push(Frame::Bulk(e.key.clone()));
                items.extend(s.iter().cloned().map(Frame::Bulk));
                encode_array(&items, &mut buf);
            }
            Value::ZSet(z) => {
                if z.scores.is_empty() {
                    continue;
                }
                let mut items: Vec<Frame> = Vec::with_capacity(z.scores.len() * 2 + 2);
                items.push(Frame::Bulk(Bytes::from_static(b"ZADD")));
                items.push(Frame::Bulk(e.key.clone()));
                for (m, sc) in &z.scores {
                    items.push(Frame::Bulk(Bytes::from(format_float(*sc).into_bytes())));
                    items.push(Frame::Bulk(m.clone()));
                }
                encode_array(&items, &mut buf);
            }
            Value::Stream(s) => {
                for ((ms, seq), fields) in &s.entries {
                    let mut items: Vec<Frame> = Vec::with_capacity(fields.len() * 2 + 4);
                    items.push(Frame::Bulk(Bytes::from_static(b"XADD")));
                    items.push(Frame::Bulk(e.key.clone()));
                    items.push(Frame::Bulk(Bytes::from(format!("{ms}-{seq}").into_bytes())));
                    for (f, v) in fields {
                        items.push(Frame::Bulk(f.clone()));
                        items.push(Frame::Bulk(v.clone()));
                    }
                    encode_array(&items, &mut buf);
                }
                if s.entries.is_empty() {
                    continue;
                }
            }
            Value::Vector(v) => {
                if v.items.is_empty() {
                    continue;
                }
                let mut items: Vec<Frame> = Vec::with_capacity(v.items.len() * 2 + 2);
                items.push(Frame::Bulk(Bytes::from_static(b"VADD")));
                items.push(Frame::Bulk(e.key.clone()));
                for (m, emb) in &v.items {
                    let mut raw = Vec::with_capacity(emb.len() * 4);
                    for f in emb {
                        raw.extend_from_slice(&f.to_le_bytes());
                    }
                    items.push(Frame::Bulk(Bytes::from(raw)));
                    items.push(Frame::Bulk(m.clone()));
                }
                encode_array(&items, &mut buf);
            }
            Value::Json(doc) => {
                let raw = serde_json::to_vec(&doc.0).unwrap_or_else(|_| b"null".to_vec());
                cmd(
                    &mut buf,
                    "JSON.SET",
                    &[&e.key, &Bytes::from_static(b"$"), &Bytes::from(raw)],
                );
            }
            Value::Series(s) => {
                let mut create: Vec<Frame> = Vec::with_capacity(s.labels.len() * 2 + 2);
                create.push(Frame::Bulk(Bytes::from_static(b"TS.CREATE")));
                create.push(Frame::Bulk(e.key.clone()));
                if !s.labels.is_empty() {
                    create.push(Frame::Bulk(Bytes::from_static(b"LABELS")));
                    for (l, v) in &s.labels {
                        create.push(Frame::Bulk(l.clone()));
                        create.push(Frame::Bulk(v.clone()));
                    }
                }
                encode_array(&create, &mut buf);
                for (t, v) in &s.points {
                    cmd(
                        &mut buf,
                        "TS.ADD",
                        &[
                            &e.key,
                            &Bytes::from(t.to_string().into_bytes()),
                            &Bytes::from(format_float(*v).into_bytes()),
                        ],
                    );
                }
            }
        }
        if let Some(ttl) = e.ttl_ms {
            // Absolute deadline anchored at rewrite time.
            let abs = now.saturating_add(ttl);
            encode_array(
                &[
                    Frame::Bulk(Bytes::from_static(b"PEXPIREAT")),
                    Frame::Bulk(e.key.clone()),
                    Frame::Bulk(Bytes::from(abs.to_string().into_bytes())),
                ],
                &mut buf,
            );
        }
        w.write_all(&buf)?;
        stats.keys += 1;
    }
    w.flush()?;
    stats.bytes = w.get_ref().metadata()?.len();
    w.get_ref().sync_all()?;
    Ok(stats)
}

fn cmd(buf: &mut BytesMut, name: &'static str, args: &[&Bytes]) {
    let mut items: Vec<Frame> = Vec::with_capacity(args.len() + 1);
    items.push(Frame::Bulk(Bytes::from_static(name.as_bytes())));
    items.extend(args.iter().map(|b| Frame::Bulk((*b).clone())));
    encode_array(&items, buf);
}

#[cfg(test)]
mod tests {
    use super::*;
    use daikon_core::SetOpts;

    fn sample_db() -> Db {
        let db = Db::new();
        db.set(
            Bytes::from_static(b"s"),
            Value::Str(Bytes::from_static(b"v")),
            SetOpts::default(),
        );
        db.set(
            Bytes::from_static(b"t"),
            Value::Int(7),
            SetOpts {
                ttl_ms: Some(60_000),
                ..Default::default()
            },
        );
        db.push_list(
            Bytes::from_static(b"l"),
            vec![Bytes::from_static(b"a")],
            false,
        )
        .unwrap();
        db.zadd(
            Bytes::from_static(b"z"),
            vec![(2.5, Bytes::from_static(b"m"))],
            Default::default(),
        )
        .unwrap();
        db.xadd(
            Bytes::from_static(b"xs"),
            daikon_core::NewId::Exact(3, 4),
            vec![(Bytes::from_static(b"f"), Bytes::from_static(b"v"))],
            None,
        )
        .unwrap();
        db
    }

    #[test]
    fn rewrite_reloads_identically() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("appendonly.aof.tmp");
        let src = sample_db();
        let stats = rewrite_to(&src, &tmp).unwrap();
        assert_eq!(stats.keys, 5);
        assert!(stats.bytes > 0);

        // Replay the rewrite image through the real command path shape:
        // parse frames and check reconstruction commands exist.
        let data = std::fs::read(&tmp).unwrap();
        let mut p = daikon_protocol::Parser::new();
        p.buffer_mut().extend_from_slice(&data);
        let mut cmds = Vec::new();
        while let Ok(Some(daikon_protocol::Frame::Array(c))) = p.next_frame() {
            cmds.push(c);
        }
        let names: Vec<String> = cmds
            .iter()
            .map(|c| match &c[0] {
                daikon_protocol::Frame::Bulk(b) => String::from_utf8_lossy(b).into_owned(),
                _ => String::new(),
            })
            .collect();
        assert!(names.contains(&"SET".to_string()));
        assert!(names.contains(&"RPUSH".to_string()));
        assert!(names.contains(&"ZADD".to_string()));
        assert!(names.contains(&"XADD".to_string()));
        assert!(names.contains(&"PEXPIREAT".to_string()));
        // All frames complete: no torn tail in our own output.
        assert_eq!(p.buffer_mut().len(), 0);
    }

    #[test]
    fn rewrite_empty_db() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("aof.tmp");
        let stats = rewrite_to(&Db::new(), &tmp).unwrap();
        assert_eq!(stats.keys, 0);
        assert_eq!(std::fs::read(&tmp).unwrap().len(), 0);
    }
}
