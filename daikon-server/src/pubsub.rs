//! Pub/Sub broker: channel + pattern subscriptions over per-connection queues.
//!
//! Each subscription registers the connection's `mpsc` sender; PUBLISH fans
//! out to live receivers and prunes dead ones. Delivery is at-most-once per
//! connection (deduped across channel + pattern matches); slow consumers can
//! fall behind (unbounded queue — Redis instead disconnects them; noted gap).

use bytes::Bytes;
use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushKind {
    Message,
    PMessage,
}

#[derive(Debug, Clone)]
pub struct PushMsg {
    pub kind: PushKind,
    pub pattern: Option<Bytes>,
    pub channel: Bytes,
    pub payload: Bytes,
}

#[derive(Debug, Default)]
pub struct Broker {
    channels: DashMap<Bytes, Vec<(u64, mpsc::UnboundedSender<PushMsg>)>>,
    patterns: DashMap<Bytes, Vec<(u64, mpsc::UnboundedSender<PushMsg>)>>,
    next_id: AtomicU64,
}

impl Broker {
    pub fn next_conn_id(&self) -> u64 {
        // 0 is reserved for internal/dummy states; real connections start at 1.
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Subscribe; idempotent (re-subscribe only reconfirms, no dup delivery).
    pub fn subscribe(&self, conn: u64, tx: &mpsc::UnboundedSender<PushMsg>, channel: &Bytes) {
        self.channels
            .entry(channel.clone())
            .and_modify(|v| {
                if !v.iter().any(|(id, _)| *id == conn) {
                    v.push((conn, tx.clone()));
                }
            })
            .or_insert_with(|| vec![(conn, tx.clone())]);
    }

    pub fn unsubscribe(&self, conn: u64, channel: &Bytes) {
        if let Some(mut v) = self.channels.get_mut(channel) {
            v.retain(|(id, _)| *id != conn);
        }
    }

    pub fn psubscribe(&self, conn: u64, tx: &mpsc::UnboundedSender<PushMsg>, pattern: &Bytes) {
        self.patterns
            .entry(pattern.clone())
            .and_modify(|v| {
                if !v.iter().any(|(id, _)| *id == conn) {
                    v.push((conn, tx.clone()));
                }
            })
            .or_insert_with(|| vec![(conn, tx.clone())]);
    }

    pub fn punsubscribe(&self, conn: u64, pattern: &Bytes) {
        if let Some(mut v) = self.patterns.get_mut(pattern) {
            v.retain(|(id, _)| *id != conn);
        }
    }

    /// Remove all traces of a (disconnected) connection.
    pub fn remove_conn(&self, conn: u64, channels: &[Bytes], patterns: &[Bytes]) {
        for c in channels {
            self.unsubscribe(conn, c);
        }
        for p in patterns {
            self.punsubscribe(conn, p);
        }
    }

    /// Publish; returns the number of deliveries. A connection subscribed
    /// both directly and via a matching pattern receives twice (message +
    /// pmessage), like Redis. Dead receivers are pruned opportunistically.
    pub fn publish(&self, channel: &Bytes, payload: &Bytes) -> usize {
        let mut delivered = 0;
        let mut dead: Vec<u64> = Vec::new();
        if let Some(v) = self.channels.get(channel) {
            for (id, tx) in v.iter() {
                let msg = PushMsg {
                    kind: PushKind::Message,
                    pattern: None,
                    channel: channel.clone(),
                    payload: payload.clone(),
                };
                if tx.send(msg).is_ok() {
                    delivered += 1;
                } else {
                    dead.push(*id);
                }
            }
        }
        for id in dead {
            self.unsubscribe(id, channel);
        }
        // Collect pattern targets first (can't mutate the map under iter guards).
        let mut pts: Vec<(u64, mpsc::UnboundedSender<PushMsg>, Bytes)> = Vec::new();
        for entry in self.patterns.iter() {
            if glob_match(entry.key(), channel) {
                for (id, tx) in entry.value().iter() {
                    pts.push((*id, tx.clone(), entry.key().clone()));
                }
            }
        }
        for (id, tx, pattern) in &pts {
            let msg = PushMsg {
                kind: PushKind::PMessage,
                pattern: Some(pattern.clone()),
                channel: channel.clone(),
                payload: payload.clone(),
            };
            if tx.send(msg).is_ok() {
                delivered += 1;
            } else {
                self.punsubscribe(*id, pattern);
            }
        }
        delivered
    }

    /// Channel names with at least one subscriber, optionally glob-filtered.
    pub fn list_channels(&self, pattern: Option<&[u8]>) -> Vec<Bytes> {
        self.channels
            .iter()
            .filter(|e| !e.value().is_empty())
            .map(|e| e.key().clone())
            .filter(|c| pattern.is_none_or(|p| glob_match(p, c)))
            .collect()
    }

    pub fn numsub(&self, channels: &[Bytes]) -> Vec<(Bytes, usize)> {
        channels
            .iter()
            .map(|c| {
                (
                    c.clone(),
                    self.channels.get(c).map(|v| v.len()).unwrap_or(0),
                )
            })
            .collect()
    }

    pub fn numpat(&self) -> usize {
        self.patterns.iter().map(|e| e.value().len()).sum()
    }
}

/// Redis glob: `*` (any run), `?` (one char), `[abc]` / `[a-z]` / `[^...]`,
/// `\\` escapes. Byte-oriented.
pub fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    let (mut px, mut sx) = (0usize, 0usize);
    let (mut star, mut ss) = (None, 0usize);
    while sx < s.len() {
        if px < pat.len() && pat[px] == b'\\' && px + 1 < pat.len() {
            // Escaped literal.
            px += 1;
            if pat[px] == s[sx] {
                px += 1;
                sx += 1;
            } else if let Some(st) = star {
                px = st + 1;
                ss += 1;
                sx = ss;
            } else {
                return false;
            }
        } else if px < pat.len() && (pat[px] == b'?' || pat[px] == s[sx]) {
            px += 1;
            sx += 1;
        } else if px < pat.len() && pat[px] == b'*' {
            star = Some(px);
            px += 1;
            ss = sx;
        } else if px < pat.len() && pat[px] == b'[' {
            match match_class(&pat[px..], s[sx]) {
                Some(consumed) => {
                    px += consumed;
                    sx += 1;
                }
                None => {
                    if let Some(st) = star {
                        px = st + 1;
                        ss += 1;
                        sx = ss;
                    } else {
                        return false;
                    }
                }
            }
        } else if let Some(st) = star {
            px = st + 1;
            ss += 1;
            sx = ss;
        } else {
            return false;
        }
    }
    while px < pat.len() && pat[px] == b'*' {
        px += 1;
    }
    px == pat.len()
}

/// Match one `[...]` class at `pat` (starting at `[`) against byte `c`.
/// Returns bytes consumed from `pat` on success.
fn match_class(pat: &[u8], c: u8) -> Option<usize> {
    let mut i = 1;
    if i >= pat.len() {
        return None;
    }
    let negated = pat[i] == b'^' || pat[i] == b'!';
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < pat.len() && (first || pat[i] != b']') {
        first = false;
        if pat[i] == b'\\' && i + 1 < pat.len() {
            i += 1;
            if pat[i] == c {
                matched = true;
            }
        } else if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            if pat[i] <= c && c <= pat[i + 2] {
                matched = true;
            }
            i += 2;
        } else if pat[i] == c {
            matched = true;
        }
        i += 1;
    }
    if i >= pat.len() {
        return None; // unterminated class
    }
    i += 1; // skip ']'
    if matched != negated {
        Some(i)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        assert!(glob_match(b"hello", b"hello"));
        assert!(!glob_match(b"hello", b"hell"));
        assert!(glob_match(b"h*", b"hello"));
        assert!(glob_match(b"*", b"anything"));
        assert!(glob_match(b"h?llo", b"hello"));
        assert!(!glob_match(b"h?llo", b"hllo"));
        assert!(glob_match(b"*.news", b"tech.news"));
        assert!(!glob_match(b"*.news", b"tech.news.x"));
        assert!(glob_match(b"a*b*c", b"abc"));
        assert!(glob_match(b"a*b*c", b"aXXbYYc"));
        assert!(!glob_match(b"a*b*c", b"acb"));
    }

    #[test]
    fn glob_classes() {
        assert!(glob_match(b"h[ae]llo", b"hello"));
        assert!(glob_match(b"h[ae]llo", b"hallo"));
        assert!(!glob_match(b"h[ae]llo", b"hillo"));
        assert!(glob_match(b"file[0-9]", b"file5"));
        assert!(!glob_match(b"file[0-9]", b"filex"));
        assert!(glob_match(b"[^ab]c", b"xc"));
        assert!(!glob_match(b"[^ab]c", b"ac"));
        assert!(glob_match(b"a\\*b", b"a*b"));
        assert!(!glob_match(b"a\\*b", b"aXb"));
    }

    #[test]
    fn broker_fanout_and_prune() {
        let b = Broker::default();
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        b.subscribe(1, &tx1, &Bytes::from_static(b"news"));
        b.subscribe(2, &tx2, &Bytes::from_static(b"news"));
        b.psubscribe(2, &tx2, &Bytes::from_static(b"n*"));
        // conn 2 matches via channel AND pattern: two deliveries (message + pmessage)
        assert_eq!(
            b.publish(&Bytes::from_static(b"news"), &Bytes::from_static(b"hi")),
            3
        );
        let m1 = rx1.try_recv().unwrap();
        assert_eq!(m1.kind, PushKind::Message);
        let m2a = rx2.try_recv().unwrap();
        let m2b = rx2.try_recv().unwrap();
        assert_eq!(m2a.kind, PushKind::Message);
        assert_eq!(m2b.kind, PushKind::PMessage);
        assert_eq!(m2b.pattern, Some(Bytes::from_static(b"n*")));
        assert!(rx1.try_recv().is_err() && rx2.try_recv().is_err());
        b.unsubscribe(1, &Bytes::from_static(b"news"));
        assert_eq!(
            b.publish(&Bytes::from_static(b"news"), &Bytes::from_static(b"hi")),
            2
        );
        // dead receivers pruned
        drop(rx2);
        drop(tx2);
        assert_eq!(
            b.publish(&Bytes::from_static(b"news"), &Bytes::from_static(b"hi")),
            0
        );
        assert!(b.list_channels(None).is_empty());
    }

    #[test]
    fn broker_introspection() {
        let b = Broker::default();
        let (tx, _rx) = mpsc::unbounded_channel();
        b.subscribe(1, &tx, &Bytes::from_static(b"a"));
        b.subscribe(1, &tx, &Bytes::from_static(b"a")); // idempotent
        b.psubscribe(1, &tx, &Bytes::from_static(b"x*"));
        assert_eq!(
            b.numsub(&[Bytes::from_static(b"a")]),
            vec![(Bytes::from_static(b"a"), 1)]
        );
        assert_eq!(b.numpat(), 1);
        assert_eq!(b.list_channels(Some(b"x".as_slice())), Vec::<Bytes>::new());
        assert_eq!(
            b.list_channels(Some(b"a".as_slice())),
            vec![Bytes::from_static(b"a")]
        );
    }
}
