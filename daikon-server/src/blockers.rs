//! Waker registry for blocking commands (BLPOP/BRPOP/BLMOVE/BZPOP/XREAD BLOCK).
//!
//! A blocked connection registers a oneshot waiter per key *before* its final
//! pop attempt, so no wake-up can be missed: a push either lands before the
//! pop (fast path hits) or after registration (wake fires). Spurious wakes
//! are harmless — the waiter always re-pops and re-registers.

use bytes::Bytes;
use dashmap::DashMap;
use std::collections::VecDeque;
use tokio::sync::oneshot;

#[derive(Debug)]
pub struct Waiter {
    pub conn: u64,
    pub tx: oneshot::Sender<()>,
}

/// Key namespace so a list waiter never fires for a stream push on the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitKind {
    List,
    ZSet,
    Stream,
}

#[derive(Debug, Default)]
pub struct Blockers {
    map: DashMap<(WaitKind, Bytes), VecDeque<Waiter>>,
}

impl Blockers {
    /// Register a waiter; returns the wake channel. Call BEFORE the final pop attempt.
    pub fn wait(&self, kind: WaitKind, conn: u64, key: &Bytes) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        self.map
            .entry((kind, key.clone()))
            .or_default()
            .push_back(Waiter { conn, tx });
        rx
    }

    /// Remove all waiters of a connection on a key (all exit paths must call this).
    pub fn unwait(&self, kind: WaitKind, conn: u64, key: &Bytes) {
        let k = (kind, key.clone());
        if let Some(mut v) = self.map.get_mut(&k) {
            v.retain(|w| w.conn != conn);
            if v.is_empty() {
                drop(v);
                self.map.remove(&k);
            }
        }
    }

    /// Wake up to `n` live waiters (FIFO). Returns woken count.
    pub fn wake(&self, kind: WaitKind, key: &Bytes, mut n: usize) -> usize {
        let k = (kind, key.clone());
        let Some(mut v) = self.map.get_mut(&k) else {
            return 0;
        };
        // Drop dead receivers first so slots aren't wasted on them.
        v.retain(|w| !w.tx.is_closed());
        let mut woken = 0;
        while n > 0 {
            match v.pop_front() {
                Some(w) => {
                    // Receiver is live (checked above); send can't fail spuriously.
                    let _ = w.tx.send(());
                    woken += 1;
                    n -= 1;
                }
                None => break,
            }
        }
        if v.is_empty() {
            drop(v);
            self.map.remove(&k);
        }
        woken
    }

    #[cfg(test)]
    fn registered(&self, kind: WaitKind, key: &[u8]) -> usize {
        self.map
            .get(&(kind, Bytes::copy_from_slice(key)))
            .map(|v| v.len())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_fifo_and_cleanup() {
        let b = Blockers::default();
        let k = Bytes::from_static(b"l");
        let mut rx1 = b.wait(WaitKind::List, 1, &k);
        let mut rx2 = b.wait(WaitKind::List, 2, &k);
        assert_eq!(b.registered(WaitKind::List, b"l"), 2);
        assert_eq!(b.wake(WaitKind::List, &k, 1), 1);
        assert!(rx1.try_recv().is_ok());
        assert!(rx2.try_recv().is_err());
        assert_eq!(b.registered(WaitKind::List, b"l"), 1);
        b.unwait(WaitKind::List, 2, &k);
        assert_eq!(b.registered(WaitKind::List, b"l"), 0);
        // namespaces don't cross-fire
        let _rx = b.wait(WaitKind::Stream, 9, &k);
        assert_eq!(b.wake(WaitKind::List, &k, 10), 0);
        assert_eq!(b.wake(WaitKind::Stream, &k, 10), 1);
    }

    #[test]
    fn dead_receivers_pruned() {
        let b = Blockers::default();
        let k = Bytes::from_static(b"l");
        let rx = b.wait(WaitKind::List, 1, &k);
        drop(rx);
        assert_eq!(b.wake(WaitKind::List, &k, 10), 0);
        assert_eq!(b.registered(WaitKind::List, b"l"), 0);
    }
}
