//! Per-connection session state: subscriptions (4a), transaction queue (4b).

use bytes::Bytes;
use daikon_protocol::Frame;
use tokio::sync::mpsc;

use crate::pubsub::PushMsg;

/// State owned by one connection task.
pub struct ConnState {
    pub id: u64,
    pub subs: Vec<Bytes>,
    pub psubs: Vec<Bytes>,
    pub tx: mpsc::UnboundedSender<PushMsg>,
    pub rx: mpsc::UnboundedReceiver<PushMsg>,
    /// Queued frames while MULTI is active (4b).
    pub txn_queue: Option<Vec<Vec<Frame>>>,
    /// Transaction marked dirty (unknown command queued) → EXEC aborts.
    pub txn_dirty: bool,
    /// WATCH fingerprints: (key, value-hash + has-ttl, None when missing).
    pub watched: Vec<(Bytes, Option<(u64, bool)>)>,
}

impl ConnState {
    pub fn new(id: u64) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            id,
            subs: Vec::new(),
            psubs: Vec::new(),
            tx,
            rx,
            txn_queue: None,
            txn_dirty: false,
            watched: Vec::new(),
        }
    }

    pub fn sub_count(&self) -> usize {
        self.subs.len() + self.psubs.len()
    }

    pub fn subscribed(&self) -> bool {
        !self.subs.is_empty() || !self.psubs.is_empty()
    }

    pub fn in_multi(&self) -> bool {
        self.txn_queue.is_some()
    }
}
