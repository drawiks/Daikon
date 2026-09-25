//! Per-connection session state: subscriptions (4a), transaction queue (4b).

use bytes::Bytes;
use daikon_protocol::Frame;
use tokio::sync::mpsc;

use crate::pubsub::PushMsg;

/// State owned by one connection task.
pub struct ConnState {
    pub id: u64,
    /// Remote peer address (for CLIENT LIST / SLOWLOG).
    pub peer: String,
    /// Selected database index (SELECT); single shared DB underneath.
    pub db_index: u64,
    /// Registered client info (None for internal sessions: replay, Lua dummy).
    pub client: Option<std::sync::Arc<crate::app::ClientInfo>>,
    /// Authenticated user (None = default user, resolved per command).
    pub user: Option<std::sync::Arc<crate::acl::AclUser>>,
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
            peer: String::new(),
            db_index: 0,
            client: None,
            user: None,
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

    /// Mirror sub/multi counters into the shared ClientInfo (CLIENT LIST).
    /// Cheap atomic stores; called once per executed command.
    pub fn sync_client_info(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        if let Some(c) = self.client.as_ref() {
            c.subs.store(self.subs.len() as u64, Relaxed);
            c.psubs.store(self.psubs.len() as u64, Relaxed);
            c.multi.store(
                self.txn_queue
                    .as_ref()
                    .map(|q| q.len() as i64)
                    .unwrap_or(-1),
                Relaxed,
            );
        }
    }
}
