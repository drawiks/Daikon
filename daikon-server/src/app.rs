//! Server runtime: shared store, connection tasks, background jobs.

use crate::config::Config;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

pub struct App {
    pub db: daikon_core::Db,
    pub cfg: Config,
    /// Mutating commands since last successful save (save-points + INFO).
    pub dirty: AtomicU64,
    /// Unix seconds of last successful save (LASTSAVE).
    pub last_save: AtomicU64,
    pub bgsave_running: AtomicBool,
    pub bgrewrite_running: AtomicBool,
    /// AOF size at last rewrite/startup (auto-rewrite baseline).
    pub aof_base_size: AtomicU64,
    /// AOF journal handle (None when appendonly is off). Set once at startup.
    pub aof: std::sync::Mutex<Option<daikon_persistence::AofHandle>>,
    /// Pub/Sub broker (channels + patterns).
    pub pubsub: crate::pubsub::Broker,
    /// Named users for ACL (default user always present).
    pub users: dashmap::DashMap<String, std::sync::Arc<crate::acl::AclUser>>,
    /// Lua script cache: sha1-hex -> source.
    pub scripts: crate::scripting::ScriptCache,
    /// Waker registry for blocking commands.
    pub blockers: crate::blockers::Blockers,
    /// Shared for commands, exclusive for EXEC/EVAL; no guard crosses an await.
    pub atomic_lock: parking_lot::RwLock<()>,
    /// Total commands executed (INFO stats).
    pub total_commands: AtomicU64,
    /// Slow command log.
    pub slowlog: SlowLog,
    /// Connected clients registry (CLIENT LIST).
    pub clients: dashmap::DashMap<u64, std::sync::Arc<ClientInfo>>,
    /// Memory cap in bytes, 0 = unlimited (CONFIG GET/SET maxmemory).
    pub maxmemory: AtomicU64,
    /// Eviction policy discriminant (see EvictionPolicy order below).
    pub maxmemory_policy: AtomicU64,
    /// Eviction sample size (CONFIG maxmemory-samples).
    pub maxmemory_samples: AtomicU64,
    /// Instantaneous ops/sec snapshot (refreshed by the 1s cron).
    pub inst_ops: AtomicU64,
    ops_snap: AtomicU64,
    ops_snap_time: AtomicU64,
    /// Cached jemalloc `allocated` bytes (maxmemory enforcement).
    mem_allocated: AtomicU64,
    mem_sampled_ms: AtomicU64,
    /// Process baseline: allocator bytes before any data was stored.
    mem_base: u64,
    /// Cluster state (None = standalone; CLUSTER replies disabled error).
    pub cluster: Option<crate::cluster::ClusterState>,
}

/// One connected client (for CLIENT LIST).
pub struct ClientInfo {
    pub id: u64,
    pub addr: String,
    pub name: parking_lot::Mutex<String>,
    pub last_cmd_id: std::sync::atomic::AtomicU16,
    pub idle_since: AtomicU64,
    pub connected_at: u64,
    pub subs: AtomicU64,
    pub psubs: AtomicU64,
    /// Queued MULTI depth, -1 when not in a transaction.
    pub multi: std::sync::atomic::AtomicI64,
}

impl ClientInfo {
    pub fn new(id: u64, addr: String) -> Self {
        let now = now_unix();
        Self {
            id,
            addr,
            name: parking_lot::Mutex::new(String::new()),
            last_cmd_id: std::sync::atomic::AtomicU16::new(u16::MAX),
            idle_since: AtomicU64::new(now),
            connected_at: now,
            subs: AtomicU64::new(0),
            psubs: AtomicU64::new(0),
            multi: std::sync::atomic::AtomicI64::new(-1),
        }
    }

    pub fn last_cmd(&self) -> String {
        let id = self.last_cmd_id.load(std::sync::atomic::Ordering::Relaxed);
        if id == u16::MAX {
            String::new()
        } else {
            crate::commands::cmd_name(id).to_lowercase()
        }
    }
}

/// Slow command log (bounded ring).
pub struct SlowLog {
    entries: parking_lot::Mutex<std::collections::VecDeque<SlowEntry>>,
    next_id: AtomicU64,
    pub max_len: AtomicU64,
    pub slower_than: AtomicU64, // microseconds; u64::MAX = disabled
}

pub struct SlowEntry {
    pub id: u64,
    pub timestamp: u64,
    pub micros: u64,
    pub args: Vec<bytes::Bytes>,
    pub peer: String,
    pub client_name: String,
}

impl Default for SlowLog {
    fn default() -> Self {
        Self::new()
    }
}

impl SlowLog {
    pub fn new() -> Self {
        Self {
            entries: parking_lot::Mutex::new(std::collections::VecDeque::new()),
            next_id: AtomicU64::new(0),
            max_len: AtomicU64::new(128),
            slower_than: AtomicU64::new(10_000),
        }
    }

    pub fn push(
        &self,
        micros: u64,
        timestamp: u64,
        args: &[daikon_protocol::Frame],
        peer: &str,
        client_name: &str,
    ) {
        if micros < self.slower_than.load(Ordering::Relaxed) {
            return;
        }
        let max = self.max_len.load(Ordering::Relaxed) as usize;
        if max == 0 {
            return;
        }
        let mut logged: Vec<bytes::Bytes> = Vec::with_capacity(args.len().min(32));
        for f in args.iter().take(32) {
            if let daikon_protocol::Frame::Bulk(b) = f {
                logged.push(if b.len() > 128 {
                    bytes::Bytes::copy_from_slice(&b[..128])
                } else {
                    b.clone()
                });
            }
        }
        let mut entries = self.entries.lock();
        entries.push_back(SlowEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp,
            micros,
            args: logged,
            peer: peer.to_string(),
            client_name: client_name.to_string(),
        });
        while entries.len() > max {
            entries.pop_front();
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    pub fn reset(&self) {
        self.entries.lock().clear();
    }

    pub fn get(&self, count: usize) -> Vec<SlowEntry> {
        // Newest first, like Redis SLOWLOG GET.
        self.entries
            .lock()
            .iter()
            .rev()
            .take(count)
            .map(clone_entry)
            .collect()
    }
}

fn clone_entry(e: &SlowEntry) -> SlowEntry {
    SlowEntry {
        id: e.id,
        timestamp: e.timestamp,
        micros: e.micros,
        args: e.args.clone(),
        peer: e.peer.clone(),
        client_name: e.client_name.clone(),
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds since process start (INFO uptime).
pub fn uptime_secs() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<u64> = OnceLock::new();
    now_unix() - *START.get_or_init(now_unix)
}

/// Parse cluster topology when enabled (fail-closed on bad config).
fn build_cluster(cfg: &Config) -> Option<crate::cluster::ClusterState> {
    if !cfg.cluster_enabled {
        return None;
    }
    let owned = crate::cluster::parse_ranges(&cfg.cluster_slots)
        .unwrap_or_else(|e| panic!("invalid cluster-slots: {e}"));
    let peers = crate::cluster::parse_peers(&cfg.cluster_peers)
        .unwrap_or_else(|e| panic!("invalid cluster-peers: {e}"));
    let announce_ip = if cfg.cluster_announce_ip.is_empty() {
        cfg.bind.clone()
    } else {
        cfg.cluster_announce_ip.clone()
    };
    Some(crate::cluster::ClusterState {
        id: crate::cluster::node_id(cfg),
        announce_ip,
        announce_port: cfg.port,
        owned,
        peers,
    })
}

pub fn build_app(cfg: Config) -> Arc<App> {
    let maxmemory = crate::config::parse_mem_size(&cfg.maxmemory).unwrap_or_else(|| {
        tracing::warn!("invalid maxmemory '{}', using 0 (unlimited)", cfg.maxmemory);
        0
    });
    let policy = daikon_core::EvictionPolicy::parse(&cfg.maxmemory_policy).unwrap_or_else(|| {
        tracing::warn!(
            "invalid maxmemory-policy '{}', using noeviction",
            cfg.maxmemory_policy
        );
        daikon_core::EvictionPolicy::NoEviction
    });
    let app = Arc::new(App {
        db: daikon_core::Db::new(),
        cluster: build_cluster(&cfg),
        cfg,
        dirty: AtomicU64::new(0),
        last_save: AtomicU64::new(now_unix()),
        bgsave_running: AtomicBool::new(false),
        bgrewrite_running: AtomicBool::new(false),
        aof_base_size: AtomicU64::new(0),
        aof: std::sync::Mutex::new(None),
        pubsub: crate::pubsub::Broker::default(),
        users: dashmap::DashMap::new(),
        scripts: crate::scripting::ScriptCache::default(),
        blockers: crate::blockers::Blockers::default(),
        atomic_lock: parking_lot::RwLock::new(()),
        total_commands: AtomicU64::new(0),
        slowlog: SlowLog::new(),
        clients: dashmap::DashMap::new(),
        maxmemory: AtomicU64::new(maxmemory),
        maxmemory_policy: AtomicU64::new(policy.discriminant()),
        maxmemory_samples: AtomicU64::new(5),
        inst_ops: AtomicU64::new(0),
        ops_snap: AtomicU64::new(0),
        ops_snap_time: AtomicU64::new(now_unix() * 1000),
        mem_allocated: AtomicU64::new(0),
        mem_sampled_ms: AtomicU64::new(0),
        mem_base: crate::memory::allocated(),
    });
    // Default open user (Redis-compatible when nothing is configured).
    app.users.insert(
        "default".to_string(),
        std::sync::Arc::new(crate::acl::AclUser::default_open()),
    );
    // Optional aclfile (fail-closed on parse errors).
    if !app.cfg.aclfile.is_empty() {
        match crate::acl::load_aclfile(&app.cfg.aclfile) {
            Ok(users) => {
                for (name, user) in users {
                    app.users.insert(name, user);
                }
                tracing::info!("loaded ACL file");
            }
            Err(e) => {
                tracing::error!("fatal: {e}");
                panic!("invalid aclfile: {e}");
            }
        }
    }
    // `requirepass` wins over the aclfile for the default user (explicit
    // operator intent beats file content).
    if !app.cfg.requirepass.is_empty() {
        let hash = crate::acl::sha256(app.cfg.requirepass.as_bytes());
        if let Some(mut u) = app.users.get_mut("default") {
            let mut next = (**u).clone();
            next.nopass = false;
            next.pass_hashes = vec![hash];
            *u = std::sync::Arc::new(next);
        }
    };
    app.db
        .lfu_log_factor
        .store(app.cfg.lfu_log_factor, Ordering::Relaxed);
    app.db
        .lfu_decay_minutes
        .store(app.cfg.lfu_decay_time, Ordering::Relaxed);
    app.slowlog
        .max_len
        .store(app.cfg.slowlog_max_len, Ordering::Relaxed);
    app.slowlog.slower_than.store(
        if app.cfg.slowlog_log_slower_than < 0 {
            u64::MAX
        } else {
            app.cfg.slowlog_log_slower_than as u64
        },
        Ordering::Relaxed,
    );
    app.maxmemory_samples
        .store(app.cfg.maxmemory_samples, Ordering::Relaxed);
    app
}

impl App {
    pub fn rdb_path(&self) -> std::path::PathBuf {
        self.cfg.rdb_path()
    }

    /// Allocator bytes, refreshed at most every 10 ms on the hot path.
    pub fn mem_used(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        let now = daikon_core::now_ms();
        let last = self.mem_sampled_ms.load(Relaxed);
        if now.saturating_sub(last) >= 10
            && self
                .mem_sampled_ms
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_ok()
        {
            let v = crate::memory::allocated().saturating_sub(self.mem_base);
            self.mem_allocated.store(v, Relaxed);
            v
        } else {
            self.mem_allocated.load(Relaxed)
        }
    }

    /// Allocator bytes at startup (process baseline).
    pub fn mem_base(&self) -> u64 {
        self.mem_base
    }

    /// Unthrottled allocator read (eviction loop, stats).
    pub fn mem_used_fresh(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        let v = crate::memory::allocated().saturating_sub(self.mem_base);
        self.mem_allocated.store(v, Relaxed);
        self.mem_sampled_ms.store(daikon_core::now_ms(), Relaxed);
        v
    }

    /// Trigger a background save. Returns false if one is already running.
    /// Only dirt accrued before the snapshot started is cleared on completion.
    pub fn start_bgsave(self: &Arc<Self>) -> bool {
        if self.bgsave_running.swap(true, Ordering::SeqCst) {
            return false;
        }
        let app = self.clone();
        tokio::spawn(async move {
            let dirty_at_start = app.dirty.load(Ordering::Relaxed);
            let path = app.rdb_path();
            let worker = app.clone();
            let res =
                tokio::task::spawn_blocking(move || daikon_persistence::save(&worker.db, &path))
                    .await;
            match res {
                Ok(Ok(stats)) => {
                    app.last_save.store(now_unix(), Ordering::Relaxed);
                    let _ = app
                        .dirty
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |d| {
                            Some(d.saturating_sub(dirty_at_start))
                        });
                    tracing::info!(keys = stats.keys, bytes = stats.bytes, "BGSAVE complete");
                }
                Ok(Err(e)) => tracing::error!(%e, "BGSAVE failed"),
                Err(e) => tracing::error!(%e, "BGSAVE task failed"),
            }
            app.bgsave_running.store(false, Ordering::SeqCst);
        });
        true
    }

    /// Trigger a background AOF rewrite. Returns false if one is already running.
    pub fn start_bgrewrite(self: &Arc<Self>) -> bool {
        if self.bgrewrite_running.swap(true, Ordering::SeqCst) {
            return false;
        }
        let app = self.clone();
        tokio::spawn(async move {
            match Self::bgrewrite_inner(&app).await {
                Ok(new_size) => {
                    app.aof_base_size.store(new_size, Ordering::Relaxed);
                    tracing::info!(bytes = new_size, "BGREWRITEAOF complete");
                }
                Err(e) => tracing::error!(%e, "BGREWRITEAOF failed"),
            }
            app.bgrewrite_running.store(false, Ordering::SeqCst);
        });
        true
    }

    async fn bgrewrite_inner(app: &Arc<Self>) -> std::io::Result<u64> {
        let aof = app
            .aof
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| std::io::Error::other("appendonly is off"))?;
        let path = app.cfg.aof_path();
        let tmp = {
            let mut t = path.as_os_str().to_owned();
            t.push(format!(".rewrite.{}", std::process::id()));
            std::path::PathBuf::from(t)
        };
        // 1. Rewrite live state to tmp (blocking: DashMap iteration + page-cache writes).
        let worker = app.clone();
        let tmp2 = tmp.clone();
        tokio::task::spawn_blocking(move || daikon_persistence::rewrite_to(&worker.db, &tmp2))
            .await
            .map_err(std::io::Error::other)??;
        // 2. Writer flushes + fsyncs the old journal (appends queue in the channel meanwhile).
        aof.prepare_swap().await?;
        // 3. Publish the rewrite.
        std::fs::rename(&tmp, &path)?;
        // 4. Writer reopens the new journal; queued appends land after it.
        aof.resume_swap().await?;
        let new_size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok(new_size)
    }
}

/// Accept loop on a pre-bound listener (tests bind port 0 to avoid races).
pub async fn serve_on(listener: TcpListener, app: Arc<App>) -> std::io::Result<()> {
    // A corrupt snapshot refuses startup.
    match daikon_persistence::load(&app.db, &app.rdb_path()) {
        Ok(stats) if stats.keys > 0 => {
            app.last_save.store(now_unix(), Ordering::Relaxed);
            tracing::info!(keys = stats.keys, "loaded RDB snapshot");
        }
        Ok(_) => tracing::debug!("no snapshot to load, starting empty"),
        Err(daikon_persistence::RdbError::Missing) => {
            tracing::debug!("no snapshot file, starting empty")
        }
        Err(e) => {
            tracing::error!(%e, "fatal: corrupt RDB snapshot, refusing to start");
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            ));
        }
    }

    // Replay the AOF over the RDB base, then open the writer.
    if app.cfg.appendonly {
        let policy =
            daikon_persistence::FsyncPolicy::parse(&app.cfg.appendfsync).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "invalid appendfsync '{}': want always|everysec|no",
                        app.cfg.appendfsync
                    ),
                )
            })?;
        let (cmds, stats) =
            daikon_persistence::read_commands(&app.cfg.aof_path()).map_err(|e| {
                tracing::error!(%e, "fatal: corrupt AOF journal, refusing to start");
                std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
            })?;
        for cmd in &cmds {
            // Replay uses a dummy session; the AOF never holds subscribe
            // or transaction commands.
            let mut dummy = crate::session::ConnState::new(0);
            let (replies, _) = crate::commands::execute(
                &app,
                &mut dummy,
                daikon_protocol::Frame::Array(cmd.clone()),
            );
            if replies
                .iter()
                .any(|r| matches!(r, daikon_protocol::Frame::Error(_)))
            {
                tracing::error!("fatal: AOF replay failed, refusing to start");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "AOF replay failed",
                ));
            }
        }
        if stats.commands > 0 || stats.truncated_bytes > 0 {
            tracing::info!(
                commands = stats.commands,
                truncated = stats.truncated_bytes,
                "replayed AOF journal"
            );
        }
        let handle = daikon_persistence::AofHandle::spawn(&app.cfg.aof_path(), policy)?;
        let base = std::fs::metadata(app.cfg.aof_path())
            .map(|m| m.len())
            .unwrap_or(0);
        app.aof_base_size.store(base, Ordering::Relaxed);
        *app.aof.lock().unwrap() = Some(handle);
    }

    tracing::info!("daikon ready, listening on {}", listener.local_addr()?);
    // Expiry janitor: active expiration every 100ms (Redis cadence).
    {
        let app = app.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
            loop {
                tick.tick().await;
                let (_checked, removed) = app.db.expire_step(20);
                if removed > 0 {
                    tracing::debug!(removed, "janitor expired keys");
                }
            }
        });
    }

    // 1s cron: save-points, instantaneous ops snapshot, auto-rewrite check.
    {
        let app = app.clone();
        let points = app.cfg.save_points();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tick.tick().await;
                let now = now_unix();
                // Instantaneous ops/sec from the command counter delta.
                let total = app.total_commands.load(Ordering::Relaxed);
                let prev = app.ops_snap.load(Ordering::Relaxed);
                let prev_t = app.ops_snap_time.load(Ordering::Relaxed);
                let now_ms = now * 1000;
                if now_ms > prev_t {
                    app.inst_ops.store(
                        (total.saturating_sub(prev)) * 1000 / (now_ms - prev_t).max(1),
                        Ordering::Relaxed,
                    );
                    app.ops_snap.store(total, Ordering::Relaxed);
                    app.ops_snap_time.store(now_ms, Ordering::Relaxed);
                }
                if !points.is_empty() {
                    let last = app.last_save.load(Ordering::Relaxed);
                    let dirty = app.dirty.load(Ordering::Relaxed);
                    if points
                        .iter()
                        .any(|(secs, changes)| now - last >= *secs && dirty >= *changes)
                        && app.start_bgsave()
                    {
                        tracing::info!("auto BGSAVE triggered by save points");
                    }
                }
                // Auto AOF rewrite: file >= min-size and grown by percentage over base.
                if app.cfg.appendonly {
                    let base = app.aof_base_size.load(Ordering::Relaxed);
                    let min = app.cfg.auto_aof_rewrite_min_size;
                    let pct = app.cfg.auto_aof_rewrite_percentage;
                    if min > 0
                        && let Ok(meta) = std::fs::metadata(app.cfg.aof_path())
                    {
                        let cur = meta.len();
                        let grown = if base == 0 {
                            cur >= min
                        } else {
                            cur >= min && cur * 100 >= base * (100 + pct)
                        };
                        if grown && cur > base && app.start_bgrewrite() {
                            tracing::info!("auto BGREWRITEAOF triggered");
                        }
                    }
                }
            }
        });
    }

    loop {
        let (socket, peer) = listener.accept().await?;
        let app = app.clone();
        tokio::spawn(async move {
            tracing::debug!(%peer, "connection opened");
            socket.set_nodelay(true).ok();
            if let Some(msg) = protected_deny(&app, &peer) {
                use tokio::io::AsyncWriteExt;
                let mut socket = socket;
                let _ = socket.write_all(msg.as_bytes()).await;
                return;
            }
            let peer_str = peer.to_string();
            if let Err(e) = crate::connection::run(socket, peer_str, app).await {
                tracing::debug!(%peer, %e, "connection closed with error");
            }
        });
    }
}

/// Protected mode: passwordless and non-loopback bind refuses remote peers.
/// Returns the error line to send, or `None` to proceed.
pub fn protected_deny(app: &App, peer: &std::net::SocketAddr) -> Option<String> {
    if !app.cfg.protected_mode || peer.ip().is_loopback() {
        return None;
    }
    let open = match app.users.get("default") {
        Some(u) => u.nopass && u.pass_hashes.is_empty(),
        None => true,
    };
    if !open {
        return None;
    }
    match app.cfg.bind.as_str() {
        "127.0.0.1" | "::1" | "localhost" => None,
        _ => Some(
            "DENIED Redis is running in protected mode because protected mode is enabled and no password is set for the default user. \
             In this mode connections are only accepted from the loopback interfaces. \
             Connect via loopback, set a password with 'requirepass', or bind to 127.0.0.1.\r\n"
                .into(),
        ),
    }
}

/// TCP accept loop: bind configured address, then serve.
pub async fn serve(app: Arc<App>) -> std::io::Result<()> {
    // Optional TLS listener (dedicated port, Redis model).
    if app.cfg.tls_port != 0 {
        let tls_listener = TcpListener::bind((app.cfg.bind.as_str(), app.cfg.tls_port)).await?;
        tracing::info!(
            "daikon TLS ready, listening on {}:{}",
            app.cfg.bind,
            app.cfg.tls_port
        );
        let app_tls = app.clone();
        tokio::spawn(async move {
            let _ = serve_tls_on(tls_listener, app_tls).await;
        });
    }
    let listener = TcpListener::bind((app.cfg.bind.as_str(), app.cfg.port)).await?;
    serve_on(listener, app).await
}

/// TLS accept loop on a pre-bound listener (tests bind port 0).
pub async fn serve_tls_on(listener: TcpListener, app: Arc<App>) -> std::io::Result<()> {
    let acceptor = tls_acceptor(&app.cfg)?;
    loop {
        let Ok((socket, peer)) = listener.accept().await else {
            break;
        };
        socket.set_nodelay(true).ok();
        // Deny pre-handshake: a plaintext error cannot reach a TLS client.
        if protected_deny(&app, &peer).is_some() {
            tracing::debug!(%peer, "TLS connection denied by protected mode");
            continue;
        }
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            tracing::debug!(%peer, "TLS connection opened");
            match acceptor.accept(socket).await {
                Ok(tls) => {
                    let peer_str = peer.to_string();
                    if let Err(e) = crate::connection::run(tls, peer_str, app).await {
                        tracing::debug!(%peer, %e, "TLS connection closed with error");
                    }
                }
                Err(e) => tracing::debug!(%peer, %e, "TLS handshake failed"),
            }
        });
    }
    Ok(())
}

/// Build a rustls acceptor from PEM cert chain + private key files.
fn tls_acceptor(cfg: &Config) -> std::io::Result<tokio_rustls::TlsAcceptor> {
    use std::io::{BufReader, Error as IoError, ErrorKind};
    // Ring provider: no cmake, unlike aws-lc-rs.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fail = |msg: &str| IoError::new(ErrorKind::InvalidInput, format!("TLS: {msg}"));
    if cfg.tls_cert_file.is_empty() || cfg.tls_key_file.is_empty() {
        return Err(fail("tls-port set without tls-cert-file/tls-key-file"));
    }
    let cert_file = std::fs::File::open(&cfg.tls_cert_file)
        .map_err(|e| fail(&format!("open cert file: {e}")))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<rustls::pki_types::CertificateDer> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|e| fail(&format!("parse cert file: {e}")))?;
    if certs.is_empty() {
        return Err(fail("no certificates in cert file"));
    }
    let key_file =
        std::fs::File::open(&cfg.tls_key_file).map_err(|e| fail(&format!("open key file: {e}")))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| fail(&format!("parse key file: {e}")))?
        .ok_or_else(|| fail("no private key in key file"))?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| fail(&format!("TLS config: {e}")))?;
    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)))
}
