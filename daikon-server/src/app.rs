//! Daikon server: sharded in-memory RESP store.
//! # ponytail: tokio per-connection tasks over one shared Db; thread-per-core pinned shards in Phase 2

use crate::config::Config;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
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
    /// Lua script cache: sha1-hex -> source.
    pub scripts: crate::scripting::ScriptCache,
    /// Waker registry for blocking commands.
    pub blockers: crate::blockers::Blockers,
    /// Global atomicity lock: normal commands hold the shared guard, EVAL and
    /// EXEC hold it exclusively. All critical sections are synchronous
    /// (no .await under guard), so no deadlock is possible.
    pub atomic_lock: parking_lot::RwLock<()>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn build_app(cfg: Config) -> Arc<App> {
    Arc::new(App {
        db: daikon_core::Db::new(),
        cfg,
        dirty: AtomicU64::new(0),
        last_save: AtomicU64::new(now_unix()),
        bgsave_running: AtomicBool::new(false),
        bgrewrite_running: AtomicBool::new(false),
        aof_base_size: AtomicU64::new(0),
        aof: std::sync::Mutex::new(None),
        pubsub: crate::pubsub::Broker::default(),
        scripts: crate::scripting::ScriptCache::default(),
        blockers: crate::blockers::Blockers::default(),
        atomic_lock: parking_lot::RwLock::new(()),
    })
}

impl App {
    pub fn rdb_path(&self) -> std::path::PathBuf {
        self.cfg.rdb_path()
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
                    app.dirty
                        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |d| {
                            Some(d.saturating_sub(dirty_at_start))
                        })
                        .ok();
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
    // Load RDB snapshot before accepting clients. A corrupt snapshot refuses
    // startup (same discipline as Redis) — silent data loss is worse.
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

    // AOF journal: validate policy, replay the log over the RDB base, then
    // open the writer in append mode. Replay errors are fatal (same
    // discipline as RDB); a torn tail was already truncated with a warning.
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
            // Replay runs outside any session: dummy state (AOF never holds
            // subscribe/transaction commands, so it stays untouched).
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

    // RDB save-points checker (Redis cron equivalent, 1s cadence).
    {
        let app = app.clone();
        let points = app.cfg.save_points();
        if !points.is_empty() {
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    let now = now_unix();
                    let last = app.last_save.load(Ordering::Relaxed);
                    let dirty = app.dirty.load(Ordering::Relaxed);
                    if points
                        .iter()
                        .any(|(secs, changes)| now - last >= *secs && dirty >= *changes)
                        && app.start_bgsave()
                    {
                        tracing::info!("auto BGSAVE triggered by save points");
                    }
                    // Auto AOF rewrite: file >= min-size and grown by percentage over base.
                    if app.cfg.appendonly {
                        let base = app.aof_base_size.load(Ordering::Relaxed);
                        let min = app.cfg.auto_aof_rewrite_min_size;
                        let pct = app.cfg.auto_aof_rewrite_percentage;
                        if min > 0 {
                            if let Ok(meta) = std::fs::metadata(app.cfg.aof_path()) {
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
                }
            });
        }
    }

    loop {
        let (socket, peer) = listener.accept().await?;
        let app = app.clone();
        tokio::spawn(async move {
            tracing::debug!(%peer, "connection opened");
            if let Err(e) = crate::connection::run(socket, app).await {
                tracing::debug!(%peer, %e, "connection closed with error");
            }
        });
    }
}

/// TCP accept loop: bind configured address, then serve.
pub async fn serve(app: Arc<App>) -> std::io::Result<()> {
    let listener = TcpListener::bind((app.cfg.bind.as_str(), app.cfg.port)).await?;
    serve_on(listener, app).await
}
