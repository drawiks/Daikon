//! Daikon server: sharded in-memory RESP store.
//! # ponytail: tokio per-connection tasks over one shared Db; thread-per-core pinned shards in Phase 2

use crate::config::Config;
use std::sync::Arc;
use tokio::net::TcpListener;

pub struct App {
    pub db: daikon_core::Db,
    pub cfg: Config,
}

pub fn build_app(cfg: Config) -> Arc<App> {
    Arc::new(App {
        db: daikon_core::Db::new(),
        cfg,
    })
}

/// Accept loop on a pre-bound listener (tests bind port 0 to avoid races).
pub async fn serve_on(listener: TcpListener, app: Arc<App>) -> std::io::Result<()> {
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
