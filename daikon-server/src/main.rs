use clap::Parser;
use daikon_server::app;
use daikon_server::config::Config;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> std::io::Result<()> {
    let cfg = Config::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cfg.log_level)),
        )
        .init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let a = app::build_app(cfg);
        let server = tokio::spawn({
            let a = a.clone();
            async move { app::serve(a).await }
        });
        let shutdown = tokio::spawn(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutdown signal received");
        });
        tokio::select! {
            res = server => res.map_err(std::io::Error::other)?,
            _ = shutdown => Ok(()),
        }
    })
}
