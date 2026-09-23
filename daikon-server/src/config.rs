use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "daikon-server",
    version,
    about = "High-performance Redis-compatible in-memory store"
)]
pub struct Config {
    /// Bind address
    #[arg(short, long, default_value = "0.0.0.0", env = "DAIKON_BIND")]
    pub bind: String,

    /// TCP port
    #[arg(short, long, default_value_t = 6379, env = "DAIKON_PORT")]
    pub port: u16,

    /// Log level (trace/debug/info/warn/error)
    #[arg(long, default_value = "info", env = "DAIKON_LOG_LEVEL")]
    pub log_level: String,
}
