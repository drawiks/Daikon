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

    /// Working directory for RDB/AOF files
    #[arg(long, default_value = "./", env = "DAIKON_DIR")]
    pub dir: String,

    /// RDB snapshot filename
    #[arg(long, default_value = "dump.rdb", env = "DAIKON_DBFILENAME")]
    pub dbfilename: String,

    /// RDB save points, e.g. "3600:1,300:100,60:10000" (empty = disabled)
    #[arg(long, default_value = "3600:1,300:100,60:10000", env = "DAIKON_SAVE")]
    pub save: String,

    /// Enable append-only file
    #[arg(long, default_value_t = false, env = "DAIKON_APPENDONLY")]
    pub appendonly: bool,

    /// AOF filename
    #[arg(long, default_value = "appendonly.aof", env = "DAIKON_APPENDFILENAME")]
    pub appendfilename: String,

    /// AOF fsync policy: always, everysec, no
    #[arg(long, default_value = "everysec", env = "DAIKON_APPENDFSYNC")]
    pub appendfsync: String,

    /// Auto-rewrite: min AOF size in bytes
    #[arg(long, default_value_t = 64 * 1024 * 1024, env = "DAIKON_AUTO_AOF_REWRITE_MIN_SIZE")]
    pub auto_aof_rewrite_min_size: u64,

    /// Auto-rewrite: growth percentage over base size
    #[arg(
        long,
        default_value_t = 100,
        env = "DAIKON_AUTO_AOF_REWRITE_PERCENTAGE"
    )]
    pub auto_aof_rewrite_percentage: u64,
}

impl Config {
    /// RDB snapshot path (dir + dbfilename).
    pub fn rdb_path(&self) -> std::path::PathBuf {
        std::path::Path::new(&self.dir).join(&self.dbfilename)
    }

    /// AOF journal path (dir + appendfilename).
    pub fn aof_path(&self) -> std::path::PathBuf {
        std::path::Path::new(&self.dir).join(&self.appendfilename)
    }

    /// Parse save points "secs:changes,..." (empty = disabled).
    pub fn save_points(&self) -> Vec<(u64, u64)> {
        self.save
            .split(',')
            .filter_map(|p| {
                let (s, c) = p.split_once(':')?;
                Some((s.trim().parse().ok()?, c.trim().parse().ok()?))
            })
            .collect()
    }
}
