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

    /// Max memory, e.g. "256mb", "1gb" (0 = unlimited)
    #[arg(long, default_value = "0", env = "DAIKON_MAXMEMORY")]
    pub maxmemory: String,

    /// Eviction policy: noeviction, allkeys-lru/lfu/random,
    /// volatile-lru/lfu/random/ttl
    #[arg(long, default_value = "noeviction", env = "DAIKON_MAXMEMORY_POLICY")]
    pub maxmemory_policy: String,

    /// Eviction sample size
    #[arg(long, default_value_t = 5, env = "DAIKON_MAXMEMORY_SAMPLES")]
    pub maxmemory_samples: u64,

    /// SLOWLOG threshold in microseconds (-1 disables)
    #[arg(long, default_value_t = 10000, env = "DAIKON_SLOWLOG_LOG_SLOWER_THAN")]
    pub slowlog_log_slower_than: i64,

    /// SLOWLOG max entries
    #[arg(long, default_value_t = 128, env = "DAIKON_SLOWLOG_MAX_LEN")]
    pub slowlog_max_len: u64,

    /// LFU log factor
    #[arg(long, default_value_t = 10, env = "DAIKON_LFU_LOG_FACTOR")]
    pub lfu_log_factor: u8,

    /// LFU decay time in minutes
    #[arg(long, default_value_t = 1, env = "DAIKON_LFU_DECAY_TIME")]
    pub lfu_decay_time: u16,

    /// TLS port (0 = disabled)
    #[arg(long, default_value_t = 0, env = "DAIKON_TLS_PORT")]
    pub tls_port: u16,

    /// TLS certificate chain (PEM)
    #[arg(long, default_value = "", env = "DAIKON_TLS_CERT_FILE")]
    pub tls_cert_file: String,

    /// TLS private key (PEM)
    #[arg(long, default_value = "", env = "DAIKON_TLS_KEY_FILE")]
    pub tls_key_file: String,

    /// ACL file (Redis `user ...` lines); empty = built-in default user only
    #[arg(long, default_value = "", env = "DAIKON_ACLFILE")]
    pub aclfile: String,

    /// Default-user password (Redis `requirepass`); empty = no auth required
    #[arg(long, default_value = "", env = "DAIKON_REQUIREPASS")]
    pub requirepass: String,

    /// Refuse non-loopback clients when no default-user password is set
    #[arg(long, default_value_t = true, env = "DAIKON_PROTECTED_MODE")]
    pub protected_mode: bool,

    /// Cluster mode (static sharding; no gossip/failover)
    #[arg(long, default_value_t = false, env = "DAIKON_CLUSTER_ENABLED")]
    pub cluster_enabled: bool,

    /// Cluster node id (40 hex; empty = random per boot)
    #[arg(long, default_value = "", env = "DAIKON_CLUSTER_NODE_ID")]
    pub cluster_node_id: String,

    /// Advertised IP in CLUSTER NODES/SLOTS (empty = bind address)
    #[arg(long, default_value = "", env = "DAIKON_CLUSTER_ANNOUNCE_IP")]
    pub cluster_announce_ip: String,

    /// Owned slot ranges, e.g. "0-8191" (default: all 16384)
    #[arg(long, default_value = "0-16383", env = "DAIKON_CLUSTER_SLOTS")]
    pub cluster_slots: String,

    /// Static MOVED targets, e.g. "8192-16383=10.0.0.2:6379" (empty = none)
    #[arg(long, default_value = "", env = "DAIKON_CLUSTER_PEERS")]
    pub cluster_peers: String,
}

/// Parse Redis-style memory sizes: "256mb", "1gb", "1024", "1kb".
/// Returns None on invalid input.
pub fn parse_mem_size(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    // Split trailing unit letters from the number.
    let split = t
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphabetic())
        .last()
        .map(|(i, _)| i);
    let (num, unit) = match split {
        Some(i) => t.split_at(i),
        None => (t, ""),
    };
    let mult: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1024,
        "m" | "mb" => 1024 * 1024,
        "g" | "gb" => 1024 * 1024 * 1024,
        _ => return None,
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mult)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_sizes() {
        assert_eq!(parse_mem_size("0"), Some(0));
        assert_eq!(parse_mem_size("1024"), Some(1024));
        assert_eq!(parse_mem_size("1kb"), Some(1024));
        assert_eq!(parse_mem_size("1KB"), Some(1024));
        assert_eq!(parse_mem_size("256mb"), Some(256 * 1024 * 1024));
        assert_eq!(parse_mem_size("2GB"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_mem_size(" 64m "), Some(64 * 1024 * 1024));
        assert_eq!(parse_mem_size(""), None);
        assert_eq!(parse_mem_size("abc"), None);
        assert_eq!(parse_mem_size("10xb"), None);
        assert_eq!(parse_mem_size("-5"), None);
    }
}
