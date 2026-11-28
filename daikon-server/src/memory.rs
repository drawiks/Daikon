//! Allocator measurements next to the Db `used_bytes` model.

use tikv_jemalloc_ctl::{epoch, stats};

/// Snapshot of allocator + Db accounting.
#[derive(Debug, Clone, Default)]
pub struct MemSnapshot {
    /// Bytes currently allocated by the application (jemalloc).
    pub allocated: u64,
    /// Allocator bytes at startup (process baseline).
    pub base: u64,
    /// Bytes in active pages (jemalloc).
    pub active: u64,
    /// Metadata overhead (jemalloc).
    pub metadata: u64,
    /// Resident set size from /proc/self/status (Linux).
    pub rss: u64,
    /// Db model: estimated user-data bytes.
    pub model: u64,
    /// Number of live keys.
    pub keys: u64,
}

impl MemSnapshot {
    /// Resident vs allocated (`mem_fragmentation_ratio`).
    pub fn fragmentation_ratio(&self) -> f64 {
        if self.allocated == 0 {
            1.0
        } else {
            self.rss as f64 / self.allocated as f64
        }
    }

    /// Db model vs real allocation.
    pub fn model_ratio(&self) -> f64 {
        if self.allocated == 0 {
            1.0
        } else {
            self.model as f64 / self.allocated as f64
        }
    }
}

pub fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
            })
        })
        .map(|kb| kb * 1024)
        .unwrap_or(0)
}

/// Bytes currently allocated by the application (jemalloc).
/// `epoch.advance()` is required: jemalloc caches the statistic.
pub fn allocated() -> u64 {
    let _ = epoch::mib().map(|e| e.advance());
    stats::allocated::mib().and_then(|m| m.read()).unwrap_or(0) as u64
}

/// Current allocator + model snapshot.
pub fn snapshot(model: u64, keys: u64, base: u64) -> MemSnapshot {
    let _ = epoch::mib().map(|e| e.advance());
    MemSnapshot {
        allocated: stats::allocated::mib().and_then(|m| m.read()).unwrap_or(0) as u64,
        base,
        active: stats::active::mib().and_then(|m| m.read()).unwrap_or(0) as u64,
        metadata: stats::metadata::mib().and_then(|m| m.read()).unwrap_or(0) as u64,
        rss: rss_bytes(),
        model,
        keys,
    }
}

/// MEMORY STATS payload (`name:value` lines).
pub fn stats_text(s: &MemSnapshot) -> String {
    format!(
        "allocated_bytes:{}\r\nused_memory:{}\r\nactive_bytes:{}\r\nmetadata_bytes:{}\r\n\
         rss_bytes:{}\r\nused_bytes_model:{}\r\nkeys:{}\r\n\
         mem_fragmentation_ratio:{:.2}\r\nmodel_to_allocated_ratio:{:.2}\r\n",
        s.allocated,
        s.allocated.saturating_sub(s.base),
        s.active,
        s.metadata,
        s.rss,
        s.model,
        s.keys,
        s.fragmentation_ratio(),
        s.model_ratio(),
    )
}
