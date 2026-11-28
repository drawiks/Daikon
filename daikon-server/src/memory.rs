//! Memory introspection (7.4): real allocator numbers next to the Db model.
//!
//! The Db tracks an estimated `used_bytes` model (per-entry estimates +
//! ENTRY_OVERHEAD). jemalloc knows the truth: bytes actually allocated,
//! active pages, metadata overhead and resident size. Both are exposed so
//! operators can see the gap instead of guessing.

use tikv_jemalloc_ctl::{epoch, stats};

/// Snapshot of allocator + Db accounting.
#[derive(Debug, Clone, Default)]
pub struct MemSnapshot {
    /// Bytes currently allocated by the application (jemalloc).
    pub allocated: u64,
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
    /// Fragmentation: resident vs allocated (Redis calls it mem_fragmentation_ratio).
    pub fn fragmentation_ratio(&self) -> f64 {
        if self.allocated == 0 {
            1.0
        } else {
            self.rss as f64 / self.allocated as f64
        }
    }

    /// Model accuracy: how far the Db model is from the real allocation.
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

/// Current allocator + model snapshot.
pub fn snapshot(model: u64, keys: u64) -> MemSnapshot {
    // jemalloc caches statistics: advance the epoch to refresh them.
    let _ = epoch::mib().map(|e| e.advance());
    MemSnapshot {
        allocated: stats::allocated::mib().and_then(|m| m.read()).unwrap_or(0) as u64,
        active: stats::active::mib().and_then(|m| m.read()).unwrap_or(0) as u64,
        metadata: stats::metadata::mib().and_then(|m| m.read()).unwrap_or(0) as u64,
        rss: rss_bytes(),
        model,
        keys,
    }
}

/// Redis-style MEMORY STATS payload (bulk string, "name:value" lines).
pub fn stats_text(s: &MemSnapshot) -> String {
    format!(
        "allocated_bytes:{}\r\nactive_bytes:{}\r\nmetadata_bytes:{}\r\nrss_bytes:{}\r\n\
         used_bytes_model:{}\r\nkeys:{}\r\nmem_fragmentation_ratio:{:.2}\r\n\
         model_to_allocated_ratio:{:.2}\r\n",
        s.allocated,
        s.active,
        s.metadata,
        s.rss,
        s.model,
        s.keys,
        s.fragmentation_ratio(),
        s.model_ratio(),
    )
}
