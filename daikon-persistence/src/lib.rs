//! RDB snapshots: versioned envelope + bincode records + CRC32 per record.
//!
//! File layout (all integers little-endian):
//! ```text
//! MAGIC (6B "DKNRDB") | VERSION (u8, currently 1)
//! { u32 len | bincode(SnapshotEntry) | u32 crc32(payload) }*
//! u32 EOF_MARKER (0xFFFFFFFF)
//! ```
//! Atomicity comes from write-tmp + fsync + rename (same discipline as Redis).
//! A truncated tail or CRC mismatch is a hard load error — RDB must never be
//! partial (unlike AOF, which tolerates a torn tail).

pub mod aof;
pub mod rdb;
pub mod rewrite;

pub use aof::{AofHandle, FsyncPolicy, ReplayStats, is_mutating, read_commands, translate};
pub use rdb::{LoadStats, RDB_VERSION, RdbError, SaveStats, load, save};
pub use rewrite::{RewriteStats, rewrite_to};
