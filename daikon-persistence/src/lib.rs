//! Persistence: RDB snapshots and the AOF journal.
//! A truncated tail or CRC mismatch is a hard load error — RDB must never be
//! partial (unlike AOF, which tolerates a torn tail).

pub mod aof;
pub mod rdb;
pub mod rewrite;

pub use aof::{AofHandle, FsyncPolicy, ReplayStats, is_mutating, read_commands, translate};
pub use rdb::{LoadStats, RDB_VERSION, RdbError, SaveStats, load, save};
pub use rewrite::{RewriteStats, rewrite_to};
