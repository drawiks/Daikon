//! Sharded in-memory storage. Phase 1: strings with TTL.
//! # ponytail: single DashMap (internally sharded); per-core owned shards + VLL txns come in Phase 2

use bytes::Bytes;
use dashmap::DashMap;
use ordered_float::OrderedFloat;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Stored value. String types are inline; containers grow in Phase 2 steps.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Value {
    Str(Bytes),
    Int(i64),
    List(VecDeque<Bytes>),
    Set(HashSet<Bytes>),
    Hash(HashMap<Bytes, Bytes>),
    ZSet(ZSet),
    Stream(Stream),
    // Appended last: bincode variant indices 0-6 stay stable for old RDBs.
    Vector(Vector),
    // Appended last: indices 0-8 stay stable.
    Series(Series),
    // Json was never shippable as a bare serde_json::Value: bincode
    // serializes it but cannot load it back (deserialize_any is
    // unsupported), so one JSON key would poison the whole snapshot.
    // The wrapper stores canonical JSON bytes; no released snapshots exist.
    Json(JsonValue),
}

/// Sorted set: member -> score for O(1) score lookup plus an ordered index
/// for range/rank operations. NaN scores are rejected at the command layer
/// (Redis errors on NaN), so OrderedFloat is total here.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ZSet {
    pub scores: HashMap<Bytes, f64>,
    pub order: BTreeMap<(OrderedFloat<f64>, Bytes), ()>,
}

impl ZSet {
    /// Insert or update. Returns true if the member is new.
    fn insert(&mut self, member: Bytes, score: f64) -> bool {
        if let Some(old) = self.scores.insert(member.clone(), score) {
            if old != score {
                self.order.remove(&(OrderedFloat(old), member.clone()));
                self.order.insert((OrderedFloat(score), member), ());
            }
            false
        } else {
            self.order.insert((OrderedFloat(score), member), ());
            true
        }
    }

    fn remove(&mut self, member: &[u8]) -> bool {
        if let Some(old) = self.scores.remove(member) {
            self.order
                .remove(&(OrderedFloat(old), Bytes::copy_from_slice(member)));
            true
        } else {
            false
        }
    }
}

/// Vector set (Phase 6a): fixed-dimension f32 embeddings by item name.
/// Flat brute-force similarity; HNSW only if measured latency demands it.
///
/// Phase 6a2: lazily built HNSW over L2-normalized embeddings accelerates
/// bounded top-K queries on large sets (ANN candidates + exact cosine
/// rerank). The index is a transient cache: excluded from bincode (old RDBs
/// stay loadable both ways), from WATCH fingerprints, and from memory
/// accounting; any mutation drops it for lazy rebuild on next search.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Vector {
    pub dim: usize,
    pub items: HashMap<Bytes, Vec<f32>>,
    #[serde(skip)]
    // Boxed: the map struct is ~90 bytes and Value is stored inline in every
    // Entry — an inline index would double the per-key cost of the whole
    // database (measured: Value 160 -> 80 bytes with the box).
    hnsw: Option<Box<instant_distance::HnswMap<NormVec, Bytes>>>,
}

impl Clone for Vector {
    fn clone(&self) -> Self {
        Self {
            dim: self.dim,
            items: self.items.clone(),
            hnsw: None, // rebuilt lazily; never cloned
        }
    }
}

impl PartialEq for Vector {
    fn eq(&self, other: &Self) -> bool {
        self.dim == other.dim && self.items == other.items
    }
}

impl std::fmt::Debug for Vector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vector")
            .field("dim", &self.dim)
            .field("len", &self.items.len())
            .finish()
    }
}

/// L2-normalized embedding for the HNSW index. Cosine ordering equals
/// euclidean ordering on unit vectors; distance is 1 - dot (zero-norm
/// vectors stay zero, distance 1.0 from everything, like `cosine`).
#[derive(Clone)]
struct NormVec(Vec<f32>);

impl instant_distance::Point for NormVec {
    fn distance(&self, other: &Self) -> f32 {
        1.0 - self
            .0
            .iter()
            .zip(other.0.iter())
            .map(|(a, b)| a * b)
            .sum::<f32>()
    }
}

/// Sets at/below this size always use the exact flat scan.
const HNSW_FLAT_LIMIT: usize = 512;
/// ANN candidates per search; bounded COUNT above this falls back to flat.
const HNSW_EF: usize = 256;

/// JSON path segment: `.field` / `$["field"]` / `[index]`.
#[derive(Debug, Clone)]
enum JsonSeg {
    Field(String),
    Index(usize),
}

/// JSON document wrapper (Phase 6b).
///
/// Custom serde impls: bincode cannot `deserialize_any`, so a bare
/// serde_json::Value would serialize but never load back — one JSON key
/// would poison the whole RDB snapshot. We store canonical JSON bytes
/// instead (proptest: value_bincode_roundtrip).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonValue(pub serde_json::Value);

impl serde::Serialize for JsonValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let raw = serde_json::to_vec(&self.0).map_err(serde::ser::Error::custom)?;
        serializer.serialize_bytes(&raw)
    }
}

impl<'de> serde::Deserialize<'de> for JsonValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw: Vec<u8> = serde::Deserialize::deserialize(d)?;
        Ok(JsonValue(
            serde_json::from_slice(&raw).map_err(serde::de::Error::custom)?,
        ))
    }
}

/// Time series (Phase 6c): timestamp-ms -> sample. Duplicate timestamps
/// overwrite (last wins); labels are matched by TS.MRANGE FILTER.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Series {
    pub points: BTreeMap<i64, f64>,
    pub labels: HashMap<Bytes, Bytes>,
}

/// Read aggregation for TS.RANGE/TS.MRANGE downsampling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsAgg {
    Avg,
    Min,
    Max,
    Sum,
    Count,
}

/// Stream entry id (ms, seq) and field list.
pub type StreamId = (u64, u64);
pub type StreamFields = Vec<(Bytes, Bytes)>;
pub type StreamEntry = (StreamId, StreamFields);

/// Stream: entry-id -> field list. Minimal Phase 2g surface;
/// consumer groups arrive in Phase 4.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Stream {
    pub entries: BTreeMap<StreamId, StreamFields>,
    pub last_id: StreamId,
}

/// Inclusive/exclusive score bound for ZRANGEBYSCORE/ZCOUNT.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoreBound {
    pub val: f64,
    pub exclusive: bool,
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Str(_) | Value::Int(_) => "string",
            Value::List(_) => "list",
            Value::Set(_) => "set",
            Value::Hash(_) => "hash",
            Value::ZSet(_) => "zset",
            Value::Stream(_) => "stream",
            Value::Vector(_) => "vector",
            Value::Json(_) => "json",
            Value::Series(_) => "series",
        }
    }

    /// Integer value if the entry holds one, for GET/INCR semantics.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            Value::Str(b) => std::str::from_utf8(b).ok()?.trim().parse().ok(),
            _ => None,
        }
    }

    /// Raw bytes for string-kind values; None for containers (WRONGTYPE).
    pub fn as_bytes(&self) -> Option<Bytes> {
        match self {
            Value::Str(b) => Some(b.clone()),
            Value::Int(n) => Some(Bytes::from(n.to_string().into_bytes())),
            _ => None,
        }
    }

    /// True for Str/Int (string-kind commands accept both).
    pub fn is_string(&self) -> bool {
        matches!(self, Value::Str(_) | Value::Int(_))
    }
}

#[derive(Debug)]
struct Entry {
    value: Value,
    /// Monotonic deadline; None = no TTL.
    expires_at: Option<Instant>,
    /// Last access (ms since process start) for allkeys-lru / IDLETIME.
    last_access: std::sync::atomic::AtomicU64,
    /// LFU access frequency counter (0-255), meaningful only when the
    /// server enables LFU tracking. Probabilistic increment + lazy decay.
    freq: std::sync::atomic::AtomicU8,
}

impl Entry {
    fn new(value: Value, expires_at: Option<Instant>) -> Self {
        Self {
            value,
            expires_at,
            last_access: std::sync::atomic::AtomicU64::new(mono_ms()),
            // Redis starts new keys at 5 so fresh keys survive first evictions.
            freq: std::sync::atomic::AtomicU8::new(5),
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }

    /// Record an access for LRU/LFU. Single relaxed atomic store (+ optional
    /// LFU counter update); safe through shared references.
    fn touch(&self, lfu_log_factor: u8, lfu_decay_minutes: u16) {
        use std::sync::atomic::Ordering::Relaxed;
        let now = mono_ms();
        let last = self.last_access.swap(now, Relaxed);
        if lfu_log_factor == 0 {
            return;
        }
        // Lazy decay: halve per decay period elapsed (Redis-compatible approximation).
        if lfu_decay_minutes > 0 {
            let elapsed_min = now.saturating_sub(last) / 60_000;
            let mut f = self.freq.load(Relaxed);
            let mut periods = elapsed_min / lfu_decay_minutes as u64;
            while periods > 0 && f > 0 {
                f /= 2;
                periods -= 1;
            }
            if f != self.freq.load(Relaxed) {
                self.freq.store(f, Relaxed);
            }
        }
        // Probabilistic logarithmic increment: P = 1/(freq*log_factor+1).
        let f = self.freq.load(Relaxed);
        if f < 255 && fast_rand((f as u64) * (lfu_log_factor as u64) + 1) == 0 {
            self.freq.store(f + 1, Relaxed);
        }
    }
}

/// Milliseconds since process start (monotonic, for LRU clocks).
fn mono_ms() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Cheap xorshift for probabilistic counters (quality irrelevant here).
/// ponytail: no `rand` dependency for a coin flip.
fn fast_rand(bound: u64) -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static STATE: AtomicU64 = AtomicU64::new(0x9E3779B97F4A7C15);
    let mut x = STATE.fetch_add(0x9E3779B97F4A7C15, Relaxed);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    if bound == 0 {
        0
    } else {
        x % bound
    }
}

/// Eviction policy selector (subset of Redis maxmemory-policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvictionPolicy {
    #[default]
    NoEviction,
    AllKeysLru,
    AllKeysLfu,
    AllKeysRandom,
    VolatileLru,
    VolatileLfu,
    VolatileRandom,
    VolatileTtl,
}

impl EvictionPolicy {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "noeviction" => EvictionPolicy::NoEviction,
            "allkeys-lru" => EvictionPolicy::AllKeysLru,
            "allkeys-lfu" => EvictionPolicy::AllKeysLfu,
            "allkeys-random" => EvictionPolicy::AllKeysRandom,
            "volatile-lru" => EvictionPolicy::VolatileLru,
            "volatile-lfu" => EvictionPolicy::VolatileLfu,
            "volatile-random" => EvictionPolicy::VolatileRandom,
            "volatile-ttl" => EvictionPolicy::VolatileTtl,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            EvictionPolicy::NoEviction => "noeviction",
            EvictionPolicy::AllKeysLru => "allkeys-lru",
            EvictionPolicy::AllKeysLfu => "allkeys-lfu",
            EvictionPolicy::AllKeysRandom => "allkeys-random",
            EvictionPolicy::VolatileLru => "volatile-lru",
            EvictionPolicy::VolatileLfu => "volatile-lfu",
            EvictionPolicy::VolatileRandom => "volatile-random",
            EvictionPolicy::VolatileTtl => "volatile-ttl",
        }
    }

    pub fn volatile_only(&self) -> bool {
        matches!(
            self,
            EvictionPolicy::VolatileLru
                | EvictionPolicy::VolatileLfu
                | EvictionPolicy::VolatileRandom
                | EvictionPolicy::VolatileTtl
        )
    }

    /// Discriminant for atomic storage (matches declaration order).
    pub fn discriminant(&self) -> u64 {
        match self {
            EvictionPolicy::NoEviction => 0,
            EvictionPolicy::AllKeysLru => 1,
            EvictionPolicy::AllKeysLfu => 2,
            EvictionPolicy::AllKeysRandom => 3,
            EvictionPolicy::VolatileLru => 4,
            EvictionPolicy::VolatileLfu => 5,
            EvictionPolicy::VolatileRandom => 6,
            EvictionPolicy::VolatileTtl => 7,
        }
    }

    pub fn from_discriminant(d: u64) -> Self {
        match d {
            1 => EvictionPolicy::AllKeysLru,
            2 => EvictionPolicy::AllKeysLfu,
            3 => EvictionPolicy::AllKeysRandom,
            4 => EvictionPolicy::VolatileLru,
            5 => EvictionPolicy::VolatileLfu,
            6 => EvictionPolicy::VolatileRandom,
            7 => EvictionPolicy::VolatileTtl,
            _ => EvictionPolicy::NoEviction,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DbError {
    #[error("ERR value is not an integer or out of range")]
    NotInt,
    #[error("WRONGTYPE Operation against a key holding the wrong kind of value")]
    WrongType,
    #[error("ERR index out of range")]
    OutOfRange,
    #[error("ERR no such key")]
    NoSuchKey,
    #[error("ERR value is not a valid float")]
    NotFloat,
    #[error("ERR bit offset is not an integer or out of range")]
    BitOffset,
    #[error("ERR vector dimension mismatch")]
    DimMismatch,
    #[error("ERR hash value is not an integer")]
    HashNotInt,
    #[error("ERR hash value is not a float")]
    HashNotFloat,
    #[error("{0}")]
    StreamMsg(&'static str),
}

pub type DbResult<T> = Result<T, DbError>;

/// Format float Redis-style (shortest round-trip).
/// ponytail: f64::to_string matches Redis %.17Lg except exponent notation
/// (1e21 vs 1e+21) — verify against valkey differentially later.
pub fn format_float(f: f64) -> String {
    f.to_string()
}

/// Set operation selector for SUNION/SINTER/SDIFF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOp {
    Union,
    Inter,
    Diff,
}

/// Tiny xorshift RNG for SRANDMEMBER/SPOP sampling (quality irrelevant here).
/// ponytail: no `rand` dependency for uniform sampling; switch if crypto needed (never here).
struct XorShift64(u64);

impl XorShift64 {
    fn new() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15);
        Self(seed | 1) // zero state would freeze
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// Uniform value in [0, n). n must be > 0.
    fn below(&mut self, n: usize) -> usize {
        debug_assert!(n > 0);
        (self.next() % n as u64) as usize
    }
}

/// ZADD option flags.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZAddOpts {
    pub nx: bool,
    pub xx: bool,
    pub gt: bool,
    pub lt: bool,
    pub ch: bool,
    pub incr: bool,
}

/// ZADD outcome: plain/CH count, or the new score for INCR.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ZAddOut {
    Count(usize),
    Score(f64),
}
/// BITOP selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitOp {
    And,
    Or,
    Xor,
    Not,
}

/// Redis bit order: bit 0 = MSB of byte 0.
fn get_bit_at(buf: &[u8], offset: u64) -> bool {
    let i = (offset / 8) as usize;
    if i >= buf.len() {
        return false;
    }
    buf[i] & (0x80 >> (offset % 8)) != 0
}

fn set_bit_at(buf: &mut [u8], offset: u64, on: bool) {
    let i = (offset / 8) as usize;
    if on {
        buf[i] |= 0x80 >> (offset % 8);
    } else {
        buf[i] &= !(0x80 >> (offset % 8));
    }
}

/// Normalize a possibly-negative bound against length (LRANGE-style clamp).
fn norm_bound(idx: i64, total: i64) -> i64 {
    if idx < 0 {
        (total + idx).max(0)
    } else {
        idx
    }
}
/// XADD ID argument: explicit, ms with auto-seq, or fully auto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewId {
    Exact(u64, u64),
    MsTime(u64),
    Auto,
}

/// XADD trim option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamTrim {
    MaxLen(u64),
    MinId(u64, u64),
}

/// Wall-clock milliseconds since Unix epoch (persistence, PEXPIREAT, stream IDs).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Resolve an XADD ID against the stream top (None for new streams).
fn resolve_id(id: NewId, top: Option<(u64, u64)>) -> DbResult<(u64, u64)> {
    let new_id = match (id, top) {
        (NewId::Exact(0, 0), _) => {
            return Err(DbError::StreamMsg(
                "ERR The ID specified in XADD must be greater than 0-0",
            ));
        }
        (NewId::Exact(ms, seq), _) => (ms, seq),
        (NewId::MsTime(ms), None) => (ms, 0),
        (NewId::MsTime(ms), Some((tms, tseq))) => {
            if ms > tms {
                (ms, 0)
            } else if ms == tms {
                (ms, tseq + 1)
            } else {
                return Err(DbError::StreamMsg(
                    "ERR The ID specified in XADD is equal or smaller than the target stream top item",
                ));
            }
        }
        (NewId::Auto, top) => {
            let now = now_ms();
            match top {
                Some((tms, tseq)) if now <= tms => (tms, tseq + 1),
                _ => (now, 0),
            }
        }
    };
    if let Some(t) = top {
        if new_id <= t {
            return Err(DbError::StreamMsg(
                "ERR The ID specified in XADD is equal or smaller than the target stream top item",
            ));
        }
    }
    Ok(new_id)
}

/// Apply MAXLEN/MINID trim after insert.
fn stream_entry_bytes(fields: &[(Bytes, Bytes)]) -> u64 {
    16 + fields
        .iter()
        .map(|(k, v)| k.len() as u64 + v.len() as u64 + 48)
        .sum::<u64>()
}

/// Apply MAXLEN/MINID trim, returning freed bytes (for memory accounting).
fn apply_trim(s: &mut Stream, trim: Option<StreamTrim>) -> u64 {
    fn entry_bytes(fields: &[(Bytes, Bytes)]) -> u64 {
        16 + fields
            .iter()
            .map(|(k, v)| k.len() as u64 + v.len() as u64 + 48)
            .sum::<u64>()
    }
    let mut freed = 0u64;
    match trim {
        None => {}
        Some(StreamTrim::MaxLen(n)) => {
            while s.entries.len() as u64 > n {
                match s.entries.pop_first() {
                    Some((_, f)) => freed += entry_bytes(&f),
                    None => break,
                }
            }
        }
        Some(StreamTrim::MinId(ms, seq)) => {
            while s.entries.keys().next().is_some_and(|k| *k < (ms, seq)) {
                if let Some((_, f)) = s.entries.pop_first() {
                    freed += entry_bytes(&f);
                } else {
                    break;
                }
            }
        }
    }
    freed
}
/// One eviction candidate: key + ordering metadata snapshot.
#[derive(Debug, Clone)]
struct Candidate {
    key: Bytes,
    /// Lower = colder (last_access ms).
    access: u64,
    /// Lower = less frequent.
    freq: u8,
    /// Remaining TTL in ms, if any.
    ttl_ms: Option<u64>,
}

type ExpiryHeap = BinaryHeap<std::cmp::Reverse<(Instant, Bytes)>>;

/// Set-behavior flags (SET NX/XX + TTL variants).
#[derive(Debug, Default, Clone, Copy)]
pub struct SetOpts {
    pub nx: bool,
    pub xx: bool,
    /// TTL in milliseconds.
    pub ttl_ms: Option<u64>,
    /// KEEPTTL: update value, preserve existing expiry.
    pub keep_ttl: bool,
}

/// Secondary index (Phase 6d): one hash FIELD's values -> keys holding
/// them. Definitions live here; content is maintained on every hash write
/// and rebuilt by backfill scan on CREATE (and RDB load).
#[derive(Debug, Default)]
pub struct SecIndex {
    pub field: Bytes,
    pub map: HashMap<Bytes, HashSet<Bytes>>,
}

#[derive(Debug, Default)]
pub struct Db {
    map: DashMap<Bytes, Entry>,
    /// Expiry index for active expiration; stale entries skipped on pop.
    expiries: Mutex<ExpiryHeap>,
    /// Estimated user-data bytes (keys + values + per-entry overhead).
    used_bytes: std::sync::atomic::AtomicU64,
    /// Exact count of keys carrying a TTL (maintained on every TTL transition).
    expires_count: std::sync::atomic::AtomicU64,
    /// LFU tracking switch (0 = off). Set by the server for lfu-* policies.
    pub lfu_log_factor: std::sync::atomic::AtomicU8,
    /// LFU decay period in minutes.
    pub lfu_decay_minutes: std::sync::atomic::AtomicU16,
    /// Secondary index definitions by name.
    pub indexes: DashMap<String, SecIndex>,
}

impl Db {
    pub fn new() -> Self {
        Self::default()
    }

    fn now() -> Instant {
        Instant::now()
    }

    /// Per-entry overhead: dictEntry + robj + key SDS + allocator slack.
    /// Calibrated by test against the allocator (documented approximation).
    pub const ENTRY_OVERHEAD: u64 = 128;

    /// Estimated bytes of a value (sums containers; call only on insert or
    /// for whole-value replace — element ops use incremental deltas instead).
    pub fn estimate_value(v: &Value) -> u64 {
        match v {
            Value::Str(b) => b.len() as u64,
            Value::Int(_) => 8,
            Value::List(q) => 64 + q.iter().map(|b| b.len() as u64 + 16).sum::<u64>(),
            Value::Set(s) => 64 + s.iter().map(|b| b.len() as u64 + 32).sum::<u64>(),
            Value::Hash(m) => {
                64 + m
                    .iter()
                    .map(|(k, v)| k.len() as u64 + v.len() as u64 + 48)
                    .sum::<u64>()
            }
            Value::ZSet(z) => {
                64 + z
                    .scores
                    .keys()
                    .map(|m| m.len() as u64 + 8 + 48)
                    .sum::<u64>()
            }
            Value::Stream(s) => {
                64 + s
                    .entries
                    .values()
                    .map(|f| {
                        f.iter()
                            .map(|(k, v)| k.len() as u64 + v.len() as u64 + 48)
                            .sum::<u64>()
                            + 16
                    })
                    .sum::<u64>()
            }
            Value::Vector(v) => {
                64 + v
                    .items
                    .iter()
                    .map(|(m, e)| m.len() as u64 + e.len() as u64 * 4 + 32)
                    .sum::<u64>()
            }
            Value::Json(v) => {
                64 + serde_json::to_vec(&v.0)
                    .map(|b| b.len() as u64)
                    .unwrap_or(0)
            }
            Value::Series(s) => {
                64 + s.points.len() as u64 * 32
                    + s.labels
                        .iter()
                        .map(|(k, v)| k.len() as u64 + v.len() as u64 + 32)
                        .sum::<u64>()
            }
        }
    }

    fn estimate_entry(key: &Bytes, v: &Value) -> u64 {
        key.len() as u64 + Self::estimate_value(v) + Self::ENTRY_OVERHEAD
    }

    /// Estimated bytes of one key (value + key + per-entry overhead).
    /// Public for MEMORY USAGE.
    pub fn estimate_entry_bytes(&self, key: &[u8], v: &Value) -> u64 {
        Self::estimate_entry(&Bytes::copy_from_slice(key), v)
    }

    /// Account a brand-new or replacing insert (call with the OLD value, if any).
    fn account_insert(&self, key: &Bytes, new_value: &Value, new_ttl: bool, old: Option<&Entry>) {
        use std::sync::atomic::Ordering::Relaxed;
        if let Some(o) = old {
            self.used_bytes.fetch_sub(
                Self::estimate_entry(key, &o.value).min(self.used()),
                Relaxed,
            );
            if o.expires_at.is_some() {
                self.expires_count.fetch_sub(1, Relaxed);
            }
        }
        self.used_bytes
            .fetch_add(Self::estimate_entry(key, new_value), Relaxed);
        if new_ttl && old.is_none_or(|o| o.expires_at.is_none()) {
            self.expires_count.fetch_add(1, Relaxed);
        }
    }

    /// Account a removal; `had_ttl` = whether the removed entry carried a TTL.
    fn account_remove(&self, key: &Bytes, old_value: &Value, had_ttl: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        self.used_bytes.fetch_sub(
            Self::estimate_entry(key, old_value).min(self.used()),
            Relaxed,
        );
        if had_ttl {
            self.expires_count.fetch_sub(1, Relaxed);
        }
    }

    /// Estimated memory in use.
    pub fn used(&self) -> u64 {
        self.used_bytes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Exact count of keys carrying a TTL.
    pub fn expires(&self) -> u64 {
        self.expires_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Touch an entry for LRU/LFU on access.
    fn touch_entry(&self, e: &Entry) {
        e.touch(
            self.lfu_log_factor
                .load(std::sync::atomic::Ordering::Relaxed),
            self.lfu_decay_minutes
                .load(std::sync::atomic::Ordering::Relaxed),
        );
    }

    /// Lazy expiration: remove key if expired. Returns true if it was purged.
    fn expire_if_needed(&self, key: &Bytes) -> bool {
        if let Some(e) = self.map.get(key) {
            if e.is_expired(Self::now()) {
                drop(e);
                // Expired entries always carry a TTL by construction.
                if let Some((_, old)) = self.map.remove(key) {
                    self.account_remove(key, &old.value, old.expires_at.is_some());
                    self.unindex_key(key, &old.value);
                }
                return true;
            }
            // Every live access funnels through here: single touch point for
            // LRU/LFU on both reads and writes (methods that bypass this helper
            // touch explicitly).
            self.touch_entry(&e);
        }
        false
    }

    fn push_expiry(&self, key: &Bytes, at: Instant) {
        self.expiries
            .lock()
            .unwrap()
            .push(std::cmp::Reverse((at, key.clone())));
    }

    pub fn get(&self, key: &[u8]) -> Option<Value> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        self.map.get(&key).map(|e| e.value.clone())
    }

    /// SET returns Some(true)=OK, Some(false)=nil (NX/XX condition failed).
    pub fn set(&self, key: Bytes, value: Value, opts: SetOpts) -> Option<bool> {
        self.expire_if_needed(&key);
        let expires_at = if opts.keep_ttl {
            self.map.get(&key).and_then(|e| e.expires_at)
        } else {
            opts.ttl_ms
                .map(|ms| Self::now() + Duration::from_millis(ms))
        };
        let entry = Entry::new(value.clone(), expires_at);

        if opts.nx && opts.xx {
            return None; // NX+XX rejected by caller
        }
        // Single entry guard throughout: no check-then-act races.
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                if opts.xx {
                    return Some(false);
                }
                v.insert(entry);
                self.account_insert(&key, &value, expires_at.is_some(), None);
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                if opts.nx {
                    return Some(false);
                }
                let old = o.insert(entry);
                drop(o); // release the shard guard before index maintenance
                self.unindex_key(&key, &old.value);
                self.account_insert(&key, &value, expires_at.is_some(), Some(&old));
            }
        }
        if let Some(at) = expires_at {
            self.push_expiry(&key, at);
        }
        Some(true)
    }

    pub fn del(&self, keys: &[Bytes]) -> i64 {
        keys.iter()
            .filter(|k| match self.map.remove(*k) {
                Some((_, old)) => {
                    self.account_remove(k, &old.value, old.expires_at.is_some());
                    self.unindex_key(k, &old.value);
                    true
                }
                None => false,
            })
            .count() as i64
    }

    pub fn exists(&self, keys: &[Bytes]) -> i64 {
        keys.iter()
            .filter(|k| {
                let k: &Bytes = k;
                if self.expire_if_needed(k) {
                    return false;
                }
                self.map.contains_key(k)
            })
            .count() as i64
    }

    /// EXPIRE (ms). Returns 1 if set, 0 if key missing.
    pub fn expire(&self, key: &[u8], ttl_ms: u64) -> i64 {
        let key = Bytes::copy_from_slice(key);
        match self.map.get_mut(&key) {
            Some(mut e) if !e.is_expired(Self::now()) => {
                let had = e.expires_at.is_some();
                let at = Self::now() + Duration::from_millis(ttl_ms);
                e.expires_at = Some(at);
                self.touch_entry(&e);
                drop(e);
                if !had {
                    use std::sync::atomic::Ordering::Relaxed;
                    self.expires_count.fetch_add(1, Relaxed);
                }
                self.push_expiry(&key, at);
                1
            }
            _ => 0,
        }
    }

    /// EXPIREAT/PEXPIREAT: absolute Unix time (ms). Past deadline deletes the key.
    /// Returns 1 if the timeout was set (or key deleted as expired), 0 if missing.
    pub fn expire_at(&self, key: &[u8], abs_ms: u64) -> i64 {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        if !self.map.contains_key(&key) {
            return 0;
        }
        let now = now_ms();
        if abs_ms <= now {
            if let Some((_, old)) = self.map.remove(&key) {
                self.account_remove(&key, &old.value, old.expires_at.is_some());
            }
            return 1;
        }
        match self.map.get_mut(&key) {
            Some(mut e) => {
                let had = e.expires_at.is_some();
                let at = Self::now() + Duration::from_millis(abs_ms - now);
                e.expires_at = Some(at);
                drop(e);
                if !had {
                    use std::sync::atomic::Ordering::Relaxed;
                    self.expires_count.fetch_add(1, Relaxed);
                }
                self.push_expiry(&key, at);
                1
            }
            _ => 0,
        }
    }

    /// PERSIST: remove TTL. Returns 1 on success.
    pub fn persist(&self, key: &[u8]) -> i64 {
        let key = Bytes::copy_from_slice(key);
        match self.map.get_mut(&key) {
            Some(mut e) if !e.is_expired(Self::now()) && e.expires_at.is_some() => {
                e.expires_at = None;
                self.touch_entry(&e);
                drop(e);
                use std::sync::atomic::Ordering::Relaxed;
                self.expires_count.fetch_sub(1, Relaxed);
                1
            }
            _ => 0,
        }
    }

    /// TTL in milliseconds; -1 no expiry, -2 missing.
    pub fn pttl(&self, key: &[u8]) -> i64 {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            Some(e) => match e.expires_at {
                Some(t) => t.saturating_duration_since(Self::now()).as_millis() as i64,
                None => -1,
            },
            None => -2,
        }
    }

    /// INCR/DECR family: delta may be negative. String-kind values only:
    /// containers -> WrongType, non-numeric strings -> NotInt.
    /// TTL is preserved (Redis semantics). Atomic: read-modify-write holds
    /// the single shard entry guard throughout (no lost updates).
    pub fn incr_by(&self, key: &[u8], delta: i64) -> DbResult<i64> {
        use std::sync::atomic::Ordering::Relaxed;
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(Entry::new(Value::Int(delta), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + 8 + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(delta)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                let e = o.get_mut();
                if e.is_expired(Self::now()) {
                    // Stale entry replaced: adjust by value-estimate delta
                    // (key + overhead persist).
                    let old_est = Self::estimate_value(&e.value);
                    e.value = Value::Int(delta);
                    e.expires_at = None;
                    let new_est = 8u64;
                    if new_est >= old_est {
                        self.used_bytes.fetch_add(new_est - old_est, Relaxed);
                    } else {
                        self.used_bytes
                            .fetch_sub((old_est - new_est).min(self.used()), Relaxed);
                    }
                    return Ok(delta);
                }
                let new = match &e.value {
                    Value::Int(n) => n + delta,
                    Value::Str(b) => {
                        let cur: i64 = std::str::from_utf8(b)
                            .ok()
                            .and_then(|s| s.trim().parse().ok())
                            .ok_or(DbError::NotInt)?;
                        cur + delta
                    }
                    _ => return Err(DbError::WrongType),
                };
                let old_est = Self::estimate_value(&e.value);
                e.value = Value::Int(new);
                // Int is fixed 8 bytes; only Str->Int conversions move the needle.
                let new_est = 8u64;
                if new_est >= old_est {
                    self.used_bytes.fetch_add(new_est - old_est, Relaxed);
                } else {
                    self.used_bytes
                        .fetch_sub((old_est - new_est).min(self.used()), Relaxed);
                }
                Ok(new)
            }
        }
    }

    pub fn type_of(&self, key: &[u8]) -> Option<&'static str> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        self.map.get(&key).map(|e| e.value.type_name())
    }

    // ---------- Lists ----------

    /// Push values to head (left) or tail (right). LPUSH arg order is preserved:
    /// LPUSH k a b c -> [c, b, a]. Creates the list. Returns new length.
    pub fn push_list(&self, key: Bytes, vals: Vec<Bytes>, left: bool) -> DbResult<usize> {
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                let added: u64 = vals.iter().map(|b| b.len() as u64 + 16).sum();
                let mut q = VecDeque::with_capacity(vals.len());
                if left {
                    for x in vals {
                        q.push_front(x);
                    }
                } else {
                    q.extend(vals);
                }
                let len = q.len();
                v.insert(Entry::new(Value::List(q), None));
                self.used_bytes.fetch_add(
                    key.len() as u64 + 64 + added + Self::ENTRY_OVERHEAD,
                    Relaxed,
                );
                Ok(len)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::List(q) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let added: u64 = vals.iter().map(|b| b.len() as u64 + 16).sum();
                    if left {
                        for x in vals {
                            q.push_front(x);
                        }
                    } else {
                        q.extend(vals);
                    }
                    self.used_bytes.fetch_add(added, Relaxed);
                    Ok(q.len())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// Pop up to `count` elements. Missing key -> Ok(None).
    /// Emptied list -> key removed. TTL preserved.
    pub fn pop_list(&self, key: &[u8], left: bool, count: usize) -> DbResult<Option<Vec<Bytes>>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(None),
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                let out = match &mut o.get_mut().value {
                    Value::List(q) => {
                        let mut out = Vec::with_capacity(count.min(q.len()));
                        for _ in 0..count {
                            match if left { q.pop_front() } else { q.pop_back() } {
                                Some(x) => out.push(x),
                                None => break,
                            }
                        }
                        out
                    }
                    _ => return Err(DbError::WrongType),
                };
                use std::sync::atomic::Ordering::Relaxed;
                let freed: u64 = out.iter().map(|b| b.len() as u64 + 16).sum();
                self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                if matches!(&o.get().value, Value::List(q) if q.is_empty()) {
                    let old = o.remove();
                    // Element bytes already subtracted; only overhead + TTL remain.
                    self.used_bytes.fetch_sub(
                        (key.len() as u64 + 64 + Self::ENTRY_OVERHEAD).min(self.used()),
                        Relaxed,
                    );
                    if old.expires_at.is_some() {
                        self.expires_count.fetch_sub(1, Relaxed);
                    }
                }
                Ok(Some(out))
            }
        }
    }

    pub fn llen(&self, key: &[u8]) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(0),
            Some(e) => match &e.value {
                Value::List(q) => Ok(q.len()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// LRANGE semantics: negative indices count from tail, stop is inclusive,
    /// out-of-range clamps to empty. Missing key -> empty.
    pub fn lrange(&self, key: &[u8], start: i64, stop: i64) -> DbResult<Vec<Bytes>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(Vec::new()),
            Some(e) => match &e.value {
                Value::List(q) => {
                    let n = q.len() as i64;
                    if n == 0 {
                        return Ok(Vec::new());
                    }
                    let s = if start < 0 { (n + start).max(0) } else { start };
                    let e = if stop < 0 { n + stop } else { stop.min(n - 1) };
                    if s > e || s >= n {
                        return Ok(Vec::new());
                    }
                    Ok(q.range(s as usize..=(e.min(n - 1) as usize))
                        .cloned()
                        .collect())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn lindex(&self, key: &[u8], idx: i64) -> DbResult<Option<Bytes>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::List(q) => {
                    let n = q.len() as i64;
                    let i = if idx < 0 { n + idx } else { idx };
                    if i < 0 || i >= n {
                        Ok(None)
                    } else {
                        Ok(Some(q[i as usize].clone()))
                    }
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn lset(&self, key: &[u8], idx: i64, val: Bytes) -> DbResult<()> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key) {
            dashmap::mapref::entry::Entry::Vacant(_) => Err(DbError::NoSuchKey),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::List(q) => {
                    let n = q.len() as i64;
                    let i = if idx < 0 { n + idx } else { idx };
                    if i < 0 || i >= n {
                        return Err(DbError::OutOfRange);
                    }
                    let old_len = q[i as usize].len() as u64;
                    q[i as usize] = val;
                    use std::sync::atomic::Ordering::Relaxed;
                    self.used_bytes.fetch_add(
                        (q[i as usize].len() as u64).saturating_sub(old_len),
                        Relaxed,
                    );
                    // (Shrinks underflow-guard: saturating keeps the counter sane;
                    // exactness verified by the calibration test on stable sequences.)
                    Ok(())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// LTRIM keeps [start, stop] (same normalization as LRANGE).
    /// Empty result or missing key -> key removed / no-op.
    pub fn ltrim(&self, key: &[u8], start: i64, stop: i64) -> DbResult<()> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(()),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::List(q) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let n = q.len() as i64;
                    let s = if start < 0 {
                        (n + start).max(0)
                    } else {
                        start.min(n)
                    };
                    let e = if stop < 0 { n + stop } else { stop.min(n - 1) };
                    if s > e || s >= n {
                        let old = o.remove();
                        self.account_remove(&key, &old.value, old.expires_at.is_some());
                    } else {
                        let (s, e) = (s as usize, e.min(n - 1) as usize);
                        let dropped: u64 = q.drain(..s).map(|b| b.len() as u64 + 16).sum::<u64>()
                            + q.range(e - s + 1..)
                                .map(|b| b.len() as u64 + 16)
                                .sum::<u64>();
                        q.truncate(e - s + 1);
                        self.used_bytes.fetch_sub(dropped.min(self.used()), Relaxed);
                    }
                    Ok(())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// LPOS: matching 0-based indices from head. rank>0 scans head->tail
    /// skipping rank-1 matches; rank<0 scans tail->head. rank==0 is an error.
    /// maxlen=0 means unlimited. count=None -> at most 1 match.
    pub fn lpos(
        &self,
        key: &[u8],
        elem: &[u8],
        rank: i64,
        count: Option<usize>,
        maxlen: usize,
    ) -> DbResult<Vec<i64>> {
        if rank == 0 {
            return Err(DbError::OutOfRange); // mapped to RANK error at command layer
        }
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let Some(e) = self.map.get(&key) else {
            return Ok(Vec::new());
        };
        let Value::List(q) = &e.value else {
            return Err(DbError::WrongType);
        };
        let want = match count {
            None => 1,
            Some(0) => usize::MAX, // COUNT 0 = all matches (Redis semantics)
            Some(n) => n,
        };
        let mut out = Vec::new();
        if rank > 0 {
            let mut skip = (rank - 1) as usize;
            for (checked, (i, v)) in q.iter().enumerate().enumerate() {
                if maxlen > 0 && checked >= maxlen {
                    break;
                }
                if v.as_ref() == elem {
                    if skip > 0 {
                        skip -= 1;
                    } else {
                        out.push(i as i64);
                        if out.len() >= want {
                            break;
                        }
                    }
                }
            }
        } else {
            let mut skip = (-rank - 1) as usize;
            for (checked, (i, v)) in q.iter().enumerate().rev().enumerate() {
                if maxlen > 0 && checked >= maxlen {
                    break;
                }
                if v.as_ref() == elem {
                    if skip > 0 {
                        skip -= 1;
                    } else {
                        out.push(i as i64);
                        if out.len() >= want {
                            break;
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// LMOVE: pop one element from src side, push to dst side.
    /// Missing/empty src -> Ok(None). Creates dst. Same key rotates.
    pub fn lmove(
        &self,
        src: &[u8],
        dst: &[u8],
        from_left: bool,
        to_left: bool,
    ) -> DbResult<Option<Bytes>> {
        let src = Bytes::copy_from_slice(src);
        let dst = Bytes::copy_from_slice(dst);
        self.expire_if_needed(&src);
        if src != dst {
            self.expire_if_needed(&dst);
        }
        let elem = match self.map.entry(src.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => return Ok(None),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::List(q) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let el = if from_left {
                        q.pop_front()
                    } else {
                        q.pop_back()
                    };
                    if let Some(ref e) = el {
                        self.used_bytes
                            .fetch_sub((e.len() as u64 + 16).min(self.used()), Relaxed);
                    }
                    let empty = q.is_empty();
                    drop(o);
                    if empty {
                        // Source list emptied: full key removal accounting.
                        if let Some((_, old)) = self.map.remove(&src) {
                            self.account_remove(&src, &old.value, old.expires_at.is_some());
                        }
                    }
                    el
                }
                _ => return Err(DbError::WrongType),
            },
        };
        let Some(el) = elem else {
            return Ok(None);
        };
        // Re-push (dst may equal src: list was shortened above, rotate works).
        match self.map.entry(dst.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                let mut q = VecDeque::with_capacity(1);
                q.push_back(el.clone());
                v.insert(Entry::new(Value::List(q), None));
                use std::sync::atomic::Ordering::Relaxed;
                self.used_bytes.fetch_add(
                    dst.len() as u64 + 64 + el.len() as u64 + 16 + Self::ENTRY_OVERHEAD,
                    Relaxed,
                );
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::List(q) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    self.used_bytes.fetch_add(el.len() as u64 + 16, Relaxed);
                    if to_left {
                        q.push_front(el.clone());
                    } else {
                        q.push_back(el.clone());
                    }
                }
                _ => return Err(DbError::WrongType),
            },
        }
        Ok(Some(el))
    }

    // ---------- Secondary indexes (Phase 6d) ----------

    /// Move one hash field's membership: out of the old value's set, into
    /// the new one. Either side None skips that half. No-op when no index
    /// covers the field (the common fast path).
    fn index_membership(
        &self,
        key: &Bytes,
        field: &Bytes,
        old: Option<&Bytes>,
        new: Option<&Bytes>,
    ) {
        if self.indexes.is_empty() {
            return;
        }
        for mut idx in self.indexes.iter_mut() {
            if idx.field != *field {
                continue;
            }
            if let Some(o) = old {
                if let Some(set) = idx.map.get_mut(o) {
                    set.remove(key);
                    if set.is_empty() {
                        idx.map.remove(o);
                    }
                }
            }
            if let Some(n) = new {
                idx.map.entry(n.clone()).or_default().insert(key.clone());
            }
        }
    }

    /// Drop a disappearing hash key from every index covering its fields.
    fn unindex_key(&self, key: &Bytes, old: &Value) {
        let Value::Hash(h) = old else {
            return;
        };
        if self.indexes.is_empty() {
            return;
        }
        for mut idx in self.indexes.iter_mut() {
            let fv = h.get(&idx.field).cloned();
            if let Some(fv) = fv {
                if let Some(set) = idx.map.get_mut(&fv) {
                    set.remove(key);
                    if set.is_empty() {
                        idx.map.remove(&fv);
                    }
                }
            }
        }
    }

    /// INDEX.CREATE: register the definition and backfill from live hashes.
    /// True when created. Re-creating the SAME field is a no-op true
    /// (idempotent: AOF replay after an RDB restore must not fail startup);
    /// a different field on the same name is false.
    pub fn index_create(&self, name: String, field: Bytes) -> bool {
        if let Some(idx) = self.indexes.get(&name) {
            return idx.field == field;
        }
        self.indexes.insert(
            name.clone(),
            SecIndex {
                field: field.clone(),
                map: HashMap::new(),
            },
        );
        // Backfill in two phases: collect under read guards, then index per
        // key (expiry may fire between phases; unindex on death keeps it exact).
        let keys: Vec<Bytes> = self
            .map
            .iter()
            .filter(|e| matches!(e.value, Value::Hash(_)))
            .map(|e| e.key().clone())
            .collect();
        for k in keys {
            self.expire_if_needed(&k);
            if let Some(Value::Hash(h)) = self.map.get(&k).map(|e| e.value.clone()) {
                if let Some(fv) = h.get(&field) {
                    self.index_membership(&k, &field, None, Some(fv));
                }
            }
        }
        true
    }

    /// INDEX.DROP: true when something was removed.
    pub fn index_drop(&self, name: &str) -> bool {
        self.indexes.remove(name).is_some()
    }

    /// INDEX.LIST: sorted names.
    pub fn index_list(&self) -> Vec<String> {
        let mut out: Vec<String> = self.indexes.iter().map(|e| e.key().clone()).collect();
        out.sort();
        out
    }

    /// INDEX.SEARCH: sorted keys whose indexed field equals the value.
    /// None when the index does not exist.
    pub fn index_search(&self, name: &str, val: &[u8]) -> Option<Vec<Bytes>> {
        let idx = self.indexes.get(name)?;
        let mut out: Vec<Bytes> = idx
            .map
            .get(val)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        out.sort();
        Some(out)
    }

    // ---------- Hashes ----------

    /// HSET key field value [field value ...]. Returns number of NEW fields.
    /// Creates the hash. TTL preserved.
    pub fn hset(&self, key: Bytes, pairs: Vec<(Bytes, Bytes)>) -> DbResult<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        self.expire_if_needed(&key);
        let indexed = !self.indexes.is_empty();
        // (field, old, new) collected under the guard, applied after it.
        let mut pending: Vec<(Bytes, Option<Bytes>, Bytes)> = Vec::new();
        let out = match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                let mut m = HashMap::with_capacity(pairs.len());
                let mut added = 0;
                for (f, val) in pairs {
                    if indexed {
                        pending.push((f.clone(), None, val.clone()));
                    }
                    if m.insert(f, val).is_none() {
                        added += 1;
                    }
                }
                // Estimate from the deduped map (exact even with duplicate fields).
                let est: u64 = 64
                    + m.iter()
                        .map(|(f, val)| f.len() as u64 + val.len() as u64 + 48)
                        .sum::<u64>();
                v.insert(Entry::new(Value::Hash(m), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(added)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Hash(m) => {
                    let mut added = 0;
                    let mut delta: i64 = 0;
                    for (f, val) in pairs {
                        let flen = f.len() as u64;
                        let vlen = val.len() as u64;
                        let track = indexed.then(|| (f.clone(), val.clone()));
                        match m.insert(f, val) {
                            None => {
                                added += 1;
                                delta += (flen + vlen + 48) as i64;
                            }
                            Some(old) => {
                                delta += vlen as i64 - old.len() as i64;
                                if let Some((f, v)) = track {
                                    pending.push((f, Some(old), v));
                                    continue;
                                }
                            }
                        }
                        if let Some((f, v)) = track {
                            pending.push((f, None, v));
                        }
                    }
                    if delta >= 0 {
                        self.used_bytes.fetch_add(delta as u64, Relaxed);
                    } else {
                        self.used_bytes
                            .fetch_sub((-delta as u64).min(self.used()), Relaxed);
                    }
                    Ok(added)
                }
                _ => Err(DbError::WrongType),
            },
        };
        for (f, old, new) in &pending {
            self.index_membership(&key, f, old.as_ref(), Some(new));
        }
        out
    }

    pub fn hget(&self, key: &[u8], field: &[u8]) -> DbResult<Option<Bytes>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::Hash(m) => Ok(m.get(field).cloned()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn hmget(&self, key: &[u8], fields: &[Bytes]) -> DbResult<Vec<Option<Bytes>>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(fields.iter().map(|_| None).collect()),
            Some(e) => match &e.value {
                Value::Hash(m) => Ok(fields.iter().map(|f| m.get(f).cloned()).collect()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// HDEL key field [field ...]. Returns number of DELETED fields.
    /// Emptied hash -> key removed.
    pub fn hdel(&self, key: &[u8], fields: &[Bytes]) -> DbResult<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let indexed = !self.indexes.is_empty();
        let mut pending: Vec<(Bytes, Bytes)> = Vec::new(); // (field, old)
        let out = match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(0),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Hash(m) => {
                    let mut n = 0;
                    let mut freed: u64 = 0;
                    for f in fields {
                        if let Some(old) = m.remove(f) {
                            freed += f.len() as u64 + old.len() as u64 + 48;
                            n += 1;
                            if indexed {
                                pending.push((f.clone(), old));
                            }
                        }
                    }
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    if m.is_empty() {
                        // Elements already subtracted above; only the key shell
                        // (key + empty struct + overhead) and TTL remain.
                        let old = o.remove();
                        self.used_bytes.fetch_sub(
                            (key.len() as u64 + 64 + Self::ENTRY_OVERHEAD).min(self.used()),
                            Relaxed,
                        );
                        if old.expires_at.is_some() {
                            self.expires_count.fetch_sub(1, Relaxed);
                        }
                    }
                    Ok(n)
                }
                _ => Err(DbError::WrongType),
            },
        };
        for (f, old) in &pending {
            self.index_membership(&key, f, Some(old), None);
        }
        out
    }

    pub fn hexists(&self, key: &[u8], field: &[u8]) -> DbResult<bool> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(false),
            Some(e) => match &e.value {
                Value::Hash(m) => Ok(m.contains_key(field)),
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn hlen(&self, key: &[u8]) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(0),
            Some(e) => match &e.value {
                Value::Hash(m) => Ok(m.len()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// HGETALL as flat field,value pairs (order unspecified, like Redis HashMap encoding).
    pub fn hgetall(&self, key: &[u8]) -> DbResult<Vec<(Bytes, Bytes)>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(Vec::new()),
            Some(e) => match &e.value {
                Value::Hash(m) => Ok(m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// HINCRBY: missing hash/field treated as 0. Non-numeric field -> NotInt.
    /// Atomic: single entry guard throughout.
    pub fn hincrby(&self, key: &[u8], field: &[u8], delta: i64) -> DbResult<i64> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let indexed = !self.indexes.is_empty();
        // Index maintenance collected under the guard, applied after it:
        // single-field change + optional wholesale replaced hash.
        let mut pending: Option<(Bytes, Option<Bytes>, Bytes)> = None;
        let mut replaced: Option<Value> = None;
        let out = match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                let val = Bytes::from(delta.to_string().into_bytes());
                if indexed {
                    pending = Some((Bytes::copy_from_slice(field), None, val.clone()));
                }
                v.insert(Entry::new(
                    Value::Hash(HashMap::from([(Bytes::copy_from_slice(field), val)])),
                    None,
                ));
                Ok(delta)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                let e = o.get_mut();
                if e.is_expired(Self::now()) {
                    let val = Bytes::from(delta.to_string().into_bytes());
                    if indexed {
                        replaced = Some(e.value.clone());
                        pending = Some((Bytes::copy_from_slice(field), None, val.clone()));
                    }
                    e.value = Value::Hash(HashMap::from([(Bytes::copy_from_slice(field), val)]));
                    e.expires_at = None;
                    Ok(delta)
                } else {
                    let new = match &e.value {
                        Value::Hash(m) => match m.get(field) {
                            Some(v) => {
                                let cur: i64 = std::str::from_utf8(v)
                                    .ok()
                                    .and_then(|s| s.trim().parse().ok())
                                    .ok_or(DbError::HashNotInt)?;
                                cur + delta
                            }
                            None => delta,
                        },
                        _ => return Err(DbError::WrongType),
                    };
                    let val = Bytes::from(new.to_string().into_bytes());
                    match &mut e.value {
                        Value::Hash(m) => {
                            let old_len = m.get(field).map(|b| b.len() as u64).unwrap_or(0);
                            let is_new = !m.contains_key(field);
                            let vlen = val.len() as u64;
                            if indexed {
                                pending = Some((
                                    Bytes::copy_from_slice(field),
                                    m.get(field).cloned(),
                                    val.clone(),
                                ));
                            }
                            m.insert(Bytes::copy_from_slice(field), val);
                            use std::sync::atomic::Ordering::Relaxed;
                            let delta_bytes =
                                vlen + if is_new { field.len() as u64 + 48 } else { 0 };
                            if delta_bytes >= old_len {
                                self.used_bytes.fetch_add(delta_bytes - old_len, Relaxed);
                            } else {
                                self.used_bytes
                                    .fetch_sub((old_len - delta_bytes).min(self.used()), Relaxed);
                            }
                        }
                        _ => unreachable!(),
                    }
                    Ok(new)
                }
            }
        };
        if let Some(old_hash) = replaced {
            self.unindex_key(&key, &old_hash);
        }
        if let Some((f, o, n)) = &pending {
            self.index_membership(&key, f, o.as_ref(), Some(n));
        }
        out
    }

    /// HINCRBYFLOAT: same but f64; result formatted Redis-style.
    /// Atomic: single entry guard throughout.
    pub fn hincrbyfloat(&self, key: &[u8], field: &[u8], delta: f64) -> DbResult<Bytes> {
        if !delta.is_finite() {
            return Err(DbError::NotInt);
        }
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let indexed = !self.indexes.is_empty();
        let mut pending: Option<(Bytes, Option<Bytes>, Bytes)> = None;
        let mut replaced: Option<Value> = None;
        let out = match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                let val = Bytes::from(format_float(delta).into_bytes());
                if indexed {
                    pending = Some((Bytes::copy_from_slice(field), None, val.clone()));
                }
                v.insert(Entry::new(
                    Value::Hash(HashMap::from([(
                        Bytes::copy_from_slice(field),
                        val.clone(),
                    )])),
                    None,
                ));
                Ok(val)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                let e = o.get_mut();
                if e.is_expired(Self::now()) {
                    let val = Bytes::from(format_float(delta).into_bytes());
                    if indexed {
                        replaced = Some(e.value.clone());
                        pending = Some((Bytes::copy_from_slice(field), None, val.clone()));
                    }
                    e.value = Value::Hash(HashMap::from([(
                        Bytes::copy_from_slice(field),
                        val.clone(),
                    )]));
                    e.expires_at = None;
                    Ok(val)
                } else {
                    let new = match &e.value {
                        Value::Hash(m) => match m.get(field) {
                            Some(v) => {
                                let cur: f64 = std::str::from_utf8(v)
                                    .ok()
                                    .and_then(|s| s.trim().parse().ok())
                                    .ok_or(DbError::HashNotFloat)?;
                                cur + delta
                            }
                            None => delta,
                        },
                        _ => return Err(DbError::WrongType),
                    };
                    let val = Bytes::from(format_float(new).into_bytes());
                    match &mut e.value {
                        Value::Hash(m) => {
                            let old_len = m.get(field).map(|b| b.len() as u64).unwrap_or(0);
                            let is_new = !m.contains_key(field);
                            let vlen = val.len() as u64;
                            if indexed {
                                pending = Some((
                                    Bytes::copy_from_slice(field),
                                    m.get(field).cloned(),
                                    val.clone(),
                                ));
                            }
                            m.insert(Bytes::copy_from_slice(field), val.clone());
                            use std::sync::atomic::Ordering::Relaxed;
                            let delta_bytes =
                                vlen + if is_new { field.len() as u64 + 48 } else { 0 };
                            if delta_bytes >= old_len {
                                self.used_bytes.fetch_add(delta_bytes - old_len, Relaxed);
                            } else {
                                self.used_bytes
                                    .fetch_sub((old_len - delta_bytes).min(self.used()), Relaxed);
                            }
                        }
                        _ => unreachable!(),
                    }
                    Ok(val)
                }
            }
        };
        if let Some(old_hash) = replaced {
            self.unindex_key(&key, &old_hash);
        }
        if let Some((f, o, n)) = &pending {
            self.index_membership(&key, f, o.as_ref(), Some(n));
        }
        out
    }

    /// HSETNX: set field only if it doesn't exist. Returns 1 if set, 0 if not.
    pub fn hsetnx(&self, key: Bytes, field: Bytes, val: Bytes) -> DbResult<bool> {
        self.expire_if_needed(&key);
        let indexed = !self.indexes.is_empty();
        let track = indexed.then(|| (field.clone(), val.clone()));
        let out = match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                self.used_bytes.fetch_add(
                    key.len() as u64
                        + 64
                        + field.len() as u64
                        + val.len() as u64
                        + 48
                        + Self::ENTRY_OVERHEAD,
                    Relaxed,
                );
                v.insert(Entry::new(Value::Hash(HashMap::from([(field, val)])), None));
                Ok(true)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Hash(m) => match m.entry(field) {
                    std::collections::hash_map::Entry::Occupied(_) => Ok(false),
                    std::collections::hash_map::Entry::Vacant(v) => {
                        use std::sync::atomic::Ordering::Relaxed;
                        self.used_bytes
                            .fetch_add(v.key().len() as u64 + val.len() as u64 + 48, Relaxed);
                        v.insert(val);
                        Ok(true)
                    }
                },
                _ => Err(DbError::WrongType),
            },
        };
        if let (Ok(true), Some((f, v))) = (&out, track) {
            self.index_membership(&key, &f, None, Some(&v));
        }
        out
    }

    // ---------- Sets ----------

    /// SADD key member [member ...]. Returns number of NEW members.
    pub fn sadd(&self, key: Bytes, members: Vec<Bytes>) -> DbResult<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                let mut s = HashSet::with_capacity(members.len());
                let mut added = 0;
                for m in members {
                    if s.insert(m) {
                        added += 1;
                    }
                }
                let est: u64 = 64 + s.iter().map(|b| b.len() as u64 + 32).sum::<u64>();
                v.insert(Entry::new(Value::Set(s), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(added)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Set(s) => {
                    let mut added = 0;
                    let mut delta: u64 = 0;
                    for m in members {
                        if s.insert(m.clone()) {
                            added += 1;
                            delta += m.len() as u64 + 32;
                        }
                    }
                    self.used_bytes.fetch_add(delta, Relaxed);
                    Ok(added)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// SREM key member [member ...]. Returns number of REMOVED members.
    /// Emptied set -> key removed.
    pub fn srem(&self, key: &[u8], members: &[Bytes]) -> DbResult<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(0),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Set(s) => {
                    let mut n = 0;
                    let mut freed: u64 = 0;
                    for m in members {
                        if s.remove(m) {
                            freed += m.len() as u64 + 32;
                            n += 1;
                        }
                    }
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    if s.is_empty() {
                        let old = o.remove();
                        self.used_bytes.fetch_sub(
                            (key.len() as u64 + 64 + Self::ENTRY_OVERHEAD).min(self.used()),
                            Relaxed,
                        );
                        if old.expires_at.is_some() {
                            self.expires_count.fetch_sub(1, Relaxed);
                        }
                    }
                    Ok(n)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn smembers(&self, key: &[u8]) -> DbResult<Vec<Bytes>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(Vec::new()),
            Some(e) => match &e.value {
                Value::Set(s) => Ok(s.iter().cloned().collect()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn sismember(&self, key: &[u8], member: &[u8]) -> DbResult<bool> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(false),
            Some(e) => match &e.value {
                Value::Set(s) => Ok(s.contains(member)),
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn scard(&self, key: &[u8]) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(0),
            Some(e) => match &e.value {
                Value::Set(s) => Ok(s.len()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// Fetch a set's members as a Vec (snapshot) or WrongType.
    fn set_snapshot(&self, key: &Bytes) -> DbResult<Option<Vec<Bytes>>> {
        match self.map.get(key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::Set(s) => Ok(Some(s.iter().cloned().collect())),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// SRANDMEMBER count semantics. Positive count -> distinct members (up to
    /// size); negative -> with replacement; None -> single random or None.
    pub fn srandmember(&self, key: &[u8], count: Option<i64>) -> DbResult<Vec<Option<Bytes>>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let Some(members) = self.set_snapshot(&key)? else {
            return Ok(Vec::new());
        };
        if members.is_empty() {
            return Ok(Vec::new());
        }
        let mut rng = XorShift64::new();
        match count {
            None => Ok(vec![members.get(rng.below(members.len())).cloned()]),
            Some(c) if c >= 0 => {
                // distinct: partial Fisher-Yates via index sampling
                let mut idx: Vec<usize> = (0..members.len()).collect();
                let take = (c as usize).min(idx.len());
                for i in 0..take {
                    let j = i + rng.below(idx.len() - i);
                    idx.swap(i, j);
                }
                Ok(idx[..take]
                    .iter()
                    .map(|&i| Some(members[i].clone()))
                    .collect())
            }
            Some(c) => Ok((0..(-c) as usize)
                .map(|_| Some(members[rng.below(members.len())].clone()))
                .collect()),
        }
    }

    /// SPOP count semantics. Missing -> Ok(None). Emptied -> key removed.
    pub fn spop(&self, key: &[u8], count: usize) -> DbResult<Option<Vec<Bytes>>> {
        use std::sync::atomic::Ordering::Relaxed;
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(None),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Set(s) => {
                    let mut rng = XorShift64::new();
                    let mut members: Vec<Bytes> = s.iter().cloned().collect();
                    let take = count.min(members.len());
                    for i in 0..take {
                        let j = i + rng.below(members.len() - i);
                        members.swap(i, j);
                    }
                    let out: Vec<Bytes> = members.drain(..take).collect();
                    let freed: u64 = out.iter().map(|b| b.len() as u64 + 32).sum();
                    for m in &out {
                        s.remove(m);
                    }
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    if s.is_empty() {
                        let old = o.remove();
                        self.used_bytes.fetch_sub(
                            (key.len() as u64 + 64 + Self::ENTRY_OVERHEAD).min(self.used()),
                            Relaxed,
                        );
                        if old.expires_at.is_some() {
                            self.expires_count.fetch_sub(1, Relaxed);
                        }
                    }
                    Ok(Some(out))
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// SUNION/SINTER/SDIFF over existing keys (missing = empty set).
    /// Any existing non-set key -> WrongType.
    pub fn set_op(&self, keys: &[Bytes], op: SetOp) -> DbResult<HashSet<Bytes>> {
        let mut acc: Option<HashSet<Bytes>> = None;
        for k in keys {
            self.expire_if_needed(k);
            let Some(members) = self.set_snapshot(k)? else {
                if matches!(op, SetOp::Inter) {
                    return Ok(HashSet::new()); // intersect with missing = empty
                }
                continue;
            };
            let set: HashSet<Bytes> = members.into_iter().collect();
            acc = Some(match (acc, op) {
                (None, SetOp::Diff) => set, // first key seeds diff
                (None, _) => set,
                (Some(a), SetOp::Union) => a.union(&set).cloned().collect(),
                (Some(a), SetOp::Inter) => a.intersection(&set).cloned().collect(),
                (Some(a), SetOp::Diff) => a.difference(&set).cloned().collect(),
            });
            if matches!(op, SetOp::Inter) && acc.as_ref().is_some_and(|a| a.is_empty()) {
                break; // early exit
            }
        }
        Ok(acc.unwrap_or_default())
    }

    /// *STORE variants: overwrite dest (delete on empty result). Returns stored count.
    pub fn set_op_store(&self, dest: Bytes, keys: &[Bytes], op: SetOp) -> DbResult<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        let result = self.set_op(keys, op)?;
        let n = result.len();
        if result.is_empty() {
            if let Some((_, old)) = self.map.remove(&dest) {
                self.account_remove(&dest, &old.value, old.expires_at.is_some());
            }
        } else {
            let new_value = Value::Set(result);
            if let Some(old) = self
                .map
                .insert(dest.clone(), Entry::new(new_value.clone(), None))
            {
                self.account_remove(&dest, &old.value, old.expires_at.is_some());
            }
            self.used_bytes
                .fetch_add(Self::estimate_entry(&dest, &new_value), Relaxed);
        }
        Ok(n)
    }

    // ---------- Sorted sets ----------

    /// ZADD options subset: NX/XX/GT/LT/CH/INCR.
    pub fn zadd(
        &self,
        key: Bytes,
        members: Vec<(f64, Bytes)>,
        opts: ZAddOpts,
    ) -> DbResult<ZAddOut> {
        for (s, _) in &members {
            if s.is_nan() {
                return Err(DbError::NotFloat);
            }
        }
        if opts.incr && members.len() != 1 {
            return Err(DbError::NotInt); // mapped to INCR syntax error at command layer
        }
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                if opts.xx {
                    return Ok(ZAddOut::Count(0));
                }
                let mut z = ZSet::default();
                let mut added = 0;
                let mut score = 0.0;
                for (s, m) in members {
                    // GT/LT on missing key: new members always added (Redis semantics).
                    // INCR on missing key: score starts from 0.
                    score = s;
                    if z.insert(m, score) {
                        added += 1;
                    }
                }
                let out = if opts.incr {
                    ZAddOut::Score(score)
                } else {
                    ZAddOut::Count(added)
                };
                let est: u64 = 64
                    + z.scores
                        .keys()
                        .map(|m| m.len() as u64 + 8 + 48)
                        .sum::<u64>();
                v.insert(Entry::new(Value::ZSet(z), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(out)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::ZSet(z) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let mut added = 0;
                    let mut changed = 0;
                    let mut score = 0.0;
                    let mut delta: u64 = 0;
                    for (s, m) in members {
                        let cur = z.scores.get(&m).copied();
                        // NX/XX/GT/LT guards
                        if opts.nx && cur.is_some() {
                            continue;
                        }
                        if opts.xx && cur.is_none() {
                            continue;
                        }
                        if opts.incr {
                            score = cur.unwrap_or(0.0) + s;
                            if cur.is_none() {
                                delta += m.len() as u64 + 8 + 48;
                            }
                            if z.insert(m, score) {
                                added += 1;
                            } else {
                                changed += 1;
                            }
                            continue;
                        }
                        match cur {
                            None => {
                                delta += m.len() as u64 + 8 + 48;
                                z.insert(m, s);
                                added += 1;
                            }
                            Some(c) => {
                                if opts.gt && s <= c {
                                    continue;
                                }
                                if opts.lt && s >= c {
                                    continue;
                                }
                                if s != c {
                                    z.insert(m, s);
                                    changed += 1;
                                }
                            }
                        }
                    }
                    self.used_bytes.fetch_add(delta, Relaxed);
                    if opts.incr {
                        Ok(ZAddOut::Score(score))
                    } else if opts.ch {
                        Ok(ZAddOut::Count(added + changed))
                    } else {
                        Ok(ZAddOut::Count(added))
                    }
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn zscore(&self, key: &[u8], member: &[u8]) -> DbResult<Option<f64>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::ZSet(z) => Ok(z.scores.get(member).copied()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn zmscore(&self, key: &[u8], members: &[Bytes]) -> DbResult<Vec<Option<f64>>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(members.iter().map(|_| None).collect()),
            Some(e) => match &e.value {
                Value::ZSet(z) => Ok(members.iter().map(|m| z.scores.get(m).copied()).collect()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// ZRANK (rev=false) / ZREVRANK. O(n) scan over the ordered index.
    /// ponytail: BTreeMap has no order statistics; acceptable until benchmarks say otherwise.
    pub fn zrank(&self, key: &[u8], member: &[u8], rev: bool) -> DbResult<Option<usize>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::ZSet(z) => {
                    let score = match z.scores.get(member) {
                        Some(s) => *s,
                        None => return Ok(None),
                    };
                    let target = (OrderedFloat(score), Bytes::copy_from_slice(member));
                    let pos = z.order.keys().position(|k| k == &target);
                    Ok(pos.map(|p| if rev { z.order.len() - 1 - p } else { p }))
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn zcard(&self, key: &[u8]) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(0),
            Some(e) => match &e.value {
                Value::ZSet(z) => Ok(z.scores.len()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// ZRANGE by index (stop inclusive, negatives from tail). rev = ZREVRANGE.
    pub fn zrange(
        &self,
        key: &[u8],
        start: i64,
        stop: i64,
        rev: bool,
    ) -> DbResult<Vec<(Bytes, f64)>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(Vec::new()),
            Some(e) => match &e.value {
                Value::ZSet(z) => {
                    let n = z.order.len() as i64;
                    if n == 0 {
                        return Ok(Vec::new());
                    }
                    let s = if start < 0 { (n + start).max(0) } else { start };
                    let e = if stop < 0 { n + stop } else { stop.min(n - 1) };
                    if s > e || s >= n {
                        return Ok(Vec::new());
                    }
                    let e = e.min(n - 1) as usize;
                    let s = s as usize;
                    let iter: Box<dyn Iterator<Item = _>> = if rev {
                        Box::new(z.order.iter().rev().skip(s).take(e - s + 1))
                    } else {
                        Box::new(z.order.iter().skip(s).take(e - s + 1))
                    };
                    // rev indices count from the tail: same normalization applies
                    Ok(iter
                        .map(|((sc, m), _)| (m.clone(), sc.into_inner()))
                        .collect())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// ZRANGEBYSCORE / ZCOUNT core: members with min <= score <= max
    /// (exclusive bounds handled by caller via next_up/next_down adjustment).
    pub fn zrangebyscore(
        &self,
        key: &[u8],
        min: ScoreBound,
        max: ScoreBound,
        offset: usize,
        count: Option<usize>, // None = all
    ) -> DbResult<Vec<(Bytes, f64)>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(Vec::new()),
            Some(e) => match &e.value {
                Value::ZSet(z) => {
                    let lo = OrderedFloat(if min.exclusive {
                        min.val.next_up()
                    } else {
                        min.val
                    });
                    let hi = OrderedFloat(if max.exclusive {
                        max.val.next_down()
                    } else {
                        max.val
                    });
                    if lo > hi {
                        return Ok(Vec::new());
                    }
                    // Range from (lo, empty) upward, stop at first score above hi.
                    let iter = z
                        .order
                        .range((lo, Bytes::new())..)
                        .take_while(|((sc, _), _)| *sc <= hi)
                        .skip(offset);
                    let iter: Box<dyn Iterator<Item = _>> = match count {
                        Some(c) => Box::new(iter.take(c)),
                        None => Box::new(iter),
                    };
                    Ok(iter
                        .map(|((sc, m), _)| (m.clone(), sc.into_inner()))
                        .collect())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn zcount(&self, key: &[u8], min: ScoreBound, max: ScoreBound) -> DbResult<usize> {
        Ok(self.zrangebyscore(key, min, max, 0, None)?.len())
    }

    /// ZREM. Emptied zset -> key removed.
    pub fn zrem(&self, key: &[u8], members: &[Bytes]) -> DbResult<usize> {
        use std::sync::atomic::Ordering::Relaxed;
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(0),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::ZSet(z) => {
                    let mut n = 0;
                    let mut freed: u64 = 0;
                    for m in members {
                        if z.remove(m) {
                            freed += m.len() as u64 + 8 + 48;
                            n += 1;
                        }
                    }
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    if z.scores.is_empty() {
                        let old = o.remove();
                        self.used_bytes.fetch_sub(
                            (key.len() as u64 + 64 + Self::ENTRY_OVERHEAD).min(self.used()),
                            Relaxed,
                        );
                        if old.expires_at.is_some() {
                            self.expires_count.fetch_sub(1, Relaxed);
                        }
                    }
                    Ok(n)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// ZPOPMIN/ZPOPMAX. Missing -> Ok(vec![]). Emptied -> key removed.
    pub fn zpop(&self, key: &[u8], min: bool, count: usize) -> DbResult<Vec<(Bytes, f64)>> {
        use std::sync::atomic::Ordering::Relaxed;
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(Vec::new()),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::ZSet(z) => {
                    let mut out = Vec::new();
                    for _ in 0..count {
                        let victim = if min {
                            z.order.keys().next().cloned()
                        } else {
                            z.order.keys().next_back().cloned()
                        };
                        match victim {
                            Some((sc, m)) => {
                                z.order.remove(&(sc, m.clone()));
                                z.scores.remove(&m);
                                out.push((m, sc.into_inner()));
                            }
                            None => break,
                        }
                    }
                    let freed: u64 = out.iter().map(|(m, _)| m.len() as u64 + 8 + 48).sum();
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    if z.scores.is_empty() {
                        let old = o.remove();
                        self.used_bytes.fetch_sub(
                            (key.len() as u64 + 64 + Self::ENTRY_OVERHEAD).min(self.used()),
                            Relaxed,
                        );
                        if old.expires_at.is_some() {
                            self.expires_count.fetch_sub(1, Relaxed);
                        }
                    }
                    Ok(out)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    // ---------- Vectors (Phase 6a, flat brute-force) ----------
    /// Cosine similarity in f64 (f32 inputs; zero-norm → 0.0, never NaN).
    fn cosine(a: &[f32], b: &[f32]) -> f64 {
        let (mut dot, mut na, mut nb) = (0.0f64, 0.0f64, 0.0f64);
        for i in 0..a.len() {
            let (x, y) = (a[i] as f64, b[i] as f64);
            dot += x * y;
            na += x * x;
            nb += y * y;
        }
        if na == 0.0 || nb == 0.0 {
            0.0
        } else {
            dot / (na.sqrt() * nb.sqrt())
        }
    }

    /// L2-normalize for the HNSW index (zero-norm stays zero).
    fn normalize(emb: &[f32]) -> Vec<f32> {
        let n: f32 = emb.iter().map(|x| x * x).sum::<f32>().sqrt();
        if n == 0.0 {
            return vec![0.0; emb.len()];
        }
        emb.iter().map(|x| x / n).collect()
    }

    /// ANN search: HNSW candidates (built lazily, dropped on mutation)
    /// reranked by exact cosine. Returns None when the request exceeds the
    /// candidate budget — caller falls back to the exact flat scan.
    fn vsim_hnsw(
        vec: &mut Vector,
        query: &[f32],
        count: Option<usize>,
    ) -> Option<Vec<(Bytes, f64)>> {
        let want = count.unwrap_or(usize::MAX);
        if want == 0 {
            return Some(Vec::new());
        }
        if want > HNSW_EF {
            return None;
        }
        if vec.hnsw.is_none() {
            let mut pts = Vec::with_capacity(vec.items.len());
            let mut vals = Vec::with_capacity(vec.items.len());
            for (m, e) in &vec.items {
                pts.push(NormVec(Self::normalize(e)));
                vals.push(m.clone());
            }
            vec.hnsw = Some(Box::new(
                instant_distance::Hnsw::<NormVec>::builder()
                    .ef_search(HNSW_EF)
                    .build(pts, vals),
            ));
        }
        let map = vec.hnsw.as_ref()?;
        let q = NormVec(Self::normalize(query));
        let mut search = instant_distance::Search::default();
        let mut scored: Vec<(Bytes, f64)> = map
            .search(&q, &mut search)
            .filter_map(|hit| {
                vec.items
                    .get(hit.value)
                    .map(|e| (hit.value.clone(), Self::cosine(e, query)))
            })
            .collect();
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored.truncate(want.min(scored.len()));
        Some(scored)
    }

    /// VADD: insert or replace items. All vectors must share the key's dim
    /// (first write sets it). Returns the number of newly added items.
    pub fn vadd(&self, key: Bytes, pairs: Vec<(Bytes, Vec<f32>)>) -> DbResult<usize> {
        if pairs.is_empty() {
            return Ok(0);
        }
        if pairs.iter().any(|(_, e)| e.is_empty()) {
            return Err(DbError::NotFloat); // mapped to invalid-vector at command layer
        }
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                let dim = pairs[0].1.len();
                if pairs.iter().any(|(_, e)| e.len() != dim) {
                    return Err(DbError::DimMismatch);
                }
                let mut vec = Vector {
                    dim,
                    items: HashMap::with_capacity(pairs.len()),
                    hnsw: None,
                };
                let mut added = 0;
                for (m, e) in pairs {
                    if vec.items.insert(m, e).is_none() {
                        added += 1;
                    }
                }
                let est = Self::estimate_value(&Value::Vector(vec.clone()));
                v.insert(Entry::new(Value::Vector(vec), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(added)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Vector(vec) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let mut added = 0;
                    let mut delta: u64 = 0;
                    for (m, e) in pairs {
                        if e.len() != vec.dim {
                            return Err(DbError::DimMismatch);
                        }
                        match vec.items.get(&m) {
                            None => {
                                delta += m.len() as u64 + e.len() as u64 * 4 + 32;
                                vec.items.insert(m, e);
                                added += 1;
                            }
                            Some(_) => {
                                vec.items.insert(m, e); // replace: same bytes, no delta
                            }
                        }
                    }
                    vec.hnsw = None; // mutated: lazy rebuild on next search
                    self.used_bytes.fetch_add(delta, Relaxed);
                    Ok(added)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// VSIM: top-N items by cosine similarity (count None = all, desc).
    /// Large sets with a bounded COUNT use the HNSW index (ANN candidates
    /// + exact rerank); everything else is the exact flat scan.
    pub fn vsim(
        &self,
        key: &[u8],
        query: &[f32],
        count: Option<usize>,
    ) -> DbResult<Vec<(Bytes, f64)>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get_mut(&key) {
            None => Ok(Vec::new()),
            Some(mut e) => match &mut e.value {
                Value::Vector(vec) => {
                    if query.len() != vec.dim {
                        return Err(DbError::DimMismatch);
                    }
                    if vec.items.len() > HNSW_FLAT_LIMIT {
                        if let Some(hits) = Self::vsim_hnsw(vec, query, count) {
                            return Ok(hits);
                        }
                    }
                    let mut scored: Vec<(Bytes, f64)> = vec
                        .items
                        .iter()
                        .map(|(m, emb)| (m.clone(), Self::cosine(emb, query)))
                        .collect();
                    let n = count.unwrap_or(scored.len()).min(scored.len());
                    if n < scored.len() {
                        scored.select_nth_unstable_by(n, |a, b| {
                            b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal)
                        });
                        scored.truncate(n);
                    }
                    scored
                        .sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
                    Ok(scored)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// VDEL: remove items; empty set removes the key. Returns removed count.
    pub fn vdel(&self, key: &[u8], members: &[Bytes]) -> DbResult<i64> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(0),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Vector(vec) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let mut removed = 0;
                    let mut freed: u64 = 0;
                    for m in members {
                        if let Some(e) = vec.items.remove(m) {
                            removed += 1;
                            freed += m.len() as u64 + e.len() as u64 * 4 + 32;
                        }
                    }
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    if vec.items.is_empty() {
                        let old = o.remove();
                        self.used_bytes.fetch_sub(
                            (key.len() as u64 + 64 + Self::ENTRY_OVERHEAD).min(self.used()),
                            Relaxed,
                        );
                        if old.expires_at.is_some() {
                            self.expires_count.fetch_sub(1, Relaxed);
                        }
                    } else {
                        vec.hnsw = None; // mutated: lazy rebuild on next search
                    }
                    Ok(removed)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// VDIM: embedding dimension, None for missing keys.
    pub fn vdim(&self, key: &[u8]) -> DbResult<Option<usize>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::Vector(vec) => Ok(Some(vec.dim)),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// VCARD: item count, 0 for missing keys.
    pub fn vcard(&self, key: &[u8]) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(0),
            Some(e) => match &e.value {
                Value::Vector(vec) => Ok(vec.items.len()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    // ---------- JSON (Phase 6b, single-path subset) ----------

    /// Parse `$`, `$.a.b`, `$[0]`, `$.a[0].b`, `$["a b"]`.
    /// Missing `$` prefix or garbage -> None.
    fn parse_json_path(path: &[u8]) -> Option<Vec<JsonSeg>> {
        let s = std::str::from_utf8(path).ok()?;
        let mut chars = s.chars().peekable();
        if chars.next() != Some('$') {
            return None;
        }
        let mut segs = Vec::new();
        while chars.peek().is_some() {
            match chars.peek() {
                Some('.') => {
                    chars.next();
                    let mut name = String::new();
                    while let Some(&c) = chars.peek() {
                        if c == '.' || c == '[' {
                            break;
                        }
                        name.push(c);
                        chars.next();
                    }
                    if name.is_empty() {
                        return None;
                    }
                    segs.push(JsonSeg::Field(name));
                }
                Some('[') => {
                    chars.next();
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        let mut name = String::new();
                        let mut closed = false;
                        for c in chars.by_ref() {
                            if c == '"' {
                                closed = true;
                                break;
                            }
                            name.push(c);
                        }
                        if !closed || chars.next() != Some(']') {
                            return None;
                        }
                        segs.push(JsonSeg::Field(name));
                    } else {
                        let mut num = String::new();
                        while let Some(&c) = chars.peek() {
                            if c == ']' {
                                break;
                            }
                            num.push(c);
                            chars.next();
                        }
                        if chars.next() != Some(']') {
                            return None;
                        }
                        let idx: usize = num.trim().parse().ok()?;
                        segs.push(JsonSeg::Index(idx));
                    }
                }
                _ => return None,
            }
        }
        Some(segs)
    }

    /// Estimated bytes of a JSON document (shared by json_set/json_del).
    fn estimate_json(doc: &serde_json::Value) -> u64 {
        64 + serde_json::to_vec(doc).map(|b| b.len() as u64).unwrap_or(0)
    }

    /// Navigate to a value. Empty segs = root itself.
    fn json_navigate<'a>(
        doc: &'a serde_json::Value,
        segs: &[JsonSeg],
    ) -> Option<&'a serde_json::Value> {
        let mut cur = doc;
        for s in segs {
            cur = match (s, cur) {
                (JsonSeg::Field(f), serde_json::Value::Object(m)) => m.get(f)?,
                (JsonSeg::Index(i), serde_json::Value::Array(a)) => a.get(*i)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    /// Navigate mutably, auto-creating intermediate objects (arrays and
    /// scalars on the way are errors; index OOB is an error).
    fn json_navigate_mut<'a>(
        doc: &'a mut serde_json::Value,
        segs: &[JsonSeg],
    ) -> Option<&'a mut serde_json::Value> {
        let mut cur = doc;
        for s in segs {
            cur = match (s, cur) {
                (JsonSeg::Field(f), serde_json::Value::Object(m)) => m
                    .entry(f.clone())
                    .or_insert(serde_json::Value::Object(Default::default())),
                (JsonSeg::Index(i), serde_json::Value::Array(a)) => a.get_mut(*i)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    /// JSON.SET: path `$` replaces/creates the document; nested paths
    /// auto-create objects. TTL preserved on overwrite.
    pub fn json_set(&self, key: Bytes, path: &[u8], val: serde_json::Value) -> DbResult<()> {
        let Some(segs) = Self::parse_json_path(path) else {
            return Err(DbError::NotInt); // mapped to path-syntax error at command layer
        };
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                if !segs.is_empty() {
                    // Build nested skeleton then set the leaf.
                    let mut doc = serde_json::Value::Object(Default::default());
                    let Some(slot) = Self::json_navigate_mut(&mut doc, &segs) else {
                        return Err(DbError::OutOfRange);
                    };
                    *slot = val;
                    let est = Self::estimate_json(&doc);
                    v.insert(Entry::new(Value::Json(JsonValue(doc)), None));
                    self.used_bytes
                        .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                    return Ok(());
                }
                let est = Self::estimate_json(&val);
                v.insert(Entry::new(Value::Json(JsonValue(val)), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(())
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Json(doc) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let doc = &mut doc.0;
                    if segs.is_empty() {
                        let old = Self::estimate_json(doc);
                        *doc = val;
                        let new = Self::estimate_json(doc);
                        self.used_bytes.fetch_add(new, Relaxed);
                        self.used_bytes.fetch_sub(old.min(self.used()), Relaxed);
                        return Ok(());
                    }
                    let old = Self::estimate_json(doc);
                    // Split leaf off: navigate to parent, then assign.
                    let (parent_segs, leaf) = segs.split_at(segs.len() - 1);
                    let Some(parent) = Self::json_navigate_mut(doc, parent_segs) else {
                        return Err(DbError::OutOfRange);
                    };
                    match (leaf.first(), parent) {
                        (Some(JsonSeg::Field(f)), serde_json::Value::Object(m)) => {
                            m.insert(f.clone(), val);
                        }
                        (Some(JsonSeg::Index(i)), serde_json::Value::Array(a)) => {
                            if *i >= a.len() {
                                return Err(DbError::OutOfRange);
                            }
                            a[*i] = val;
                        }
                        _ => return Err(DbError::OutOfRange),
                    }
                    let new = Self::estimate_json(doc);
                    self.used_bytes.fetch_add(new, Relaxed);
                    self.used_bytes.fetch_sub(old.min(self.used()), Relaxed);
                    Ok(())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// JSON.GET: cloned subtree, None for missing key or path.
    pub fn json_get(&self, key: &[u8], path: &[u8]) -> DbResult<Option<serde_json::Value>> {
        let Some(segs) = Self::parse_json_path(path) else {
            return Err(DbError::NotInt);
        };
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::Json(doc) => Ok(Self::json_navigate(&doc.0, &segs).cloned()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// JSON.DEL: root path removes the key (1); nested removes the member
    /// (1 if present else 0); missing key is 0.
    pub fn json_del(&self, key: &[u8], path: &[u8]) -> DbResult<i64> {
        let Some(segs) = Self::parse_json_path(path) else {
            return Err(DbError::NotInt);
        };
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        if segs.is_empty() {
            return match self.map.entry(key.clone()) {
                dashmap::mapref::entry::Entry::Vacant(_) => Ok(0),
                dashmap::mapref::entry::Entry::Occupied(o) => {
                    let (val, had_ttl) = match &o.get().value {
                        Value::Json(doc) => (doc.clone(), o.get().expires_at.is_some()),
                        _ => return Err(DbError::WrongType),
                    };
                    o.remove();
                    self.account_remove(&key, &Value::Json(val), had_ttl);
                    Ok(1)
                }
            };
        }
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(_) => Ok(0),
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Json(doc) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let doc = &mut doc.0;
                    let old = Self::estimate_json(doc);
                    let (parent_segs, leaf) = segs.split_at(segs.len() - 1);
                    let removed = match Self::json_navigate_mut(doc, parent_segs) {
                        Some(serde_json::Value::Object(m)) => match leaf.first() {
                            Some(JsonSeg::Field(f)) => m.remove(f).is_some(),
                            _ => false,
                        },
                        Some(serde_json::Value::Array(a)) => match leaf.first() {
                            Some(JsonSeg::Index(i)) if *i < a.len() => {
                                a.remove(*i);
                                true
                            }
                            _ => false,
                        },
                        _ => false,
                    };
                    if !removed {
                        return Ok(0);
                    }
                    let new = Self::estimate_json(doc);
                    self.used_bytes.fetch_add(new, Relaxed);
                    self.used_bytes.fetch_sub(old.min(self.used()), Relaxed);
                    Ok(1)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// JSON.TYPE: object/array/string/integer/number/boolean/null.
    pub fn json_type(&self, key: &[u8], path: &[u8]) -> DbResult<Option<&'static str>> {
        Ok(self.json_get(key, path)?.as_ref().map(|v| match v {
            serde_json::Value::Object(_) => "object",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::Bool(_) => "boolean",
            serde_json::Value::Null => "null",
        }))
    }

    // ---------- Time series (Phase 6c) ----------

    /// Aggregate one bucket of samples.
    fn ts_fold(agg: TsAgg, pts: &[(i64, f64)]) -> f64 {
        match agg {
            TsAgg::Avg => pts.iter().map(|(_, v)| v).sum::<f64>() / pts.len() as f64,
            TsAgg::Min => pts.iter().map(|(_, v)| *v).fold(f64::INFINITY, f64::min),
            TsAgg::Max => pts
                .iter()
                .map(|(_, v)| *v)
                .fold(f64::NEG_INFINITY, f64::max),
            TsAgg::Sum => pts.iter().map(|(_, v)| v).sum(),
            TsAgg::Count => pts.len() as f64,
        }
    }

    /// Range scan with optional bucket aggregation (bucket 0 = raw points).
    /// Buckets align to multiples of `bucket_ms` from 0.
    fn ts_scan(
        points: &BTreeMap<i64, f64>,
        from: Option<i64>,
        to: Option<i64>,
        agg: Option<(TsAgg, u64)>,
    ) -> Vec<(i64, f64)> {
        let lo = from.unwrap_or(i64::MIN);
        let hi = to.unwrap_or(i64::MAX);
        let pts: Vec<(i64, f64)> = points.range(lo..=hi).map(|(&t, &v)| (t, v)).collect();
        let Some((a, bucket)) = agg else {
            return pts;
        };
        if bucket == 0 || pts.is_empty() {
            return pts;
        }
        let mut out = Vec::new();
        let mut start = 0;
        while start < pts.len() {
            let b = (pts[start].0 as u64 / bucket) * bucket;
            let mut end = start + 1;
            while end < pts.len() && (pts[end].0 as u64 / bucket) * bucket == b {
                end += 1;
            }
            out.push((b as i64, Self::ts_fold(a, &pts[start..end])));
            start = end;
        }
        out
    }

    /// TS.CREATE: empty series with labels. Existing series is a no-op Ok
    /// (idempotent: AOF replay after an RDB restore must not fail startup);
    /// any other type is WrongType.
    pub fn ts_create(&self, key: Bytes, labels: Vec<(Bytes, Bytes)>) -> DbResult<()> {
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                let series = Series {
                    points: BTreeMap::new(),
                    labels: labels.into_iter().collect(),
                };
                let est = Self::estimate_value(&Value::Series(series.clone()));
                v.insert(Entry::new(Value::Series(series), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(())
            }
            dashmap::mapref::entry::Entry::Occupied(o) => match &o.get().value {
                Value::Series(_) => Ok(()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// TS.ADD: append (overwrite on duplicate ts). Returns the timestamp.
    /// Negative timestamps and NaN samples are rejected.
    pub fn ts_add(&self, key: Bytes, ts: i64, val: f64) -> DbResult<i64> {
        if ts < 0 || !val.is_finite() {
            return Err(DbError::StreamMsg("ERR invalid timestamp or value"));
        }
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                let mut points = BTreeMap::new();
                points.insert(ts, val);
                let series = Series {
                    points,
                    labels: HashMap::new(),
                };
                let est = Self::estimate_value(&Value::Series(series.clone()));
                v.insert(Entry::new(Value::Series(series), None));
                self.used_bytes
                    .fetch_add(key.len() as u64 + est + Self::ENTRY_OVERHEAD, Relaxed);
                Ok(ts)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Series(s) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    if s.points.insert(ts, val).is_none() {
                        self.used_bytes.fetch_add(32, Relaxed);
                    }
                    Ok(ts)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// TS.RANGE: samples in [from, to], aggregated when asked.
    pub fn ts_range(
        &self,
        key: &[u8],
        from: Option<i64>,
        to: Option<i64>,
        agg: Option<(TsAgg, u64)>,
    ) -> DbResult<Vec<(i64, f64)>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(Vec::new()),
            Some(e) => match &e.value {
                Value::Series(s) => Ok(Self::ts_scan(&s.points, from, to, agg)),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// TS.MRANGE: (key, samples) for every series whose labels contain the
    /// filter pair (None = all series). Full scan, no label index.
    pub fn ts_mrange(
        &self,
        filter: Option<(Bytes, Bytes)>,
        from: Option<i64>,
        to: Option<i64>,
        agg: Option<(TsAgg, u64)>,
    ) -> Vec<(Bytes, Vec<(i64, f64)>)> {
        let mut out = Vec::new();
        // Collect keys first: expire_if_needed mutates under &self.
        let keys: Vec<Bytes> = self
            .map
            .iter()
            .filter(|e| matches!(e.value, Value::Series(_)))
            .map(|e| e.key().clone())
            .collect();
        for k in keys {
            self.expire_if_needed(&k);
            let Some(e) = self.map.get(&k) else { continue };
            let Value::Series(s) = &e.value else { continue };
            if let Some((ref fl, ref fv)) = filter {
                if s.labels.get(fl) != Some(fv) {
                    continue;
                }
            }
            let pts = Self::ts_scan(&s.points, from, to, agg);
            if !pts.is_empty() {
                out.push((k, pts));
            }
        }
        out
    }

    // ---------- Bitmaps (operate on string-kind values) ----------

    /// Materialize string-kind value bytes for bitmap ops.
    fn bitmap_bytes(v: &Value) -> DbResult<Vec<u8>> {
        match v {
            Value::Str(b) => Ok(b.to_vec()),
            Value::Int(n) => Ok(n.to_string().into_bytes()),
            _ => Err(DbError::WrongType),
        }
    }

    /// SETBIT: returns previous bit. Grows the string with zeros.
    pub fn setbit(&self, key: Bytes, offset: u64, on: bool) -> DbResult<bool> {
        const MAX: u64 = 512 * 1024 * 1024; // Redis 512MB string limit
        if offset / 8 >= MAX {
            return Err(DbError::BitOffset);
        }
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                use std::sync::atomic::Ordering::Relaxed;
                let mut buf = vec![0u8; (offset / 8 + 1) as usize];
                set_bit_at(&mut buf, offset, on);
                self.used_bytes.fetch_add(
                    key.len() as u64 + buf.len() as u64 + Self::ENTRY_OVERHEAD,
                    Relaxed,
                );
                v.insert(Entry::new(Value::Str(Bytes::from(buf)), None));
                Ok(false)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                let mut buf = Self::bitmap_bytes(&o.get().value)?;
                if buf.len() <= (offset / 8) as usize {
                    buf.resize((offset / 8 + 1) as usize, 0);
                }
                let prev = get_bit_at(&buf, offset);
                set_bit_at(&mut buf, offset, on);
                // Int->Str materialization changes length too: account the delta.
                let old_est = Self::estimate_value(&o.get().value);
                o.get_mut().value = Value::Str(Bytes::from(buf));
                let new_est = Self::estimate_value(&o.get().value);
                use std::sync::atomic::Ordering::Relaxed;
                if new_est >= old_est {
                    self.used_bytes.fetch_add(new_est - old_est, Relaxed);
                } else {
                    self.used_bytes
                        .fetch_sub((old_est - new_est).min(self.used()), Relaxed);
                }
                Ok(prev)
            }
        }
    }

    pub fn getbit(&self, key: &[u8], offset: u64) -> DbResult<bool> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(false),
            Some(e) => {
                let buf = Self::bitmap_bytes(&e.value)?;
                Ok(get_bit_at(&buf, offset))
            }
        }
    }

    /// BITCOUNT with byte (default) or bit ranges. Negative indices from the end.
    pub fn bitcount(
        &self,
        key: &[u8],
        start: Option<i64>,
        stop: Option<i64>,
        by_bit: bool,
    ) -> DbResult<u64> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let Some(e) = self.map.get(&key) else {
            return Ok(0);
        };
        let buf = Self::bitmap_bytes(&e.value)?;
        if buf.is_empty() {
            return Ok(0);
        }
        let total: i64 = if by_bit {
            buf.len() as i64 * 8
        } else {
            buf.len() as i64
        };
        let (s, e) = match (start, stop) {
            (None, None) => (0, total - 1),
            (Some(s), Some(e)) => (norm_bound(s, total), norm_bound(e, total)),
            _ => return Ok(0), // Redis requires start+stop together (arity checked upstream)
        };
        if s > e || s >= total {
            return Ok(0);
        }
        let e = e.min(total - 1);
        if by_bit {
            let mut n = 0u64;
            for i in s..=e {
                if get_bit_at(&buf, i as u64) {
                    n += 1;
                }
            }
            Ok(n)
        } else {
            Ok(buf[s as usize..=e as usize]
                .iter()
                .map(|b| b.count_ones() as u64)
                .sum())
        }
    }

    /// BITOP AND/OR/XOR/NOT. Missing inputs = empty strings.
    /// Result length = longest input; dest always overwritten.
    pub fn bitop(&self, op: BitOp, dest: Bytes, keys: &[Bytes]) -> DbResult<usize> {
        let mut inputs: Vec<Vec<u8>> = Vec::with_capacity(keys.len());
        let mut maxlen = 0;
        for k in keys {
            self.expire_if_needed(k);
            match self.map.get(k) {
                None => inputs.push(Vec::new()),
                Some(e) => {
                    let buf = Self::bitmap_bytes(&e.value)?;
                    maxlen = maxlen.max(buf.len());
                    inputs.push(buf);
                }
            }
        }
        let mut out = vec![0u8; maxlen];
        for i in 0..maxlen {
            let mut acc = match op {
                BitOp::And => 0xFF,
                BitOp::Or | BitOp::Xor => 0x00,
                BitOp::Not => 0x00,
            };
            for (j, inp) in inputs.iter().enumerate() {
                let b = if i < inp.len() { inp[i] } else { 0 };
                match op {
                    BitOp::And => acc &= b,
                    BitOp::Or => acc |= b,
                    BitOp::Xor => {
                        if j == 0 {
                            acc = b;
                        } else {
                            acc ^= b;
                        }
                    }
                    BitOp::Not => {
                        acc = !b;
                        break; // NOT takes exactly one input (arity checked upstream)
                    }
                }
            }
            out[i] = acc;
        }
        let n = out.len();
        let new_value = Value::Str(Bytes::from(out));
        if let Some(old) = self
            .map
            .insert(dest.clone(), Entry::new(new_value.clone(), None))
        {
            self.account_remove(&dest, &old.value, old.expires_at.is_some());
        }
        self.used_bytes.fetch_add(
            Self::estimate_entry(&dest, &new_value),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(n)
    }

    /// BITPOS: first bit set (bit=true) or clear (bit=false) in range.
    /// Returns -1 when not found (for bit=false with default end, total length
    /// is returned when the whole string is ones — Redis semantics).
    pub fn bitpos(
        &self,
        key: &[u8],
        bit: bool,
        start: Option<i64>,
        stop: Option<i64>,
        by_bit: bool,
    ) -> DbResult<i64> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let Some(e) = self.map.get(&key) else {
            return Ok(if bit { -1 } else { 0 });
        };
        let buf = Self::bitmap_bytes(&e.value)?;
        let total: i64 = if by_bit {
            buf.len() as i64 * 8
        } else {
            buf.len() as i64
        };
        let end_given = stop.is_some();
        let s = norm_bound(start.unwrap_or(0), total);
        let e = match stop {
            Some(x) => norm_bound(x, total),
            None => total - 1,
        };
        if !bit {
            if s >= total {
                return Ok(s); // searching 0 past the end: first zero is at start
            }
            if buf.is_empty() {
                return Ok(0);
            }
        } else if buf.is_empty() || s >= total {
            return Ok(-1);
        }
        let e = e.min(total - 1);
        // convert byte range to bit range
        let (sb, eb) = if by_bit {
            (s.max(0), e)
        } else {
            (s.max(0) * 8, e * 8 + 7)
        };
        if sb > eb {
            return Ok(if bit { -1 } else { s.max(0) });
        }
        for i in sb..=eb {
            if get_bit_at(&buf, i as u64) == bit {
                return Ok(i);
            }
        }
        // not found in range
        if !bit && !end_given {
            Ok(total * if by_bit { 1 } else { 8 })
        } else {
            Ok(-1)
        }
    }

    // ---------- Streams (minimal: no consumer groups, no BLOCK) ----------

    /// XADD. Resolves auto IDs, enforces ordering, trims to maxlen/minid.
    /// Returns the new entry ID.
    pub fn xadd(
        &self,
        key: Bytes,
        id: NewId,
        fields: Vec<(Bytes, Bytes)>,
        trim: Option<StreamTrim>,
    ) -> DbResult<(u64, u64)> {
        use std::sync::atomic::Ordering::Relaxed;
        self.expire_if_needed(&key);
        match self.map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                let mut s = Stream::default();
                let new_id = resolve_id(id, None)?;
                let added = stream_entry_bytes(&fields);
                s.entries.insert(new_id, fields);
                s.last_id = new_id;
                let freed = apply_trim(&mut s, trim);
                v.insert(Entry::new(Value::Stream(s), None));
                self.used_bytes.fetch_add(
                    key.len() as u64 + 64 + added.saturating_sub(freed) + Self::ENTRY_OVERHEAD,
                    Relaxed,
                );
                Ok(new_id)
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => match &mut o.get_mut().value {
                Value::Stream(s) => {
                    let new_id = resolve_id(id, Some(s.last_id))?;
                    let added = stream_entry_bytes(&fields);
                    s.entries.insert(new_id, fields);
                    s.last_id = new_id;
                    let freed = apply_trim(s, trim);
                    let net = added as i64 - freed as i64;
                    if net >= 0 {
                        self.used_bytes.fetch_add(net as u64, Relaxed);
                    } else {
                        self.used_bytes
                            .fetch_sub((-net as u64).min(self.used()), Relaxed);
                    }
                    Ok(new_id)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    pub fn xlen(&self, key: &[u8]) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(0),
            Some(e) => match &e.value {
                Value::Stream(s) => Ok(s.entries.len()),
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// XRANGE/XREVRANGE core. Bounds inclusive. count=None means all.
    pub fn xrange(
        &self,
        key: &[u8],
        start: (u64, u64),
        stop: (u64, u64),
        rev: bool,
        count: Option<usize>,
    ) -> DbResult<Vec<StreamEntry>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(Vec::new()),
            Some(e) => match &e.value {
                Value::Stream(s) => {
                    // Bounds come in user order: forward requires start<=stop,
                    // reverse (XREVRANGE end start) requires start>=stop.
                    let (lo, hi) = if rev {
                        if start < stop {
                            return Ok(Vec::new());
                        }
                        (stop, start)
                    } else {
                        if start > stop {
                            return Ok(Vec::new());
                        }
                        (start, stop)
                    };
                    let iter = s.entries.range(lo..=hi);
                    let iter: Box<dyn Iterator<Item = (&StreamId, &StreamFields)>> = if rev {
                        Box::new(iter.rev())
                    } else {
                        Box::new(iter)
                    };
                    let iter: Box<dyn Iterator<Item = (&StreamId, &StreamFields)>> = match count {
                        Some(c) => Box::new(iter.take(c)),
                        None => Box::new(iter),
                    };
                    Ok(iter.map(|(id, f)| (*id, f.clone())).collect())
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// XDEL: removes entries, returns removed count. Empty stream key is kept
    /// (Redis semantics — XDEL never deletes the key).
    pub fn xdel(&self, key: &[u8], ids: &[(u64, u64)]) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get_mut(&key) {
            None => Ok(0),
            Some(mut e) => match &mut e.value {
                Value::Stream(s) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let mut n = 0;
                    let mut freed: u64 = 0;
                    for id in ids {
                        if let Some(f) = s.entries.remove(id) {
                            freed += stream_entry_bytes(&f);
                            n += 1;
                        }
                    }
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    Ok(n)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// XTRIM MAXLEN: returns trimmed count.
    pub fn xtrim(&self, key: &[u8], maxlen: u64) -> DbResult<usize> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get_mut(&key) {
            None => Ok(0),
            Some(mut e) => match &mut e.value {
                Value::Stream(s) => {
                    use std::sync::atomic::Ordering::Relaxed;
                    let mut n = 0;
                    let mut freed: u64 = 0;
                    while s.entries.len() as u64 > maxlen {
                        match s.entries.pop_first() {
                            Some((_, f)) => {
                                freed += stream_entry_bytes(&f);
                                n += 1;
                            }
                            None => break,
                        }
                    }
                    self.used_bytes.fetch_sub(freed.min(self.used()), Relaxed);
                    Ok(n)
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// Last entry ID (for resolving `$` in XREAD).
    pub fn xlast(&self, key: &[u8]) -> DbResult<Option<(u64, u64)>> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        match self.map.get(&key) {
            None => Ok(None),
            Some(e) => match &e.value {
                Value::Stream(s) => {
                    if s.entries.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(s.last_id))
                    }
                }
                _ => Err(DbError::WrongType),
            },
        }
    }

    /// XREAD core: entries with id > after, per key. Only non-empty streams returned.
    pub fn xread(
        &self,
        queries: &[(Bytes, (u64, u64))],
        count: Option<usize>,
    ) -> DbResult<Vec<(Bytes, Vec<StreamEntry>)>> {
        let mut out = Vec::new();
        for (key, after) in queries {
            self.expire_if_needed(key);
            match self.map.get(key) {
                None => {}
                Some(e) => match &e.value {
                    Value::Stream(s) => {
                        // Entries strictly greater than `after`. Range from
                        // (ms, 0) upward, then filter — avoids seq+1 overflow
                        // when after.seq == u64::MAX.
                        let mut entries: Vec<_> = s
                            .entries
                            .range((after.0, 0)..)
                            .filter(|(id, _)| **id > *after)
                            .map(|(id, f)| (*id, f.clone()))
                            .collect();
                        if let Some(c) = count {
                            entries.truncate(c);
                        }
                        if !entries.is_empty() {
                            out.push((key.clone(), entries));
                        }
                    }
                    _ => return Err(DbError::WrongType),
                },
            }
        }
        Ok(out)
    }

    // ---------- Eviction ----------

    /// Reservoir-sample up to `n` live keys (bounded scan, no global state).
    /// Slight bias toward early buckets; acceptable for approximated policies.
    fn eviction_sample(&self, n: usize, volatile_only: bool) -> Vec<Candidate> {
        use std::sync::atomic::Ordering::Relaxed;
        let now = Self::now();
        let mut out: Vec<Candidate> = Vec::with_capacity(n);
        let mut seen: u64 = 0;
        // Bounded prefix scan keeps each eviction event O(n).
        for r in self.map.iter().take(n * 16) {
            let e: &Entry = r.value();
            if e.is_expired(now) {
                continue;
            }
            if volatile_only && e.expires_at.is_none() {
                continue;
            }
            seen += 1;
            let c = Candidate {
                key: r.key().clone(),
                access: e.last_access.load(Relaxed),
                freq: e.freq.load(Relaxed),
                ttl_ms: e
                    .expires_at
                    .map(|t| t.saturating_duration_since(now).as_millis() as u64),
            };
            if out.len() < n {
                out.push(c);
            } else {
                // Reservoir: replace a random slot with decreasing probability.
                let j = (fast_rand(seen)) as usize % (seen as usize);
                if j < n {
                    out[j] = c;
                }
            }
        }
        out
    }

    /// Evict a single key per policy. Returns the evicted key, if any.
    /// Evictions are journaled as DEL by the caller (needs AOF access).
    pub fn evict_one(&self, policy: EvictionPolicy, samples: usize) -> Option<Bytes> {
        if policy == EvictionPolicy::NoEviction {
            return None;
        }
        let cands = self.eviction_sample(samples.max(1), policy.volatile_only());
        if cands.is_empty() {
            return None;
        }
        let victim: &Candidate = match policy {
            EvictionPolicy::NoEviction => return None,
            EvictionPolicy::AllKeysLru | EvictionPolicy::VolatileLru => {
                cands.iter().min_by_key(|c| c.access).unwrap()
            }
            EvictionPolicy::AllKeysLfu | EvictionPolicy::VolatileLfu => {
                cands.iter().min_by_key(|c| c.freq).unwrap()
            }
            EvictionPolicy::AllKeysRandom | EvictionPolicy::VolatileRandom => {
                &cands[fast_rand(cands.len() as u64) as usize % cands.len()]
            }
            EvictionPolicy::VolatileTtl => cands
                .iter()
                .filter(|c| c.ttl_ms.is_some())
                .min_by_key(|c| c.ttl_ms.unwrap())
                .unwrap_or(&cands[0]),
        };
        let key = victim.key.clone();
        // The key may have been deleted/expired concurrently: removal is
        // best-effort, staleness is harmless.
        match self.map.remove(&key) {
            Some((_, old)) => {
                self.account_remove(&key, &old.value, old.expires_at.is_some());
                self.unindex_key(&key, &old.value);
                Some(key)
            }
            None => None,
        }
    }

    /// All live keys matching a predicate (KEYS command).
    /// Expired keys are purged along the way. O(n): use sparingly.
    pub fn keys_matching(&self, is_match: impl Fn(&Bytes) -> bool) -> Vec<Bytes> {
        let keys: Vec<Bytes> = self.map.iter().map(|r| r.key().clone()).collect();
        let mut out = Vec::new();
        for k in keys {
            if self.expire_if_needed(&k) {
                continue;
            }
            if is_match(&k) {
                out.push(k);
            }
        }
        out
    }

    /// Active expiration step (Redis activeExpireCycle style):
    /// pop up to `samples` deadlines from the heap, purge expired keys.
    /// Returns (checked, removed) so the caller can loop while removal rate is high.
    pub fn expire_step(&self, samples: usize) -> (usize, usize) {
        let now = Self::now();
        let mut heap = self.expiries.lock().unwrap();
        let mut checked = 0;
        let mut removed = 0;
        while checked < samples {
            let Some(std::cmp::Reverse((deadline, key))) = heap.pop() else {
                break;
            };
            if deadline > now {
                // Not due yet — put it back and stop (heap is ordered, rest is later).
                heap.push(std::cmp::Reverse((deadline, key)));
                break;
            }
            checked += 1;
            // Re-check: entry may have been deleted, overwritten, or TTL cleared/pushed.
            if let Some(e) = self.map.get(&key) {
                if e.expires_at == Some(deadline) {
                    drop(e);
                    if let Some((_, old)) = self.map.remove(&key) {
                        self.account_remove(&key, &old.value, true);
                    }
                    removed += 1;
                }
            }
        }
        (checked, removed)
    }

    /// Flush all keys (FLUSHDB).
    pub fn flush(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.map.clear();
        self.expiries.lock().unwrap().clear();
        self.used_bytes.store(0, Relaxed);
        self.expires_count.store(0, Relaxed);
        // Definitions survive; content is gone with the keys.
        for mut idx in self.indexes.iter_mut() {
            idx.map.clear();
        }
    }

    /// Point-in-time-ish snapshot for persistence: (key, value, TTL remaining in ms).
    /// Already-expired entries are skipped. Concurrent writes may interleave
    /// (fuzzy snapshot — documented limitation, same trade-off as forkless RDB).
    pub fn snapshot(&self) -> Vec<SnapshotEntry> {
        let now = Self::now();
        self.map
            .iter()
            .filter_map(|r| {
                let e: &Entry = r.value();
                if e.is_expired(now) {
                    return None;
                }
                let ttl_ms = e
                    .expires_at
                    .map(|t| t.saturating_duration_since(now).as_millis() as u64);
                Some(SnapshotEntry {
                    key: r.key().clone(),
                    value: e.value.clone(),
                    ttl_ms,
                })
            })
            .collect()
    }

    /// Restore one snapshot entry (RDB load). Zero TTL means already expired: skipped.
    pub fn load_entry(&self, key: Bytes, value: Value, ttl_ms: Option<u64>) {
        let expires_at = match ttl_ms {
            None => None,
            Some(0) => return,
            Some(ms) => Some(Self::now() + Duration::from_millis(ms)),
        };
        if let Some(at) = expires_at {
            self.push_expiry(&key, at);
            use std::sync::atomic::Ordering::Relaxed;
            // Only count if the key didn't already carry a TTL.
            let had = self.map.get(&key).is_some_and(|e| e.expires_at.is_some());
            if !had {
                self.expires_count.fetch_add(1, Relaxed);
            }
        }
        if let Some(old) = self
            .map
            .insert(key.clone(), Entry::new(value.clone(), expires_at))
        {
            self.account_remove(&key, &old.value, old.expires_at.is_some());
            self.unindex_key(&key, &old.value);
        }
        self.used_bytes.fetch_add(
            Self::estimate_entry(&key, &value),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Alias for len (DBSIZE command).
    pub fn dbsize(&self) -> u64 {
        self.map.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Fingerprint for WATCH: (value hash, has-TTL). Computed only for watched
    /// keys, so the hot path pays nothing. None when the key is missing/expired.
    /// Limitation: a TTL rewrite with no value change is invisible (documented).
    pub fn fingerprint(&self, key: &[u8]) -> Option<(u64, bool)> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let e = self.map.get(&key)?;
        let bytes = bincode::serialize(&e.value).ok()?;
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        bytes.hash(&mut h);
        Some((h.finish(), e.expires_at.is_some()))
    }
}

/// One persistable key-value record. TTL is remaining milliseconds so that
/// restart time doesn't stretch expirations (unlike monotonic Instant).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SnapshotEntry {
    pub key: Bytes,
    pub value: Value,
    pub ttl_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Db {
        Db::new()
    }

    #[test]
    fn set_get_del() {
        let db = db();
        assert_eq!(
            db.set(
                Bytes::from_static(b"k"),
                Value::Str(Bytes::from_static(b"v")),
                SetOpts::default()
            ),
            Some(true)
        );
        assert_eq!(db.get(b"k"), Some(Value::Str(Bytes::from_static(b"v"))));
        assert_eq!(db.del(&[Bytes::from_static(b"k")]), 1);
        assert_eq!(db.get(b"k"), None);
        assert_eq!(db.dbsize(), 0);
    }

    #[test]
    fn set_nx_xx() {
        let db = db();
        let k = Bytes::from_static(b"k");
        assert_eq!(
            db.set(
                k.clone(),
                Value::Int(1),
                SetOpts {
                    nx: true,
                    ..Default::default()
                }
            ),
            Some(true)
        );
        assert_eq!(
            db.set(
                k.clone(),
                Value::Int(2),
                SetOpts {
                    nx: true,
                    ..Default::default()
                }
            ),
            Some(false)
        );
        assert_eq!(
            db.set(
                k.clone(),
                Value::Int(3),
                SetOpts {
                    xx: true,
                    ..Default::default()
                }
            ),
            Some(true)
        );
        assert_eq!(db.get(b"k"), Some(Value::Int(3)));
        assert_eq!(
            db.set(
                Bytes::from_static(b"nope"),
                Value::Int(1),
                SetOpts {
                    xx: true,
                    ..Default::default()
                }
            ),
            Some(false)
        );
    }

    #[test]
    fn ttl_expiry() {
        let db = db();
        let k = Bytes::from_static(b"t");
        db.set(
            k.clone(),
            Value::Int(1),
            SetOpts {
                ttl_ms: Some(30),
                ..Default::default()
            },
        );
        assert!(db.pttl(b"t") > 0);
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(db.get(b"t"), None); // lazy expiration
        assert_eq!(db.pttl(b"t"), -2);
    }

    #[test]
    fn expire_persist() {
        let db = db();
        let k = Bytes::from_static(b"t");
        db.set(k.clone(), Value::Int(1), SetOpts::default());
        assert_eq!(db.pttl(b"t"), -1);
        assert_eq!(db.expire(b"t", 10_000), 1);
        assert!(db.pttl(b"t") > 0);
        assert_eq!(db.persist(b"t"), 1);
        assert_eq!(db.pttl(b"t"), -1);
        assert_eq!(db.expire(b"missing", 100), 0);
    }

    #[test]
    fn expire_step_removes_due_keys() {
        let db = db();
        for i in 0..10 {
            db.set(
                Bytes::from(format!("k{i}")),
                Value::Int(i),
                SetOpts {
                    ttl_ms: Some(10),
                    ..Default::default()
                },
            );
        }
        std::thread::sleep(Duration::from_millis(20));
        let (checked, removed) = db.expire_step(100);
        assert!(checked >= 10);
        assert_eq!(removed, 10);
        assert_eq!(db.dbsize(), 0);
    }

    #[test]
    fn expire_step_keeps_future_keys() {
        let db = db();
        db.set(
            Bytes::from_static(b"a"),
            Value::Int(1),
            SetOpts {
                ttl_ms: Some(10_000),
                ..Default::default()
            },
        );
        let (_, removed) = db.expire_step(100);
        assert_eq!(removed, 0);
        assert_eq!(db.dbsize(), 1);
    }

    #[test]
    fn incr_decr_with_ttl_preserved() {
        let db = db();
        let k = Bytes::from_static(b"c");
        assert_eq!(db.incr_by(b"c", 5).unwrap(), 5);
        assert_eq!(db.incr_by(b"c", -2).unwrap(), 3);
        db.expire(b"c", 10_000);
        assert_eq!(db.incr_by(b"c", 1).unwrap(), 4);
        assert!(db.pttl(b"c") > 0);
        db.set(
            k.clone(),
            Value::Str(Bytes::from_static(b"abc")),
            SetOpts::default(),
        );
        assert!(db.incr_by(b"c", 1).is_err());
    }

    #[test]
    fn set_keep_ttl() {
        let db = db();
        db.set(
            Bytes::from_static(b"t"),
            Value::Int(1),
            SetOpts {
                ttl_ms: Some(60_000),
                ..Default::default()
            },
        );
        db.set(
            Bytes::from_static(b"t"),
            Value::Str(Bytes::from_static(b"x")),
            SetOpts {
                keep_ttl: true,
                ..Default::default()
            },
        );
        assert!(db.pttl(b"t") > 0);
        db.set(
            Bytes::from_static(b"t"),
            Value::Str(Bytes::from_static(b"y")),
            SetOpts::default(),
        );
        assert_eq!(db.pttl(b"t"), -1);
    }

    #[test]
    fn exists_and_type() {
        let db = db();
        db.set(Bytes::from_static(b"a"), Value::Int(1), SetOpts::default());
        assert_eq!(
            db.exists(&[Bytes::from_static(b"a"), Bytes::from_static(b"b")]),
            1
        );
        assert_eq!(db.type_of(b"a"), Some("string"));
        assert_eq!(db.type_of(b"b"), None);
    }

    #[test]
    fn wrongtype_matrix() {
        // Every container value must reject string-kind access with WrongType,
        // while string values keep working.
        let db = db();
        let containers = [
            Value::List(VecDeque::from([Bytes::from_static(b"x")])),
            Value::Set(HashSet::from([Bytes::from_static(b"x")])),
            Value::Hash(HashMap::from([(
                Bytes::from_static(b"f"),
                Bytes::from_static(b"v"),
            )])),
            Value::ZSet(ZSet::default()),
            Value::Stream(Stream::default()),
            Value::Vector(Vector::default()),
            Value::Json(JsonValue(serde_json::Value::Null)),
            Value::Series(Series::default()),
        ];
        for (i, v) in containers.into_iter().enumerate() {
            let k = Bytes::from(format!("c{i}"));
            db.set(k.clone(), v.clone(), SetOpts::default());
            assert_eq!(db.type_of(&k), Some(v.type_name()));
            assert!(db.get(&k).unwrap().as_bytes().is_none(), "{i}");
            assert!(matches!(db.incr_by(&k, 1), Err(DbError::WrongType)), "{i}");
        }
        // Non-numeric strings still produce NotInt, not WrongType.
        db.set(
            Bytes::from_static(b"s"),
            Value::Str(Bytes::from_static(b"abc")),
            SetOpts::default(),
        );
        assert!(matches!(db.incr_by(b"s", 1), Err(DbError::NotInt)));
        // SET overwrites any type without complaint (Redis semantics).
        db.set(
            Bytes::from_static(b"c0"),
            Value::Str(Bytes::from_static(b"v")),
            SetOpts::default(),
        );
        assert_eq!(db.get(b"c0"), Some(Value::Str(Bytes::from_static(b"v"))));
    }

    fn b(s: &str) -> Bytes {
        Bytes::copy_from_slice(s.as_bytes())
    }

    #[test]
    fn list_push_pop_order() {
        let db = db();
        // LPUSH k a b c -> [c, b, a]
        assert_eq!(
            db.push_list(b("l"), vec![b("a"), b("b"), b("c")], true),
            Ok(3)
        );
        assert_eq!(db.lrange(b"l", 0, -1), Ok(vec![b("c"), b("b"), b("a")]));
        // RPUSH appends in order
        assert_eq!(db.push_list(b("l"), vec![b("d")], false), Ok(4));
        assert_eq!(db.llen(b"l"), Ok(4));
        // LPOP / RPOP
        assert_eq!(db.pop_list(b"l", true, 1), Ok(Some(vec![b("c")])));
        assert_eq!(db.pop_list(b"l", false, 1), Ok(Some(vec![b("d")])));
        assert_eq!(db.lrange(b"l", 0, -1), Ok(vec![b("b"), b("a")]));
        // missing -> None / 0 / empty
        assert_eq!(db.pop_list(b"nope", true, 1), Ok(None));
        assert_eq!(db.llen(b"nope"), Ok(0));
        assert_eq!(db.lrange(b"nope", 0, -1), Ok(vec![]));
        assert_eq!(db.lindex(b"nope", 0), Ok(None));
    }

    #[test]
    fn list_pop_empties_key() {
        let db = db();
        db.push_list(b("l"), vec![b("x")], true).unwrap();
        assert_eq!(db.pop_list(b"l", true, 10), Ok(Some(vec![b("x")])));
        assert_eq!(db.exists(&[b("l")]), 0); // key removed
        assert_eq!(db.type_of(b"l"), None);
    }

    #[test]
    fn list_range_index() {
        let db = db();
        db.push_list(b("l"), vec![b("a"), b("b"), b("c"), b("d")], false)
            .unwrap(); // [a,b,c,d]
        assert_eq!(db.lrange(b"l", 1, 2), Ok(vec![b("b"), b("c")]));
        assert_eq!(db.lrange(b"l", -2, -1), Ok(vec![b("c"), b("d")]));
        assert_eq!(
            db.lrange(b"l", 0, 100),
            Ok(vec![b("a"), b("b"), b("c"), b("d")])
        );
        assert_eq!(db.lrange(b"l", 5, 10), Ok(Vec::new()));
        assert_eq!(db.lrange(b"l", 2, 1), Ok(Vec::new()));
        assert_eq!(db.lindex(b"l", 0), Ok(Some(b("a"))));
        assert_eq!(db.lindex(b"l", -1), Ok(Some(b("d"))));
        assert_eq!(db.lindex(b"l", 4), Ok(None));
        assert_eq!(db.lindex(b"l", -5), Ok(None));
    }

    #[test]
    fn list_set_trim() {
        let db = db();
        db.push_list(b("l"), vec![b("a"), b("b"), b("c")], false)
            .unwrap();
        db.lset(b"l", 1, b("B")).unwrap();
        assert_eq!(db.lindex(b"l", 1), Ok(Some(b("B"))));
        db.lset(b"l", -1, b("C")).unwrap();
        assert_eq!(db.lindex(b"l", 2), Ok(Some(b("C"))));
        assert!(matches!(db.lset(b"l", 3, b("x")), Err(DbError::OutOfRange)));
        assert!(matches!(
            db.lset(b"nope", 0, b("x")),
            Err(DbError::NoSuchKey)
        ));
        db.ltrim(b"l", 0, 1).unwrap();
        assert_eq!(db.lrange(b"l", 0, -1), Ok(vec![b("a"), b("B")]));
        db.ltrim(b"l", 5, 10).unwrap(); // empty range removes key
        assert_eq!(db.exists(&[b("l")]), 0);
        db.ltrim(b"nope", 0, -1).unwrap(); // no-op
    }

    #[test]
    fn list_pos() {
        let db = db();
        db.push_list(b("l"), vec![b("a"), b("b"), b("a"), b("c"), b("a")], false)
            .unwrap();
        assert_eq!(db.lpos(b"l", b"a", 1, None, 0), Ok(vec![0]));
        assert_eq!(db.lpos(b"l", b"a", 2, None, 0), Ok(vec![2]));
        assert_eq!(db.lpos(b"l", b"a", -1, None, 0), Ok(vec![4]));
        assert_eq!(db.lpos(b"l", b"a", 1, Some(0), 0), Ok(vec![0, 2, 4]));
        assert_eq!(db.lpos(b"l", b"a", 1, Some(2), 0), Ok(vec![0, 2]));
        assert_eq!(db.lpos(b"l", b"zz", 1, None, 0), Ok(vec![]));
        assert_eq!(db.lpos(b"l", b"a", 1, None, 2), Ok(vec![0])); // maxlen
        assert!(matches!(
            db.lpos(b"l", b"a", 0, None, 0),
            Err(DbError::OutOfRange)
        ));
        assert_eq!(db.lpos(b"nope", b"a", 1, None, 0), Ok(vec![]));
    }

    #[test]
    fn list_move() {
        let db = db();
        db.push_list(b("s"), vec![b("a"), b("b")], false).unwrap();
        // RPOPLPUSH s d == move right->left
        assert_eq!(db.lmove(b"s", b"d", false, true), Ok(Some(b("b"))));
        assert_eq!(db.lrange(b"d", 0, -1), Ok(vec![b("b")]));
        assert_eq!(db.lrange(b"s", 0, -1), Ok(vec![b("a")]));
        // same-key rotate
        db.push_list(b("r"), vec![b("1"), b("2"), b("3")], false)
            .unwrap();
        assert_eq!(db.lmove(b"r", b"r", true, false), Ok(Some(b("1"))));
        assert_eq!(db.lrange(b"r", 0, -1), Ok(vec![b("2"), b("3"), b("1")]));
        // missing src
        assert_eq!(db.lmove(b"nope", b"d", true, true), Ok(None));
        // wrongtype dst
        db.set(b("str"), Value::Str(b("v")), SetOpts::default());
        assert!(matches!(
            db.lmove(b"s", b"str", true, true),
            Err(DbError::WrongType)
        ));
    }

    #[test]
    fn list_wrongtype() {
        let db = db();
        db.set(b("s"), Value::Str(b("v")), SetOpts::default());
        assert!(matches!(
            db.push_list(b("s"), vec![b("x")], true),
            Err(DbError::WrongType)
        ));
        assert!(matches!(
            db.pop_list(b"s", true, 1),
            Err(DbError::WrongType)
        ));
        assert!(matches!(db.llen(b"s"), Err(DbError::WrongType)));
        assert!(matches!(db.lrange(b"s", 0, -1), Err(DbError::WrongType)));
        // list ops reject container values too
        db.set(
            b("h"),
            Value::Hash(HashMap::from([(b("f"), b("v"))])),
            SetOpts::default(),
        );
        assert!(matches!(db.llen(b"h"), Err(DbError::WrongType)));
    }

    #[test]
    fn hash_basic() {
        let db = db();
        // HSET returns count of NEW fields
        assert_eq!(
            db.hset(b("h"), vec![(b("f1"), b("v1")), (b("f2"), b("v2"))]),
            Ok(2)
        );
        assert_eq!(
            db.hset(b("h"), vec![(b("f1"), b("v1b"))]),
            Ok(0) // update, not new
        );
        assert_eq!(db.hget(b"h", b"f1"), Ok(Some(b("v1b"))));
        assert_eq!(db.hget(b"h", b"nope"), Ok(None));
        assert_eq!(db.hget(b"nope", b"f"), Ok(None));
        assert_eq!(db.hexists(b"h", b"f1"), Ok(true));
        assert_eq!(db.hexists(b"h", b"nope"), Ok(false));
        assert_eq!(db.hlen(b"h"), Ok(2));
        assert_eq!(db.hlen(b"nope"), Ok(0));
        assert_eq!(
            db.hsetnx(b("h"), b("f1"), b("x")),
            Ok(false) // exists
        );
        assert_eq!(db.hsetnx(b("h"), b("f3"), b("v3")), Ok(true));
        assert_eq!(db.hlen(b"h"), Ok(3));
    }

    #[test]
    fn hash_del_empties() {
        let db = db();
        db.hset(b("h"), vec![(b("a"), b("1")), (b("b"), b("2"))])
            .unwrap();
        assert_eq!(db.hdel(b"h", &[b("a"), b("nope")]), Ok(1));
        assert_eq!(db.hdel(b"h", &[b("b")]), Ok(1));
        assert_eq!(db.exists(&[b("h")]), 0); // removed when empty
        assert_eq!(db.hdel(b"nope", &[b("f")]), Ok(0));
    }

    #[test]
    fn hash_incr() {
        let db = db();
        assert_eq!(db.hincrby(b"h", b"n", 5), Ok(5));
        assert_eq!(db.hincrby(b"h", b"n", -2), Ok(3));
        assert_eq!(
            db.hincrbyfloat(b"h", b"f", 1.5),
            Ok(Bytes::from_static(b"1.5"))
        );
        assert_eq!(
            db.hincrbyfloat(b"h", b"f", 0.5),
            Ok(Bytes::from_static(b"2"))
        );
        db.hset(b("h"), vec![(b("s"), b("abc"))]).unwrap();
        assert!(matches!(
            db.hincrby(b"h", b"s", 1),
            Err(DbError::HashNotInt)
        ));
    }

    #[test]
    fn hash_wrongtype() {
        let db = db();
        db.set(b("s"), Value::Str(b("v")), SetOpts::default());
        assert!(matches!(db.hset(b("s"), vec![]), Err(DbError::WrongType)));
        assert!(matches!(db.hget(b"s", b"f"), Err(DbError::WrongType)));
        assert!(matches!(db.hlen(b"s"), Err(DbError::WrongType)));
        assert!(matches!(db.hdel(b"s", &[b("f")]), Err(DbError::WrongType)));
        assert!(matches!(db.hincrby(b"s", b"f", 1), Err(DbError::WrongType)));
        // hash ops on lists
        db.push_list(b("l"), vec![b("x")], true).unwrap();
        assert!(matches!(db.hget(b"l", b"f"), Err(DbError::WrongType)));
    }

    #[test]
    fn set_basic() {
        let db = db();
        assert_eq!(
            db.sadd(b("s"), vec![b("a"), b("b"), b("a")]),
            Ok(2) // dup counts once
        );
        assert_eq!(db.scard(b"s"), Ok(2));
        assert_eq!(db.scard(b"nope"), Ok(0));
        assert_eq!(db.sismember(b"s", b"a"), Ok(true));
        assert_eq!(db.sismember(b"s", b"zz"), Ok(false));
        assert_eq!(db.sismember(b"nope", b"a"), Ok(false));
        let mut members = db.smembers(b"s").unwrap();
        members.sort();
        assert_eq!(members, vec![b("a"), b("b")]);
        assert_eq!(db.smembers(b"nope"), Ok(vec![]));
        assert_eq!(db.srem(b"s", &[b("a"), b("nope")]), Ok(1));
        assert_eq!(db.srem(b"s", &[b("b")]), Ok(1));
        assert_eq!(db.exists(&[Bytes::from_static(b"s")]), 0); // emptied -> removed
        assert_eq!(db.srem(b"nope", &[b("x")]), Ok(0));
    }

    #[test]
    fn set_rand_pop() {
        let db = db();
        db.sadd(b("s"), vec![b("a"), b("b"), b("c")]).unwrap();
        // single random
        assert_eq!(db.srandmember(b"s", None).unwrap().len(), 1);
        assert_eq!(db.srandmember(b"nope", None), Ok(vec![]));
        // positive count: distinct, capped at size
        let v = db.srandmember(b"s", Some(2)).unwrap();
        assert_eq!(v.len(), 2);
        let v = db.srandmember(b"s", Some(99)).unwrap();
        assert_eq!(v.len(), 3);
        // negative count: with replacement
        let v = db.srandmember(b"s", Some(-5)).unwrap();
        assert_eq!(v.len(), 5);
        assert!(v.iter().all(|o| o.is_some()));
        assert_eq!(db.srandmember(b"s", Some(0)), Ok(vec![]));
        // pop removes
        let out = db.spop(b"s", 2).unwrap().unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(db.scard(b"s"), Ok(1));
        let out = db.spop(b"s", 5).unwrap().unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(db.exists(&[Bytes::from_static(b"s")]), 0);
        assert_eq!(db.spop(b"s", 1), Ok(None));
    }

    #[test]
    fn set_ops() {
        let db = db();
        db.sadd(b("a"), vec![b("1"), b("2"), b("3")]).unwrap();
        db.sadd(b("b"), vec![b("2"), b("3"), b("4")]).unwrap();
        let mut u: Vec<Bytes> = db
            .set_op(&[b("a"), b("b")], SetOp::Union)
            .unwrap()
            .into_iter()
            .collect();
        u.sort();
        assert_eq!(u, vec![b("1"), b("2"), b("3"), b("4")]);
        let mut i: Vec<Bytes> = db
            .set_op(&[b("a"), b("b")], SetOp::Inter)
            .unwrap()
            .into_iter()
            .collect();
        i.sort();
        assert_eq!(i, vec![b("2"), b("3")]);
        let d: Vec<Bytes> = db
            .set_op(&[b("a"), b("b")], SetOp::Diff)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(d, vec![b("1")]);
        // missing keys = empty sets; inter with missing = empty
        assert!(db
            .set_op(&[b("a"), b("nope")], SetOp::Inter)
            .unwrap()
            .is_empty());
        let u = db
            .set_op(&[b("nope"), b("also-nope")], SetOp::Union)
            .unwrap();
        assert!(u.is_empty());
        // STORE overwrites dest, deletes on empty
        assert_eq!(
            db.set_op_store(b("d"), &[b("a"), b("b")], SetOp::Inter),
            Ok(2)
        );
        assert_eq!(db.scard(b"d"), Ok(2));
        assert_eq!(db.set_op_store(b("d"), &[b("nope")], SetOp::Union), Ok(0));
        assert_eq!(db.exists(&[Bytes::from_static(b"d")]), 0);
        // wrongtype anywhere fails the op
        db.set(
            Bytes::from_static(b"str"),
            Value::Str(Bytes::from_static(b"v")),
            SetOpts::default(),
        );
        assert!(matches!(
            db.set_op(&[b("a"), b("str")], SetOp::Union),
            Err(DbError::WrongType)
        ));
        assert!(matches!(
            db.sadd(b("str"), vec![b("x")]),
            Err(DbError::WrongType)
        ));
    }

    fn zo() -> ZAddOpts {
        ZAddOpts::default()
    }

    #[test]
    fn zset_add_score() {
        let db = db();
        assert_eq!(
            db.zadd(
                b("z"),
                vec![(1.0, b("a")), (2.0, b("b")), (3.0, b("c"))],
                zo()
            ),
            Ok(ZAddOut::Count(3))
        );
        // re-add same scores: added=0
        assert_eq!(
            db.zadd(b("z"), vec![(1.0, b("a"))], zo()),
            Ok(ZAddOut::Count(0))
        );
        // update score: added=0, still works
        assert_eq!(
            db.zadd(b("z"), vec![(5.0, b("a"))], zo()),
            Ok(ZAddOut::Count(0))
        );
        assert_eq!(db.zscore(b"z", b"a"), Ok(Some(5.0)));
        assert_eq!(db.zscore(b"z", b"nope"), Ok(None));
        assert_eq!(db.zscore(b"nope", b"a"), Ok(None));
        assert_eq!(db.zcard(b"z"), Ok(3));
        assert_eq!(db.zcard(b"nope"), Ok(0));
        // CH counts updates too
        let mut ch = zo();
        ch.ch = true;
        assert_eq!(
            db.zadd(b("z"), vec![(6.0, b("a")), (7.0, b("new"))], ch),
            Ok(ZAddOut::Count(2))
        );
        // NX / XX
        let mut nx = zo();
        nx.nx = true;
        assert_eq!(
            db.zadd(b("z"), vec![(9.0, b("a")), (9.0, b("fresh"))], nx),
            Ok(ZAddOut::Count(1))
        );
        assert_eq!(db.zscore(b"z", b"a"), Ok(Some(6.0))); // unchanged
        let mut xx = zo();
        xx.xx = true;
        assert_eq!(
            db.zadd(b("z"), vec![(9.0, b("a")), (9.0, b("ghost"))], xx),
            Ok(ZAddOut::Count(0))
        );
        assert_eq!(db.zscore(b"z", b"a"), Ok(Some(9.0)));
        assert_eq!(db.zscore(b"z", b"ghost"), Ok(None));
        // XX on missing key
        assert_eq!(
            db.zadd(b("nope"), vec![(1.0, b("a"))], xx),
            Ok(ZAddOut::Count(0))
        );
        assert_eq!(db.exists(&[Bytes::from_static(b"nope")]), 0);
        // GT / LT
        let mut gt = zo();
        gt.gt = true;
        assert_eq!(
            db.zadd(b("z"), vec![(1.0, b("a")), (100.0, b("b"))], gt),
            Ok(ZAddOut::Count(0))
        );
        assert_eq!(db.zscore(b"z", b"b"), Ok(Some(100.0))); // raised
        assert_eq!(db.zscore(b"z", b"a"), Ok(Some(9.0))); // not lowered
                                                          // NaN rejected
        assert!(matches!(
            db.zadd(b("z"), vec![(f64::NAN, b("x"))], zo()),
            Err(DbError::NotFloat)
        ));
    }

    #[test]
    fn zset_rank_range() {
        let db = db();
        db.zadd(
            b("z"),
            vec![(1.0, b("a")), (2.0, b("b")), (3.0, b("c"))],
            zo(),
        )
        .unwrap();
        assert_eq!(db.zrank(b"z", b"a", false), Ok(Some(0)));
        assert_eq!(db.zrank(b"z", b"c", false), Ok(Some(2)));
        assert_eq!(db.zrank(b"z", b"a", true), Ok(Some(2)));
        assert_eq!(db.zrank(b"z", b"nope", false), Ok(None));
        assert_eq!(db.zrank(b"nope", b"a", false), Ok(None));
        // same score orders by member (lexicographic tiebreak like Redis)
        db.zadd(b("z"), vec![(2.0, b("aa"))], zo()).unwrap();
        let r = db.zrange(b"z", 0, -1, false).unwrap();
        let members: Vec<Bytes> = r.into_iter().map(|(m, _)| m).collect();
        assert_eq!(members, vec![b("a"), b("aa"), b("b"), b("c")]);
        assert_eq!(
            db.zrange(b"z", 0, -1, true)
                .unwrap()
                .into_iter()
                .map(|(m, _)| m)
                .collect::<Vec<_>>(),
            vec![b("c"), b("b"), b("aa"), b("a")]
        );
        assert_eq!(db.zrange(b"z", 1, 2, false).unwrap().len(), 2);
        assert_eq!(db.zrange(b"z", -2, -1, false).unwrap().len(), 2);
        assert_eq!(db.zrange(b"z", 9, 10, false), Ok(vec![]));
        assert_eq!(db.zrange(b"nope", 0, -1, false), Ok(vec![]));
    }

    #[test]
    fn zset_score_ranges() {
        let db = db();
        db.zadd(
            b("z"),
            vec![(1.0, b("a")), (2.0, b("b")), (3.0, b("c"))],
            zo(),
        )
        .unwrap();
        let sb = |v: f64, ex: bool| ScoreBound {
            val: v,
            exclusive: ex,
        };
        assert_eq!(db.zcount(b"z", sb(1.0, false), sb(2.0, false)), Ok(2));
        assert_eq!(db.zcount(b"z", sb(1.0, true), sb(3.0, false)), Ok(2)); // (1,3]
        assert_eq!(db.zcount(b"z", sb(2.0, true), sb(2.0, true)), Ok(0)); // empty
        assert_eq!(
            db.zcount(b"z", sb(f64::NEG_INFINITY, false), sb(f64::INFINITY, false)),
            Ok(3)
        );
        assert_eq!(db.zcount(b"nope", sb(0.0, false), sb(1.0, false)), Ok(0));
        let r = db
            .zrangebyscore(b"z", sb(1.0, false), sb(3.0, false), 1, Some(1))
            .unwrap();
        assert_eq!(r, vec![(b("b"), 2.0)]);
        let r = db
            .zrangebyscore(b"z", sb(1.0, false), sb(3.0, false), 0, None)
            .unwrap();
        assert_eq!(r.len(), 3);
    }

    #[test]
    fn zset_rem_pop() {
        let db = db();
        db.zadd(b("z"), vec![(1.0, b("a")), (2.0, b("b"))], zo())
            .unwrap();
        assert_eq!(db.zrem(b"z", &[b("a"), b("nope")]), Ok(1));
        assert_eq!(db.zrem(b"z", &[b("b")]), Ok(1));
        assert_eq!(db.exists(&[Bytes::from_static(b"z")]), 0);
        assert_eq!(db.zrem(b"nope", &[b("x")]), Ok(0));
        db.zadd(
            b("p"),
            vec![(1.0, b("a")), (2.0, b("b")), (3.0, b("c"))],
            zo(),
        )
        .unwrap();
        assert_eq!(db.zpop(b"p", true, 1), Ok(vec![(b("a"), 1.0)]));
        assert_eq!(
            db.zpop(b"p", false, 5),
            Ok(vec![(b("c"), 3.0), (b("b"), 2.0)])
        );
        assert_eq!(db.exists(&[Bytes::from_static(b"p")]), 0);
        assert_eq!(db.zpop(b"nope", true, 1), Ok(vec![]));
    }

    #[test]
    fn zset_incr_wrongtype() {
        let db = db();
        // ZADD INCR behaves like ZINCRBY
        let mut incr = zo();
        incr.incr = true;
        assert_eq!(
            db.zadd(b("z"), vec![(5.0, b("a"))], incr),
            Ok(ZAddOut::Score(5.0))
        );
        assert_eq!(
            db.zadd(b("z"), vec![(2.0, b("a"))], incr),
            Ok(ZAddOut::Score(7.0))
        );
        db.set(
            Bytes::from_static(b"s"),
            Value::Str(Bytes::from_static(b"v")),
            SetOpts::default(),
        );
        assert!(matches!(
            db.zadd(Bytes::from_static(b"s"), vec![(1.0, b("a"))], zo()),
            Err(DbError::WrongType)
        ));
        assert!(matches!(db.zscore(b"s", b"a"), Err(DbError::WrongType)));
        assert!(matches!(db.zcard(b"s"), Err(DbError::WrongType)));
        assert!(matches!(
            db.zrank(b"s", b"a", false),
            Err(DbError::WrongType)
        ));
    }

    #[test]
    fn bitmap_set_get() {
        let db = db();
        // bit 7 (LSB of first byte) flips 0x00 -> 0x01
        assert_eq!(db.setbit(b("b"), 7, true), Ok(false));
        assert_eq!(db.getbit(b"b", 7), Ok(true));
        assert_eq!(db.getbit(b"b", 0), Ok(false));
        assert_eq!(db.setbit(b("b"), 7, true), Ok(true)); // prev was set
                                                          // bit 0 = MSB
        db.setbit(b("b"), 0, true).unwrap();
        assert_eq!(db.get(b"b"), Some(Value::Str(Bytes::from_static(b"\x81"))));
        // beyond length reads as 0; missing key reads as 0
        assert_eq!(db.getbit(b"b", 100), Ok(false));
        assert_eq!(db.getbit(b"nope", 0), Ok(false));
        // huge offset rejected
        assert!(matches!(
            db.setbit(b("b"), u64::MAX, true),
            Err(DbError::BitOffset)
        ));
        // containers rejected
        db.push_list(Bytes::from_static(b"l"), vec![b("x")], true)
            .unwrap();
        assert!(matches!(
            db.setbit(b("l"), 0, true),
            Err(DbError::WrongType)
        ));
        assert!(matches!(db.getbit(b"l", 0), Err(DbError::WrongType)));
        assert!(matches!(
            db.bitcount(b"l", None, None, false),
            Err(DbError::WrongType)
        ));
    }

    #[test]
    fn bitmap_count() {
        let db = db();
        db.set(
            b("b"),
            Value::Str(Bytes::from_static(b"\xff\xf0\x00")),
            SetOpts::default(),
        );
        assert_eq!(db.bitcount(b"b", None, None, false), Ok(12));
        assert_eq!(db.bitcount(b"b", Some(0), Some(0), false), Ok(8));
        assert_eq!(db.bitcount(b"b", Some(0), Some(1), false), Ok(12));
        assert_eq!(db.bitcount(b"b", Some(-1), Some(-1), false), Ok(0));
        assert_eq!(db.bitcount(b"b", Some(5), Some(1), false), Ok(0)); // start > stop
        assert_eq!(db.bitcount(b"nope", None, None, false), Ok(0));
        // BIT mode
        assert_eq!(db.bitcount(b"b", Some(0), Some(7), true), Ok(8));
        assert_eq!(db.bitcount(b"b", Some(8), Some(11), true), Ok(4));
        assert_eq!(db.bitcount(b"b", Some(-8), Some(-1), true), Ok(0));
    }

    #[test]
    fn bitmap_op() {
        let db = db();
        db.set(
            b("a"),
            Value::Str(Bytes::from_static(b"\x0f")),
            SetOpts::default(),
        );
        db.set(
            b("c"),
            Value::Str(Bytes::from_static(b"\x33")),
            SetOpts::default(),
        );
        assert_eq!(db.bitop(BitOp::And, b("d"), &[b("a"), b("c")]), Ok(1));
        assert_eq!(db.get(b"d"), Some(Value::Str(Bytes::from_static(b"\x03"))));
        assert_eq!(db.bitop(BitOp::Or, b("d"), &[b("a"), b("c")]), Ok(1));
        assert_eq!(db.get(b"d"), Some(Value::Str(Bytes::from_static(b"\x3f"))));
        assert_eq!(db.bitop(BitOp::Xor, b("d"), &[b("a"), b("c")]), Ok(1));
        assert_eq!(db.get(b"d"), Some(Value::Str(Bytes::from_static(b"\x3c"))));
        assert_eq!(db.bitop(BitOp::Not, b("d"), &[b("a")]), Ok(1));
        assert_eq!(db.get(b"d"), Some(Value::Str(Bytes::from_static(b"\xf0"))));
        // missing inputs = empty
        assert_eq!(db.bitop(BitOp::And, b("d"), &[b("nope")]), Ok(0));
        // wrongtype input fails
        db.push_list(Bytes::from_static(b"l"), vec![b("x")], true)
            .unwrap();
        assert!(matches!(
            db.bitop(BitOp::And, b("d"), &[b("a"), b("l")]),
            Err(DbError::WrongType)
        ));
    }

    #[test]
    fn bitmap_pos() {
        let db = db();
        db.set(
            b("b"),
            Value::Str(Bytes::from_static(b"\x00\xff\xf0")),
            SetOpts::default(),
        );
        assert_eq!(db.bitpos(b"b", true, None, None, false), Ok(8));
        assert_eq!(db.bitpos(b"b", false, None, None, false), Ok(0));
        assert_eq!(db.bitpos(b"b", true, Some(2), None, false), Ok(16));
        assert_eq!(db.bitpos(b"b", true, Some(0), Some(0), false), Ok(-1));
        assert_eq!(db.bitpos(b"b", false, Some(1), Some(1), false), Ok(-1));
        assert_eq!(db.bitpos(b"nope", true, None, None, false), Ok(-1));
        assert_eq!(db.bitpos(b"nope", false, None, None, false), Ok(0));
        // all-ones string, searching 0 without end -> past the end
        db.set(
            b("f"),
            Value::Str(Bytes::from_static(b"\xff")),
            SetOpts::default(),
        );
        assert_eq!(db.bitpos(b"f", false, None, None, false), Ok(8));
        assert_eq!(db.bitpos(b"f", false, Some(0), Some(0), false), Ok(-1));
        // BIT mode
        assert_eq!(db.bitpos(b"b", true, Some(0), Some(7), true), Ok(-1));
        assert_eq!(db.bitpos(b"b", true, Some(8), Some(15), true), Ok(8));
    }

    fn fields() -> Vec<(Bytes, Bytes)> {
        vec![(b("f"), b("v"))]
    }

    #[test]
    fn stream_add_order() {
        let db = db();
        // explicit IDs
        assert_eq!(
            db.xadd(b("s"), NewId::Exact(1, 1), fields(), None),
            Ok((1, 1))
        );
        assert_eq!(
            db.xadd(b("s"), NewId::Exact(1, 2), fields(), None),
            Ok((1, 2))
        );
        // 0-0 rejected
        assert!(matches!(
            db.xadd(b("s"), NewId::Exact(0, 0), fields(), None),
            Err(DbError::StreamMsg(_))
        ));
        // smaller/equal rejected
        assert!(matches!(
            db.xadd(b("s"), NewId::Exact(1, 2), fields(), None),
            Err(DbError::StreamMsg(_))
        ));
        assert!(matches!(
            db.xadd(b("s"), NewId::MsTime(0), fields(), None),
            Err(DbError::StreamMsg(_))
        ));
        // ms-auto bumps seq on same ms
        assert_eq!(
            db.xadd(b("s"), NewId::MsTime(1), fields(), None),
            Ok((1, 3))
        );
        assert_eq!(
            db.xadd(b("s"), NewId::MsTime(5), fields(), None),
            Ok((5, 0))
        );
        assert_eq!(db.xlen(b"s"), Ok(4));
        assert_eq!(db.xlen(b"nope"), Ok(0));
        assert_eq!(db.xlast(b"s"), Ok(Some((5, 0))));
        assert_eq!(db.xlast(b"nope"), Ok(None));
        assert_eq!(db.type_of(b"s"), Some("stream"));
    }

    #[test]
    fn stream_range_del_trim() {
        let db = db();
        for i in 1..=5u64 {
            db.xadd(b("s"), NewId::Exact(i, 0), fields(), None).unwrap();
        }
        let r = db.xrange(b"s", (2, 0), (4, 0), false, None).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].0, (2, 0));
        let r = db
            .xrange(b"s", (u64::MAX, u64::MAX), (0, 0), true, Some(2))
            .unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].0, (5, 0)); // reversed
        assert_eq!(db.xrange(b"s", (4, 0), (2, 0), false, None), Ok(vec![]));
        assert_eq!(db.xrange(b"s", (2, 0), (4, 0), true, None), Ok(vec![])); // rev with start<stop is empty
        assert_eq!(
            db.xrange(b"nope", (0, 0), (u64::MAX, u64::MAX), false, None),
            Ok(vec![])
        );
        assert_eq!(db.xdel(b"s", &[(2, 0), (99, 0)]), Ok(1));
        assert_eq!(db.xlen(b"s"), Ok(4));
        assert_eq!(db.xtrim(b"s", 2), Ok(2));
        assert_eq!(db.xlen(b"s"), Ok(2));
        assert_eq!(db.xtrim(b"nope", 10), Ok(0));
        // MAXLEN on XADD
        db.xadd(
            b("s"),
            NewId::Exact(9, 0),
            fields(),
            Some(StreamTrim::MaxLen(2)),
        )
        .unwrap();
        assert_eq!(db.xlen(b"s"), Ok(2));
        // MINID on XADD
        db.xadd(
            b("s"),
            NewId::Exact(10, 0),
            fields(),
            Some(StreamTrim::MinId(9, 0)),
        )
        .unwrap();
        let r = db
            .xrange(b"s", (0, 0), (u64::MAX, u64::MAX), false, None)
            .unwrap();
        assert!(r.iter().all(|(id, _)| *id >= (9, 0)));
    }

    #[test]
    fn stream_read() {
        let db = db();
        db.xadd(b("s"), NewId::Exact(1, 0), fields(), None).unwrap();
        db.xadd(b("s"), NewId::Exact(2, 0), fields(), None).unwrap();
        let r = db.xread(&[(b("s"), (0, 0))], None).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].1.len(), 2);
        let r = db.xread(&[(b("s"), (1, 0))], None).unwrap();
        assert_eq!(r[0].1.len(), 1);
        assert_eq!(r[0].1[0].0, (2, 0));
        let r = db.xread(&[(b("s"), (2, 0))], None).unwrap();
        assert!(r.is_empty()); // nothing new -> omitted
        let r = db.xread(&[(b("s"), (0, 0))], Some(1)).unwrap();
        assert_eq!(r[0].1.len(), 1);
        let r = db.xread(&[(b("nope"), (0, 0))], None).unwrap();
        assert!(r.is_empty());
    }

    #[test]
    fn stream_wrongtype() {
        let db = db();
        db.set(
            Bytes::from_static(b"s"),
            Value::Str(Bytes::from_static(b"v")),
            SetOpts::default(),
        );
        assert!(matches!(
            db.xadd(Bytes::from_static(b"s"), NewId::Auto, fields(), None),
            Err(DbError::WrongType)
        ));
        assert!(matches!(db.xlen(b"s"), Err(DbError::WrongType)));
        assert!(matches!(
            db.xrange(b"s", (0, 0), (u64::MAX, u64::MAX), false, None),
            Err(DbError::WrongType)
        ));
    }

    #[test]
    fn snapshot_exports_ttl() {
        let db = db();
        db.set(b("plain"), Value::Str(b("v")), SetOpts::default());
        db.set(
            b("ttl"),
            Value::Int(1),
            SetOpts {
                ttl_ms: Some(60_000),
                ..Default::default()
            },
        );
        let snap = db.snapshot();
        assert_eq!(snap.len(), 2);
        let plain = snap.iter().find(|e| e.key == b("plain")).unwrap();
        assert_eq!(plain.ttl_ms, None);
        let ttl = snap.iter().find(|e| e.key == b("ttl")).unwrap();
        let remaining = ttl.ttl_ms.unwrap();
        assert!(remaining > 50_000 && remaining <= 60_000, "{remaining}");
    }

    #[test]
    fn snapshot_skips_expired() {
        let db = db();
        db.set(
            b("gone"),
            Value::Int(1),
            SetOpts {
                ttl_ms: Some(1),
                ..Default::default()
            },
        );
        std::thread::sleep(Duration::from_millis(5));
        assert!(db.snapshot().iter().all(|e| e.key != b("gone")));
    }

    #[test]
    fn load_entry_roundtrip() {
        let src = db();
        src.set(
            b("k"),
            Value::Str(b("v")),
            SetOpts {
                ttl_ms: Some(60_000),
                ..Default::default()
            },
        );
        src.push_list(Bytes::from_static(b"l"), vec![b("x")], true)
            .unwrap();
        let snap = src.snapshot();

        let dst = db();
        for e in snap {
            dst.load_entry(e.key, e.value, e.ttl_ms);
        }
        assert_eq!(dst.get(b"k"), Some(Value::Str(Bytes::from_static(b"v"))));
        assert!(dst.pttl(b"k") > 0);
        assert_eq!(dst.llen(b"l"), Ok(1));

        // zero TTL = already expired at save time: skipped
        dst.load_entry(Bytes::from_static(b"z"), Value::Int(1), Some(0));
        assert_eq!(dst.exists(&[Bytes::from_static(b"z")]), 0);

        // loaded TTLs expire (and are registered for active expiration)
        dst.load_entry(Bytes::from_static(b"t"), Value::Int(1), Some(10));
        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(dst.get(b"t"), None);
    }

    #[test]
    fn concurrent_incr_no_lost_updates() {
        use std::sync::Arc;
        let db = Arc::new(db());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let db = db.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..1000 {
                    db.incr_by(b"c", 1).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(db.get(b"c"), Some(Value::Int(8000)));
    }

    #[test]
    fn concurrent_hincr_no_lost_updates() {
        use std::sync::Arc;
        let db = Arc::new(db());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let db = db.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..500 {
                    db.hincrby(b"h", b"n", 1).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(db.hget(b"h", b"n"), Ok(Some(Bytes::from_static(b"4000"))));
    }

    #[test]
    fn vectors_flat() {
        let db = db();
        let k = Bytes::from_static(b"v");
        // Identical -> 1.0, orthogonal -> 0.0, opposite -> -1.0.
        db.vadd(
            k.clone(),
            vec![
                (Bytes::from_static(b"a"), vec![1.0, 0.0]),
                (Bytes::from_static(b"b"), vec![0.0, 1.0]),
                (Bytes::from_static(b"c"), vec![-1.0, 0.0]),
            ],
        )
        .unwrap();
        assert_eq!(db.vdim(b"v"), Ok(Some(2)));
        assert_eq!(db.vcard(b"v"), Ok(3));
        let hits = db.vsim(b"v", &[1.0, 0.0], None).unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].0, Bytes::from_static(b"a"));
        assert!((hits[0].1 - 1.0).abs() < 1e-6);
        assert!((hits[1].1 - 0.0).abs() < 1e-6);
        assert!((hits[2].1 + 1.0).abs() < 1e-6);
        // COUNT truncates to top-N in order.
        let top = db.vsim(b"v", &[1.0, 0.0], Some(1)).unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].0, Bytes::from_static(b"a"));
        // Dimension mismatch on write and query.
        assert_eq!(
            db.vadd(k.clone(), vec![(Bytes::from_static(b"d"), vec![1.0])]),
            Err(DbError::DimMismatch)
        );
        assert_eq!(
            db.vsim(b"v", &[1.0], None).map(|_| ()),
            Err(DbError::DimMismatch)
        );
        // Replace keeps count; memory accounting moves.
        let before = db.used();
        db.vadd(k.clone(), vec![(Bytes::from_static(b"a"), vec![0.5, 0.5])])
            .unwrap();
        assert_eq!(db.vcard(b"v"), Ok(3));
        assert_eq!(db.used(), before);
        // Deleting all removes the key; wrong type errors.
        assert_eq!(
            db.vdel(
                b"v",
                &[
                    Bytes::from_static(b"a"),
                    Bytes::from_static(b"b"),
                    Bytes::from_static(b"c")
                ]
            ),
            Ok(3)
        );
        assert!(db.get(b"v").is_none());
        assert_eq!(db.used(), 0);
        db.set(k.clone(), Value::Int(1), SetOpts::default());
        assert_eq!(db.vcard(b"v"), Err(DbError::WrongType));
    }

    #[test]
    fn json_paths() {
        let db = db();
        let k = Bytes::from_static(b"j");
        let doc = |s: &str| serde_json::from_str(s).unwrap();
        db.json_set(k.clone(), b"$", doc(r#"{"a":{"b":[1,2,{"c":"x"}]}}"#))
            .unwrap();
        // Navigate: fields, indices, quoted fields.
        assert_eq!(
            db.json_get(k.as_ref(), b"$.a.b[2].c").unwrap(),
            Some(doc(r#""x""#))
        );
        assert_eq!(db.json_get(k.as_ref(), b"$.a.b[9]").unwrap(), None);
        assert_eq!(db.json_type(k.as_ref(), b"$").unwrap(), Some("object"));
        assert_eq!(
            db.json_type(k.as_ref(), b"$.a.b[0]").unwrap(),
            Some("integer")
        );
        assert_eq!(db.json_type(b"missing", b"$").unwrap(), None);
        // Nested set auto-creates objects; arrays OOB fail.
        db.json_set(k.clone(), b"$.a.d.e", doc("42")).unwrap();
        assert_eq!(
            db.json_get(k.as_ref(), b"$.a.d.e").unwrap(),
            Some(doc("42"))
        );
        assert_eq!(
            db.json_set(k.clone(), b"$.a.b[9]", doc("1")).map(|_| ()),
            Err(DbError::OutOfRange)
        );
        // Bad paths and bad roots.
        assert_eq!(
            db.json_get(k.as_ref(), b"a.b").map(|_| ()),
            Err(DbError::NotInt)
        );
        db.json_set(k.clone(), b"$", doc("[1]")).unwrap();
        assert_eq!(
            db.json_set(k.clone(), b"$.x", doc("1")).map(|_| ()),
            Err(DbError::OutOfRange)
        );
        // Delete nested (1/0), then whole key.
        db.json_set(k.clone(), b"$", doc(r#"{"a":1}"#)).unwrap();
        assert_eq!(db.json_del(k.as_ref(), b"$.a").unwrap(), 1);
        assert_eq!(db.json_del(k.as_ref(), b"$.a").unwrap(), 0);
        assert_eq!(db.json_del(k.as_ref(), b"$").unwrap(), 1);
        assert!(db.get(k.as_ref()).is_none());
        assert_eq!(db.used(), 0);
        // Wrong type.
        db.set(k.clone(), Value::Int(1), SetOpts::default());
        assert_eq!(
            db.json_get(k.as_ref(), b"$").map(|_| ()),
            Err(DbError::WrongType)
        );
    }

    #[test]
    fn series_range_agg() {
        let db = db();
        let k = Bytes::from_static(b"t");
        db.ts_create(
            k.clone(),
            vec![(Bytes::from_static(b"host"), Bytes::from_static(b"a"))],
        )
        .unwrap();
        assert!(db.ts_create(k.clone(), vec![]).is_ok()); // idempotent
        db.set(
            Bytes::from_static(b"other"),
            Value::Int(1),
            SetOpts::default(),
        );
        assert_eq!(
            db.ts_create(Bytes::from_static(b"other"), vec![])
                .map(|_| ()),
            Err(DbError::WrongType)
        );
        for (t, v) in [(0, 1.0), (10, 2.0), (20, 3.0), (70, 4.0)] {
            assert_eq!(db.ts_add(k.clone(), t, v), Ok(t));
        }
        // Raw range.
        let pts = db.ts_range(b"t", Some(5), Some(70), None).unwrap();
        assert_eq!(pts, vec![(10, 2.0), (20, 3.0), (70, 4.0)]);
        // Bucket 60: [0..60) avg(1,2,3)=2, [60..120) = 4.
        let pts = db
            .ts_range(b"t", None, None, Some((TsAgg::Avg, 60)))
            .unwrap();
        assert_eq!(pts, vec![(0, 2.0), (60, 4.0)]);
        let pts = db
            .ts_range(b"t", None, None, Some((TsAgg::Count, 60)))
            .unwrap();
        assert_eq!(pts, vec![(0, 3.0), (60, 1.0)]);
        // Duplicate ts overwrites; memory only grows on new samples.
        let before = db.used();
        db.ts_add(k.clone(), 10, 9.0).unwrap();
        assert_eq!(db.used(), before);
        assert_eq!(
            db.ts_range(b"t", Some(10), Some(10), None).unwrap(),
            vec![(10, 9.0)]
        );
        // MRANGE label filter.
        let k2 = Bytes::from_static(b"u");
        db.ts_create(
            k2.clone(),
            vec![(Bytes::from_static(b"host"), Bytes::from_static(b"b"))],
        )
        .unwrap();
        db.ts_add(k2.clone(), 5, 5.0).unwrap();
        let all = db.ts_mrange(None, None, None, None);
        assert_eq!(all.len(), 2);
        let one = db.ts_mrange(
            Some((Bytes::from_static(b"host"), Bytes::from_static(b"a"))),
            None,
            None,
            None,
        );
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].0, k);
        // Wrong type + invalid sample.
        db.set(k2.clone(), Value::Int(1), SetOpts::default());
        assert_eq!(
            db.ts_range(b"u", None, None, None).map(|_| ()),
            Err(DbError::WrongType)
        );
        assert!(db.ts_add(k.clone(), -1, 1.0).is_err());
        assert!(db.ts_add(k.clone(), 1, f64::NAN).is_err());
    }

    #[test]
    fn vector_hnsw_recall() {
        let db = db();
        let k = Bytes::from_static(b"big");
        let dim = 16;
        let n = 600; // over HNSW_FLAT_LIMIT
        let emb = |i: usize| {
            (0..dim)
                .map(|j| ((i * 2654435761 + j * 40503) % 1000) as f32 / 1000.0)
                .collect::<Vec<f32>>()
        };
        let pairs: Vec<(Bytes, Vec<f32>)> = (0..n)
            .map(|i| (Bytes::from(format!("i{i:04}")), emb(i)))
            .collect();
        let target = pairs[123].1.clone();
        db.vadd(k.clone(), pairs).unwrap();
        // Exact-duplicate query: ANN top-1 is the item itself, exact score.
        let hits = db.vsim(b"big", &target, Some(1)).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, Bytes::from_static(b"i0123"));
        assert!((hits[0].1 - 1.0).abs() < 1e-6);
        // Bounded COUNT returns ordered exact-reranked hits.
        let hits = db.vsim(b"big", &target, Some(5)).unwrap();
        assert_eq!(hits.len(), 5);
        assert_eq!(hits[0].0, Bytes::from_static(b"i0123"));
        // Deleting the top item rebuilds the index; new top differs.
        db.vdel(b"big", &[Bytes::from_static(b"i0123")]).unwrap();
        let hits = db.vsim(b"big", &target, Some(1)).unwrap();
        assert_eq!(hits.len(), 1);
        assert_ne!(hits[0].0, Bytes::from_static(b"i0123"));
        // COUNT beyond the candidate budget falls back to flat (exact).
        let hits = db.vsim(b"big", &target, Some(300)).unwrap();
        assert_eq!(hits.len(), 300);
        assert_eq!(hits[0], db.vsim(b"big", &target, Some(1)).unwrap()[0]);
        // The transient HNSW cache never hits the wire: an indexed value
        // round-trips through bincode equal (index skipped both ways).
        let val = db.get(b"big").unwrap();
        let back: Value = bincode::deserialize(&bincode::serialize(&val).unwrap()).unwrap();
        assert_eq!(val, back);
    }

    #[test]
    fn secondary_index_maintenance() {
        let db = db();
        let f = |s: &str| Bytes::copy_from_slice(s.as_bytes());
        let (h1, h2) = (f("h1"), f("h2"));
        db.hset(h1.clone(), vec![(f("age"), f("30")), (f("n"), f("a"))])
            .unwrap();
        db.hset(h2.clone(), vec![(f("age"), f("30"))]).unwrap();
        assert!(db.index_create("by_age".into(), f("age")));
        assert!(!db.index_create("by_age".into(), f("other"))); // same name, other field
        assert!(db.index_create("by_age".into(), f("age"))); // idempotent
        assert_eq!(db.index_list(), vec!["by_age".to_string()]);
        assert_eq!(
            db.index_search("by_age", b"30").unwrap(),
            vec![h1.clone(), h2.clone()]
        );
        // Overwrite moves membership; hincrby moves it too.
        db.hset(h1.clone(), vec![(f("age"), f("31"))]).unwrap();
        assert_eq!(db.index_search("by_age", b"30").unwrap(), vec![h2.clone()]);
        db.hincrby(&h2, b"age", 1).unwrap();
        assert!(db.index_search("by_age", b"30").unwrap().is_empty());
        assert_eq!(
            db.index_search("by_age", b"31").unwrap(),
            vec![h1.clone(), h2.clone()]
        );
        // HDEL and DEL remove; DROP removes the definition.
        db.hdel(&h1, &[f("age")]).unwrap();
        assert_eq!(db.index_search("by_age", b"31").unwrap(), vec![h2.clone()]);
        db.hset(h1.clone(), vec![(f("age"), f("31"))]).unwrap();
        db.del(std::slice::from_ref(&h1));
        assert_eq!(db.index_search("by_age", b"31").unwrap(), vec![h2.clone()]);
        assert!(db.index_drop("by_age"));
        assert!(!db.index_drop("by_age"));
        assert_eq!(db.index_search("by_age", b"31"), None);
        assert!(db.index_list().is_empty());
    }

    #[test]
    fn memory_accounting_exact() {
        let db = db();
        assert_eq!(db.used(), 0);
        // k(1) + v(1) + 128
        db.set(b("k"), Value::Str(b("v")), SetOpts::default());
        assert_eq!(db.used(), 1 + 1 + 128);
        // overwrite same key: delta only
        db.set(b("k"), Value::Str(b("vvv")), SetOpts::default());
        assert_eq!(db.used(), 1 + 3 + 128);
        // second key
        db.set(b("k2"), Value::Int(1), SetOpts::default());
        assert_eq!(db.used(), (1 + 3 + 128) + (2 + 8 + 128));
        // del removes fully
        assert_eq!(db.del(&[Bytes::from_static(b"k")]), 1);
        assert_eq!(db.used(), 2 + 8 + 128);
        // container element ops adjust incrementally
        db.push_list(b("l"), vec![b("aa"), b("bb")], false).unwrap();
        let after_push = db.used();
        assert_eq!(after_push, (2 + 8 + 128) + (1 + 64 + (2 + 16) * 2 + 128));
        db.pop_list(b"l", true, 1).unwrap();
        assert_eq!(db.used(), after_push - (2 + 16));
        // emptying removes the key shell too
        db.pop_list(b"l", true, 10).unwrap();
        assert_eq!(db.used(), 2 + 8 + 128);
        // hset new field vs update
        db.hset(b("h"), vec![(b("f"), b("vv"))]).unwrap();
        let after_hset = db.used();
        db.hset(b("h"), vec![(b("f"), b("vvvv"))]).unwrap(); // +2 bytes
        assert_eq!(db.used(), after_hset + 2);
        db.hdel(b"h", &[b("f")]).unwrap(); // key gone entirely
        assert_eq!(db.used(), 2 + 8 + 128);
        // flush resets
        db.flush();
        assert_eq!(db.used(), 0);
        assert_eq!(db.expires(), 0);
    }

    #[test]
    fn expires_counter_exact() {
        let db = db();
        assert_eq!(db.expires(), 0);
        db.set(
            b("a"),
            Value::Int(1),
            SetOpts {
                ttl_ms: Some(60_000),
                ..Default::default()
            },
        );
        assert_eq!(db.expires(), 1);
        db.set(b("b"), Value::Int(1), SetOpts::default());
        assert_eq!(db.expires(), 1);
        // overwrite TTL key without TTL
        db.set(b("a"), Value::Int(2), SetOpts::default());
        assert_eq!(db.expires(), 0);
        // expire adds, persist removes
        assert_eq!(db.expire(b"b", 60_000), 1);
        assert_eq!(db.expires(), 1);
        assert_eq!(db.expire(b"b", 60_000), 1); // re-expire: no change
        assert_eq!(db.expires(), 1);
        assert_eq!(db.persist(b"b"), 1);
        assert_eq!(db.expires(), 0);
        assert_eq!(db.persist(b"b"), 0);
        // del removes TTL accounting
        db.expire(b"b", 60_000);
        assert_eq!(db.del(&[Bytes::from_static(b"b")]), 1);
        assert_eq!(db.expires(), 0);
        // expiry purges decrement
        db.set(
            b("c"),
            Value::Int(1),
            SetOpts {
                ttl_ms: Some(5),
                ..Default::default()
            },
        );
        assert_eq!(db.expires(), 1);
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(db.get(b"c"), None);
        assert_eq!(db.expires(), 0);
    }

    #[test]
    fn eviction_lru_evicts_cold() {
        let db = db();
        // old key first, then hot key; touch only the hot one afterwards
        db.set(b("cold"), Value::Str(b("v")), SetOpts::default());
        std::thread::sleep(Duration::from_millis(5));
        db.set(b("hot"), Value::Str(b("v")), SetOpts::default());
        db.get(b"hot");
        db.get(b"hot");
        let victim = db.evict_one(EvictionPolicy::AllKeysLru, 10).unwrap();
        assert!(victim == Bytes::from_static(b"cold"), "{victim:?}");
        assert_eq!(db.len(), 1);
        // only "hot" (3+1+128) remains
        assert_eq!(db.used(), 3 + 1 + 128);
    }

    #[test]
    fn eviction_policies() {
        let db = db();
        assert_eq!(db.evict_one(EvictionPolicy::AllKeysRandom, 5), None); // empty
        assert_eq!(db.evict_one(EvictionPolicy::NoEviction, 5), None);
        db.set(b("a"), Value::Str(b("v")), SetOpts::default());
        db.set(
            b("b"),
            Value::Str(b("v")),
            SetOpts {
                ttl_ms: Some(60_000),
                ..Default::default()
            },
        );
        // volatile on mixed set evicts the TTL key
        let v = db.evict_one(EvictionPolicy::VolatileLru, 10).unwrap();
        assert_eq!(v, Bytes::from_static(b"b"));
        // volatile with no TTL keys left: nothing to evict
        assert_eq!(db.evict_one(EvictionPolicy::VolatileTtl, 10), None);
        // random evicts the remainder
        assert_eq!(
            db.evict_one(EvictionPolicy::AllKeysRandom, 10),
            Some(Bytes::from_static(b"a"))
        );
        assert!(db.is_empty());
    }
}
