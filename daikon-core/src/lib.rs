//! Sharded in-memory storage. Phase 1: strings with TTL.
//! # ponytail: single DashMap (internally sharded); per-core owned shards + VLL txns come in Phase 2

use bytes::Bytes;
use dashmap::DashMap;
use std::collections::BinaryHeap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Stored value. Only string types for Phase 1; enum is the extension point
/// for List/Set/Hash/ZSet/Stream.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(Bytes),
    Int(i64),
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        "string"
    }

    /// Integer value if the entry holds one, for GET/INCR semantics.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            Value::Str(b) => std::str::from_utf8(b).ok()?.trim().parse().ok(),
        }
    }

    pub fn as_bytes(&self) -> Bytes {
        match self {
            Value::Str(b) => b.clone(),
            Value::Int(n) => Bytes::from(n.to_string().into_bytes()),
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    value: Value,
    /// Monotonic deadline; None = no TTL.
    expires_at: Option<Instant>,
}

impl Entry {
    fn is_expired(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("ERR value is not an integer or out of range")]
    NotInt,
}

pub type DbResult<T> = Result<T, DbError>;

/// Min-heap node: earliest deadline first. Reverse so Instant orders ascending.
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

#[derive(Debug, Default)]
pub struct Db {
    map: DashMap<Bytes, Entry>,
    /// Expiry index for active expiration; stale entries skipped on pop.
    expiries: Mutex<ExpiryHeap>,
}

impl Db {
    pub fn new() -> Self {
        Self::default()
    }

    fn now() -> Instant {
        Instant::now()
    }

    /// Lazy expiration: remove key if expired. Returns true if it was purged.
    fn expire_if_needed(&self, key: &Bytes) -> bool {
        if let Some(e) = self.map.get(key) {
            if e.is_expired(Self::now()) {
                drop(e);
                self.map.remove(key);
                return true;
            }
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
        let entry = Entry {
            value: value.clone(),
            expires_at,
        };

        if opts.nx && !opts.xx {
            if let dashmap::mapref::entry::Entry::Vacant(v) = self.map.entry(key.clone()) {
                v.insert(entry);
            } else {
                return Some(false);
            }
        } else if opts.xx && !opts.nx {
            if self.map.contains_key(&key) {
                self.map.insert(key.clone(), entry);
            } else {
                return Some(false);
            }
        } else if !opts.nx && !opts.xx {
            self.map.insert(key.clone(), entry);
        } else {
            return None; // NX+XX rejected by caller
        }
        if let Some(at) = expires_at {
            self.push_expiry(&key, at);
        }
        Some(true)
    }

    pub fn del(&self, keys: &[Bytes]) -> i64 {
        keys.iter()
            .filter(|k| self.map.remove(*k).is_some())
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
                let at = Self::now() + Duration::from_millis(ttl_ms);
                e.expires_at = Some(at);
                drop(e);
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

    /// INCR/DECR family: delta may be negative. Errors on non-int value (Redis WRONGTYPE-like ERR).
    /// TTL is preserved (Redis semantics).
    pub fn incr_by(&self, key: &[u8], delta: i64) -> DbResult<i64> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        let new = match self.map.get(&key) {
            Some(e) => e.value.as_int().ok_or(DbError::NotInt)? + delta,
            None => delta,
        };
        match self.map.entry(key) {
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(Entry {
                    value: Value::Int(delta),
                    expires_at: None,
                });
            }
            dashmap::mapref::entry::Entry::Occupied(mut o) => {
                o.get_mut().value = Value::Int(new);
            }
        }
        Ok(new)
    }

    pub fn type_of(&self, key: &[u8]) -> Option<&'static str> {
        let key = Bytes::copy_from_slice(key);
        self.expire_if_needed(&key);
        self.map.get(&key).map(|e| e.value.type_name())
    }

    pub fn dbsize(&self) -> u64 {
        self.map.len() as u64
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
                    self.map.remove(&key);
                    removed += 1;
                }
            }
        }
        (checked, removed)
    }

    /// Flush all keys (FLUSHDB).
    pub fn flush(&self) {
        self.map.clear();
        self.expiries.lock().unwrap().clear();
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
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
}
