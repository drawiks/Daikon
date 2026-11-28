#![no_main]

//! RDB loader: garbage input must produce a clean error, never a panic.
//! Also exercises the save/load round-trip on random small databases.

use bytes::Bytes;
use daikon_core::{Db, SetOpts, Value};
use daikon_persistence::{load, save};
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::AtomicUsize;

static SEQ: AtomicUsize = AtomicUsize::new(0);

fuzz_target!(|data: &[u8]| {
    // 1. Arbitrary bytes through load(): Err or stats, never a panic.
    let dir = std::env::temp_dir().join(format!(
        "daikon-fuzz-rdb-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("fuzz.rdb");
    std::fs::write(&path, data).expect("tmp write");
    let db = Db::new();
    let _ = load(&db, &path);
    let _ = std::fs::remove_file(&path);

    // 2. Save a small random db, load it back, compare key counts.
    // Data-driven: first byte decides how many keys to write.
    let n = data.first().copied().unwrap_or(0) as usize % 8;
    let db2 = Db::new();
    for i in 0..n {
        let k = Bytes::from(format!("k{i}"));
        let v = Value::Str(Bytes::from(format!("v{i}")));
        db2.set(k, v, SetOpts::default());
    }
    let path2 = dir.join("round.rdb");
    if save(&db2, &path2).is_ok() {
        let db3 = Db::new();
        if load(&db3, &path2).is_ok() {
            assert_eq!(db3.dbsize(), db2.dbsize());
        }
    }
    let _ = std::fs::remove_file(&path2);
});
