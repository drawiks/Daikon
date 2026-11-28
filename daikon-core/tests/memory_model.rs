//! Diagnostic: real allocator usage vs the Db memory model.
//!
//! Fills a Db with N string keys and compares three numbers:
//!
//! - jemalloc `allocated` (bytes actually held by the allocator)
//! - `Db::used()` (our accounting model)
//! - RSS delta (what the OS sees)
//!
//! Run with `--nocapture` to see the numbers.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[test]
fn memory_model_vs_allocator() {
    use bytes::Bytes;
    use daikon_core::{Db, SetOpts, Value};

    const N: usize = 100_000;

    let allocated = || -> usize {
        // jemalloc caches stats: advance the epoch to refresh.
        let _ = tikv_jemalloc_ctl::epoch::mib().map(|e| e.advance());
        tikv_jemalloc_ctl::stats::allocated::mib()
            .and_then(|a| a.read())
            .unwrap_or(0)
    };
    let rss = || -> usize {
        // VmRSS from /proc/self/status (Linux only).
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
            })
            .unwrap_or(0)
    };

    let db = Db::new();
    let a0: usize = allocated();
    let r0 = rss();
    for i in 0..N {
        let k = Bytes::from(format!("key:{i:08}"));
        db.set(
            k,
            Value::Str(Bytes::from_static(b"value")),
            SetOpts::default(),
        );
    }
    let a1: usize = allocated();
    let r1 = rss();

    let model = db.used();
    println!("keys             = {N}");
    println!(
        "model used_bytes = {model} ({:.1} B/key)",
        model as f64 / N as f64
    );
    println!(
        "jemalloc alloc   = {} ({:.1} B/key)",
        a1 - a0,
        (a1 - a0) as f64 / N as f64
    );
    println!(
        "rss delta        = {} ({:.1} B/key)",
        (r1 - r0) * 1024,
        (r1 - r0) as f64 * 1024.0 / N as f64
    );
    println!(
        "model/alloc      = {:.2}",
        model as f64 / (a1 - a0).max(1) as f64
    );
}
