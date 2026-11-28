#![no_main]

//! AOF reader: torn tails and garbage must parse to a clean result (Ok with
//! truncated_bytes) or an Err for mid-file corruption — never a panic.

use daikon_persistence::read_commands;
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::AtomicUsize;

static SEQ: AtomicUsize = AtomicUsize::new(0);

fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir().join(format!(
        "daikon-fuzz-aof-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("fuzz.aof");
    std::fs::write(&path, data).expect("tmp write");
    let _ = read_commands(&path);
    let _ = std::fs::remove_file(&path);
});
