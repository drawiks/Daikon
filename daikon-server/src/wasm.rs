//! WASM scripts (Phase 6f): wasmi interpreter + fuel metering.
//!
//! `EVALWASM blob numkeys [key ...] [arg ...]` compiles the module, links
//! two host calls and invokes exported `run() -> i32` (its return is the
//! integer reply). Guest ABI (all i32, linear memory):
//!
//! - `db_get(kptr, klen, outptr, outcap) -> n`: copy value to guest memory,
//!   returns bytes written, -1 when missing (or non-string), -2 when the
//!   output buffer is too small.
//! - `db_set(kptr, klen, vptr, vlen) -> 0`: store a string value (journaled
//!   as SET for AOF); -1 on OOB access.
//!
//! No TTL/pubsub/expiry access, no WASI, no module cache (compile per call).
//!
//! Fuel caps infinite loops; atomicity comes from the caller's write lock
//! (same discipline as EVAL).

use bytes::{Bytes, BytesMut};
use daikon_protocol::Frame;
use std::sync::Arc;
use wasmi::{Caller, Engine, Linker, Memory, Module, Store};

/// Max accepted module size (DoS guard; scripts are small).
pub const MAX_MODULE_BYTES: usize = 1024 * 1024;
/// Fuel per call (roughly proportional to executed instructions).
pub const FUEL: u64 = 1_000_000;

struct Ctx {
    app: Arc<crate::app::App>,
    logs: Vec<Bytes>,
}

fn guest_slice(mem: &Memory, caller: &Caller<'_, Ctx>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    let (ptr, len) = (
        u32::try_from(ptr).ok()? as usize,
        u32::try_from(len).ok()? as usize,
    );
    if len > 64 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len];
    mem.read(caller, ptr, &mut buf).ok()?;
    Some(buf)
}
fn guest_memory(caller: &Caller<'_, Ctx>) -> Option<Memory> {
    caller.get_export("memory")?.into_memory()
}

fn db_get(mut caller: Caller<'_, Ctx>, kptr: i32, klen: i32, outptr: i32, outcap: i32) -> i32 {
    let Some(mem) = guest_memory(&caller) else {
        return -1;
    };
    let Some(key) = guest_slice(&mem, &caller, kptr, klen) else {
        return -1;
    };
    let (Ok(cap), Ok(ptr)) = (u32::try_from(outcap), u32::try_from(outptr)) else {
        return -1;
    };
    match caller.data().app.db.get(&key) {
        Some(v) => match v.as_bytes() {
            Some(b) => {
                if b.len() > cap as usize {
                    return -2;
                }
                match mem.write(&mut caller, ptr as usize, &b) {
                    Ok(()) => b.len() as i32,
                    Err(_) => -1,
                }
            }
            None => -1,
        },
        None => -1,
    }
}

fn db_set(mut caller: Caller<'_, Ctx>, kptr: i32, klen: i32, vptr: i32, vlen: i32) -> i32 {
    let Some(mem) = guest_memory(&caller) else {
        return -1;
    };
    let Some(key) = guest_slice(&mem, &caller, kptr, klen) else {
        return -1;
    };
    let Some(val) = guest_slice(&mem, &caller, vptr, vlen) else {
        return -1;
    };
    let (key, val) = (Bytes::from(key), Bytes::from(val));
    caller.data().app.db.set(
        key.clone(),
        daikon_core::Value::Str(val.clone()),
        daikon_core::SetOpts::default(),
    );
    // Journal the effect as canonical SET (AOF replays data, not code).
    let mut out = BytesMut::new();
    daikon_protocol::encode_array(
        &[
            Frame::Bulk(Bytes::from_static(b"SET")),
            Frame::Bulk(key),
            Frame::Bulk(val),
        ],
        &mut out,
    );
    caller.data_mut().logs.push(out.freeze());
    0
}

/// Execute a module: link host calls, call `run() -> i32`.
/// Returns (result, journal logs) or a reply-ready error string.
pub fn run_wasm(app: &Arc<crate::app::App>, blob: &[u8]) -> Result<(i32, Vec<Bytes>), String> {
    if blob.len() > MAX_MODULE_BYTES {
        return Err("ERR wasm module too large".into());
    }
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, blob).map_err(|e| format!("ERR invalid wasm module: {e}"))?;
    let mut store = Store::new(
        &engine,
        Ctx {
            app: app.clone(),
            logs: Vec::new(),
        },
    );
    store
        .set_fuel(FUEL)
        .map_err(|e| format!("ERR wasm fuel setup failed: {e}"))?;
    let mut linker = Linker::new(&engine);
    linker
        .func_wrap("env", "db_get", db_get)
        .map_err(|e| format!("ERR wasm link failed: {e}"))?;
    linker
        .func_wrap("env", "db_set", db_set)
        .map_err(|e| format!("ERR wasm link failed: {e}"))?;
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|e| format!("ERR wasm instantiate failed: {e}"))?;
    let run = instance
        .get_typed_func::<(), i32>(&store, "run")
        .map_err(|_| "ERR wasm module must export run() -> i32".to_string())?;
    let result = run
        .call(&mut store, ())
        .map_err(|e| format!("ERR wasm trap: {e}"))?;
    Ok((result, std::mem::take(&mut store.data_mut().logs)))
}
