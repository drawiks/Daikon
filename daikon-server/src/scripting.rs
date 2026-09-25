//! Lua scripting: EVAL/EVALSHA/SCRIPT via mlua (vendored Lua 5.4).
//!
//! Atomicity comes from the caller holding the global write guard for the
//! whole script (see `execute`). `redis.call` effects journal individually,
//! exactly like EXEC inner commands — including effects of scripts that later
//! error (same as Redis: no rollback).
//!
//! Deliberate gaps (documented): no `redis.error_reply`, no
//! `redis.replicate_commands` (effects always journaled), no status timeout —
//! runaway scripts are killed by an instruction budget instead.

use crate::session::ConnState;
use bytes::Bytes;
use daikon_protocol::Frame;
use mlua::{Lua, MultiValue, Value as LuaValue};
use std::sync::{Arc, Mutex};

use crate::app::App;

/// Script cache: sha1-hex -> source. Compiled fresh per execution
/// (ponytail: bytecode cache only if EVALSHA bench demands it).
pub type ScriptCache = dashmap::DashMap<String, String>;

/// Rough instruction budget per script (hook fires every 100k).
const INSTRUCTION_BUDGET: u64 = 200;

/// Marker userdata for redis.status_reply().
#[derive(Clone)]
struct StatusReply(String);

impl mlua::UserData for StatusReply {}

/// Run a script source with KEYS/ARGV set. Caller holds the write guard.
/// Returns the script reply plus journal chunks from redis.call effects.
pub fn run_script(
    app: &Arc<App>,
    source: &str,
    keys: Vec<Bytes>,
    argv: Vec<Bytes>,
) -> Result<(Frame, Vec<Bytes>), String> {
    let lua = Lua::new();
    // Instruction budget against infinite loops (deterministic-ish kill).
    let budget = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(INSTRUCTION_BUDGET));
    let budget_hook = budget.clone();
    lua.set_hook(
        mlua::HookTriggers::new().every_nth_instruction(100_000),
        move |_, _: &mlua::debug::Debug| {
            if budget_hook.fetch_sub(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                Err(mlua::Error::RuntimeError(
                    "Script exceeded instruction budget (possible infinite loop)".into(),
                ))
            } else {
                Ok(mlua::VmState::Continue)
            }
        },
    )
    .map_err(|e| e.to_string())?;

    // KEYS / ARGV as 1-indexed tables.
    let keys_tbl = lua.create_table().map_err(|e| e.to_string())?;
    for (i, k) in keys.iter().enumerate() {
        keys_tbl
            .raw_set(i + 1, lua.create_string(&k[..]).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let argv_tbl = lua.create_table().map_err(|e| e.to_string())?;
    for (i, a) in argv.iter().enumerate() {
        argv_tbl
            .raw_set(i + 1, lua.create_string(&a[..]).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    lua.globals()
        .set("KEYS", keys_tbl)
        .map_err(|e| e.to_string())?;
    lua.globals()
        .set("ARGV", argv_tbl)
        .map_err(|e| e.to_string())?;

    // Shared journal accumulator for redis.call effects.
    let logs: Arc<Mutex<Vec<Bytes>>> = Arc::new(Mutex::new(Vec::new()));

    let redis = lua.create_table().map_err(|e| e.to_string())?;
    // Dummy session shared by both bridges: SUBSCRIBE/WATCH inside scripts
    // mutate throwaway state (mlua closures are Fn, hence the Mutex).
    let dummy = Arc::new(Mutex::new(ConnState::new(0)));
    for (name, pcall) in [("call", false), ("pcall", true)] {
        let app = app.clone();
        let logs = logs.clone();
        let dummy = dummy.clone();
        let f = lua
            .create_function(move |lua, args: MultiValue| {
                let mut dummy = dummy.lock().unwrap();
                call_redis(lua, &app, &mut dummy, &logs, args, pcall)
            })
            .map_err(|e| e.to_string())?;
        redis.set(name, f).map_err(|e| e.to_string())?;
    }
    let status_fn = lua
        .create_function(|_, s: String| Ok(StatusReply(s)))
        .map_err(|e| e.to_string())?;
    redis
        .set("status_reply", status_fn)
        .map_err(|e| e.to_string())?;
    lua.globals()
        .set("redis", redis)
        .map_err(|e| e.to_string())?;

    let chunk = lua.load(source).set_name("daikon_eval");
    let ret: LuaValue = chunk.call(()).map_err(lua_err_string)?;
    let frame = lua_to_frame(ret).map_err(|e| e.to_string())?;
    let logs = logs.lock().unwrap().clone();
    Ok((frame, logs))
}

/// Format an mlua error like Redis does ("Error running script ... : ...").
fn lua_err_string(e: mlua::Error) -> String {
    match e {
        mlua::Error::RuntimeError(msg) => {
            format!("Error running script: {msg}")
        }
        other => format!("Error running script: {other}"),
    }
}

/// redis.call / redis.pcall bridge.
fn call_redis(
    lua: &Lua,
    app: &Arc<App>,
    dummy: &mut ConnState,
    logs: &Arc<Mutex<Vec<Bytes>>>,
    args: MultiValue,
    pcall: bool,
) -> Result<LuaValue, mlua::Error> {
    let args: Vec<LuaValue> = args.into_iter().collect();
    if args.is_empty() {
        return Err(mlua::Error::RuntimeError(
            "Lua redis.call() requires at least a command name".into(),
        ));
    }
    let mut frames = Vec::with_capacity(args.len());
    for a in &args {
        frames.push(lua_arg_to_frame(a)?);
    }
    // No locking here: the EVAL caller holds the global write guard.
    let (mut replies, mut ls) = crate::commands::dispatch_frame(app, dummy, frames);
    logs.lock().unwrap().append(&mut ls);
    let reply = replies.pop().unwrap_or(Frame::Null);
    match reply {
        Frame::Error(msg) => {
            if pcall {
                let t = lua.create_table()?;
                t.set("err", msg)?;
                Ok(LuaValue::Table(t))
            } else {
                Err(mlua::Error::RuntimeError(msg))
            }
        }
        other => reply_to_lua(lua, other),
    }
}

/// Command argument: strings and integers only (like Redis).
fn lua_arg_to_frame(a: &LuaValue) -> Result<Frame, mlua::Error> {
    let bad = || {
        mlua::Error::RuntimeError("Lua redis.call() arguments must be strings or integers".into())
    };
    match a {
        LuaValue::String(s) => Ok(Frame::Bulk(Bytes::copy_from_slice(&s.as_bytes()))),
        LuaValue::Integer(n) => Ok(Frame::Bulk(Bytes::from(n.to_string().into_bytes()))),
        LuaValue::Number(n) => {
            if n.fract() == 0.0 {
                Ok(Frame::Bulk(Bytes::from(
                    (*n as i64).to_string().into_bytes(),
                )))
            } else {
                Ok(Frame::Bulk(Bytes::from(
                    daikon_core::format_float(*n).into_bytes(),
                )))
            }
        }
        _ => Err(bad()),
    }
}

/// RESP reply -> Lua value (for redis.call results).
fn reply_to_lua(lua: &Lua, f: Frame) -> Result<LuaValue, mlua::Error> {
    match f {
        Frame::Integer(n) => Ok(LuaValue::Integer(n)),
        Frame::Bulk(b) => Ok(LuaValue::String(lua.create_string(&b[..])?)),
        Frame::Simple(s) => Ok(LuaValue::String(lua.create_string(s.as_bytes())?)),
        Frame::Null | Frame::NullArray => Ok(LuaValue::Nil),
        Frame::Array(items) => {
            let t = lua.create_table()?;
            for (i, item) in items.into_iter().enumerate() {
                t.raw_set(i + 1, reply_to_lua(lua, item)?)?;
            }
            Ok(LuaValue::Table(t))
        }
        Frame::Map(pairs) => {
            // Flat sequence like Redis returns maps to Lua (RESP3 clients
            // interpret even-length arrays as maps).
            let t = lua.create_table()?;
            let mut i = 1;
            for (k, v) in pairs {
                t.raw_set(i, reply_to_lua(lua, k)?)?;
                t.raw_set(i + 1, reply_to_lua(lua, v)?)?;
                i += 2;
            }
            Ok(LuaValue::Table(t))
        }
        Frame::Error(e) => Err(mlua::Error::RuntimeError(e)),
    }
}

/// Script return value -> RESP frame.
fn lua_to_frame(v: LuaValue) -> Result<Frame, mlua::Error> {
    match v {
        LuaValue::Nil => Ok(Frame::Null),
        LuaValue::Boolean(true) => Ok(Frame::Integer(1)),
        LuaValue::Boolean(false) => Ok(Frame::Null),
        LuaValue::Integer(n) => Ok(Frame::Integer(n)),
        LuaValue::Number(n) => Ok(Frame::Integer(n as i64)),
        LuaValue::String(s) => Ok(Frame::Bulk(Bytes::copy_from_slice(&s.as_bytes()))),
        LuaValue::Table(t) => {
            // Redis quirk: a table carrying an "err" string field (as produced
            // by redis.pcall on failure) converts to an error reply.
            if let Ok(err) = t.get::<String>("err") {
                return Ok(Frame::Error(err));
            }
            // Array part only (sequence 1..=len), like Redis.
            let len = t.raw_len();
            let mut out = Vec::with_capacity(len);
            for i in 1..=len {
                let item: LuaValue = t.raw_get(i)?;
                out.push(lua_to_frame(item)?);
            }
            Ok(Frame::Array(out))
        }
        LuaValue::UserData(ud) => {
            if let Ok(s) = ud.borrow::<StatusReply>() {
                Ok(Frame::Simple(s.0.clone()))
            } else {
                Err(mlua::Error::RuntimeError(
                    "Script attempted to return unsupported userdata".into(),
                ))
            }
        }
        other => Err(mlua::Error::RuntimeError(format!(
            "Script attempted to return unsupported type {other:?}"
        ))),
    }
}
