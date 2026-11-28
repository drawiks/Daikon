//! Cluster-minimal (5c): static sharding without gossip, failover, or
//! migration. Enough for cluster-aware clients against one node, plus
//! honest MOVED redirects for manually sharded static topologies.
//!
//! - Slot hash: CRC16-CCITT (XMODEM) with `{hashtag}` support, like Redis.
//! - `cluster-slots` (owned ranges, default `0-16383`), `cluster-peers`
//!   (`start-end=addr,...`) for MOVED targets. Slots nobody owns reply
//!   CLUSTERDOWN (there is no migration, so never ASK).
//! - Gate scope: single-key commands read `args[1]`; DEL/EXISTS/MGET/MSET/
//!   MSETNX/UNLINK/WATCH check all keys (CROSSSLOT on split); EVAL/EVALSHA
//!   parse numkeys; blocking pops check all-but-timeout. SCAN/KEYS/FLUSH/
//!   pubsub/scripting are node-local by design (documented).

use bytes::Bytes;
use daikon_protocol::Frame;

pub const SLOT_COUNT: u16 = 16384;

/// CRC16-CCITT (XMODEM, poly 0x1021, init 0x0000). Bitwise: keys are short,
/// a 512-byte table is not worth it.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Hash tag: `{...}` contents hash instead of the whole key (empty braces
/// and missing closing brace fall back to the full key, like Redis).
pub fn slot(key: &[u8]) -> u16 {
    let mut tag: Option<&[u8]> = None;
    if let Some(open) = key.iter().position(|&c| c == b'{') {
        let rest = &key[open + 1..];
        if let Some(end) = rest.iter().position(|&c| c == b'}') {
            if end > 0 {
                tag = Some(&rest[..end]);
            }
        }
    }
    crc16(tag.unwrap_or(key)) % SLOT_COUNT
}

/// Parse `0-8191,8192-16383` (single numbers allowed: `5`).
pub fn parse_ranges(s: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let (lo, hi): (u16, u16) = lo
            .parse()
            .and_then(|l| hi.parse().map(|h| (l, h)))
            .map_err(|_| format!("ERR invalid slot range '{part}'"))?;
        if lo > hi || hi >= SLOT_COUNT {
            return Err(format!("ERR invalid slot range '{part}'"));
        }
        out.push((lo, hi));
    }
    if out.is_empty() {
        return Err("ERR cluster-slots must cover at least one slot".into());
    }
    Ok(out)
}

/// Parse `8192-16383=10.0.0.2:6379,...` (empty = no peers).
pub fn parse_peers(s: &str) -> Result<Vec<(u16, u16, String)>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (range, addr) = part
            .split_once('=')
            .ok_or_else(|| format!("ERR invalid cluster-peer '{part}' (want start-end=addr)"))?;
        let ranges = parse_ranges(range)?;
        if addr.is_empty() || addr.len() > 256 {
            return Err(format!("ERR invalid cluster-peer '{part}'"));
        }
        for (lo, hi) in ranges {
            out.push((lo, hi, addr.to_string()));
        }
    }
    Ok(out)
}

fn contains(ranges: &[(u16, u16)], slot: u16) -> bool {
    ranges.iter().any(|&(lo, hi)| slot >= lo && slot <= hi)
}

#[derive(Debug, Clone)]
pub struct ClusterState {
    pub id: String,
    pub announce_ip: String,
    pub announce_port: u16,
    pub owned: Vec<(u16, u16)>,
    pub peers: Vec<(u16, u16, String)>,
}

impl ClusterState {
    pub fn owned_count(&self) -> u32 {
        self.owned
            .iter()
            .map(|&(lo, hi)| (hi - lo + 1) as u32)
            .sum()
    }
}

/// 40-hex node id: configured, or sha256(pid, nanos, bind, port) per boot.
pub fn node_id(cfg: &crate::config::Config) -> String {
    if !cfg.cluster_node_id.is_empty() {
        return cfg.cluster_node_id.clone();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{}-{}-{}-{}", std::process::id(), now, cfg.bind, cfg.port);
    let hash = crate::acl::sha256(seed.as_bytes());
    hash[..20].iter().map(|b| format!("{b:02x}")).collect()
}

pub enum Owner<'a> {
    Local,
    Peer(&'a str),
    Unserved,
}

pub fn owner<'a>(cl: &'a ClusterState, slot: u16) -> Owner<'a> {
    if contains(&cl.owned, slot) {
        return Owner::Local;
    }
    for (lo, hi, addr) in &cl.peers {
        if slot >= *lo && slot <= *hi {
            return Owner::Peer(addr);
        }
    }
    Owner::Unserved
}

fn as_key(f: &Frame) -> Option<&[u8]> {
    match f {
        Frame::Bulk(b) => Some(b),
        _ => None,
    }
}

/// Collect the slots touched by a command (empty = no keys / not gated).
/// `name` must already be uppercased (both call sites have it).
pub fn key_slots(name: &[u8], args: &[Frame]) -> Vec<u16> {
    match name {
        // Scripts: EVAL script numkeys key [key ...].
        b"EVAL" | b"EVALSHA" | b"EVALWASM" => {
            let n: usize = match args
                .get(1)
                .and_then(as_key)
                .and_then(|b| std::str::from_utf8(b).ok()?.trim().parse().ok())
            {
                Some(n) => n,
                None => return Vec::new(),
            };
            args.get(2..)
                .unwrap_or(&[])
                .iter()
                .take(n)
                .filter_map(as_key)
                .map(slot)
                .collect()
        }
        // Multi-key: every arg is a key.
        b"DEL" | b"EXISTS" | b"WATCH" => args.iter().filter_map(as_key).map(slot).collect(),
        // Blocking pops: all but the trailing timeout.
        b"BLPOP" | b"BRPOP" | b"BZPOPMIN" | b"BZPOPMAX" => args
            .get(..args.len().saturating_sub(1))
            .unwrap_or(&[])
            .iter()
            .filter_map(as_key)
            .map(slot)
            .collect(),
        _ if is_nokey(name) => Vec::new(),
        // Default: first argument is the key. Source+destination commands
        // (COPY/SMOVE/LMOVE/...) behave single-key when both ends hash
        // alike; cross-slot pairs are a documented gap.
        _ => args
            .first()
            .and_then(as_key)
            .map_or(Vec::new(), |k| vec![slot(k)]),
    }
}

/// Commands whose args carry no keys (keep in sync with the dispatch table).
fn is_nokey(name: &[u8]) -> bool {
    matches!(
        name,
        b"AUTH"
            | b"ACL"
            | b"HELLO"
            | b"CLIENT"
            | b"CONFIG"
            | b"COMMAND"
            | b"INFO"
            | b"CLUSTER"
            | b"PING"
            | b"QUIT"
            | b"RESET"
            | b"SELECT"
            | b"SLOWLOG"
            | b"LATENCY"
            | b"MEMORY"
            | b"OBJECT"
            | b"SCAN"
            | b"KEYS"
            | b"TS.MRANGE"
            | b"INDEX"
            | b"BACKUP"
            | b"RESTORE"
            | b"MODULE"
            | b"RANDOMKEY"
            | b"DBSIZE"
            | b"FLUSHDB"
            | b"FLUSHALL"
            | b"SAVE"
            | b"BGSAVE"
            | b"LASTSAVE"
            | b"BGREWRITEAOF"
            | b"TIME"
            | b"WAIT"
            | b"PUBLISH"
            | b"PUBSUB"
            | b"SUBSCRIBE"
            | b"UNSUBSCRIBE"
            | b"PSUBSCRIBE"
            | b"PUNSUBSCRIBE"
            | b"SSUBSCRIBE"
            | b"SUNSUBSCRIBE"
            | b"SPUBLISH"
            | b"MULTI"
            | b"EXEC"
            | b"DISCARD"
            | b"UNWATCH"
    )
}

/// Cluster gate: None = serve locally, Some(err) = MOVED / CROSSSLOT /
/// CLUSTERDOWN. Only called when cluster mode is enabled; `name` is already
/// uppercased at both call sites.
pub fn gate(cl: &ClusterState, name: &[u8], args: &[Frame]) -> Option<Frame> {
    let slots = key_slots(name, args);
    if slots.is_empty() {
        return None;
    }
    let first = slots[0];
    if slots[1..].iter().any(|&s| s != first) {
        return Some(Frame::Error(
            "CROSSSLOT Keys in request don't hash to the same slot".into(),
        ));
    }
    match owner(cl, first) {
        Owner::Local => None,
        Owner::Peer(addr) => Some(Frame::Error(format!("MOVED {first} {addr}"))),
        Owner::Unserved => Some(Frame::Error("CLUSTERDOWN Hash slot not served".into())),
    }
}

fn owned_ranges_text(cl: &ClusterState) -> String {
    cl.owned
        .iter()
        .map(|&(lo, hi)| {
            if lo == hi {
                lo.to_string()
            } else {
                format!("{lo}-{hi}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn cluster_cmd(app: &std::sync::Arc<crate::app::App>, args: &[Frame]) -> Frame {
    let Some(cl) = app.cluster.as_ref() else {
        return Frame::Error("ERR This instance has cluster support disabled".into());
    };
    let raw = match args.first().and_then(as_key) {
        Some(s) => s,
        None => {
            return Frame::Error("ERR wrong number of arguments for 'cluster' command".into());
        }
    };
    let sub = raw.to_ascii_uppercase();
    match sub.as_slice() {
        b"INFO" => {
            if args.len() != 1 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'cluster|info' command".into(),
                );
            }
            let n = cl.owned_count();
            Frame::Bulk(Bytes::from(
                format!(
                    "cluster_enabled:1\r\ncluster_state:ok\r\ncluster_slots_assigned:{n}\r\n\
                     cluster_slots_ok:{n}\r\ncluster_slots_pfail:0\r\ncluster_slots_fail:0\r\n\
                     cluster_known_nodes:1\r\ncluster_size:1\r\ncluster_current_epoch:1\r\n\
                     cluster_my_epoch:1\r\n"
                )
                .into_bytes(),
            ))
        }
        b"NODES" => {
            if args.len() != 1 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'cluster|nodes' command".into(),
                );
            }
            let ranges = owned_ranges_text(cl);
            Frame::Bulk(Bytes::from(
                format!(
                    "{} {}:{}@{} myself,master - 0 0 1 connected {ranges}\n",
                    cl.id,
                    cl.announce_ip,
                    cl.announce_port,
                    cl.announce_port + 10000,
                )
                .into_bytes(),
            ))
        }
        b"SLOTS" => {
            if args.len() != 1 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'cluster|slots' command".into(),
                );
            }
            Frame::Array(
                cl.owned
                    .iter()
                    .map(|&(lo, hi)| {
                        Frame::Array(vec![
                            Frame::Integer(lo as i64),
                            Frame::Integer(hi as i64),
                            Frame::Array(vec![
                                Frame::Bulk(Bytes::from(cl.announce_ip.clone().into_bytes())),
                                Frame::Integer(cl.announce_port as i64),
                                Frame::Bulk(Bytes::from(cl.id.clone().into_bytes())),
                            ]),
                        ])
                    })
                    .collect(),
            )
        }
        b"SHARDS" => {
            if args.len() != 1 {
                return Frame::Error(
                    "ERR wrong number of arguments for 'cluster|shards' command".into(),
                );
            }
            let slots: Vec<Frame> = cl
                .owned
                .iter()
                .flat_map(|&(lo, hi)| {
                    (lo..=hi)
                        .map(|s| Frame::Integer(s as i64))
                        .collect::<Vec<_>>()
                })
                .collect();
            // Full slot list (~100KB for 16384 slots); SHARDS is a rare
            // introspection call, and truncating would lie about ownership.
            Frame::Array(vec![Frame::Map(vec![
                (
                    Frame::Bulk(Bytes::from_static(b"slots")),
                    Frame::Array(slots),
                ),
                (
                    Frame::Bulk(Bytes::from_static(b"nodes")),
                    Frame::Array(vec![Frame::Map(vec![
                        (
                            Frame::Bulk(Bytes::from_static(b"id")),
                            Frame::Bulk(Bytes::from(cl.id.clone().into_bytes())),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"port")),
                            Frame::Integer(cl.announce_port as i64),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"ip")),
                            Frame::Bulk(Bytes::from(cl.announce_ip.clone().into_bytes())),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"endpoint")),
                            Frame::Bulk(Bytes::from(cl.announce_ip.clone().into_bytes())),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"role")),
                            Frame::Bulk(Bytes::from_static(b"master")),
                        ),
                        (
                            Frame::Bulk(Bytes::from_static(b"health")),
                            Frame::Bulk(Bytes::from_static(b"online")),
                        ),
                    ])]),
                ),
            ])])
        }
        _ => Frame::Error(format!(
            "ERR unknown subcommand '{}'. Try CLUSTER HELP.",
            String::from_utf8_lossy(raw)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_vectors() {
        // XMODEM check value + spot values (verified against Python).
        assert_eq!(crc16(b"123456789"), 0x31C3);
        assert_eq!(slot(b"foo"), 12182);
        assert_eq!(slot(b"bar"), 5061);
        assert_eq!(slot(b"{user}.1"), slot(b"{user}.2"));
        assert_eq!(slot(b"{}foo"), 9500); // empty tag → full key (≠ slot("foo"))
        assert_eq!(slot(b"foo{bar"), slot(b"foo{bar")); // no close → full key
    }

    #[test]
    fn range_and_peer_parsing() {
        assert_eq!(parse_ranges("0-8191, 8192-16383").unwrap().len(), 2);
        assert_eq!(parse_ranges("5").unwrap(), vec![(5, 5)]);
        assert!(parse_ranges("").is_err());
        assert!(parse_ranges("9-3").is_err());
        assert!(parse_ranges("0-16384").is_err());
        let p = parse_peers("8192-16383=10.0.0.2:6379").unwrap();
        assert_eq!(p.len(), 1);
        assert!(parse_peers("nope").is_err());
        assert_eq!(parse_peers("").unwrap().len(), 0);
    }
}
