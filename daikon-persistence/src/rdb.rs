use daikon_core::{Db, SnapshotEntry};
use std::io::{self, Write};
use std::path::Path;
use thiserror::Error;

pub const RDB_VERSION: u8 = 2;
const MAGIC: &[u8; 6] = b"DKNRDB";
const EOF_MARKER: u32 = 0xFFFF_FFFF;

#[derive(Error, Debug)]
pub enum RdbError {
    #[error("RDB file not found")]
    Missing,
    #[error("bad RDB magic")]
    BadMagic,
    #[error("unsupported RDB version {0}")]
    BadVersion(u8),
    #[error("truncated RDB file")]
    Truncated,
    #[error("corrupt RDB record (CRC mismatch)")]
    Corrupt,
    #[error("RDB codec error: {0}")]
    Codec(String),
    #[error("RDB I/O error: {0}")]
    Io(String),
}

pub type RdbResult<T> = Result<T, RdbError>;

impl From<io::Error> for RdbError {
    fn from(e: io::Error) -> Self {
        RdbError::Io(e.to_string())
    }
}

impl From<bincode::Error> for RdbError {
    fn from(e: bincode::Error) -> Self {
        RdbError::Codec(e.to_string())
    }
}

#[derive(Debug, Default)]
pub struct SaveStats {
    pub keys: usize,
    pub bytes: u64,
    pub indexes: usize,
}

#[derive(Debug, Default)]
pub struct LoadStats {
    pub keys: usize,
    pub skipped_expired: usize,
    pub indexes: usize,
}

/// Write a snapshot of `db` to `path` atomically (tmp + fsync + rename).
pub fn save(db: &Db, path: &Path) -> RdbResult<SaveStats> {
    let entries = db.snapshot();
    let tmp = tmp_path(path);
    let mut bytes = 0u64;
    // v2 trailer: index definitions (name, field); load backfills content
    // from the entries, so only defs are stored.
    let mut defs: Vec<(String, Vec<u8>)> = db
        .indexes
        .iter()
        .map(|e| (e.key().clone(), e.value().field.to_vec()))
        .collect();
    defs.sort();
    {
        let file = std::fs::File::create(&tmp)?;
        let mut w = std::io::BufWriter::new(file);
        w.write_all(MAGIC)?;
        w.write_all(&[RDB_VERSION])?;
        bytes += 7;
        for e in &entries {
            let payload = bincode::serialize(e)?;
            let crc = crc32fast::hash(&payload);
            w.write_all(&(payload.len() as u32).to_le_bytes())?;
            w.write_all(&payload)?;
            w.write_all(&crc.to_le_bytes())?;
            bytes += 8 + payload.len() as u64;
        }
        w.write_all(&EOF_MARKER.to_le_bytes())?;
        bytes += 4;
        let payload = bincode::serialize(&defs)?;
        let crc = crc32fast::hash(&payload);
        w.write_all(&(payload.len() as u32).to_le_bytes())?;
        w.write_all(&payload)?;
        w.write_all(&crc.to_le_bytes())?;
        bytes += 8 + payload.len() as u64;
        w.flush()?;
        w.get_ref().sync_all()?;
    }
    // Best-effort dir fsync so the rename itself survives a crash.
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    std::fs::rename(&tmp, path)?;
    Ok(SaveStats {
        keys: entries.len(),
        bytes,
        indexes: defs.len(),
    })
}

/// Load `path` into `db` (additive: existing keys are overwritten).
/// Missing file is `RdbError::Missing` so callers can start empty.
pub fn load(db: &Db, path: &Path) -> RdbResult<LoadStats> {
    if !path.exists() {
        return Err(RdbError::Missing);
    }
    let data = std::fs::read(path)?;
    let mut stats = LoadStats::default();
    let mut pos = 0;
    let need = |pos: usize, n: usize| -> RdbResult<&[u8]> {
        data.get(pos..pos + n).ok_or(RdbError::Truncated)
    };

    if need(pos, MAGIC.len())? != MAGIC {
        return Err(RdbError::BadMagic);
    }
    pos += MAGIC.len();
    let version = need(pos, 1)?[0];
    pos += 1;
    if version != 1 && version != RDB_VERSION {
        return Err(RdbError::BadVersion(version));
    }

    loop {
        let len = u32::from_le_bytes(need(pos, 4)?.try_into().unwrap());
        pos += 4;
        if len == EOF_MARKER {
            if version == 1 {
                if pos != data.len() {
                    return Err(RdbError::Corrupt); // trailing garbage
                }
                break;
            }
            // v2 trailer: index definitions; backfill from loaded entries.
            let len = u32::from_le_bytes(need(pos, 4)?.try_into().unwrap());
            pos += 4;
            let payload = need(pos, len as usize)?;
            pos += len as usize;
            let crc = u32::from_le_bytes(need(pos, 4)?.try_into().unwrap());
            pos += 4;
            if crc32fast::hash(payload) != crc {
                return Err(RdbError::Corrupt);
            }
            if pos != data.len() {
                return Err(RdbError::Corrupt); // trailing garbage
            }
            let defs: Vec<(String, Vec<u8>)> = bincode::deserialize(payload)?;
            for (name, field) in defs {
                if db.index_create(name, bytes::Bytes::from(field)) {
                    stats.indexes += 1;
                }
            }
            break;
        }
        let payload = need(pos, len as usize)?;
        pos += len as usize;
        let crc = u32::from_le_bytes(need(pos, 4)?.try_into().unwrap());
        pos += 4;
        if crc32fast::hash(payload) != crc {
            return Err(RdbError::Corrupt);
        }
        let entry: SnapshotEntry = bincode::deserialize(payload)?;
        if entry.ttl_ms == Some(0) {
            stats.skipped_expired += 1;
            continue;
        }
        db.load_entry(entry.key, entry.value, entry.ttl_ms);
        stats.keys += 1;
    }
    Ok(stats)
}

fn tmp_path(path: &Path) -> std::path::PathBuf {
    // Unique per save (pid + sequence) so concurrent SAVE/BGSAVE never share
    // a tmp file; last rename wins, every tmp is complete + fsync'd first.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::path::PathBuf::from(tmp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use daikon_core::{SetOpts, Value};

    fn sample_db() -> Db {
        let db = Db::new();
        db.set(
            Bytes::from_static(b"str"),
            Value::Str(Bytes::from_static(b"v")),
            SetOpts::default(),
        );
        db.set(
            Bytes::from_static(b"int"),
            Value::Int(42),
            SetOpts::default(),
        );
        db.set(
            Bytes::from_static(b"ttl"),
            Value::Str(Bytes::from_static(b"t")),
            SetOpts {
                ttl_ms: Some(60_000),
                ..Default::default()
            },
        );
        db.push_list(
            Bytes::from_static(b"l"),
            vec![Bytes::from_static(b"a"), Bytes::from_static(b"b")],
            false,
        )
        .unwrap();
        db.sadd(Bytes::from_static(b"s"), vec![Bytes::from_static(b"x")])
            .unwrap();
        db.hset(
            Bytes::from_static(b"h"),
            vec![(Bytes::from_static(b"f"), Bytes::from_static(b"v"))],
        )
        .unwrap();
        db.zadd(
            Bytes::from_static(b"z"),
            vec![(1.5, Bytes::from_static(b"m"))],
            Default::default(),
        )
        .unwrap();
        db.xadd(
            Bytes::from_static(b"xs"),
            daikon_core::NewId::Exact(1, 1),
            vec![(Bytes::from_static(b"f"), Bytes::from_static(b"v"))],
            None,
        )
        .unwrap();
        db
    }

    #[test]
    fn roundtrip_all_types() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dump.rdb");
        let src = sample_db();
        let stats = save(&src, &path).unwrap();
        assert_eq!(stats.keys, 8);

        let dst = Db::new();
        let loaded = load(&dst, &path).unwrap();
        assert_eq!(loaded.keys, 8);
        assert_eq!(dst.dbsize(), 8);
        assert_eq!(dst.get(b"str"), Some(Value::Str(Bytes::from_static(b"v"))));
        assert_eq!(dst.get(b"int"), Some(Value::Int(42)));
        assert!(dst.pttl(b"ttl") > 0);
        assert_eq!(dst.llen(b"l"), Ok(2));
        assert_eq!(dst.scard(b"s"), Ok(1));
        assert_eq!(dst.hget(b"h", b"f"), Ok(Some(Bytes::from_static(b"v"))));
        assert_eq!(dst.zscore(b"z", b"m"), Ok(Some(1.5)));
        assert_eq!(dst.xlen(b"xs"), Ok(1));
        assert_eq!(dst.type_of(b"xs"), Some("stream"));
    }

    #[test]
    fn missing_file_is_not_found() {
        let err = load(&Db::new(), Path::new("/nonexistent-dir-xyz/dump.rdb")).unwrap_err();
        assert!(matches!(err, RdbError::Missing));
    }

    #[test]
    fn bad_magic_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dump.rdb");
        std::fs::write(&path, b"NOTRDB........").unwrap();
        assert!(matches!(load(&Db::new(), &path), Err(RdbError::BadMagic)));
    }

    #[test]
    fn bad_version_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dump.rdb");
        let mut data = Vec::from(&MAGIC[..]);
        data.push(99u8);
        data.extend_from_slice(&EOF_MARKER.to_le_bytes());
        std::fs::write(&path, &data).unwrap();
        assert!(matches!(
            load(&Db::new(), &path),
            Err(RdbError::BadVersion(99))
        ));
    }

    #[test]
    fn truncated_tail_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dump.rdb");
        save(&sample_db(), &path).unwrap();
        let mut data = std::fs::read(&path).unwrap();
        data.truncate(data.len() - 3); // cut inside last record/EOF
        std::fs::write(&path, &data).unwrap();
        assert!(matches!(
            load(&Db::new(), &path),
            Err(RdbError::Truncated | RdbError::Corrupt)
        ));
    }

    #[test]
    fn flipped_byte_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dump.rdb");
        save(&sample_db(), &path).unwrap();
        let mut data = std::fs::read(&path).unwrap();
        let mid = data.len() / 2;
        data[mid] ^= 0xFF;
        std::fs::write(&path, &data).unwrap();
        assert!(matches!(
            load(&Db::new(), &path),
            Err(RdbError::Corrupt | RdbError::Codec(_))
        ));
    }

    #[test]
    fn save_is_atomic_no_tmp_left() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dump.rdb");
        save(&sample_db(), &path).unwrap();
        // no .tmp.* files remain
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp.")
            })
            .collect();
        assert!(leftovers.is_empty());
        assert!(path.exists());
    }
}
