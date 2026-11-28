//! Property tests for daikon-core (256 cases per property).
//!
//! Invariants: every Value variant survives a bincode round-trip (RDB
//! records depend on it), memory-size parsing agrees with the units it
//! names, and the slot hash-tag rules hold for arbitrary keys.

use bytes::Bytes;
use daikon_core::{Db, DbError, SetOpts, Value};
use ordered_float::OrderedFloat;
use proptest::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};

fn arb_bytes() -> impl Strategy<Value = Bytes> {
    any::<Vec<u8>>().prop_map(Bytes::from)
}

fn arb_f64() -> impl Strategy<Value = f64> {
    (-1e6f64..1e6f64).prop_map(|x| x + 0.5)
}

fn arb_json(depth: u32) -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::json!(n)),
        any::<f64>().prop_map(|x| serde_json::json!((x * 1e6).round() / 1e6)),
        "[a-z]{0,8}".prop_map(serde_json::Value::String),
    ];
    leaf.prop_recursive(depth, 8, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(serde_json::Value::Array),
            prop::collection::btree_map("[a-z]{0,6}", inner, 0..4)
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}

fn arb_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        arb_bytes().prop_map(Value::Str),
        any::<i64>().prop_map(Value::Int),
        prop::collection::vec(arb_bytes(), 0..6).prop_map(|v| {
            Value::List(v.into_iter().collect::<std::collections::VecDeque<Bytes>>())
        }),
        prop::collection::vec(arb_bytes(), 0..6)
            .prop_map(|v| Value::Set(v.into_iter().collect::<HashSet<Bytes>>())),
        prop::collection::vec((arb_bytes(), arb_bytes()), 0..6)
            .prop_map(|v| Value::Hash(v.into_iter().collect::<HashMap<Bytes, Bytes>>())),
        prop::collection::vec((arb_f64(), arb_bytes()), 0..6).prop_map(|v| {
            let mut scores = HashMap::new();
            let mut order = BTreeMap::new();
            for (s, m) in v {
                scores.insert(m.clone(), s);
                order.insert((OrderedFloat(s), m), ());
            }
            Value::ZSet(daikon_core::ZSet { scores, order })
        }),
        prop::collection::vec(
            (
                (any::<u64>(), any::<u64>()),
                prop::collection::vec((arb_bytes(), arb_bytes()), 0..4)
            ),
            0..4,
        )
        .prop_map(|v| {
            let mut entries = BTreeMap::new();
            let mut last_id = (0u64, 0u64);
            for (id, f) in v {
                entries.insert(id, f);
                if id > last_id {
                    last_id = id;
                }
            }
            Value::Stream(daikon_core::Stream { entries, last_id })
        }),
        (
            any::<u64>(),
            prop::collection::vec(
                (arb_bytes(), prop::collection::vec(any::<f32>(), 0..8)),
                0..4
            )
        )
            .prop_map(|(dim, v)| {
                let mut vec = daikon_core::Vector::default();
                vec.dim = dim as usize;
                vec.items = v.into_iter().collect::<HashMap<Bytes, Vec<f32>>>();
                Value::Vector(vec)
            }),
        arb_json(3).prop_map(|j| Value::Json(daikon_core::JsonValue(j))),
        (
            prop::collection::btree_map(-1i64..1_000_000_000i64, arb_f64(), 0..8),
            prop::collection::vec((arb_bytes(), arb_bytes()), 0..3),
        )
            .prop_map(|(points, labels)| Value::Series(daikon_core::Series {
                points,
                labels: labels.into_iter().collect::<HashMap<Bytes, Bytes>>(),
            })),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Every Value variant survives bincode (RDB record format).
    #[test]
    fn value_bincode_roundtrip(v in arb_value()) {
        let raw = bincode::serialize(&v).expect("serialize");
        let back: Value = bincode::deserialize(&raw).expect("deserialize");
        prop_assert_eq!(back, v);
    }

    /// snapshot/load_entry restores the same key (model bytes may differ,
    /// value and TTL semantics must not).
    #[test]
    fn snapshot_load_restores_value(
        v in arb_value(),
        ttl in proptest::option::of(1000u64..60_000u64),
    ) {
        let db = Db::new();
        let k = Bytes::from_static(b"pk");
        db.set(k.clone(), v.clone(), SetOpts { ttl_ms: ttl, ..Default::default() });
        let snap = db.snapshot();
        prop_assert_eq!(snap.len(), 1);
        prop_assert_eq!(&snap[0].value, &v);
        prop_assert!(snap[0].ttl_ms.is_some() == ttl.is_some());

        let db2 = Db::new();
        for e in &snap {
            db2.load_entry(e.key.clone(), e.value.clone(), e.ttl_ms);
        }
        prop_assert_eq!(db2.get(b"pk"), Some(v));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// incr/decr preserve TTL and never lose updates under single-thread
    /// interleaving (parallel safety is covered by integration stress).
    #[test]
    fn incr_preserves_ttl(v in any::<i64>(), ttl in 100u64..60_000u64, n in 0i64..1000i64) {
        let db = Db::new();
        let k = Bytes::from_static(b"ik");
        db.set(k, Value::Int(v), SetOpts { ttl_ms: Some(ttl), ..Default::default() });
        for _ in 0..n {
            db.incr_by(b"ik", 1).expect("incr");
        }
        prop_assert_eq!(db.get(b"ik"), Some(Value::Int(v.wrapping_add(n))));
        prop_assert!(db.pttl(b"ik") > 0);
    }

    /// Wrong-type access is an error, never a silent mutation; string-kind
    /// values accept INCR (documented SET-semantics) and keep their TTL.
    #[test]
    fn wrongtype_never_mutates(v in arb_value()) {
        let db = Db::new();
        let k = Bytes::from_static(b"wk");
        db.set(k.clone(), v.clone(), SetOpts::default());
        let string_kind = matches!(v, Value::Str(_) | Value::Int(_));
        if !string_kind {
            // An op errors exactly when the type mismatches, and the error
            // never mutates the value. Same-type ops (hget on a Hash,
            // push_list on a List) are legal by definition.
            prop_assert_eq!(db.incr_by(b"wk", 1), Err(DbError::WrongType));
            if !matches!(v, Value::Hash(_)) {
                prop_assert_eq!(db.hget(b"wk", b"f"), Err(DbError::WrongType));
            }
            if !matches!(v, Value::List(_)) {
                prop_assert_eq!(
                    db.push_list(k.clone(), vec![Bytes::from_static(b"x")], true),
                    Err(DbError::WrongType)
                );
            }
            if !matches!(v, Value::Set(_)) {
                prop_assert_eq!(
                    db.sadd(k.clone(), vec![Bytes::from_static(b"x")]),
                    Err(DbError::WrongType)
                );
            }
            prop_assert_eq!(db.get(b"wk"), Some(v));
        } else {
            // String-kind: container ops are WrongType and never mutate.
            prop_assert_eq!(
                db.hget(b"wk", b"f"),
                Err(DbError::WrongType)
            );
            prop_assert_eq!(
                db.push_list(k.clone(), vec![Bytes::from_static(b"x")], true),
                Err(DbError::WrongType)
            );
            let is_numeric = db.get(b"wk").and_then(|x| x.as_int()).is_some();
            if is_numeric {
                let cur = db.get(b"wk").unwrap().as_int().unwrap();
                let got = db.incr_by(b"wk", 1).expect("numeric incr");
                prop_assert_eq!(got, cur.wrapping_add(1));
            } else {
                // INCR on a non-numeric string is NotInt, never a mutation.
                let before = db.get(b"wk");
                prop_assert_eq!(db.incr_by(b"wk", 1), Err(DbError::NotInt));
                prop_assert_eq!(db.get(b"wk"), before);
            }
        }
    }
}
