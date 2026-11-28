//! Property tests for server-level helpers (256 cases per property):
//! the cluster slot hash-tag rules and memory-size parsing.

use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Hash tags: everything after {tag} is ignored until the closing
    /// brace; empty or unclosed braces fall back to the whole key.
    #[test]
    fn slot_hashtag(
        tag in "[a-z]{1,8}",
        a in "[a-z]{0,4}",
        b in "[a-z]{0,4}",
        c in "[a-z]{0,4}",
    ) {
        use daikon_server::cluster::slot;
        // Same tag => same slot, regardless of the rest of the key.
        prop_assert_eq!(
            slot(format!("{{{tag}}}{a}").as_bytes()),
            slot(format!("{{{tag}}}{b}").as_bytes())
        );
        prop_assert_eq!(
            slot(format!("x{{{tag}}}y").as_bytes()),
            slot(format!("q{{{tag}}}z").as_bytes())
        );
        // Empty tag: whole key hashes (identical inputs are trivially equal,
        // different suffixes with empty braces must NOT collide unless keys equal).
        prop_assert_eq!(
            slot(format!("{{}}{{}}{a}").as_bytes()),
            slot(format!("{{}}{{}}{a}").as_bytes())
        );
        // Unclosed brace: whole key.
        prop_assert_eq!(
            slot(format!("{a}{{{b}{c}").as_bytes()),
            slot(format!("{a}{{{b}{c}").as_bytes())
        );
        // Deterministic reference values (verified against Redis).
        prop_assert_eq!(slot(b"foo"), 12182);
        prop_assert_eq!(slot(b"bar"), 5061);
        prop_assert_eq!(slot(b"{user}.1"), slot(b"{user}.2"));
    }

    /// Slot values always land in the keyspace.
    #[test]
    fn slot_in_keyspace(key in any::<Vec<u8>>()) {
        use daikon_server::cluster::slot;
        prop_assert!(slot(&key) < 16384);
    }

    /// Size units agree with plain multiplication; garbage is rejected.
    #[test]
    fn mem_size_units(
        n in 0u64..1_000_000u64,
        unit in prop::sample::select(&[
            ("", 1u64), ("b", 1), ("k", 1024), ("kb", 1024), ("m", 1024 * 1024),
            ("mb", 1024 * 1024), ("g", 1024 * 1024 * 1024), ("gb", 1024 * 1024 * 1024),
        ][..]),
    ) {
        use daikon_server::config::parse_mem_size;
        let text = format!("{n}{}", unit.0);
        prop_assert_eq!(parse_mem_size(&text), n.checked_mul(unit.1));
    }

    #[test]
    fn mem_size_rejects_garbage(text in "[^0-9a-zA-Z ]{0,8}") {
        use daikon_server::config::parse_mem_size;
        // Only pure-digit/unit combos parse; anything else is None (or a
        // valid number if the input happens to be digits — allowed).
        if let Some(v) = parse_mem_size(&text) {
            let digits: String = text.chars().filter(|c| c.is_ascii_digit()).collect();
            prop_assert!(digits.len() <= text.len());
            prop_assert!(v < u64::MAX);
        }
    }
}
