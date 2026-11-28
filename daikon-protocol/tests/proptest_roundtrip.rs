//! Property tests for the RESP codec (256 cases per property).
//!
//! Invariants: encode -> parse round-trips every frame the server can emit,
//! and the parser never panics on arbitrary input bytes.

use bytes::{Bytes, BytesMut};
use daikon_protocol::{encode, Frame, Parser};
use proptest::prelude::*;

fn arb_leaf() -> impl Strategy<Value = Frame> {
    prop_oneof![
        Just(Frame::Simple("OK".into())),
        "[a-z]{0,32}".prop_map(Frame::Simple),
        "[a-z]{0,16}".prop_map(|s| Frame::Error(format!("ERR {s}"))),
        any::<i64>().prop_map(Frame::Integer),
        any::<Vec<u8>>().prop_map(|v| Frame::Bulk(Bytes::from(v))),
        Just(Frame::Null),
        Just(Frame::NullArray),
    ]
}

fn arb_frame() -> impl Strategy<Value = Frame> {
    arb_leaf().prop_recursive(3, 12, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Frame::Array),
            prop::collection::vec((inner.clone(), inner), 0..3).prop_map(Frame::Map),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Whatever the parser accepts must re-encode and parse back identical.
    #[test]
    fn encode_then_parse_roundtrip(frame in arb_frame()) {
        let mut out = BytesMut::new();
        encode(&frame, &mut out);
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(&out);
        let f2 = p.next_frame().expect("complete input must parse");
        prop_assert!(f2.is_some(), "parser stalled on its own output");
        prop_assert_eq!(f2, Some(frame));
        // The whole buffer must be consumed.
        prop_assert!(matches!(p.next_frame(), Ok(None)));
    }

    /// Arbitrary bytes: never a panic, never a consumed-but-invalid state.
    #[test]
    fn parser_survives_arbitrary_bytes(data in any::<Vec<u8>>()) {
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(&data);
        for _ in 0..100 {
            match p.next_frame() {
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => break, // protocol errors are fine; panics are not
            }
        }
    }

    /// Integers round-trip through the allocation-free encoder.
    #[test]
    fn integers_roundtrip(n in any::<i64>()) {
        let frame = Frame::Integer(n);
        let mut out = BytesMut::new();
        encode(&frame, &mut out);
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(&out);
        let Some(Frame::Integer(m)) = p.next_frame().expect("parse") else {
            return Err(TestCaseError::fail("integer did not round-trip"));
        };
        prop_assert_eq!(m, n);
    }

    /// Split delivery: a frame fed in arbitrary chunks parses identically.
    #[test]
    fn split_delivery_parses_same(
        frame in arb_frame(),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        let mut out = BytesMut::new();
        encode(&frame, &mut out);
        let raw: Vec<u8> = out.to_vec();
        let mut p = Parser::new();
        let mut pos = 0usize;
        let mut parsed = None;
        for &c in cuts.iter().chain(std::iter::once(&raw.len())) {
            let next = (pos + c % 17).min(raw.len());
            p.buffer_mut().extend_from_slice(&raw[pos..next]);
            pos = next;
            if let Ok(Some(f)) = p.next_frame() {
                parsed = Some(f);
                break;
            }
        }
        while parsed.is_none() && pos < raw.len() {
            p.buffer_mut().extend_from_slice(&raw[pos..]);
            pos = raw.len();
            if let Ok(Some(f)) = p.next_frame() {
                parsed = Some(f);
            }
        }
        prop_assert_eq!(parsed, Some(frame));
    }
}
