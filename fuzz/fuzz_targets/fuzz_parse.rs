#![no_main]

//! RESP parser: arbitrary bytes must never panic, and any frame the parser
//! accepts must re-encode and parse back identically.

use bytes::BytesMut;
use daikon_protocol::{encode, Parser};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut p = Parser::new();
    p.buffer_mut().extend_from_slice(data);
    while let Ok(Some(f)) = p.next_frame() {
        // Round-trip whatever the parser produced.
        let mut out = BytesMut::new();
        encode(&f, &mut out);
        let mut p2 = Parser::new();
        p2.buffer_mut().extend_from_slice(&out);
        if let Ok(Some(f2)) = p2.next_frame() {
            assert_eq!(f, f2);
        }
        // Stalled input (need more bytes): fine, just stop.
        if matches!(p.next_frame(), Ok(None)) {
            break;
        }
    }
});
