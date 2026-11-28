//! RESP2 protocol: streaming parser (check-then-parse, no partial allocations)
//! and encoder.

use bytes::{Buf, Bytes, BytesMut};
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum ProtoError {
    #[error("incomplete frame")]
    Incomplete,
    #[error("protocol error: {0}")]
    Protocol(&'static str),
}

pub type ProtoResult<T> = Result<T, ProtoError>;

/// RESP frame. `Bytes` payloads allow zero-copy extraction from the read buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Bytes),
    Null,
    Array(Vec<Frame>),
    NullArray,
    /// RESP3 map (flat key/value pairs). Only produced/consumed for HELLO.
    Map(Vec<(Frame, Frame)>),
}

/// Streaming RESP2 parser over a growable read buffer.
pub struct Parser {
    buf: BytesMut,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    /// Feed from an async socket is done by the server via `buffer_mut()`.
    pub fn buffer_mut(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    /// Try to extract the next complete frame from the buffer.
    pub fn next_frame(&mut self) -> ProtoResult<Option<Frame>> {
        let mut pos = 0;
        let frame = self.parse(&mut pos)?;
        match frame {
            Some(f) => {
                self.buf.advance(pos);
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    fn parse(&self, pos: &mut usize) -> ProtoResult<Option<Frame>> {
        if *pos >= self.buf.len() {
            return Ok(None);
        }
        match self.buf[*pos] {
            b'+' => self.parse_line(pos).map(|s| s.map(Frame::Simple)),
            b'-' => self.parse_line(pos).map(|s| s.map(Frame::Error)),
            b':' => self.parse_integer(pos),
            b'$' => self.parse_bulk(pos),
            b'*' => self.parse_array(pos),
            // RESP3 null is exactly `_\r\n` (3 bytes). It MUST consume:
            // a zero-width frame lets `%<huge>\r\n_` or `*<huge>\r\n_`
            // loop `count` times without progress (fuzzing found the OOM).
            b'_' => {
                if self.buf.len() < *pos + 3 {
                    return Ok(None); // need more data
                }
                if &self.buf[*pos..*pos + 3] != b"_\r\n" {
                    return Err(ProtoError::Protocol("bad RESP3 null"));
                }
                *pos += 3;
                Ok(Some(Frame::Null))
            }
            b'%' => self.parse_map(pos),
            // Other RESP3 sigils are rejected honestly (documented gap).
            b'|' | b'>' | b',' | b'(' | b'=' | b'#' | b'!' => {
                Err(ProtoError::Protocol("unsupported RESP3 type"))
            }
            // RESP2 inline command: raw text line, split on whitespace (telnet compat)
            _ => self.parse_inline(pos),
        }
    }

    fn parse_inline(&self, pos: &mut usize) -> ProtoResult<Option<Frame>> {
        let Some(end) = find_crlf(&self.buf[*pos..]) else {
            return Ok(None);
        };
        let words: Vec<Frame> = String::from_utf8_lossy(&self.buf[*pos..*pos + end])
            .split_whitespace()
            .map(|w| Frame::Bulk(Bytes::from(w.as_bytes().to_vec())))
            .collect();
        *pos += end + 2;
        Ok(Some(Frame::Array(words)))
    }

    /// Parse a CRLF-terminated line after the type byte.
    fn parse_line(&self, pos: &mut usize) -> ProtoResult<Option<String>> {
        let Some(end) = find_crlf(&self.buf[*pos..]) else {
            return Ok(None); // need more data
        };
        let s = String::from_utf8_lossy(&self.buf[*pos + 1..*pos + end]).into_owned();
        *pos += end + 2;
        Ok(Some(s))
    }

    fn parse_integer(&self, pos: &mut usize) -> ProtoResult<Option<Frame>> {
        let Some(line) = self.parse_line(pos)? else {
            return Ok(None);
        };
        let n: i64 = line
            .parse()
            .map_err(|_| ProtoError::Protocol("bad integer"))?;
        Ok(Some(Frame::Integer(n)))
    }

    fn parse_bulk(&self, pos: &mut usize) -> ProtoResult<Option<Frame>> {
        let Some(line) = self.parse_line(pos)? else {
            return Ok(None);
        };
        let len: i64 = line
            .parse()
            .map_err(|_| ProtoError::Protocol("bad bulk length"))?;
        if len < 0 {
            return Ok(Some(Frame::Null));
        }
        let len = len as usize;
        // data + CRLF must be present
        if self.buf.len() < *pos + len + 2 {
            return Ok(None);
        }
        // ponytail: copies value bytes; switch to freeze()+slice zero-copy when buffer pooling lands
        let data = Bytes::copy_from_slice(&self.buf[*pos..*pos + len]);
        *pos += len;
        if self.buf[*pos] != b'\r' || self.buf[*pos + 1] != b'\n' {
            return Err(ProtoError::Protocol("bad bulk terminator"));
        }
        *pos += 2;
        Ok(Some(Frame::Bulk(data)))
    }

    fn parse_array(&self, pos: &mut usize) -> ProtoResult<Option<Frame>> {
        let Some(line) = self.parse_line(pos)? else {
            return Ok(None);
        };
        let count: i64 = line
            .parse()
            .map_err(|_| ProtoError::Protocol("bad array length"))?;
        if count < 0 {
            return Ok(Some(Frame::NullArray));
        }
        let mut items = Vec::with_capacity(count.min(1024) as usize);
        for _ in 0..count {
            match self.parse(pos)? {
                Some(f) => items.push(f),
                None => return Ok(None), // incomplete; no partial alloc wasted beyond cap
            }
        }
        Ok(Some(Frame::Array(items)))
    }

    fn parse_map(&self, pos: &mut usize) -> ProtoResult<Option<Frame>> {
        let Some(line) = self.parse_line(pos)? else {
            return Ok(None);
        };
        let count: i64 = line
            .parse()
            .map_err(|_| ProtoError::Protocol("bad map length"))?;
        if count < 0 {
            return Ok(Some(Frame::Null));
        }
        // count is attacker-controlled: never multiply before clamping
        // (fuzz_parse: %888888888888888880 overflowed i64 here).
        let mut pairs = Vec::with_capacity(count.min(1024) as usize * 2);
        for _ in 0..count {
            let (Some(k), Some(v)) = (self.parse(pos)?, self.parse(pos)?) else {
                return Ok(None);
            };
            pairs.push((k, v));
        }
        Ok(Some(Frame::Map(pairs)))
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Encode a frame into an output buffer (vectored-friendly: append only).
pub fn encode(frame: &Frame, out: &mut BytesMut) {
    match frame {
        Frame::Simple(s) => {
            out.extend_from_slice(b"+");
            out.extend_from_slice(s.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        Frame::Error(s) => {
            out.extend_from_slice(b"-");
            out.extend_from_slice(s.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        Frame::Integer(n) => {
            encode_int(b':', *n, out);
        }
        Frame::Bulk(b) => {
            encode_int(b'$', b.len() as i64, out);
            out.extend_from_slice(b);
            out.extend_from_slice(b"\r\n");
        }
        Frame::Null => out.extend_from_slice(b"$-1\r\n"),
        Frame::Array(items) => {
            encode_int(b'*', items.len() as i64, out);
            for f in items {
                encode(f, out);
            }
        }
        Frame::NullArray => out.extend_from_slice(b"*-1\r\n"),
        Frame::Map(pairs) => {
            encode_int(b'%', pairs.len() as i64, out);
            for (k, v) in pairs {
                encode(k, out);
                encode(v, out);
            }
        }
    }
}

/// Encode a command (slice of frames) as a RESP array — canonical form for AOF.
pub fn encode_array(items: &[Frame], out: &mut BytesMut) {
    encode_int(b'*', items.len() as i64, out);
    for f in items {
        encode(f, out);
    }
}

/// Render `<prefix><digits>\r\n` straight into the output buffer.
/// Stack-only: no allocation per frame (hot path for LRANGE/ZRANGE/etc).
fn encode_int(prefix: u8, n: i64, out: &mut BytesMut) {
    let mut buf = [0u8; 32];
    // CRLF occupies the last two bytes; digits grow right-to-left before them.
    // i64 needs at most 19 digits + sign; 32-byte scratch always suffices.
    let mut i = buf.len() - 2;
    buf[i] = b'\r';
    buf[i + 1] = b'\n';
    let mut u = n.unsigned_abs();
    loop {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if n < 0 {
        i -= 1;
        buf[i] = b'-';
    }
    i -= 1;
    buf[i] = prefix;
    out.extend_from_slice(&buf[i..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(input: &[u8]) -> Vec<Frame> {
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(input);
        let mut out = Vec::new();
        while let Ok(Some(f)) = p.next_frame() {
            out.push(f);
        }
        out
    }

    #[test]
    fn simple_and_error() {
        assert_eq!(
            parse_all(b"+OK\r\n-ERR bad\r\n"),
            vec![Frame::Simple("OK".into()), Frame::Error("ERR bad".into())]
        );
    }

    #[test]
    fn resp3_null_consumes_and_cannot_stall() {
        // Regression (fuzz_aof OOM): `_` used to return a frame without
        // consuming bytes, so `%<huge>\r\n_...` looped `count` times.
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(b"_\r\n");
        assert_eq!(p.next_frame().unwrap(), Some(Frame::Null));
        assert_eq!(p.next_frame().unwrap(), None);

        // Map with a huge declared count but only one real pair: stalls
        // after consuming the pair, allocating at most the clamped capacity.
        let mut p = Parser::new();
        p.buffer_mut()
            .extend_from_slice(b"%100000000\r\n_\r\n_\r\n");
        assert_eq!(p.next_frame().unwrap(), None);

        // Same for arrays.
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(b"*100000000\r\n_\r\n");
        assert_eq!(p.next_frame().unwrap(), None);

        // Malformed RESP3 null is a protocol error, not a null.
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(b"_x\r\n");
        assert!(p.next_frame().is_err());
    }

    #[test]
    fn map_huge_count_does_not_overflow() {
        // Regression from fuzz_parse: `%888888888888888880` panicked in
        // `count * 2` (i64 overflow) before the capacity clamp.
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(b"%888888888888888880\r\n");
        // No pairs present: the parser asks for more data, never panics.
        assert!(matches!(p.next_frame(), Ok(None)));
        // Same through an input stream that continues with garbage.
        let mut p = Parser::new();
        p.buffer_mut()
            .extend_from_slice(b"%9223372036854775807\r\n+OK\r\n");
        assert!(matches!(p.next_frame(), Ok(None)));
    }

    #[test]
    fn bulk_and_integer() {
        assert_eq!(
            parse_all(b"$3\r\nfoo\r\n:42\r\n$-1\r\n"),
            vec![Frame::Bulk("foo".into()), Frame::Integer(42), Frame::Null]
        );
    }

    #[test]
    fn array() {
        let f = &parse_all(b"*2\r\n$3\r\nSET\r\n$1\r\na\r\n")[0];
        assert_eq!(
            f,
            &Frame::Array(vec![Frame::Bulk("SET".into()), Frame::Bulk("a".into())])
        );
    }

    #[test]
    fn streaming_partial() {
        // Feed in two chunks; frame only completes after the second.
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(b"$5\r\nhel");
        assert!(p.next_frame().unwrap().is_none());
        p.buffer_mut().extend_from_slice(b"lo\r\n");
        assert_eq!(p.next_frame().unwrap(), Some(Frame::Bulk("hello".into())));
    }

    #[test]
    fn pipeline_many_frames_in_one_read() {
        let data = b"*2\r\n$3\r\nGET\r\n$1\r\na\r\n*2\r\n$3\r\nGET\r\n$1\r\nb\r\n";
        assert_eq!(parse_all(data).len(), 2);
    }

    #[test]
    fn encode_roundtrip() {
        let f = Frame::Array(vec![
            Frame::Bulk("SET".into()),
            Frame::Bulk("k".into()),
            Frame::Bulk("v".into()),
        ]);
        let mut out = bytes::BytesMut::new();
        encode(&f, &mut out);
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(&out);
        assert_eq!(p.next_frame().unwrap(), Some(f));
    }

    #[test]
    fn encode_int_bytes() {
        let mut out = bytes::BytesMut::new();
        encode(&Frame::Integer(0), &mut out);
        encode(&Frame::Integer(-42), &mut out);
        encode(&Frame::Integer(i64::MIN), &mut out);
        encode(&Frame::Integer(i64::MAX), &mut out);
        encode(&Frame::Bulk(bytes::Bytes::from_static(b"")), &mut out);
        encode(&Frame::Array(vec![]), &mut out);
        assert_eq!(
            &out[..],
            b":0\r\n:-42\r\n:-9223372036854775808\r\n:9223372036854775807\r\n$0\r\n\r\n*0\r\n"
        );
    }

    #[test]
    fn map_roundtrip() {
        let f = Frame::Map(vec![
            (Frame::Bulk("server".into()), Frame::Bulk("Daikon".into())),
            (Frame::Bulk("proto".into()), Frame::Integer(2)),
        ]);
        let mut out = bytes::BytesMut::new();
        encode(&f, &mut out);
        assert_eq!(
            &out[..],
            b"%2\r\n$6\r\nserver\r\n$6\r\nDaikon\r\n$5\r\nproto\r\n:2\r\n"
        );
        let mut p = Parser::new();
        p.buffer_mut().extend_from_slice(&out);
        assert_eq!(p.next_frame().unwrap(), Some(f));
    }

    #[test]
    fn resp3_sigils_rejected() {
        let sigils: &[&[u8]] = &[b"|1\r\n", b">1\r\n", b",1.5\r\n", b"(123\r\n"];
        for sigil in sigils {
            let mut p = Parser::new();
            p.buffer_mut().extend_from_slice(sigil);
            assert!(p.next_frame().is_err(), "{sigil:?}");
        }
    }
}
