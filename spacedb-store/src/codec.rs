//! The two codecs every layer above rests on: a **value codec** and an
//! **order-preserving key codec**.
//!
//! ## Value codec — `postcard`
//!
//! Values serialize through `postcard`: compact and **deterministic** (the same
//! value always produces the same bytes). Determinism is not a nicety here — in
//! later milestones encoded values feed content-addressing (L2) and re-execution
//! corroboration (L4), both of which compare bytes/hashes across machines.
//!
//! ## Key codec — order-preserving
//!
//! Keys are encoded so that **byte-lexicographic order equals logical order**:
//!
//! ```text
//!     a < b   ⟺   encode(a) < encode(b)
//! ```
//!
//! This is the single property that makes [`crate::engine::Readable::range_raw`]
//! return rows in logical key order — the basis for time-ordered audit, ledger
//! replay, and pushed-down range scans in the milestones above. It is verified
//! as a law by the proptests at the bottom of this file.
//!
//! ### How each type achieves it
//!
//! - **Fixed-width integers** (`u64`) encode as big-endian bytes — BE byte order
//!   *is* numeric order for unsigned integers.
//! - **Signed integers** (`i64`) flip the sign bit before BE encoding, so the
//!   negative range (which has the high bit set) sorts below the non-negative
//!   range.
//! - **Strings / byte strings** use an **escaped, terminated** encoding: a `0x00`
//!   content byte becomes `0x00 0x01`, and the value ends with the terminator
//!   `0x00 0x00`. Because the terminator sorts below every escaped content byte,
//!   a string that is a prefix of another sorts first (`"aa" < "aab"`) — plain
//!   concatenation would get this wrong.
//! - **Tuples** concatenate their components' encodings. This stays
//!   order-preserving **only because every component encoding is self-delimiting**
//!   (integers are fixed-width; strings are terminated), so a shorter first
//!   component can never bleed into the second.
//!
//! Each encoding is also a **bijection** — [`KeyDecode`] reverses it via a cursor
//! so composite keys can be taken apart in the same order they were built.

use std::borrow::Cow;
use std::fmt;

use serde::de::{DeserializeOwned, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{StoreError, StoreResult};

// ─── Value codec ─────────────────────────────────────────────────────────────

/// Serialize a value to its canonical `postcard` bytes.
pub fn encode_value<T: Serialize>(value: &T) -> StoreResult<Vec<u8>> {
    postcard::to_allocvec(value).map_err(StoreError::value_codec)
}

/// [`encode_value`] appended to `out` — the same bytes, written where the
/// caller wants them instead of into a fresh buffer.
pub(crate) fn encode_value_into<T: Serialize>(value: &T, out: Vec<u8>) -> StoreResult<Vec<u8>> {
    postcard::serialize_with_flavor(value, AppendVec(out)).map_err(StoreError::value_codec)
}

/// A postcard output that appends to an existing `Vec`. Not `postcard::to_extend`:
/// its `Extend` flavor appends a byte string one element at a time, which for a
/// 17 KB document state measured +302K Ir over `to_allocvec`'s single copy.
struct AppendVec(Vec<u8>);

impl postcard::ser_flavors::Flavor for AppendVec {
    type Output = Vec<u8>;

    fn try_push(&mut self, byte: u8) -> postcard::Result<()> {
        self.0.push(byte);
        Ok(())
    }

    fn try_extend(&mut self, bytes: &[u8]) -> postcard::Result<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn finalize(self) -> postcard::Result<Vec<u8>> {
        Ok(self.0)
    }
}

/// [`decode_value`] for a value that borrows from its bytes (`&[u8]`, `&str`).
pub(crate) fn decode_value_borrowed<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> StoreResult<T> {
    postcard::from_bytes(bytes).map_err(StoreError::value_codec)
}

/// Deserialize a value from its `postcard` bytes.
pub fn decode_value<T: DeserializeOwned>(bytes: &[u8]) -> StoreResult<T> {
    postcard::from_bytes(bytes).map_err(StoreError::value_codec)
}

/// A byte-string value. `postcard` writes `varint(len) ‖ bytes` for both a
/// byte string and a `Vec<u8>`, so a [`Bytes`] value and the same bytes stored
/// as `Vec<u8>` are **the same row** — either type reads what the other wrote.
/// The difference is the work: serde drives a `Vec<u8>` element by element (a
/// serializer call per byte, and on decode a visitor push per byte), while a
/// byte string is one copy each way. Use it as the value type of a collection
/// of opaque blobs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bytes(pub Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor;

        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = Bytes;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a byte string")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(v))
            }

            // A self-describing format may hand a byte string back as a sequence.
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Bytes, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
                while let Some(b) = seq.next_element()? {
                    out.push(b);
                }
                Ok(Bytes(out))
            }
        }

        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

// ─── Key codec ───────────────────────────────────────────────────────────────

/// A type that can be encoded into an order-preserving byte key.
///
/// Implementors MUST satisfy the ordering law `a < b ⟺ encode(a) < encode(b)`
/// and MUST produce a **self-delimiting** encoding (so tuples compose). Both
/// properties are checked by the proptests in this module for every built-in.
pub trait KeyEncode {
    /// Append this value's order-preserving encoding to `out`.
    fn encode_into(&self, out: &mut Vec<u8>);

    /// Convenience: encode into a fresh `Vec`.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
}

/// The inverse of [`KeyEncode`]: decode a value from the front of a byte cursor,
/// advancing the cursor past the bytes consumed (so tuple components decode in
/// sequence).
pub trait KeyDecode: Sized {
    /// Decode from the front of `buf`, advancing `buf` past the consumed bytes.
    fn decode_from(buf: &mut &[u8]) -> StoreResult<Self>;

    /// Decode a value that occupies the **entire** slice; errors if trailing
    /// bytes remain.
    fn decode(bytes: &[u8]) -> StoreResult<Self> {
        let mut cur = bytes;
        let value = Self::decode_from(&mut cur)?;
        if !cur.is_empty() {
            return Err(trailing_bytes(cur.len()));
        }
        Ok(value)
    }
}

// --- escaped, terminated byte-string encoding (the basis for strings) ---

const ESC: u8 = 0x00;
const ESC_LITERAL: u8 = 0x01; // 0x00 0x01 -> a literal 0x00 content byte
const ESC_TERM: u8 = 0x00; // 0x00 0x00 -> end of the byte string

// Both directions copy each run between NULs as one slice: only a NUL needs
// handling, and real keys (UTF-8 strings) almost never contain one, so the
// common case is a single copy rather than a push per byte.

/// The index of the first [`ESC`] (`0x00`) byte in `bytes`: what
/// `bytes.iter().position(|&b| b == ESC)` returns, eight bytes per step
/// instead of one (that early-exit byte loop is not vectorized). In
/// `(w - 0x01..01) & !w & 0x80..80` the lowest flagged byte is exactly the
/// first zero byte: below it no borrow arises, and a byte >= 0x81 has its
/// top bit set in `w` and so clear in `!w`. Bytes above it may be flagged
/// spuriously, which is why only the lowest flag is read.
#[inline]
fn find_esc(bytes: &[u8]) -> Option<usize> {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    let mut chunks = bytes.chunks_exact(8);
    let mut at = 0;
    for chunk in &mut chunks {
        let w = u64::from_le_bytes(<[u8; 8]>::try_from(chunk).expect("chunks_exact(8) yields 8 bytes"));
        let zeros = w.wrapping_sub(ONES) & !w & HIGHS;
        if zeros != 0 {
            return Some(at + (zeros.trailing_zeros() / 8) as usize);
        }
        at += 8;
    }
    chunks.remainder().iter().position(|&b| b == ESC).map(|i| at + i)
}

fn encode_bytes_escaped(bytes: &[u8], out: &mut Vec<u8>) {
    out.reserve(bytes.len() + 2);
    let mut rest = bytes;
    while let Some(nul) = find_esc(rest) {
        out.extend_from_slice(&rest[..nul]);
        out.extend_from_slice(&[ESC, ESC_LITERAL]);
        rest = &rest[nul + 1..];
    }
    out.extend_from_slice(rest);
    out.extend_from_slice(&[ESC, ESC_TERM]);
}

fn decode_bytes_escaped(buf: &mut &[u8]) -> StoreResult<Vec<u8>> {
    let data = *buf;
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let Some(run) = find_esc(&data[i..]) else {
            return Err(StoreError::key_decode("unterminated byte string in key"));
        };
        let esc = i + run;
        out.extend_from_slice(&data[i..esc]);
        // The ESC must have a following discriminator byte.
        match data.get(esc + 1) {
            Some(&ESC_TERM) => {
                *buf = &data[esc + 2..];
                return Ok(out);
            }
            Some(&ESC_LITERAL) => {
                out.push(0x00);
                i = esc + 2;
            }
            Some(&other) => return Err(invalid_escape(other)),
            None => return Err(StoreError::key_decode("truncated escape sequence in key")),
        }
    }
}

/// [`decode_bytes_escaped`] without the copy when the content holds no NUL.
fn lend_bytes_escaped<'a>(buf: &mut &'a [u8]) -> StoreResult<Cow<'a, [u8]>> {
    let data: &'a [u8] = *buf;
    if let Some(end) = data.iter().position(|&b| b == ESC) {
        if data.get(end + 1) == Some(&ESC_TERM) {
            *buf = &data[end + 2..];
            return Ok(Cow::Borrowed(&data[..end]));
        }
    }
    decode_bytes_escaped(buf).map(Cow::Owned)
}

#[cold]
fn trailing_bytes(n: usize) -> StoreError {
    StoreError::key_decode(format!("{n} trailing byte(s) after key"))
}

#[cold]
fn invalid_escape(byte: u8) -> StoreError {
    StoreError::key_decode(format!("invalid escape 0x00 0x{byte:02x} in key"))
}

// --- u64 ---

impl KeyEncode for u64 {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}

impl KeyDecode for u64 {
    fn decode_from(buf: &mut &[u8]) -> StoreResult<Self> {
        if buf.len() < 8 {
            return Err(StoreError::key_decode("need 8 bytes for u64 key"));
        }
        let (head, tail) = buf.split_at(8);
        *buf = tail;
        let arr: [u8; 8] = head.try_into().expect("split_at(8) yields 8 bytes");
        Ok(u64::from_be_bytes(arr))
    }
}

// --- i64 (sign-bit-flipped big-endian: negatives sort below non-negatives) ---

const I64_SIGN_FLIP: u64 = 1 << 63;

impl KeyEncode for i64 {
    fn encode_into(&self, out: &mut Vec<u8>) {
        let biased = (*self as u64) ^ I64_SIGN_FLIP;
        out.extend_from_slice(&biased.to_be_bytes());
    }
}

impl KeyDecode for i64 {
    fn decode_from(buf: &mut &[u8]) -> StoreResult<Self> {
        if buf.len() < 8 {
            return Err(StoreError::key_decode("need 8 bytes for i64 key"));
        }
        let (head, tail) = buf.split_at(8);
        *buf = tail;
        let arr: [u8; 8] = head.try_into().expect("split_at(8) yields 8 bytes");
        Ok((u64::from_be_bytes(arr) ^ I64_SIGN_FLIP) as i64)
    }
}

// --- String / str ---

impl KeyEncode for String {
    fn encode_into(&self, out: &mut Vec<u8>) {
        encode_bytes_escaped(self.as_bytes(), out);
    }
}

impl KeyEncode for str {
    fn encode_into(&self, out: &mut Vec<u8>) {
        encode_bytes_escaped(self.as_bytes(), out);
    }
}

impl KeyEncode for &str {
    fn encode_into(&self, out: &mut Vec<u8>) {
        encode_bytes_escaped(self.as_bytes(), out);
    }
}

impl KeyDecode for String {
    fn decode_from(buf: &mut &[u8]) -> StoreResult<Self> {
        let bytes = decode_bytes_escaped(buf)?;
        String::from_utf8(bytes).map_err(|e| StoreError::key_decode(format!("key not utf-8: {e}")))
    }
}

// --- tuples (self-delimiting components compose) ---

impl<A: KeyEncode, B: KeyEncode> KeyEncode for (A, B) {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.0.encode_into(out);
        self.1.encode_into(out);
    }
}

impl<A: KeyDecode, B: KeyDecode> KeyDecode for (A, B) {
    fn decode_from(buf: &mut &[u8]) -> StoreResult<Self> {
        let a = A::decode_from(buf)?;
        let b = B::decode_from(buf)?;
        Ok((a, b))
    }
}

impl<A: KeyEncode, B: KeyEncode, C: KeyEncode> KeyEncode for (A, B, C) {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.0.encode_into(out);
        self.1.encode_into(out);
        self.2.encode_into(out);
    }
}

impl<A: KeyDecode, B: KeyDecode, C: KeyDecode> KeyDecode for (A, B, C) {
    fn decode_from(buf: &mut &[u8]) -> StoreResult<Self> {
        let a = A::decode_from(buf)?;
        let b = B::decode_from(buf)?;
        let c = C::decode_from(buf)?;
        Ok((a, b, c))
    }
}

// ─── Lending keys ────────────────────────────────────────────────────────────

/// [`KeyDecode`] without the copies: the decoded key borrows from its encoded
/// bytes. Accepts and refuses exactly what [`KeyDecode`] does, with the same
/// errors.
///
/// A `String` lends a [`Cow<str>`](Cow): borrowed, unless the key contains a NUL
/// (the one byte the encoding escapes), which has to be unescaped into a copy.
pub trait KeyLend {
    /// The key as lent from bytes that live for `'a`.
    type Ref<'a>;

    /// Decode from the front of `buf`, advancing `buf` past the consumed bytes.
    fn lend_from<'a>(buf: &mut &'a [u8]) -> StoreResult<Self::Ref<'a>>;

    /// Decode a key that occupies the **entire** slice; errors if trailing
    /// bytes remain.
    fn lend<'a>(bytes: &'a [u8]) -> StoreResult<Self::Ref<'a>> {
        let mut cur = bytes;
        let key = Self::lend_from(&mut cur)?;
        if !cur.is_empty() {
            return Err(trailing_bytes(cur.len()));
        }
        Ok(key)
    }
}

impl KeyLend for u64 {
    type Ref<'a> = u64;

    fn lend_from<'a>(buf: &mut &'a [u8]) -> StoreResult<u64> {
        u64::decode_from(buf)
    }
}

impl KeyLend for i64 {
    type Ref<'a> = i64;

    fn lend_from<'a>(buf: &mut &'a [u8]) -> StoreResult<i64> {
        i64::decode_from(buf)
    }
}

impl KeyLend for String {
    type Ref<'a> = Cow<'a, str>;

    fn lend_from<'a>(buf: &mut &'a [u8]) -> StoreResult<Cow<'a, str>> {
        match lend_bytes_escaped(buf)? {
            Cow::Borrowed(bytes) => std::str::from_utf8(bytes)
                .map(Cow::Borrowed)
                .map_err(|e| StoreError::key_decode(format!("key not utf-8: {e}"))),
            Cow::Owned(bytes) => String::from_utf8(bytes)
                .map(Cow::Owned)
                .map_err(|e| StoreError::key_decode(format!("key not utf-8: {e}"))),
        }
    }
}

impl<A: KeyLend, B: KeyLend> KeyLend for (A, B) {
    type Ref<'a> = (A::Ref<'a>, B::Ref<'a>);

    fn lend_from<'a>(buf: &mut &'a [u8]) -> StoreResult<Self::Ref<'a>> {
        let a = A::lend_from(buf)?;
        let b = B::lend_from(buf)?;
        Ok((a, b))
    }
}

impl<A: KeyLend, B: KeyLend, C: KeyLend> KeyLend for (A, B, C) {
    type Ref<'a> = (A::Ref<'a>, B::Ref<'a>, C::Ref<'a>);

    fn lend_from<'a>(buf: &mut &'a [u8]) -> StoreResult<Self::Ref<'a>> {
        let a = A::lend_from(buf)?;
        let b = B::lend_from(buf)?;
        let c = C::lend_from(buf)?;
        Ok((a, b, c))
    }
}

// ─── Prefix scans ────────────────────────────────────────────────────────────

/// The exclusive upper bound of a scan over every byte key that starts with
/// `prefix`: the smallest byte string greater than all of them. `None` when no
/// bound exists (an empty prefix, or one of `0xff` bytes only): such a scan runs
/// to the end of the table.
///
/// For raw engine keys. A `String` key is stored escaped and terminated, so
/// bound a typed scan with [`str_prefix_successor`] instead.
pub fn prefix_successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != 0xff)?;
    let mut hi = prefix[..=last].to_vec();
    hi[last] += 1;
    Some(hi)
}

/// [`prefix_successor`] for `String` keys: the smallest string greater than
/// every string that starts with `prefix`, so `[prefix, successor)` holds those
/// strings and nothing else. `None` when no bound exists (an empty prefix, or
/// one of `U+10FFFF` only).
pub fn str_prefix_successor(prefix: &str) -> Option<String> {
    // UTF-8 byte order is code-point order, so the last character that has a
    // successor is stepped and what follows it is dropped.
    for (at, c) in prefix.char_indices().rev() {
        let next = match c {
            char::MAX => continue,
            '\u{D7FF}' => '\u{E000}', // the surrogates between are not characters
            c => char::from_u32(c as u32 + 1)?,
        };
        let mut hi = prefix[..at].to_string();
        hi.push(next);
        return Some(hi);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Lending accepts, refuses and returns what decoding does.
    fn assert_lends_like_decode(bytes: &[u8]) {
        type Pair = (String, String);
        type Triple = (u64, String, i64);
        fn text<T>(r: StoreResult<T>) -> Result<T, String> {
            r.map_err(|e| e.to_string())
        }
        assert_eq!(
            text(String::lend(bytes)).map(Cow::into_owned),
            text(String::decode(bytes)),
        );
        assert_eq!(text(u64::lend(bytes)), text(u64::decode(bytes)));
        assert_eq!(text(i64::lend(bytes)), text(i64::decode(bytes)));
        assert_eq!(
            text(Pair::lend(bytes)).map(|(a, b)| (a.into_owned(), b.into_owned())),
            text(Pair::decode(bytes)),
        );
        assert_eq!(
            text(Triple::lend(bytes)).map(|(a, b, c)| (a, b.into_owned(), c)),
            text(Triple::decode(bytes)),
        );
    }

    #[test]
    fn a_lent_key_is_borrowed_unless_it_holds_a_nul() {
        let plain = "node/7".to_string().encode();
        assert!(matches!(String::lend(&plain).unwrap(), Cow::Borrowed("node/7")));
        let nul = "a\0b".to_string().encode();
        assert!(matches!(String::lend(&nul).unwrap(), Cow::Owned(s) if s == "a\0b"));
    }

    #[test]
    fn malformed_keys_are_refused_alike() {
        for bytes in [
            &b""[..],
            b"abc",
            b"abc\0",
            b"abc\0\0",
            b"abc\0\0x",
            b"abc\0\x02",
            b"a\0\x01b",
            b"a\0\x01b\0\0",
            b"\xff\0\0",
            b"\xff\0\x01\0\0",
            b"a\0\0\xc3\0\0",
        ] {
            assert_lends_like_decode(bytes);
        }
    }

    #[test]
    fn a_byte_prefix_ends_at_its_successor() {
        assert_eq!(prefix_successor(b""), None);
        assert_eq!(prefix_successor(b"\xff"), None);
        assert_eq!(prefix_successor(b"\xff\xff\xff"), None);
        assert_eq!(prefix_successor(b"a"), Some(b"b".to_vec()));
        assert_eq!(prefix_successor(b"db-1/"), Some(b"db-10".to_vec()));
        assert_eq!(prefix_successor(b"a\xff\xff"), Some(b"b".to_vec()));
        assert_eq!(prefix_successor(b"\x00"), Some(b"\x01".to_vec()));
        assert_eq!(prefix_successor(b"\xfe"), Some(b"\xff".to_vec()));
    }

    #[test]
    fn a_string_prefix_ends_at_its_successor() {
        assert_eq!(str_prefix_successor(""), None);
        assert_eq!(str_prefix_successor("\u{10FFFF}\u{10FFFF}"), None);
        assert_eq!(str_prefix_successor("db-1/").as_deref(), Some("db-10"));
        assert_eq!(str_prefix_successor("a\n").as_deref(), Some("a\u{b}"));
        assert_eq!(str_prefix_successor("a\u{7f}").as_deref(), Some("a\u{80}"));
        assert_eq!(str_prefix_successor("\u{bf}").as_deref(), Some("\u{c0}"));
        assert_eq!(str_prefix_successor("\u{D7FF}").as_deref(), Some("\u{E000}"));
        assert_eq!(str_prefix_successor("a\u{10FFFF}").as_deref(), Some("b"));
        assert_eq!(str_prefix_successor("a\0").as_deref(), Some("a\u{1}"));
    }

    // --- value codec ---

    #[test]
    fn bytes_encode_exactly_like_vec_u8() {
        for len in [0usize, 1, 127, 128, 300, 20_000] {
            let raw: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();
            let as_vec = encode_value(&raw).unwrap();
            let as_bytes = encode_value(&Bytes(raw.clone())).unwrap();
            assert_eq!(as_vec, as_bytes, "len {len}");
            // Either type reads what the other wrote.
            assert_eq!(decode_value::<Bytes>(&as_vec).unwrap(), Bytes(raw.clone()));
            assert_eq!(decode_value::<Vec<u8>>(&as_bytes).unwrap(), raw);
            // And appending after a prefix writes the same bytes.
            let appended = encode_value_into(&Bytes(raw.clone()), vec![9, 9]).unwrap();
            assert_eq!(&appended[..2], &[9, 9]);
            assert_eq!(&appended[2..], &as_vec[..]);
        }
    }

    #[test]
    fn value_codec_round_trips_and_is_deterministic() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct V {
            a: u32,
            b: String,
            c: Vec<u8>,
        }
        let v = V {
            a: 7,
            b: "hello".into(),
            c: vec![1, 2, 3],
        };
        let e1 = encode_value(&v).unwrap();
        let e2 = encode_value(&v).unwrap();
        assert_eq!(e1, e2, "postcard must be deterministic");
        assert_eq!(decode_value::<V>(&e1).unwrap(), v);
    }

    // --- the escape-byte search ---

    #[test]
    fn find_esc_matches_the_byte_loop() {
        // Every length to 40, a zero at every position (or none), neighbours
        // chosen to provoke the borrow (0x01, 0x80, 0x81, 0xFF next to a zero)
        // and a second zero further on.
        let fills = [0x01u8, 0x7F, 0x80, 0x81, 0xFE, 0xFF, b'a'];
        for len in 0..=40usize {
            for &fill in &fills {
                for first in (0..=len).chain([usize::MAX]) {
                    for second in [None, Some(first.wrapping_add(1)), Some(first.wrapping_add(9))] {
                        let mut v = vec![fill; len];
                        if first < len {
                            v[first] = ESC;
                        }
                        if let Some(at) = second.filter(|&at| at < len) {
                            v[at] = ESC;
                        }
                        let want = v.iter().position(|&b| b == ESC);
                        assert_eq!(find_esc(&v), want, "{v:?}");
                        // And on every suffix, as the decoder searches.
                        for skip in 0..=len {
                            let want = v[skip..].iter().position(|&b| b == ESC);
                            assert_eq!(find_esc(&v[skip..]), want, "{v:?} from {skip}");
                        }
                    }
                }
            }
        }
        // Pseudo-random bytes, zeros sprinkled about one in ten.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state % 70) as usize;
            let v: Vec<u8> = (0..len)
                .map(|i| {
                    let b = (state.rotate_left(i as u32 * 7) & 0xFF) as u8;
                    if b % 10 == 0 { ESC } else { b }
                })
                .collect();
            assert_eq!(find_esc(&v), v.iter().position(|&b| b == ESC), "{v:?}");
        }
    }

    // --- key codec: explicit tricky cases for the ordering law ---

    fn enc<K: KeyEncode>(k: &K) -> Vec<u8> {
        k.encode()
    }

    #[test]
    fn string_prefix_sorts_before_extension() {
        // "aa" is a prefix of "aab"; the terminator must make it sort first.
        assert!(enc(&"aa".to_string()) < enc(&"aab".to_string()));
        assert!(enc(&"aa".to_string()) < enc(&"ab".to_string()));
        assert!(enc(&"".to_string()) < enc(&"a".to_string()));
    }

    #[test]
    fn string_with_embedded_null_round_trips_and_orders() {
        let with_null = String::from_utf8(vec![b'a', 0x00, b'b']).unwrap();
        let mut buf = enc(&with_null);
        // round-trip
        assert_eq!(String::decode(&buf).unwrap(), with_null);
        // the 0x00 must be escaped, never appear as a bare terminator mid-value
        buf.clear();
        with_null.encode_into(&mut buf);
        assert!(buf.windows(2).filter(|w| *w == [0x00, 0x00]).count() == 1,
            "only the terminator may be 0x00 0x00");
    }

    #[test]
    fn i64_negatives_sort_below_non_negatives() {
        assert!(enc(&-1i64) < enc(&0i64));
        assert!(enc(&i64::MIN) < enc(&i64::MAX));
        assert!(enc(&-5i64) < enc(&-1i64));
    }

    #[test]
    fn tuple_orders_by_first_then_second_component() {
        assert!(enc(&(1u64, "z".to_string())) < enc(&(2u64, "a".to_string())));
        assert!(enc(&(2u64, "a".to_string())) < enc(&(2u64, "b".to_string())));
        // a longer first string component must not bleed into the second
        assert!(enc(&("a".to_string(), "z".to_string())) < enc(&("ab".to_string(), "a".to_string())));
    }

    // --- key codec: the ordering law + bijection, fuzzed ---

    /// The encoding is order-preserving iff the byte comparison of two encodings
    /// equals the logical comparison of the values.
    fn assert_order_law<K: KeyEncode + Ord>(a: &K, b: &K) {
        assert_eq!(
            a.cmp(b),
            enc(a).cmp(&enc(b)),
            "encoding must preserve order"
        );
    }

    proptest! {
        #[test]
        fn lending_matches_decoding(
            raw in proptest::collection::vec(prop_oneof![Just(0u8), Just(1u8), any::<u8>()], 0..24),
            a in any::<String>(),
            b in any::<String>(),
        ) {
            assert_lends_like_decode(&raw);
            assert_lends_like_decode(&(a, b).encode());
        }

        #[test]
        fn a_byte_successor_splits_prefixed_keys_from_the_rest(
            prefix in proptest::collection::vec(prop_oneof![Just(0xffu8), any::<u8>()], 0..5),
            key in proptest::collection::vec(prop_oneof![Just(0xffu8), any::<u8>()], 0..8),
        ) {
            let mut inside = prefix.clone();
            inside.extend_from_slice(&key);
            for k in [&inside, &key] {
                let within = *k >= prefix && prefix_successor(&prefix).is_none_or(|hi| *k < hi);
                prop_assert_eq!(within, k.starts_with(&prefix));
            }
        }

        #[test]
        fn a_string_successor_splits_prefixed_keys_from_the_rest(
            prefix in "[a-b\u{7f}\u{D7FF}\u{10FFFF}]{0,3}",
            key in "[a-c\u{7f}\u{80}\u{D7FF}\u{E000}\u{10FFFF}]{0,5}",
        ) {
            let hi = str_prefix_successor(&prefix);
            for k in [format!("{prefix}{key}"), key] {
                let within = k >= prefix && hi.as_ref().is_none_or(|hi| k < *hi);
                prop_assert_eq!(within, k.starts_with(&prefix));
                // The stored encoding keeps the order, so the scan agrees.
                let stored = k.encode() >= prefix.encode()
                    && hi.as_ref().is_none_or(|hi| k.encode() < hi.encode());
                prop_assert_eq!(stored, within);
            }
        }

        #[test]
        fn u64_round_trips(x in any::<u64>()) {
            prop_assert_eq!(u64::decode(&x.encode()).unwrap(), x);
        }

        #[test]
        fn i64_round_trips(x in any::<i64>()) {
            prop_assert_eq!(i64::decode(&x.encode()).unwrap(), x);
        }

        #[test]
        fn string_round_trips(s in any::<String>()) {
            prop_assert_eq!(String::decode(&s.encode()).unwrap(), s);
        }

        #[test]
        fn u64_order_preserving(a in any::<u64>(), b in any::<u64>()) {
            assert_order_law(&a, &b);
        }

        #[test]
        fn i64_order_preserving(a in any::<i64>(), b in any::<i64>()) {
            assert_order_law(&a, &b);
        }

        #[test]
        fn string_order_preserving(a in any::<String>(), b in any::<String>()) {
            assert_order_law(&a, &b);
        }

        #[test]
        fn tuple_u64_string_order_preserving(
            a in any::<(u64, String)>(),
            b in any::<(u64, String)>(),
        ) {
            assert_order_law(&a, &b);
        }

        #[test]
        fn tuple_string_string_round_trips_and_orders(
            a in any::<(String, String)>(),
            b in any::<(String, String)>(),
        ) {
            prop_assert_eq!(<(String, String)>::decode(&a.encode()).unwrap(), a.clone());
            assert_order_law(&a, &b);
        }
    }
}
