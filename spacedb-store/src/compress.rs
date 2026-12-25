//! Transparent per-row compression **inside** the AEAD boundary.
//!
//! The law is *compress, then encrypt*: ciphertext is incompressible, so the
//! only place compression can work is on the plaintext, before [`crate::crypto::seal_row`].
//! A prefixed collection therefore seals `format_byte ‖ payload`:
//!
//! - [`FORMAT_RAW`] (`0x00`) — payload is the encoded value, verbatim;
//! - [`FORMAT_ZSTD`] (`0x01`) — payload is an RFC 8878 zstd frame of it;
//! - `0x02` is **reserved** for dictionary frames (a dictionary is part of the
//!   on-disk format and must be stored, versioned and re-wrapped like a key —
//!   deliberately not shipped in the first cut).
//!
//! The format byte rides inside the sealed plaintext, so it is authenticated by
//! the AEAD and invisible to whoever holds the ciphertext. Compression is
//! attempted only above a floor ([`Compression::min_len`]) and kept only when
//! it actually shrank the payload — incompressible rows store raw at a cost of
//! one byte.
//!
//! **The length side-channel rule (normative, from the deploy plan W1.2):**
//! compression leaks plaintext redundancy through ciphertext *length*. Never
//! mix user-secret and attacker-influenced data in one compressed row; a
//! collection whose rows do so must opt out with [`Compression::Off`].

use std::borrow::Cow;

use rusty_zstd::{CompressOptions, DecompressOptions};
use zeroize::Zeroize;

use crate::error::{StoreError, StoreResult};

/// Rows are compressed WITHOUT zstd's XXH64 content checksum: the frame sits
/// inside an AES-GCM envelope whose tag already authenticates every byte, so
/// the checksum (a second pass over the plaintext on every seal and open, plus
/// four bytes per row) could only ever re-detect what the tag already rejects.
/// Frames written with a checksum by earlier releases still decode: the flag
/// is in each frame's header and verification is skipped on read for the same
/// reason.
fn row_compress_options(level: i32) -> CompressOptions {
    CompressOptions {
        level,
        checksum: false,
    }
}

fn row_decompress_options() -> DecompressOptions {
    DecompressOptions {
        force_ignore_checksum: true,
        ..DecompressOptions::default()
    }
}

/// Format byte: the payload is the encoded value, verbatim.
pub const FORMAT_RAW: u8 = 0x00;
/// Format byte: the payload is a zstd frame of the encoded value.
pub const FORMAT_ZSTD: u8 = 0x01;

/// The default zstd level. Level 3 is the ratio/CPU knee for small structured
/// rows; raise it only with a measurement.
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;

/// The default floor below which compression is not attempted. Set from the
/// floor sweep in `examples/seal_ab.rs` (2026-08-28, structured-row corpus,
/// floor disabled): at ≤64 B compression never won (every row fell back raw);
/// at 96 B marginal wins appeared (−0.0%); at 128 B real wins began (−5.6%),
/// growing monotonically (−23.5% at 256 B, −59.4% at 512 B). The floor's only
/// cost is a wasted compress attempt — the strictly-smaller check already
/// protects size — so it sits where wins *start existing*, not where they get
/// big. Re-derive with the sweep, don't hand-tune.
pub const DEFAULT_MIN_LEN: usize = 96;

/// Per-collection write-side compression policy. Reads always honor the
/// per-row format byte regardless of policy, so flipping the policy never
/// strands existing rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    /// Compress rows of at least `min_len` encoded bytes at `level`, keeping
    /// the result only when it is strictly smaller than storing raw.
    On {
        /// zstd level (see [`DEFAULT_COMPRESSION_LEVEL`]).
        level: i32,
        /// Encoded-value floor below which compression is not attempted.
        min_len: usize,
    },
    /// Never compress. Required for collections whose rows mix user-secret and
    /// attacker-influenced bytes (the length side-channel rule above).
    Off,
}

impl Default for Compression {
    fn default() -> Self {
        Compression::On {
            level: DEFAULT_COMPRESSION_LEVEL,
            min_len: DEFAULT_MIN_LEN,
        }
    }
}

/// Wrap an encoded value in the prefixed format, compressing when the policy
/// says to and it pays. Infallible by design: a compression failure falls back
/// to raw — a put must never fail because a compressor declined.
#[cfg(test)]
pub(crate) fn pack_value(plain: &[u8], policy: Compression) -> Vec<u8> {
    if let Compression::On { level, min_len } = policy {
        if plain.len() >= min_len {
            if let Ok(z) = rusty_zstd::compress_with(plain, row_compress_options(level)) {
                if z.len() < plain.len() {
                    let mut out = Vec::with_capacity(1 + z.len());
                    out.push(FORMAT_ZSTD);
                    out.extend_from_slice(&z);
                    return out;
                }
            }
        }
    }
    let mut out = Vec::with_capacity(1 + plain.len());
    out.push(FORMAT_RAW);
    out.extend_from_slice(plain);
    out
}

/// [`pack_value`] in place: `row[at]` is a format byte slot and `row[at + 1..]`
/// the encoded value; afterwards `row[at..]` holds exactly what `pack_value`
/// would return for that value. The raw case — every row the floor or the
/// policy leaves uncompressed — is then free: the value is already in place.
pub(crate) fn pack_value_in_place(row: &mut Vec<u8>, at: usize, policy: Compression) {
    row[at] = FORMAT_RAW;
    if let Compression::On { level, min_len } = policy {
        let plain_len = row.len() - at - 1;
        if plain_len >= min_len {
            // The frame is built in this thread's one buffer and copied into
            // the row only when it is the shorter form; a fresh `Vec` per row
            // (sized to the compression bound) was allocated and freed for
            // every row, compressible or not.
            FRAME.with(|frame| {
                let mut frame = frame.borrow_mut();
                frame.clear();
                let ok = rusty_zstd::compress_into_with(
                    &mut frame,
                    &row[at + 1..],
                    row_compress_options(level),
                )
                .is_ok();
                if ok && frame.len() < plain_len {
                    row.truncate(at);
                    row.push(FORMAT_ZSTD);
                    row.extend_from_slice(&frame);
                }
                // The frame is the row's plaintext, compressed: it must not
                // outlive the put. Emptied and wiped over its whole capacity
                // (one memset; zeroizing the elements would be a volatile
                // store per byte), and a buffer grown past `FRAME_KEEP` by one
                // large row is given back rather than pinned for the thread's
                // life.
                frame.clear();
                frame.spare_capacity_mut().zeroize();
                if frame.capacity() > FRAME_KEEP {
                    *frame = Vec::new();
                }
            });
        }
    }
}

/// The largest frame buffer a thread keeps between rows; one grown past it
/// (a single large row) is freed after that row.
const FRAME_KEEP: usize = 64 * 1024;

std::thread_local! {
    /// The compressed frame of the row being packed, reused across rows.
    /// Empty and zeroed between rows (see `pack_value_in_place`).
    static FRAME: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Unwrap a prefixed payload back to the encoded value. The input is
/// AEAD-authenticated (it came out of `open_row`), so a bad format byte or a
/// broken frame is corruption or a version mix-up, not attacker data — it
/// fails loudly rather than decoding garbage.
pub(crate) fn unpack_value(packed: &[u8]) -> StoreResult<Cow<'_, [u8]>> {
    match packed.split_first() {
        // Raw: the value is already sitting there — borrow it, don't copy it.
        Some((&FORMAT_RAW, rest)) => Ok(Cow::Borrowed(rest)),
        Some((&FORMAT_ZSTD, rest)) => rusty_zstd::decompress_with(rest, row_decompress_options())
            .map(Cow::Owned)
            .map_err(|e| StoreError::Compression(format!("zstd frame: {e:?}"))),
        Some((&byte, _)) => Err(StoreError::Compression(format!(
            "unknown row format byte {byte:#04x}"
        ))),
        None => Err(StoreError::Compression("empty sealed payload".into())),
    }
}

/// [`unpack_value`] decompressing into `scratch` (cleared first) instead of a
/// fresh buffer, for a scan that unpacks many rows: the raw case still borrows
/// the payload; the zstd case borrows `scratch` after filling it.
pub(crate) fn unpack_value_into<'a>(packed: &'a [u8], scratch: &'a mut Vec<u8>) -> StoreResult<&'a [u8]> {
    match packed.split_first() {
        Some((&FORMAT_RAW, rest)) => Ok(rest),
        Some((&FORMAT_ZSTD, rest)) => {
            scratch.clear();
            rusty_zstd::decompress_into_with(scratch, rest, row_decompress_options())
                .map_err(|e| StoreError::Compression(format!("zstd frame: {e:?}")))?;
            Ok(scratch.as_slice())
        }
        Some((&byte, _)) => Err(StoreError::Compression(format!(
            "unknown row format byte {byte:#04x}"
        ))),
        None => Err(StoreError::Compression("empty sealed payload".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpack_into_matches_unpack() {
        let plain = vec![b'z'; 2048];
        for packed in [pack_value(&plain, Compression::default()), pack_value(b"short", Compression::Off)] {
            let mut scratch = vec![0xAA; 7];
            let a = unpack_value(&packed).unwrap().into_owned();
            let b = unpack_value_into(&packed, &mut scratch).unwrap().to_vec();
            assert_eq!(a, b);
        }
    }

    /// `pack_value_in_place` through the thread's frame buffer, then the
    /// buffer as the next row will find it.
    fn pack_in_place(plain: &[u8], policy: Compression) -> (Vec<u8>, usize, usize) {
        let mut row = vec![0xEE; 3]; // bytes before the slot stay put
        row.push(0); // the format byte's slot
        row.extend_from_slice(plain);
        pack_value_in_place(&mut row, 3, policy);
        assert_eq!(&row[..3], &[0xEE; 3]);
        let (len, cap) = FRAME.with(|f| {
            let f = f.borrow();
            (f.len(), f.capacity())
        });
        (row[3..].to_vec(), len, cap)
    }

    #[test]
    fn the_frame_buffer_keeps_no_frame_and_no_peak_between_rows() {
        // A compressible row: the frame it was packed through used to stay
        // in the thread's buffer (its compressed plaintext) until the next
        // compressed put on that thread.
        let small = vec![b'z'; 2048];
        let (packed, len, cap) = pack_in_place(&small, Compression::default());
        assert_eq!(packed, pack_value(&small, Compression::default()));
        assert_eq!(packed[0], FORMAT_ZSTD);
        assert_eq!(len, 0, "the frame of the last row is still held");
        assert!(cap <= FRAME_KEEP);
        // One large compressible row: its compress-bound-sized buffer used to
        // stay pinned for the thread's life.
        let large = vec![b'a'; 1 << 20];
        let (packed, len, cap) = pack_in_place(&large, Compression::default());
        assert_eq!(packed, pack_value(&large, Compression::default()));
        assert_eq!(len, 0);
        assert!(cap <= FRAME_KEEP, "a {cap}-byte frame buffer is pinned");
        // Incompressible and below-the-floor rows pack as before, too.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let noise: Vec<u8> = (0..3000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect();
        for (plain, policy) in [
            (&noise[..], Compression::default()),
            (&small[..40], Compression::default()),
            (&small[..], Compression::Off),
            (&small[..], Compression::On { level: 1, min_len: 0 }),
        ] {
            let (packed, len, _) = pack_in_place(plain, policy);
            assert_eq!(packed, pack_value(plain, policy));
            assert_eq!(len, 0);
        }
    }

    #[test]
    fn checksummed_legacy_frames_still_decode() {
        // A row written by a release that kept zstd's content checksum.
        let plain = vec![b'q'; 2048];
        let legacy = rusty_zstd::compress(&plain, DEFAULT_COMPRESSION_LEVEL).unwrap();
        let mut packed = vec![FORMAT_ZSTD];
        packed.extend_from_slice(&legacy);
        assert_eq!(&*unpack_value(&packed).unwrap(), &plain[..]);
        let mut scratch = Vec::new();
        assert_eq!(unpack_value_into(&packed, &mut scratch).unwrap(), &plain[..]);
        // And the new frame is shorter by exactly the checksum.
        let fresh = pack_value(&plain, Compression::default());
        assert_eq!(fresh.len() + 4, packed.len());
    }

    #[test]
    fn raw_round_trips() {
        let plain = b"hello world";
        let packed = pack_value(plain, Compression::Off);
        assert_eq!(packed[0], FORMAT_RAW);
        assert_eq!(&*unpack_value(&packed).unwrap(), &plain[..]);
    }

    #[test]
    fn compressible_payload_shrinks_and_round_trips() {
        let plain = vec![b'a'; 4096];
        let packed = pack_value(&plain, Compression::default());
        assert_eq!(packed[0], FORMAT_ZSTD);
        assert!(packed.len() < plain.len());
        assert_eq!(&*unpack_value(&packed).unwrap(), &plain[..]);
    }

    #[test]
    fn incompressible_payload_stays_raw() {
        // Deterministic pseudo-random bytes do not compress; the policy must
        // fall back to raw rather than storing an expanded frame.
        let mut state = 0x9E3779B97F4A7C15u64;
        let plain: Vec<u8> = (0..4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect();
        let packed = pack_value(&plain, Compression::default());
        assert_eq!(packed[0], FORMAT_RAW);
        assert_eq!(packed.len(), plain.len() + 1);
        assert_eq!(&*unpack_value(&packed).unwrap(), &plain[..]);
    }

    #[test]
    fn below_the_floor_is_not_attempted() {
        let plain = vec![b'a'; 8];
        let packed = pack_value(
            &plain,
            Compression::On {
                level: DEFAULT_COMPRESSION_LEVEL,
                min_len: 64,
            },
        );
        assert_eq!(packed[0], FORMAT_RAW);
    }

    #[test]
    fn unknown_format_byte_fails_loudly() {
        assert!(unpack_value(&[0x7F, 1, 2, 3]).is_err());
        assert!(unpack_value(&[]).is_err());
    }
}
