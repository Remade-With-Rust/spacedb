//! A per-rollup name interner: a name is hashed to an index once, the tally
//! lives at the index, and the ordered map a board exposes is built at the end.
//!
//! The rollups aggregate tens of thousands of observations over a handful of
//! repeating names. Keying a `BTreeMap<String, _>` per observation meant an
//! ordered search (string compares) and a copy of the name for every one of
//! them; round 1 measured the copy as cheaper than a lookup-then-insert, which
//! said the compares were the cost. Here each observation pays one hash of its
//! bytes and one array index.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, Hasher};

/// A word-at-a-time string hash (rustc-hash 2.x's `hash_bytes` and `FxHasher`,
/// MIT OR Apache-2.0, by Orson Peters). Names here are operator data (DIDs,
/// ids), not attacker-chosen keys, so a fast non-keyed hash is appropriate.
///
/// The hash only places a name in the index: equality is still the full string
/// compare, and the board's order comes from the `BTreeMap` [`Interner::into_map`]
/// builds, so no output depends on these bits. It replaced a byte-at-a-time
/// FNV-1a, whose serial xor/multiply chain cost about 6 instructions a byte.
#[derive(Default)]
pub(crate) struct NameHasher(u64);

/// Fx's multiplier (Steele and Vigna, a spectrally good MCG constant).
const K: u64 = 0xf135_7aea_2e62_a9c5;
// Digits of pi.
const SEED1: u64 = 0x243f_6a88_85a3_08d3;
const SEED2: u64 = 0x1319_8a2e_0370_7344;
const PREVENT_TRIVIAL_ZERO_COLLAPSE: u64 = 0xa409_3822_299f_31d0;

/// The middle bits of the full 64x64 product, folded (lo ^ hi).
#[inline]
fn multiply_mix(x: u64, y: u64) -> u64 {
    let full = (x as u128).wrapping_mul(y as u128);
    (full as u64) ^ ((full >> 64) as u64)
}

#[inline]
fn word(bytes: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(w)
}

/// One `u64` for a byte string: short inputs by two overlapping reads, longer
/// ones 16 bytes a step, the length mixed in.
#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    let len = bytes.len();
    let mut s0 = SEED1;
    let mut s1 = SEED2;
    if len <= 16 {
        if len >= 8 {
            s0 ^= word(bytes, 0);
            s1 ^= word(bytes, len - 8);
        } else if len >= 4 {
            let mut a = [0u8; 4];
            a.copy_from_slice(&bytes[0..4]);
            let mut b = [0u8; 4];
            b.copy_from_slice(&bytes[len - 4..]);
            s0 ^= u32::from_le_bytes(a) as u64;
            s1 ^= u32::from_le_bytes(b) as u64;
        } else if len > 0 {
            let lo = bytes[0];
            let mid = bytes[len / 2];
            let hi = bytes[len - 1];
            s0 ^= lo as u64;
            s1 ^= ((hi as u64) << 8) | mid as u64;
        }
    } else {
        for chunk in bytes[..len - 1].chunks_exact(16) {
            let x = word(chunk, 0);
            let y = word(chunk, 8);
            let t = multiply_mix(s0 ^ x, PREVENT_TRIVIAL_ZERO_COLLAPSE ^ y);
            s0 = s1;
            s1 = t;
        }
        s0 ^= word(bytes, len - 16);
        s1 ^= word(bytes, len - 8);
    }
    multiply_mix(s0, s1) ^ (len as u64)
}

impl NameHasher {
    #[inline]
    fn add(&mut self, i: u64) {
        self.0 = self.0.wrapping_add(i).wrapping_mul(K);
    }
}

impl Hasher for NameHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.add(hash_bytes(bytes));
    }

    /// `str`'s terminator (0xff) folds in directly, not back through `write`.
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        // The multiply leaves the entropy in the top bits; hashbrown indexes by
        // the low ones (and tags by the top 7), so rotate some top bits down.
        self.0.rotate_left(26)
    }
}

/// Names interned to slots of `T`.
pub(crate) struct Interner<T> {
    index: HashMap<String, usize, BuildHasherDefault<NameHasher>>,
    names: Vec<String>,
    slots: Vec<T>,
}

impl<T: Default> Interner<T> {
    pub(crate) fn new() -> Self {
        Self {
            index: HashMap::default(),
            names: Vec::new(),
            slots: Vec::new(),
        }
    }

    /// The slot for `name`, created (and the name copied) only on first sight.
    pub(crate) fn slot(&mut self, name: &str) -> &mut T {
        let at = match self.index.get(name) {
            Some(&at) => at,
            None => {
                let at = self.slots.len();
                self.index.insert(name.to_string(), at);
                self.names.push(name.to_string());
                self.slots.push(T::default());
                at
            }
        };
        &mut self.slots[at]
    }

    /// The ordered `name -> slot` map.
    pub(crate) fn into_map(self) -> BTreeMap<String, T> {
        self.names.into_iter().zip(self.slots).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{BuildHasher, BuildHasherDefault};

    /// The interner against the plain ordered map it stands for: the same
    /// names, tallies and order for many names of every length (0..40 bytes,
    /// ASCII and not), with repeats and near-twins (`customer-10..99`).
    #[test]
    fn interner_matches_an_ordered_map() {
        let mut names: Vec<String> = Vec::new();
        for i in 0..400u32 {
            names.push(format!("customer-{i}"));
            names.push(format!("did:agent:{}", i % 37));
            names.push("x".repeat((i % 41) as usize));
            names.push(format!("\u{e9}t\u{e9}-{}-\u{2014}", i % 13));
        }
        names.push(String::new());
        let mut interned: Interner<u64> = Interner::new();
        let mut oracle: BTreeMap<String, u64> = BTreeMap::new();
        for (i, n) in names.iter().enumerate() {
            *interned.slot(n) += i as u64 + 1;
            *oracle.entry(n.clone()).or_default() += i as u64 + 1;
        }
        assert_eq!(interned.into_map(), oracle);
    }

    /// Distinct names keep distinct hashes over the console's name shapes, and
    /// a string hashes the same however the map reaches it (`String` or `&str`).
    #[test]
    fn hash_spreads_near_twin_names() {
        let build = BuildHasherDefault::<NameHasher>::default();
        let mut seen = std::collections::HashSet::new();
        for i in 0..5000u32 {
            let name = format!("customer-{i}");
            let h = build.hash_one(name.as_str());
            assert_eq!(h, build.hash_one(&name));
            assert!(seen.insert(h), "collision at {name}");
        }
        let mut seen = std::collections::HashSet::new();
        for len in 0..64usize {
            assert!(seen.insert(build.hash_one("a".repeat(len).as_str())));
        }
    }
}
