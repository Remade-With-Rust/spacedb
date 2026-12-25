//! The on-node vector index — *query embedding in, top-k out, corpus stays*.
//!
//! The index holds the corpus: `(id, embedding)` entries that **never leave the
//! node**. A [`search`](VectorIndex::search) takes a query embedding and returns
//! only the top-k [`Match`]es — ids and similarity scores. The return type makes
//! the privacy property structural: there is no way to read a stored vector back
//! out of a search; the most an authorized caller learns is *which* items are
//! near their query and *how* near.
//!
//! ## Algorithm
//!
//! S3 ships an **exact flat k-NN** search (scan every entry, rank, truncate). For
//! a home-scale corpus that is correct and fast, and — unlike an approximate
//! index — has perfect recall. Sub-linear ANN (HNSW / IVF-flat) is an optimization
//! for very large corpora behind the same [`VectorIndex`] surface, deferred until
//! corpus size demands it.

use std::cmp::Ordering;
use std::collections::hash_map::{self, HashMap};
use std::hash::{BuildHasherDefault, Hash, Hasher};

use crate::error::{VectorError, VectorResult};

/// How similarity is measured. `search` always returns the highest-scoring
/// entries, so every metric is oriented "higher = more similar".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    /// Cosine similarity in `[-1, 1]` (1 = identical direction). Magnitude-invariant.
    Cosine,
    /// Raw dot product (higher = more aligned and larger).
    Dot,
    /// Negative Euclidean distance (0 = identical, more negative = farther).
    Euclidean,
}

impl Metric {
    /// Score `entry` against query `a`, whose norm is `na`. Norms only feed
    /// Cosine: the query's is taken once per search and each entry's once at
    /// insert, rather than both on every comparison — the same arithmetic in
    /// the same order, so the same bits.
    fn score(&self, a: &[f32], na: f32, entry: &Entry) -> f32 {
        let b = &entry.vector;
        match self {
            Metric::Cosine => {
                let nb = entry.norm;
                if na == 0.0 || nb == 0.0 {
                    0.0
                } else {
                    dot(a, b) / (na * nb)
                }
            }
            Metric::Dot => dot(a, b),
            Metric::Euclidean => -l2(a, b),
        }
    }

    /// The norm a vector carries for this metric (only Cosine reads it).
    fn norm_of(&self, v: &[f32]) -> f32 {
        match self {
            Metric::Cosine => norm(v),
            Metric::Dot | Metric::Euclidean => 0.0,
        }
    }
}

/// A search hit: which entry, and how similar. **No vector is returned** — the
/// corpus stays on the node.
#[derive(Clone, Debug, PartialEq)]
pub struct Match {
    pub id: String,
    pub score: f32,
}

struct Entry {
    id: String,
    vector: Vec<f32>,
    /// `Metric::norm_of(vector)` for the index's metric.
    norm: f32,
}

/// An on-node embedding index.
pub struct VectorIndex {
    dim: usize,
    metric: Metric,
    entries: Vec<Entry>,
    /// Where each id sits in `entries`, so an insert finds an existing id
    /// without comparing it against every stored id (a bulk load was O(n^2)).
    /// Keyed by the id's FNV-1a hash (`id_key`) rather than by a copy of the
    /// id: the id lives only in its entry. FNV-1a because ids are the index
    /// owner's own names, not an attacker's keys, and SipHash on every insert
    /// was 5% of a bulk load. Ids whose keys collide are chained: `positions`
    /// holds the latest position with a key, `chain[at]` the next earlier
    /// position with the same key as `at`, or `NONE`.
    positions: HashMap<u64, usize, BuildHasherDefault<KeyHasher>>,
    /// Parallel to `entries`; see `positions`.
    chain: Vec<usize>,
}

/// The end of a `chain`.
const NONE: usize = usize::MAX;

/// The `positions` key of an id: FNV-1a over its bytes and `str`'s 0xff
/// terminator, exactly the hash the map computed when it was keyed by the
/// id itself, so the buckets fall where they did.
fn id_key(id: &str) -> u64 {
    let mut h = IdHasher::default();
    id.hash(&mut h);
    let key = h.finish();
    // This crate's unit tests fold the keys into sixteen, so ids collide and
    // the chains are exercised; the integration tests see the real keys.
    if cfg!(test) {
        key % 16
    } else {
        key
    }
}

/// Hashes a `positions` key, which is already a hash, to itself.
#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn write(&mut self, bytes: &[u8]) {
        // Only `u64` keys are hashed (`write_u64`); fold anything else in.
        let mut h = IdHasher(self.0);
        h.write(bytes);
        self.0 = h.0;
    }

    fn write_u64(&mut self, key: u64) {
        self.0 = key;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// FNV-1a over an id's bytes.
#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 { 0xcbf2_9ce4_8422_2325 } else { self.0 };
        for &b in bytes {
            h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.0 = h;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl VectorIndex {
    /// A new `dim`-dimensional index ranked by `metric`.
    pub fn new(dim: usize, metric: Metric) -> Self {
        Self {
            dim,
            metric,
            entries: Vec::new(),
            positions: HashMap::default(),
            chain: Vec::new(),
        }
    }

    pub fn dim(&self) -> usize {
        self.dim
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert (or replace) the embedding for `id`. Errors on a dimension mismatch.
    pub fn insert(&mut self, id: impl Into<String>, vector: Vec<f32>) -> VectorResult<()> {
        if vector.len() != self.dim {
            return Err(VectorError::DimMismatch {
                expected: self.dim,
                got: vector.len(),
            });
        }
        let id = id.into();
        let norm = self.metric.norm_of(&vector);
        let len = self.entries.len();
        // One hash and one probe: a vacant key is a new id, an occupied one is
        // either this id (somewhere on its chain) or a collision.
        match self.positions.entry(id_key(&id)) {
            hash_map::Entry::Vacant(slot) => {
                slot.insert(len);
                self.chain.push(NONE);
            }
            hash_map::Entry::Occupied(mut slot) => {
                let mut at = *slot.get();
                loop {
                    if self.entries[at].id == id {
                        let existing = &mut self.entries[at];
                        existing.vector = vector;
                        existing.norm = norm;
                        return Ok(());
                    }
                    at = self.chain[at];
                    if at == NONE {
                        break;
                    }
                }
                // A new id whose key collides: it heads the chain.
                let earlier = slot.insert(len);
                self.chain.push(earlier);
            }
        }
        self.entries.push(Entry { id, vector, norm });
        Ok(())
    }

    /// Remove `id`. Returns whether it was present.
    pub fn remove(&mut self, id: &str) -> bool {
        let key = id_key(id);
        let Some(&head) = self.positions.get(&key) else {
            return false;
        };
        let (mut prev, mut at) = (NONE, head);
        while self.entries[at].id != id {
            prev = at;
            at = self.chain[at];
            if at == NONE {
                return false;
            }
        }
        // Unlink `at` from its chain.
        let after = self.chain[at];
        if prev != NONE {
            self.chain[prev] = after;
        } else if after == NONE {
            self.positions.remove(&key);
        } else {
            self.positions.insert(key, after);
        }
        // Order-preserving, as `retain` was; every later entry moves down one.
        self.entries.remove(at);
        self.chain.remove(at);
        for p in self.positions.values_mut() {
            if *p > at {
                *p -= 1;
            }
        }
        for p in &mut self.chain {
            if *p != NONE && *p > at {
                *p -= 1;
            }
        }
        true
    }

    /// Remove every entry whose id `remove` returns true for (a bulk delete,
    /// e.g. by an id prefix). Returns how many were removed. Order-preserving,
    /// like [`remove`](Self::remove), in one pass however many go.
    pub fn remove_where(&mut self, remove: impl Fn(&str) -> bool) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !remove(&e.id));
        let removed = before - self.entries.len();
        if removed > 0 {
            self.positions.clear();
            self.chain.clear();
            for (at, e) in self.entries.iter().enumerate() {
                let earlier = self.positions.insert(id_key(&e.id), at);
                self.chain.push(earlier.unwrap_or(NONE));
            }
        }
        removed
    }

    /// Where `id` sits in `entries`, if it is present.
    #[cfg(test)]
    fn position(&self, id: &str) -> Option<usize> {
        let mut at = *self.positions.get(&id_key(id))?;
        while self.entries[at].id != id {
            at = self.chain[at];
            if at == NONE {
                return None;
            }
        }
        Some(at)
    }

    /// Return the top-`k` entries nearest to `query`, highest score first. Ties
    /// break by id for deterministic (corroboratable) results. A NaN score
    /// (non-finite inputs, e.g. `inf * 0`) ranks below every number, so it can
    /// never displace a real match. Errors on a dimension mismatch.
    pub fn search(&self, query: &[f32], k: usize) -> VectorResult<Vec<Match>> {
        self.search_where(query, k, |_| true)
    }

    /// [`search`](Self::search) over only the entries whose id `keep` returns
    /// true for: entries that fail it are never scored, so the top `k` are the
    /// top `k` of the filtered set (no recall lost to filtering afterwards).
    /// Ranking, tie-breaking and truncation are exactly `search`'s.
    pub fn search_where(
        &self,
        query: &[f32],
        k: usize,
        keep: impl Fn(&str) -> bool,
    ) -> VectorResult<Vec<Match>> {
        self.search_routed(query, k, keep, k <= SHORTLIST_MAX_K)
    }

    /// `search_where`, choosing how the top `k` are kept: a sorted shortlist
    /// filled during the scan, or every score collected, then selected and
    /// sorted. `rank_order` is a strict total order, so both return the same
    /// sequence; the tests run both on the same inputs.
    fn search_routed(
        &self,
        query: &[f32],
        k: usize,
        keep: impl Fn(&str) -> bool,
        shortlist: bool,
    ) -> VectorResult<Vec<Match>> {
        if query.len() != self.dim {
            return Err(VectorError::DimMismatch {
                expected: self.dim,
                got: query.len(),
            });
        }
        let query_norm = self.metric.norm_of(query);
        let rank = |a: &(f32, usize), b: &(f32, usize)| rank_order(&self.entries, a, b);
        // Rank (score, position) pairs; an id is cloned only for the k returned.
        let scored = if shortlist && k > 0 {
            // The best `k` seen so far, in rank order. Once it is full, an
            // entry scoring strictly below its last member cannot enter, and
            // that one compare turns away almost every entry; the rest go
            // through the full rank and are inserted in place.
            let mut top: Vec<(f32, usize)> = Vec::with_capacity(k);
            self.scan(query, query_norm, &keep, |score, at| {
                let candidate = (score, at);
                if top.len() == k {
                    let worst = top[k - 1];
                    if score < worst.0 || rank(&candidate, &worst) != Ordering::Less {
                        return;
                    }
                    top.pop();
                }
                let slot = top.partition_point(|kept| rank(kept, &candidate) == Ordering::Less);
                top.insert(slot, candidate);
            });
            top
        } else {
            // Sized once for the whole index: a filtered iterator has no exact
            // length, so collecting it grew the buffer by doubling.
            let mut scored: Vec<(f32, usize)> = Vec::with_capacity(self.entries.len());
            self.scan(query, query_norm, &keep, |score, at| scored.push((score, at)));
            // `rank` is a strict total order, so selecting the top k then
            // sorting only those gives exactly the full sort's first k.
            if k < scored.len() {
                if k > 0 {
                    scored.select_nth_unstable_by(k - 1, rank);
                }
                scored.truncate(k);
            }
            scored.sort_by(rank);
            scored.truncate(k);
            scored
        };
        Ok(scored
            .into_iter()
            .map(|(score, at)| Match {
                id: self.entries[at].id.clone(),
                score,
            })
            .collect())
    }

    /// Score every entry `keep` accepts, in position order, handing each
    /// `(score, position)` to `offer`. `keep` is called once per entry, in
    /// order, before that entry is scored.
    #[inline]
    fn scan(
        &self,
        query: &[f32],
        query_norm: f32,
        keep: &impl Fn(&str) -> bool,
        mut offer: impl FnMut(f32, usize),
    ) {
        for (at, e) in self.entries.iter().enumerate() {
            if keep(&e.id) {
                offer(self.metric.score(query, query_norm, e), at);
            }
        }
    }
}

/// Up to this many results, a search keeps a sorted shortlist while it scans
/// instead of collecting every score and selecting from them: a shortlist of
/// k costs one compare per entry that cannot enter and an insert of at most k
/// moves per one that can, so it pays only while k is small.
const SHORTLIST_MAX_K: usize = 32;

/// The order `search` returns `(score, position)` pairs in: higher score
/// first, a NaN score below every number (NaNs among themselves equal), then
/// id ascending. Ids are unique, so this is a strict total order: the top-k
/// selection and the sort agree on it, and no score can make either panic or
/// depend on insertion order. Between two numbers this is `partial_cmp`, so
/// -0.0 and +0.0 tie and fall to the id, as they always did.
fn rank_order(entries: &[Entry], a: &(f32, usize), b: &(f32, usize)) -> Ordering {
    let by_score = match b.0.partial_cmp(&a.0) {
        Some(order) => order,
        // At least one is NaN: the NaN goes after the number.
        None => a.0.is_nan().cmp(&b.0.is_nan()),
    };
    by_score.then_with(|| entries[a.1].id.cmp(&entries[b.1].id))
}

/// Lanes of the fixed-width partial sums below. A serial f32 sum is a
/// dependency chain the compiler may not reassociate, so it runs one
/// multiply-add per element; eight independent accumulators, combined in a
/// fixed order, let it vectorize. The split is a constant, not the machine's
/// vector width, so every host computes the same bits.
const LANES: usize = 8;

/// `acc` folded in a fixed tree order, then the scalar tail.
#[inline]
fn fold(acc: [f32; LANES], tail: f32) -> f32 {
    ((acc[0] + acc[4]) + (acc[2] + acc[6])) + ((acc[1] + acc[5]) + (acc[3] + acc[7])) + tail
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0f32; LANES];
    let (ca, ra) = a.as_chunks::<LANES>();
    let (cb, rb) = b.as_chunks::<LANES>();
    for (x, y) in ca.iter().zip(cb) {
        for l in 0..LANES {
            acc[l] += x[l] * y[l];
        }
    }
    let tail = ra.iter().zip(rb).fold(0f32, |s, (x, y)| s + x * y);
    fold(acc, tail)
}

/// The one-multiply-add-per-element form `dot` replaced; the test oracle.
#[cfg(test)]
fn dot_serial(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn norm(a: &[f32]) -> f32 {
    dot(a, a).sqrt()
}

fn l2(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0f32; LANES];
    let (ca, ra) = a.as_chunks::<LANES>();
    let (cb, rb) = b.as_chunks::<LANES>();
    for (x, y) in ca.iter().zip(cb) {
        for l in 0..LANES {
            let d = x[l] - y[l];
            acc[l] += d * d;
        }
    }
    let tail = ra.iter().zip(rb).fold(0f32, |s, (x, y)| {
        let d = x - y;
        s + d * d
    });
    fold(acc, tail).sqrt()
}

#[cfg(test)]
mod accumulator_tests {
    use super::*;

    fn vectors(n: usize, dim: usize, seed: u64) -> Vec<Vec<f32>> {
        let mut s = seed | 1;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            ((s >> 40) as f32 / (1u64 << 24) as f32) - 0.5
        };
        (0..n).map(|_| (0..dim).map(|_| next()).collect()).collect()
    }

    #[test]
    fn dot_matches_serial_within_tolerance_at_every_tail() {
        for dim in [1, 7, 8, 9, 15, 16, 64, 65, 100] {
            let vs = vectors(2, dim, dim as u64);
            let (a, b) = (&vs[0], &vs[1]);
            let fast = dot(a, b);
            let slow = dot_serial(a, b);
            let scale = slow.abs().max(1e-3);
            assert!((fast - slow).abs() / scale < 1e-4, "dim {dim}: {fast} vs {slow}");
        }
    }

    #[test]
    fn top_k_sets_agree_with_serial_scoring() {
        // The ranking an index returns under each metric must pick the same
        // ids as serial scoring would, bar exact near-ties (none in this data).
        let dim = 64;
        let corpus = vectors(500, dim, 3);
        let queries = vectors(5, dim, 11);
        for metric in [Metric::Cosine, Metric::Dot, Metric::Euclidean] {
            let mut index = VectorIndex::new(dim, metric);
            for (i, v) in corpus.iter().enumerate() {
                index.insert(format!("v{i}"), v.clone()).unwrap();
            }
            for q in &queries {
                let fast: Vec<String> = index.search(q, 10).unwrap().into_iter().map(|m| m.id).collect();
                let mut slow: Vec<(f32, usize)> = corpus
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let s = match metric {
                            Metric::Cosine => {
                                dot_serial(q, v) / (dot_serial(q, q).sqrt() * dot_serial(v, v).sqrt())
                            }
                            Metric::Dot => dot_serial(q, v),
                            Metric::Euclidean => -q
                                .iter()
                                .zip(v)
                                .map(|(x, y)| (x - y) * (x - y))
                                .sum::<f32>()
                                .sqrt(),
                        };
                        (s, i)
                    })
                    .collect();
                slow.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap());
                let slow: Vec<String> = slow.iter().take(10).map(|(_, i)| format!("v{i}")).collect();
                let mut fs = fast.clone();
                let mut ss = slow.clone();
                fs.sort();
                ss.sort();
                assert_eq!(fs, ss, "{metric:?}");
            }
        }
    }
}

#[cfg(test)]
mod shortlist_tests {
    use super::*;

    fn bits(matches: &[Match]) -> Vec<(String, u32)> {
        matches.iter().map(|m| (m.id.clone(), m.score.to_bits())).collect()
    }

    /// The shortlist and the full collect-select-sort must return the same
    /// ids, the same score bits and the same order on every input: ties
    /// (coarse values), signed zeros, NaN and infinities, filters, every k
    /// around the route's edge and past the corpus.
    #[test]
    fn the_shortlist_returns_exactly_what_the_full_selection_does() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let specials = [0.0f32, -0.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY];
        for metric in [Metric::Cosine, Metric::Dot, Metric::Euclidean] {
            for (n, dim, levels, odd) in [
                (0usize, 3usize, 0u64, 0u64),
                (1, 3, 5, 0),
                (5, 3, 3, 0),
                (40, 4, 3, 7),
                (300, 9, 4, 0),
                (300, 9, 0, 13),
                (1000, 16, 0, 0),
                (1000, 8, 2, 0),
            ] {
                let value = |next: &mut dyn FnMut() -> u64| {
                    let r = next();
                    if odd > 0 && r % 97 < odd {
                        specials[(r >> 8) as usize % specials.len()]
                    } else if levels > 0 {
                        ((r >> 16) % levels) as f32 - (levels / 2) as f32
                    } else {
                        ((r >> 40) as f32 / (1u64 << 24) as f32) - 0.5
                    }
                };
                let mut index = VectorIndex::new(dim, metric);
                for i in 0..n {
                    let v: Vec<f32> = (0..dim).map(|_| value(&mut next)).collect();
                    // Id order is not position order.
                    index.insert(format!("{:x}-{i}", next() % 16), v).unwrap();
                }
                let mut queries: Vec<Vec<f32>> = (0..3)
                    .map(|_| (0..dim).map(|_| value(&mut next)).collect())
                    .collect();
                queries.push(vec![0.0; dim]);
                for q in &queries {
                    for k in [0, 1, 2, 3, 7, 10, 31, 32, 33, 64, n.saturating_sub(1), n, n + 1] {
                        let all = |_: &str| true;
                        let some = |id: &str| id.as_bytes()[0] % 3 != 0;
                        let none = |_: &str| false;
                        let label = format!("{metric:?} n={n} dim={dim} k={k}");
                        assert_eq!(
                            bits(&index.search_routed(q, k, all, true).unwrap()),
                            bits(&index.search_routed(q, k, all, false).unwrap()),
                            "{label} all"
                        );
                        assert_eq!(
                            bits(&index.search_routed(q, k, some, true).unwrap()),
                            bits(&index.search_routed(q, k, some, false).unwrap()),
                            "{label} some"
                        );
                        assert!(index.search_routed(q, k, none, true).unwrap().is_empty());
                    }
                }
            }
        }
    }

    /// `keep` is called once per entry, in position order, on both routes.
    #[test]
    fn keep_is_called_once_per_entry_in_order() {
        let mut index = VectorIndex::new(2, Metric::Dot);
        for i in 0..50 {
            index.insert(format!("e{:02}", (i * 31) % 50), vec![i as f32, 1.0]).unwrap();
        }
        let order: Vec<String> = index.entries.iter().map(|e| e.id.clone()).collect();
        for shortlist in [true, false] {
            let seen = std::cell::RefCell::new(Vec::new());
            index
                .search_routed(&[1.0, 0.0], 5, |id| {
                    seen.borrow_mut().push(id.to_string());
                    true
                }, shortlist)
                .unwrap();
            assert_eq!(seen.into_inner(), order);
        }
    }
}

#[cfg(test)]
mod position_tests {
    use super::*;

    /// Random inserts (new and existing ids), removes (present and absent)
    /// and bulk removes, against a plain ordered list: after every step the
    /// index holds the same ids in the same order with the same vectors, and
    /// every id, present or not, is found exactly where the list has it.
    /// Unit tests fold the keys into sixteen (`id_key`), so most ids share a
    /// chain with others and every unlink case is reached.
    #[test]
    fn positions_match_an_ordered_list_through_any_sequence_of_edits() {
        let mut s = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let pool: Vec<String> = (0..120).map(|i| format!("id-{}", i * 7 % 120)).collect();
        let mut index = VectorIndex::new(2, Metric::Dot);
        let mut model: Vec<(String, [f32; 2])> = Vec::new();
        for step in 0..1500u32 {
            let r = next();
            let id = &pool[(r >> 8) as usize % pool.len()];
            match r % 10 {
                0..=5 => {
                    let v = [step as f32, (r >> 32) as u8 as f32];
                    index.insert(id.clone(), v.to_vec()).unwrap();
                    match model.iter_mut().find(|(m, _)| m == id) {
                        Some(slot) => slot.1 = v,
                        None => model.push((id.clone(), v)),
                    }
                }
                6..=8 => {
                    let was = model.iter().position(|(m, _)| m == id);
                    assert_eq!(index.remove(id), was.is_some(), "step {step} remove {id}");
                    if let Some(at) = was {
                        model.remove(at);
                    }
                }
                _ => {
                    let digit = ((r >> 16) % 10).to_string();
                    let gone = |m: &str| m.ends_with(digit.as_str());
                    let want = model.iter().filter(|(m, _)| gone(m)).count();
                    assert_eq!(index.remove_where(gone), want, "step {step} remove_where");
                    model.retain(|(m, _)| !gone(m));
                }
            }
            assert_eq!(index.len(), model.len(), "step {step}");
            for (at, (e, (m, v))) in index.entries.iter().zip(&model).enumerate() {
                assert_eq!(&e.id, m, "step {step} at {at}");
                assert_eq!(e.vector, v.to_vec(), "step {step} at {at}");
            }
            for id in &pool {
                assert_eq!(
                    index.position(id),
                    model.iter().position(|(m, _)| m == id),
                    "step {step} position of {id}"
                );
            }
        }
    }
}
