//! In-memory [`KvEngine`] — the test/ephemeral engine.
//!
//! Its entire reason to exist is to back unit tests and any non-durable path, so
//! it must reproduce the **transactional semantics** of the real engine exactly —
//! not just store bytes. In particular a write transaction here **buffers**
//! mutations in an overlay and applies them atomically on commit; dropping it
//! discards the overlay (rollback). A naïve "mutate the map directly" impl would
//! pass functional tests while silently failing the atomicity/rollback tests,
//! defeating the point of having two engines.
//!
//! Concurrency mirrors the single-writer model via an `RwLock`: a write txn holds
//! the write guard for its lifetime (so no reader observes a half-applied txn),
//! and read txns hold a read guard (a consistent snapshot for their lifetime).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::engine::{Durability, KvEngine, ReadTx, Readable, RowVisitor, WriteTx};
use crate::error::{StoreError, StoreResult};

type Table = BTreeMap<Vec<u8>, Vec<u8>>;
type Tables = BTreeMap<String, Table>;

/// An in-memory, transactional key/value engine. Loses all data on drop.
#[derive(Default)]
pub struct MemEngine {
    tables: RwLock<Tables>,
}

impl MemEngine {
    pub fn new() -> Self {
        Self::default()
    }
}

fn poisoned() -> StoreError {
    StoreError::engine("in-memory lock poisoned")
}

// `empty_bounds`: a range whose `lo` is not below `hi` holds no key, and is
// answered before any map is touched. `BTreeMap::range` PANICS when start >
// end ("range start is greater than range end"), so `Table::range(&r, &10,
// &5)` or a String range taken from a request ("b".."a") brought the process
// down on this engine, where redb returns an empty range for the same bounds
// (its `range_is_empty`). `lo == hi` was already empty; it takes the same
// early answer.

/// `range_raw` on top of `range_with`: one copy per row, taken at the visitor.
fn collect_range(
    tx: &impl Readable,
    table: &str,
    lo: &[u8],
    hi: &[u8],
) -> StoreResult<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    tx.range_with(table, lo, hi, &mut |k, v| {
        out.push((k.to_vec(), v.to_vec()));
        Ok(())
    })?;
    Ok(out)
}

// ─── read transaction ────────────────────────────────────────────────────────

/// A consistent read snapshot held for the transaction's lifetime.
pub struct MemReadTx<'a> {
    guard: RwLockReadGuard<'a, Tables>,
}

impl Readable for MemReadTx<'_> {
    fn get_raw(&self, table: &str, key: &[u8]) -> StoreResult<Option<Vec<u8>>> {
        Ok(self.guard.get(table).and_then(|t| t.get(key).cloned()))
    }

    fn contains_raw(&self, table: &str, key: &[u8]) -> StoreResult<bool> {
        Ok(self.guard.get(table).is_some_and(|t| t.contains_key(key)))
    }

    fn range_raw(&self, table: &str, lo: &[u8], hi: &[u8]) -> StoreResult<Vec<(Vec<u8>, Vec<u8>)>> {
        collect_range(self, table, lo, hi)
    }

    fn range_with(
        &self,
        table: &str,
        lo: &[u8],
        hi: &[u8],
        f: &mut RowVisitor<'_>,
    ) -> StoreResult<()> {
        if lo >= hi {
            return Ok(()); // see `empty_bounds`
        }
        if let Some(t) = self.guard.get(table) {
            for (k, v) in t.range::<[u8], _>((Bound::Included(lo), Bound::Excluded(hi))) {
                f(k, v)?;
            }
        }
        Ok(())
    }
}

impl ReadTx for MemReadTx<'_> {}

// ─── write transaction ───────────────────────────────────────────────────────

/// `Some(bytes)` = put this value; `None` = delete this key. Buffered until commit.
type Overlay = BTreeMap<String, BTreeMap<Vec<u8>, Option<Vec<u8>>>>;

/// Spare capacity below which an owned value is stored as it is rather than
/// trimmed: under one 16-byte malloc granule, a shrink returns no memory.
const SHRINK_SLACK: usize = 16;

/// A single-writer transaction. Holds the write guard (single-writer) and buffers
/// mutations in `overlay`; `commit` applies them to the base map, `drop` discards.
pub struct MemWriteTx<'a> {
    base: RwLockWriteGuard<'a, Tables>,
    overlay: Overlay,
    _durability: Durability,
}

impl MemWriteTx<'_> {
    /// Record `slot` for `key` in this transaction's edits to `table`, whose
    /// map is created on the first edit. The name is borrowed for the lookup
    /// (`entry(table.to_string())` copied it onto the heap for every single
    /// put and delete), and a hit searches the overlay once: the edit is
    /// made inside the lookup instead of handing a borrow back, which took
    /// `contains_key` and then `get_mut` (and an `insert` too on a miss).
    fn overlay_insert(&mut self, table: &str, key: Vec<u8>, slot: Option<Vec<u8>>) {
        if let Some(edits) = self.overlay.get_mut(table) {
            edits.insert(key, slot);
            return;
        }
        let mut edits = BTreeMap::new();
        edits.insert(key, slot);
        self.overlay.insert(table.to_string(), edits);
    }
}

impl Readable for MemWriteTx<'_> {
    fn get_raw(&self, table: &str, key: &[u8]) -> StoreResult<Option<Vec<u8>>> {
        // Read-your-own-writes: the overlay shadows the base map.
        if let Some(t) = self.overlay.get(table) {
            if let Some(slot) = t.get(key) {
                return Ok(slot.clone());
            }
        }
        Ok(self.base.get(table).and_then(|t| t.get(key).cloned()))
    }

    fn contains_raw(&self, table: &str, key: &[u8]) -> StoreResult<bool> {
        if let Some(t) = self.overlay.get(table) {
            if let Some(slot) = t.get(key) {
                return Ok(slot.is_some());
            }
        }
        Ok(self.base.get(table).is_some_and(|t| t.contains_key(key)))
    }

    fn range_raw(&self, table: &str, lo: &[u8], hi: &[u8]) -> StoreResult<Vec<(Vec<u8>, Vec<u8>)>> {
        collect_range(self, table, lo, hi)
    }

    fn range_with(
        &self,
        table: &str,
        lo: &[u8],
        hi: &[u8],
        f: &mut RowVisitor<'_>,
    ) -> StoreResult<()> {
        // The base slice with this txn's overlay edits applied, so a range scan
        // also sees uncommitted writes. Both sides are sorted by key, so one
        // merge pass yields the rows in order; each surviving row is lent to
        // the visitor in place (it used to be copied out, and before that
        // copied into a temporary map and out again).
        if lo >= hi {
            return Ok(()); // see `empty_bounds`
        }
        // A side with no such table walks an empty range (`Range::default`),
        // not a `flat_map` over an `Option`, whose bookkeeping every `next`
        // and `peek` paid.
        let bounds = (Bound::Included(lo), Bound::Excluded(hi));
        let mut base = self
            .base
            .get(table)
            .map(|t| t.range::<[u8], _>(bounds))
            .unwrap_or_default()
            .peekable();
        let mut edits = self
            .overlay
            .get(table)
            .map(|t| t.range::<[u8], _>(bounds))
            .unwrap_or_default()
            .peekable();
        loop {
            let take_edit = match (base.peek(), edits.peek()) {
                (None, None) => break,
                (Some(_), None) => false,
                (None, Some(_)) => true,
                // One three-way compare of the two keys (it was `<=` and then
                // `==`, two passes over the same bytes).
                (Some((bk, _)), Some((ek, _))) => match ek.as_slice().cmp(bk.as_slice()) {
                    Ordering::Less => true,
                    Ordering::Equal => {
                        base.next(); // the edit shadows the base row
                        true
                    }
                    Ordering::Greater => false,
                },
            };
            if take_edit {
                let (k, slot) = edits.next().expect("peeked");
                if let Some(v) = slot {
                    f(k, v)?;
                }
            } else {
                let (k, v) = base.next().expect("peeked");
                f(k, v)?;
            }
        }
        Ok(())
    }
}

impl WriteTx for MemWriteTx<'_> {
    fn put_raw(&mut self, table: &str, key: &[u8], val: &[u8]) -> StoreResult<()> {
        self.overlay_insert(table, key.to_vec(), Some(val.to_vec()));
        Ok(())
    }

    fn put_raw_owned(&mut self, table: &str, key: Vec<u8>, mut val: Vec<u8>) -> StoreResult<()> {
        // Moved, not copied. Trimmed to its length, so a row grown in place
        // keeps no more memory than the copy `put_raw` would have made
        // (shrinking is an in-place realloc, not a copy). Slack below one
        // allocator granule is left alone: trimming it frees nothing, and the
        // realloc cost more than the copy it replaced for small values.
        if val.capacity() - val.len() >= SHRINK_SLACK {
            val.shrink_to_fit();
        }
        self.overlay_insert(table, key, Some(val));
        Ok(())
    }

    fn delete_raw(&mut self, table: &str, key: &[u8]) -> StoreResult<bool> {
        // Presence only: the old value is not copied to learn that it was there.
        let existed = self.contains_raw(table, key)?;
        self.overlay_insert(table, key.to_vec(), None);
        Ok(existed)
    }

    fn commit(mut self) -> StoreResult<()> {
        // Apply atomically under the held write guard. Taking `overlay` by value
        // makes the post-commit state explicit and avoids cloning.
        let overlay = std::mem::take(&mut self.overlay);
        for (table, edits) in overlay {
            let t = self.base.entry(table).or_default();
            if t.is_empty() {
                // A fresh (or emptied) table: tombstones delete nothing, and the
                // puts arrive in ascending key order, so the table is built in
                // one bulk pass. Inserting them one by one is a B-tree's worst
                // case (every insert walks the whole right edge of the tree).
                let mut rows = Vec::with_capacity(edits.len());
                rows.extend(edits.into_iter().filter_map(|(key, slot)| slot.map(|v| (key, v))));
                *t = BTreeMap::from_iter(rows);
                continue;
            }
            for (key, slot) in edits {
                match slot {
                    Some(v) => {
                        t.insert(key, v);
                    }
                    None => {
                        t.remove(&key);
                    }
                }
            }
        }
        Ok(())
    }
}

// ─── engine ──────────────────────────────────────────────────────────────────

impl KvEngine for MemEngine {
    type RTx<'a> = MemReadTx<'a>;
    type WTx<'a> = MemWriteTx<'a>;

    fn begin_read(&self) -> StoreResult<Self::RTx<'_>> {
        let guard = self.tables.read().map_err(|_| poisoned())?;
        Ok(MemReadTx { guard })
    }

    fn begin_write(&self, durability: Durability) -> StoreResult<Self::WTx<'_>> {
        let base = self.tables.write().map_err(|_| poisoned())?;
        Ok(MemWriteTx {
            base,
            overlay: Overlay::new(),
            _durability: durability,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny deterministic generator, so the oracle runs the same cases
    /// everywhere.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn bytes(&mut self, max_len: u64) -> Vec<u8> {
            let len = self.below(max_len + 1);
            (0..len).map(|_| self.below(4) as u8).collect()
        }
    }

    /// The model: every edit applied in order to a plain map, as the original
    /// per-edit commit did.
    type Model = BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>;

    fn snapshot(engine: &MemEngine) -> Model {
        engine.tables.read().unwrap().clone()
    }

    /// Random puts and deletes over a few tables, some fresh, some already
    /// holding rows, committed in a few transactions: the engine's committed
    /// state must equal the model's after every commit.
    #[test]
    fn commit_matches_the_per_edit_model() {
        let tables = ["a", "b", "c"];
        for seed in 1..=300u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let engine = MemEngine::new();
            let mut model = Model::new();
            for _txn in 0..rng.below(4) + 1 {
                let mut w = engine.begin_write(Durability::Immediate).unwrap();
                for _ in 0..rng.below(60) {
                    let table = tables[rng.below(3) as usize];
                    let key = rng.bytes(3);
                    if rng.below(4) == 0 {
                        w.delete_raw(table, &key).unwrap();
                        model.entry(table.to_string()).or_default().remove(&key);
                    } else {
                        let val = rng.bytes(5);
                        if rng.below(2) == 0 {
                            w.put_raw(table, &key, &val).unwrap();
                        } else {
                            w.put_raw_owned(table, key.clone(), val.clone()).unwrap();
                        }
                        model.entry(table.to_string()).or_default().insert(key, val);
                    }
                }
                w.commit().unwrap();
                assert_eq!(snapshot(&engine), model, "seed {seed}");
            }
        }
    }

    /// A range inside a write transaction merges committed rows with the
    /// transaction's edits: for random committed tables (some absent),
    /// random uncommitted puts and deletes (some on tables with no committed
    /// rows) and random bounds, the rows lent must be exactly the model's,
    /// in order.
    #[test]
    fn write_range_matches_the_model() {
        let tables = ["a", "b", "c"];
        for seed in 1..=300u64 {
            let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
            let engine = MemEngine::new();
            let mut model = Model::new();
            {
                let mut w = engine.begin_write(Durability::Immediate).unwrap();
                for _ in 0..rng.below(40) {
                    let table = tables[rng.below(2) as usize]; // "c" stays uncommitted
                    let (key, val) = (rng.bytes(3), rng.bytes(4));
                    w.put_raw(table, &key, &val).unwrap();
                    model.entry(table.to_string()).or_default().insert(key, val);
                }
                w.commit().unwrap();
            }
            let mut w = engine.begin_write(Durability::Immediate).unwrap();
            for _ in 0..rng.below(40) {
                let table = tables[rng.below(3) as usize];
                let key = rng.bytes(3);
                if rng.below(3) == 0 {
                    w.delete_raw(table, &key).unwrap();
                    model.entry(table.to_string()).or_default().remove(&key);
                } else {
                    let val = rng.bytes(4);
                    w.put_raw(table, &key, &val).unwrap();
                    model.entry(table.to_string()).or_default().insert(key, val);
                }
            }
            for _ in 0..8 {
                let table = tables[rng.below(3) as usize];
                let (lo, hi) = (rng.bytes(2), rng.bytes(3));
                let mut got = Vec::new();
                w.range_with(table, &lo, &hi, &mut |k, v| {
                    got.push((k.to_vec(), v.to_vec()));
                    Ok(())
                })
                .unwrap();
                let want: Vec<(Vec<u8>, Vec<u8>)> = model
                    .get(table)
                    .filter(|_| lo < hi) // a reversed range holds nothing
                    .map(|t| {
                        t.range::<[u8], _>((Bound::Included(&lo[..]), Bound::Excluded(&hi[..])))
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                assert_eq!(got, want, "seed {seed} table {table} {lo:?}..{hi:?}");
                assert_eq!(w.range_raw(table, &lo, &hi).unwrap(), want);
            }
        }
    }
}
