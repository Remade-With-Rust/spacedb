//! Cross-engine equivalence suite.
//!
//! Every scenario runs against **both** engines — the in-memory one and the
//! redb-backed one — through one shared body. The point of having two engines is
//! that they must be observationally identical: the in-memory engine is only a
//! faithful test double if it reproduces redb's transaction semantics (atomic
//! commit, rollback-on-drop, read-your-writes, logical-order ranges). Running the
//! same assertions over both is what proves that.

use spacedb_store::{Durability, KvEngine, MemEngine, RedbEngine, Readable, Table, WriteTx};

// ─── scenarios (each generic over the engine) ────────────────────────────────

fn put_get_round_trip(e: &impl KvEngine) {
    let t: Table<u64, String> = Table::new("items");
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    t.put(&mut w, &42, &"hello".to_string()).unwrap();
    w.commit().unwrap();

    let r = e.begin_read().unwrap();
    assert_eq!(t.get(&r, &42).unwrap(), Some("hello".to_string()));
    assert_eq!(t.get(&r, &7).unwrap(), None);
}

fn range_is_ordered(e: &impl KvEngine) {
    let t: Table<u64, String> = Table::new("ordered");
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    for k in [5u64, 1, 3, 2, 4] {
        t.put(&mut w, &k, &format!("v{k}")).unwrap();
    }
    w.commit().unwrap();

    let r = e.begin_read().unwrap();
    let keys: Vec<u64> = t.range(&r, &0, &100).unwrap().into_iter().map(|(k, _)| k).collect();
    assert_eq!(keys, vec![1, 2, 3, 4, 5], "range must return logical key order");
}

fn composite_key_ordering(e: &impl KvEngine) {
    // Proves the order-preserving composite key encoding survives a real
    // engine round-trip: a longer first component must not bleed into the second.
    let t: Table<(u64, String), u64> = Table::new("composite");
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    t.put(&mut w, &(2, "a".to_string()), &0).unwrap();
    t.put(&mut w, &(1, "z".to_string()), &0).unwrap();
    t.put(&mut w, &(2, "b".to_string()), &0).unwrap();
    w.commit().unwrap();

    let r = e.begin_read().unwrap();
    let keys: Vec<(u64, String)> = t
        .range(&r, &(0, String::new()), &(100, String::new()))
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(
        keys,
        vec![(1, "z".to_string()), (2, "a".to_string()), (2, "b".to_string())]
    );
}

fn range_is_half_open(e: &impl KvEngine) {
    let t: Table<u64, u64> = Table::new("halfopen");
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    for k in 1..=5u64 {
        t.put(&mut w, &k, &k).unwrap();
    }
    w.commit().unwrap();

    let r = e.begin_read().unwrap();
    let keys: Vec<u64> = t.range(&r, &2, &4).unwrap().into_iter().map(|(k, _)| k).collect();
    assert_eq!(keys, vec![2, 3], "[lo, hi) excludes hi");
}

fn delete_and_overwrite(e: &impl KvEngine) {
    let t: Table<u64, String> = Table::new("del");
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    t.put(&mut w, &1, &"a".to_string()).unwrap();
    t.put(&mut w, &1, &"b".to_string()).unwrap(); // overwrite
    w.commit().unwrap();

    let r = e.begin_read().unwrap();
    assert_eq!(t.get(&r, &1).unwrap(), Some("b".to_string()));
    drop(r); // release the read snapshot before opening a writer (single-writer engines)

    let mut w2 = e.begin_write(Durability::Immediate).unwrap();
    assert!(t.delete(&mut w2, &1).unwrap(), "delete reports prior presence");
    assert!(!t.delete(&mut w2, &1).unwrap(), "second delete is a no-op (read-your-writes)");
    w2.commit().unwrap();

    let r2 = e.begin_read().unwrap();
    assert_eq!(t.get(&r2, &1).unwrap(), None);
}

fn multi_table_atomic_commit(e: &impl KvEngine) {
    let a: Table<u64, String> = Table::new("table_a");
    let b: Table<u64, String> = Table::new("table_b");

    let mut w = e.begin_write(Durability::Immediate).unwrap();
    a.put(&mut w, &1, &"x".to_string()).unwrap();
    b.put(&mut w, &2, &"y".to_string()).unwrap();
    w.commit().unwrap();

    let r = e.begin_read().unwrap();
    assert_eq!(a.get(&r, &1).unwrap(), Some("x".to_string()));
    assert_eq!(b.get(&r, &2).unwrap(), Some("y".to_string()));
}

fn rollback_on_drop(e: &impl KvEngine) {
    let t: Table<u64, String> = Table::new("rollback");

    // Committed baseline.
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        t.put(&mut w, &1, &"keep".to_string()).unwrap();
        w.commit().unwrap();
    }

    // A transaction that mutates then is dropped WITHOUT committing.
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        t.put(&mut w, &2, &"vanish".to_string()).unwrap();
        assert!(t.delete(&mut w, &1).unwrap());
        // read-your-writes inside the txn sees the staged mutations
        assert_eq!(t.get(&w, &2).unwrap(), Some("vanish".to_string()));
        assert_eq!(t.get(&w, &1).unwrap(), None);
        // ...and then we drop `w` here, with no commit.
    }

    let r = e.begin_read().unwrap();
    assert_eq!(t.get(&r, &1).unwrap(), Some("keep".to_string()), "rollback restores prior state");
    assert_eq!(t.get(&r, &2).unwrap(), None, "uncommitted put must not survive");
}

fn read_your_writes_in_range(e: &impl KvEngine) {
    let t: Table<u64, u64> = Table::new("ryw");
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        t.put(&mut w, &10, &100).unwrap();
        w.commit().unwrap();
    }

    let mut w = e.begin_write(Durability::Immediate).unwrap();
    t.put(&mut w, &5, &50).unwrap();
    assert!(t.delete(&mut w, &10).unwrap());
    // A range scan within the same txn reflects the staged put(5) + delete(10).
    let keys: Vec<u64> = t.range(&w, &0, &100).unwrap().into_iter().map(|(k, _)| k).collect();
    assert_eq!(keys, vec![5]);
    w.commit().unwrap();
}

/// A range inside a write transaction merges committed rows with the
/// transaction's own puts, overwrites and deletes, interleaved, in key order.
fn range_merges_staged_edits_in_order(e: &impl KvEngine) {
    let t: Table<u64, u64> = Table::new("merge");
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        for k in [10, 20, 30, 40, 60] {
            t.put(&mut w, &k, &k).unwrap();
        }
        w.commit().unwrap();
    }
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    t.put(&mut w, &5, &500).unwrap(); // before every committed row
    t.put(&mut w, &20, &2000).unwrap(); // overwrites a committed row
    assert!(t.delete(&mut w, &30).unwrap()); // removes one
    t.put(&mut w, &35, &3500).unwrap(); // between two
    t.put(&mut w, &45, &4500).unwrap(); // exactly the (excluded) upper bound
    assert!(!t.delete(&mut w, &99).unwrap()); // a tombstone with no row under it
    let got = t.range(&w, &5, &45).unwrap();
    assert_eq!(got, vec![(5, 500), (10, 10), (20, 2000), (35, 3500), (40, 40)]);
    w.commit().unwrap();
}

/// Tables touched again and again in one transaction, interleaved, plus a
/// table that does not exist, asked for more than once: every access after
/// the first is served from the transaction's table cache on redb.
fn repeated_table_access_in_one_txn(e: &impl KvEngine) {
    let a: Table<u64, u64> = Table::new("rep_a");
    let b: Table<u64, u64> = Table::new("rep_b");
    let ghost: Table<u64, u64> = Table::new("rep_ghost");
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        for k in 0..20u64 {
            a.put(&mut w, &k, &(k * 2)).unwrap();
            b.put(&mut w, &k, &(k * 3)).unwrap();
            assert_eq!(a.get(&w, &k).unwrap(), Some(k * 2));
            assert_eq!(b.get(&w, &k).unwrap(), Some(k * 3));
        }
        assert!(a.delete(&mut w, &7).unwrap());
        assert_eq!(a.get(&w, &7).unwrap(), None);
        w.commit().unwrap();
    }
    let r = e.begin_read().unwrap();
    for _ in 0..3 {
        assert_eq!(ghost.get(&r, &1).unwrap(), None);
        assert!(ghost.range(&r, &0, &100).unwrap().is_empty());
    }
    for k in 0..20u64 {
        assert_eq!(a.get(&r, &k).unwrap(), (k != 7).then_some(k * 2));
        assert_eq!(b.get(&r, &k).unwrap(), Some(k * 3));
    }
    assert_eq!(a.range(&r, &0, &100).unwrap().len(), 19);
    assert_eq!(b.range(&r, &5, &10).unwrap().len(), 5);
}

/// A range whose lower bound is above its upper bound holds no key: it reads
/// as empty, in a read and in a write transaction (committed rows and staged
/// edits both present), for integer and string keys and raw byte bounds,
/// on both engines. MemEngine used to panic inside `BTreeMap::range`.
fn reversed_range_is_empty(e: &impl KvEngine) {
    let t: Table<u64, u64> = Table::new("reversed");
    let s: Table<String, u64> = Table::new("reversed_s");
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        for k in 0..20u64 {
            t.put(&mut w, &k, &k).unwrap();
            s.put(&mut w, &format!("{}", (b'a' + k as u8) as char), &k).unwrap();
        }
        w.commit().unwrap();
    }
    let r = e.begin_read().unwrap();
    assert!(t.range(&r, &10, &5).unwrap().is_empty());
    assert!(t.range(&r, &7, &7).unwrap().is_empty());
    assert!(s.range(&r, &"m".to_string(), &"c".to_string()).unwrap().is_empty());
    assert!(r.range_raw("reversed", &[9u8; 8], &[1u8; 8]).unwrap().is_empty());
    assert_eq!(t.range(&r, &5, &10).unwrap().len(), 5, "the forward range is untouched");
    drop(r);

    let mut w = e.begin_write(Durability::Immediate).unwrap();
    t.put(&mut w, &50, &50).unwrap();
    s.put(&mut w, &"zz".to_string(), &1).unwrap();
    assert!(t.range(&w, &60, &0).unwrap().is_empty());
    assert!(t.range(&w, &10, &5).unwrap().is_empty());
    assert!(s.range(&w, &"zz".to_string(), &"a".to_string()).unwrap().is_empty());
    assert!(w.range_raw("reversed", &[9u8; 8], &[1u8; 8]).unwrap().is_empty());
    assert_eq!(t.range(&w, &5, &60).unwrap().len(), 16, "the forward range is untouched");
}

fn eventual_durability_round_trips(e: &impl KvEngine) {
    let t: Table<u64, String> = Table::new("eventual");
    let mut w = e.begin_write(Durability::Eventual).unwrap();
    t.put(&mut w, &1, &"e".to_string()).unwrap();
    w.commit().unwrap();

    let r = e.begin_read().unwrap();
    assert_eq!(t.get(&r, &1).unwrap(), Some("e".to_string()));
}

// ─── run every scenario against both engines ─────────────────────────────────

macro_rules! engine_suite {
    ($modname:ident, $make:expr, [$($scenario:ident),* $(,)?]) => {
        mod $modname {
            use super::*;
            $(
                #[test]
                fn $scenario() {
                    // `_holder` keeps any backing resource (e.g. the redb tempdir)
                    // alive for the duration of the scenario.
                    let (_holder, engine) = $make;
                    super::$scenario(&engine);
                }
            )*
        }
    };
}

engine_suite!(
    mem,
    ((), MemEngine::new()),
    [
        put_get_round_trip,
        range_is_ordered,
        composite_key_ordering,
        range_is_half_open,
        delete_and_overwrite,
        multi_table_atomic_commit,
        rollback_on_drop,
        read_your_writes_in_range,
        range_merges_staged_edits_in_order,
        repeated_table_access_in_one_txn,
        reversed_range_is_empty,
        eventual_durability_round_trips,
    ]
);

engine_suite!(
    redb,
    {
        let dir = tempfile::tempdir().unwrap();
        let engine = RedbEngine::open(dir.path().join("store.redb")).unwrap();
        (dir, engine)
    },
    [
        put_get_round_trip,
        range_is_ordered,
        composite_key_ordering,
        range_is_half_open,
        delete_and_overwrite,
        multi_table_atomic_commit,
        rollback_on_drop,
        read_your_writes_in_range,
        range_merges_staged_edits_in_order,
        repeated_table_access_in_one_txn,
        reversed_range_is_empty,
        eventual_durability_round_trips,
    ]
);
