//! The memory limit on redb's cached pages changes no data and is not part of the file.

use std::path::Path;

use spacedb_store::{Durability, KvEngine, Readable, RedbEngine, WriteTx};

/// What redb takes when nobody sets a limit, which is how every older file was written.
const REDB_DEFAULT: usize = 1024 * 1024 * 1024;
/// Far below one transaction of [`ROWS`] rows, in both of its shares.
const TINY: usize = 1024 * 1024;
const ROWS: u32 = 8_000;

/// Keys in no order, so that a transaction comes back to pages it has already changed.
fn key(n: u32) -> [u8; 4] {
    n.wrapping_mul(2_654_435_761).to_be_bytes()
}

fn value(n: u32, round: u8) -> Vec<u8> {
    (0..1_000u32).map(|i| (n.wrapping_mul(31).wrapping_add(i) as u8) ^ round).collect()
}

/// One transaction that writes every row: about 8 MB.
fn write_all(engine: &RedbEngine, round: u8) {
    let mut w = engine.begin_write(Durability::Immediate).unwrap();
    for n in 0..ROWS {
        w.put_raw("t", &key(n), &value(n, round)).unwrap();
    }
    w.commit().unwrap();
}

fn check_all(engine: &RedbEngine, round: u8) {
    let r = engine.begin_read().unwrap();
    for n in 0..ROWS {
        assert_eq!(r.get_raw("t", &key(n)).unwrap().as_deref(), Some(&value(n, round)[..]), "row {n}");
    }
    assert_eq!(r.range_raw("t", &[], &[0xFF; 5]).unwrap().len(), ROWS as usize);
}

fn open(path: &Path, cache: usize) -> RedbEngine {
    RedbEngine::open_with_cache(path, cache).unwrap()
}

#[test]
fn a_file_opens_with_any_limit_whatever_it_was_written_with() {
    for (first, then) in [(REDB_DEFAULT, TINY), (TINY, REDB_DEFAULT)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.redb");
        write_all(&open(&path, first), 1);
        {
            let engine = open(&path, then);
            check_all(&engine, 1);
            write_all(&engine, 2);
        }
        check_all(&open(&path, first), 2);
        check_all(&RedbEngine::open(&path).unwrap(), 2);
    }
}

#[test]
fn a_transaction_larger_than_the_limit_is_whole_after_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.redb");
    {
        let engine = open(&path, TINY);
        write_all(&engine, 1);
        check_all(&engine, 1);
    }
    check_all(&open(&path, TINY), 1);
}

/// Its pages reach the file before the commit. Without the commit they must count for nothing.
#[test]
fn a_dropped_transaction_larger_than_the_limit_leaves_no_trace() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.redb");
    {
        let engine = open(&path, TINY);
        write_all(&engine, 1);
        let mut w = engine.begin_write(Durability::Immediate).unwrap();
        for n in 0..ROWS {
            w.put_raw("t", &key(n), &value(n, 2)).unwrap();
        }
        drop(w);
        check_all(&engine, 1);
    }
    check_all(&open(&path, TINY), 1);
}
