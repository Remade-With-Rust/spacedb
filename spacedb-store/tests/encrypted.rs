//! The AEAD value boundary, end to end, over both engines.
//!
//! These are the *real* versions of the properties a fake test would only
//! pretend to check: the engine bytes are genuinely ciphertext (not a zero-keyed
//! placeholder), tampering at the engine level is caught, a wrong vault key
//! cannot read, and a cold vault blocks access.

use std::ops::ControlFlow;
use std::sync::Arc;

use spacedb_store::{
    Bytes, Collection, Durability, KeyEncode, KeyProvider, KvEngine, MemEngine, Readable,
    RedbEngine, StaticKeyProvider, StoreError, WriteTx,
};

fn warm() -> Arc<dyn KeyProvider> {
    Arc::new(StaticKeyProvider::new([7u8; 32]))
}

// ─── scenarios ───────────────────────────────────────────────────────────────

fn round_trip(e: &impl KvEngine) {
    let c: Collection<u64, String> = Collection::open_or_create(e, warm(), "people", 1).unwrap();
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        c.put(&mut w, &1, &"alice".to_string()).unwrap();
        c.put(&mut w, &2, &"bob".to_string()).unwrap();
        w.commit().unwrap();
    }
    let r = e.begin_read().unwrap();
    assert_eq!(c.get(&r, &1).unwrap(), Some("alice".to_string()));
    assert_eq!(c.get(&r, &2).unwrap(), Some("bob".to_string()));
    assert_eq!(c.get(&r, &3).unwrap(), None);
}

fn engine_stores_ciphertext_not_plaintext(e: &impl KvEngine) {
    const MARKER: &[u8] = b"TOP-SECRET-VALUE";
    let c: Collection<u64, String> = Collection::open_or_create(e, warm(), "secrets", 1).unwrap();
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        c.put(&mut w, &42, &"TOP-SECRET-VALUE-and-then-some".to_string()).unwrap();
        w.commit().unwrap();
    }
    let r = e.begin_read().unwrap();
    // Read the RAW stored bytes the engine holds for this row.
    let raw = r.get_raw(c.name(), &42u64.encode()).unwrap().expect("row present");
    assert!(
        !raw.windows(MARKER.len()).any(|win| win == MARKER),
        "the engine must store ciphertext — the plaintext marker leaked"
    );
    // ...and it genuinely decrypts back through the collection.
    assert_eq!(
        c.get(&r, &42).unwrap(),
        Some("TOP-SECRET-VALUE-and-then-some".to_string())
    );
}

fn tamper_at_engine_level_is_rejected(e: &impl KvEngine) {
    let c: Collection<u64, String> = Collection::open_or_create(e, warm(), "t", 1).unwrap();
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        c.put(&mut w, &1, &"v".to_string()).unwrap();
        w.commit().unwrap();
    }
    // Corrupt the stored ciphertext directly (flip a tag byte).
    let key_bytes = 1u64.encode();
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        let mut raw = w.get_raw(c.name(), &key_bytes).unwrap().unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        w.put_raw(c.name(), &key_bytes, &raw).unwrap();
        w.commit().unwrap();
    }
    let r = e.begin_read().unwrap();
    assert!(
        matches!(c.get(&r, &1).unwrap_err(), StoreError::Crypto(_)),
        "a tampered row must fail AEAD verification"
    );
}

fn cold_provider_blocks_access(e: &impl KvEngine) {
    // Provision + populate under a warm provider.
    let c: Collection<u64, String> = Collection::open_or_create(e, warm(), "c", 1).unwrap();
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        c.put(&mut w, &1, &"v".to_string()).unwrap();
        w.commit().unwrap();
    }
    // Re-open with a COLD provider — `open` only reads the wrapping, no key.
    let cold: Arc<dyn KeyProvider> = Arc::new(StaticKeyProvider::cold());
    let c_cold: Collection<u64, String> = Collection::open(e, cold, "c", 1).unwrap();

    let r = e.begin_read().unwrap();
    assert!(matches!(c_cold.get(&r, &1).unwrap_err(), StoreError::Cold));
    // An absent row still returns None without requiring an unlock.
    assert_eq!(c_cold.get(&r, &999).unwrap(), None);
    drop(r);

    let mut w = e.begin_write(Durability::Immediate).unwrap();
    assert!(matches!(
        c_cold.put(&mut w, &2, &"x".to_string()).unwrap_err(),
        StoreError::Cold
    ));
    drop(w);
}

fn wrong_vault_key_cannot_decrypt(e: &impl KvEngine) {
    let key_a: Arc<dyn KeyProvider> = Arc::new(StaticKeyProvider::new([1u8; 32]));
    let key_b: Arc<dyn KeyProvider> = Arc::new(StaticKeyProvider::new([2u8; 32]));

    let c: Collection<u64, String> = Collection::open_or_create(e, key_a, "k", 1).unwrap();
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        c.put(&mut w, &1, &"v".to_string()).unwrap();
        w.commit().unwrap();
    }
    // A different vault key can't unwrap the DEK, so it can't read.
    let c_b: Collection<u64, String> = Collection::open(e, key_b, "k", 1).unwrap();
    let r = e.begin_read().unwrap();
    assert!(matches!(c_b.get(&r, &1).unwrap_err(), StoreError::Crypto(_)));
}

fn open_missing_collection_errors(e: &impl KvEngine) {
    let res = Collection::<u64, String>::open(e, warm(), "never-created", 1);
    assert!(matches!(res.unwrap_err(), StoreError::CollectionNotFound(_)));
}

fn reserved_name_is_rejected(e: &impl KvEngine) {
    let res = Collection::<u64, String>::open_or_create(e, warm(), "_dek_wrappings", 1);
    assert!(matches!(res.unwrap_err(), StoreError::ReservedName(_)));
}

/// `get_with` lends exactly the bytes `get` returns, compressed or not, and
/// `None` for a missing key without calling the closure.
fn bytes_get_with_lends_the_value(e: &impl KvEngine) {
    let col: Collection<String, Bytes> = Collection::open_or_create(e, warm(), "blobs", 1).unwrap();
    let small = Bytes(vec![1, 2, 3]);
    let large = Bytes(b"compressible ".repeat(400));
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        col.put(&mut w, &"small".to_string(), &small).unwrap();
        col.put(&mut w, &"large".to_string(), &large).unwrap();
        w.commit().unwrap();
    }
    let r = e.begin_read().unwrap();
    for (key, want) in [("small", &small), ("large", &large)] {
        let key = key.to_string();
        assert_eq!(col.get(&r, &key).unwrap().as_ref(), Some(want));
        assert_eq!(col.get_with(&r, &key, |b| b.to_vec()).unwrap(), Some(want.0.clone()));
    }
    let mut called = false;
    assert_eq!(col.get_with(&r, &"absent".to_string(), |_| called = true).unwrap(), None);
    assert!(!called);
}

fn encrypted_range_round_trips(e: &impl KvEngine) {
    let c: Collection<u64, u64> = Collection::open_or_create(e, warm(), "nums", 1).unwrap();
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        for k in [3u64, 1, 2] {
            c.put(&mut w, &k, &(k * 10)).unwrap();
        }
        w.commit().unwrap();
    }
    let r = e.begin_read().unwrap();
    let got = c.range(&r, &0, &100).unwrap();
    assert_eq!(got, vec![(1, 10), (2, 20), (3, 30)]);
}

/// The rows `for_each` lends, as owned rows, with the error text if it failed.
fn lent<E: KvEngine>(
    e: &E,
    c: &Collection<(String, String), String>,
    lo: (&str, &str),
    hi: (&str, &str),
) -> Result<Vec<((String, String), String)>, String> {
    let r = e.begin_read().unwrap();
    let mut out = Vec::new();
    let done: ControlFlow<()> = c
        .for_each(&r, &lo, &hi, |(t, id), doc| {
            out.push(((t.into_owned(), id.into_owned()), doc.to_string()));
            ControlFlow::Continue(())
        })
        .map_err(|e| e.to_string())?;
    assert!(done.is_continue());
    Ok(out)
}

/// `for_each` lends the rows `range` returns, in its order, whatever the row's
/// size, and stops where the callback says.
fn for_each_lends_what_range_returns(e: &impl KvEngine) {
    let c: Collection<(String, String), String> = Collection::open_or_create(e, warm(), "docs", 1).unwrap();
    let own = |t: &str, id: &str| (t.to_string(), id.to_string());
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        for i in 0..40usize {
            let id = format!("db-{}/{i:03}\u{e9}", i % 12);
            let doc = format!("{{\"n\":{i}}}\n\u{1F980}").repeat(i * 3);
            c.put(&mut w, &own(["a", "b"][i % 2], &id), &doc).unwrap();
        }
        c.put(&mut w, &own("a", "nul\0in it"), &String::new()).unwrap();
        w.commit().unwrap();
    }
    let bounds = [
        (("a", ""), ("a", "\u{10FFFF}")),
        (("b", "db-1/"), ("b", "db-10")),
        (("a", ""), ("c", "")),
        (("x", ""), ("y", "")),
    ];
    let r = e.begin_read().unwrap();
    let want: Vec<_> = bounds
        .iter()
        .map(|(lo, hi)| c.range(&r, &own(lo.0, lo.1), &own(hi.0, hi.1)).unwrap())
        .collect();
    drop(r);
    assert_eq!(want.iter().map(Vec::len).collect::<Vec<_>>(), [21, 4, 41, 0]);
    for ((lo, hi), want) in bounds.iter().zip(&want) {
        assert_eq!(&lent(e, &c, *lo, *hi).unwrap(), want);
    }

    // Break: its value comes back and no later row is lent.
    let r = e.begin_read().unwrap();
    let mut seen = 0;
    let stop = c
        .for_each(&r, &("a", ""), &("c", ""), |(_, id), _| {
            seen += 1;
            if seen == 3 {
                ControlFlow::Break(id.into_owned())
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
    assert_eq!(stop, ControlFlow::Break(want[2][2].0 .1.clone()));
    assert_eq!(seen, 3);
    drop(r);

    // A write transaction lends its own uncommitted rows.
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    c.put(&mut w, &own("z", "new"), &"row".to_string()).unwrap();
    let got = c.for_each(&w, &("z", ""), &("zz", ""), |(_, id), doc| ControlFlow::Break(format!("{id}={doc}")));
    assert_eq!(got.unwrap(), ControlFlow::Break("new=row".to_string()));
}

/// `for_each` refuses what `range` refuses, with the same error, and a stop
/// before the bad row never reaches it.
fn for_each_refuses_what_range_refuses(e: &impl KvEngine) {
    let c: Collection<(String, String), String> = Collection::open_or_create(e, warm(), "docs", 1).unwrap();
    // The same rows through a byte-string type: it can store what is not UTF-8.
    let raw: Collection<(String, String), Bytes> = Collection::open(e, warm(), "docs", 1).unwrap();
    let key = |t: &str, id: &str| (t.to_string(), id.to_string());
    {
        let mut w = e.begin_write(Durability::Immediate).unwrap();
        for id in ["1", "2", "3"] {
            c.put(&mut w, &key("tampered", id), &"v".to_string()).unwrap();
        }
        let two = key("tampered", "2").encode();
        let mut sealed = w.get_raw(c.name(), &two).unwrap().unwrap();
        *sealed.last_mut().unwrap() ^= 1;
        w.put_raw(c.name(), &two, &sealed).unwrap();
        raw.put(&mut w, &key("text", "1"), &Bytes(vec![b'a', 0xff])).unwrap();
        w.commit().unwrap();
    }
    for t in ["tampered", "text"] {
        let r = e.begin_read().unwrap();
        let want = c.range(&r, &key(t, ""), &key(t, "9")).unwrap_err().to_string();
        drop(r);
        assert_eq!(lent(e, &c, (t, ""), (t, "9")).unwrap_err(), want);
    }
    let r = e.begin_read().unwrap();
    let first = c.for_each(&r, &("tampered", ""), &("tampered", "9"), |(_, id), _| {
        ControlFlow::Break(id.into_owned())
    });
    assert_eq!(first.unwrap(), ControlFlow::Break("1".to_string()));

    // A cold vault refuses a row, and an empty range needs no vault.
    let cold: Collection<(String, String), String> =
        Collection::open(e, Arc::new(StaticKeyProvider::cold()), "docs", 1).unwrap();
    let all = |t: &str| cold.for_each(&r, &(t, ""), &(t, "9"), |_, _| ControlFlow::<()>::Continue(()));
    assert!(matches!(all("text").unwrap_err(), StoreError::Cold));
    assert!(all("absent").unwrap().is_continue());
}

// ─── run every scenario against both engines ─────────────────────────────────

macro_rules! engine_suite {
    ($modname:ident, $make:expr, [$($scenario:ident),* $(,)?]) => {
        mod $modname {
            use super::*;
            $(
                #[test]
                fn $scenario() {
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
        round_trip,
        engine_stores_ciphertext_not_plaintext,
        tamper_at_engine_level_is_rejected,
        cold_provider_blocks_access,
        wrong_vault_key_cannot_decrypt,
        open_missing_collection_errors,
        reserved_name_is_rejected,
        encrypted_range_round_trips,
        bytes_get_with_lends_the_value,
        for_each_lends_what_range_returns,
        for_each_refuses_what_range_refuses,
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
        round_trip,
        engine_stores_ciphertext_not_plaintext,
        tamper_at_engine_level_is_rejected,
        cold_provider_blocks_access,
        wrong_vault_key_cannot_decrypt,
        open_missing_collection_errors,
        reserved_name_is_rejected,
        encrypted_range_round_trips,
        bytes_get_with_lends_the_value,
        for_each_lends_what_range_returns,
        for_each_refuses_what_range_refuses,
    ]
);
