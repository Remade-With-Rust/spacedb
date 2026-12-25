//! Data written by spacedb 0.7.6 opens and behaves the same in this version.
//!
//! `fixtures/v0_7_6/` was written by the published spacedb-store and
//! spacedb-crdt 0.7.6 (the tool is `packages/spacedb/compat`, which also proves
//! the other direction: 0.7.6 reading what this version wrote). It holds a redb
//! store (zstd-packed: it is mostly empty pages) with sealed rows on the zstd and
//! raw paths, string keys with NUL bytes, separators and non-ASCII, a plain
//! table, and two saved CRDT documents; plus a sync update and a state vector
//! as a 0.7.6 peer would send them.
//!
//! Every expected value is regenerated from its index, exactly as the tool does.

use std::path::Path;
use std::sync::Arc;

use spacedb_crdt::{CrdtDoc, CrdtStore};
use spacedb_store::{
    Collection, Compression, Durability, KeyProvider, KvEngine, RedbEngine, StaticKeyProvider,
    Table, WriteTx,
};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/v0_7_6");

fn provider() -> Arc<dyn KeyProvider> {
    Arc::new(StaticKeyProvider::new([0x5a; 32]))
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.wrapping_mul(0x2545F4914F6CDD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn int_row(i: u64) -> Vec<u8> {
    if i % 2 == 0 {
        let mut s = format!("{{\"id\":{i},\"kind\":\"record\",\"notes\":\"");
        while s.len() < 700 {
            s.push_str("quarterly sync; follow up; ");
        }
        s.push_str("\"}");
        s.into_bytes()
    } else {
        noise(300 + (i as usize % 7) * 41, i)
    }
}

/// Generation 1 (0.7.6) wrote rows 0..40; generation 2 (this version) adds
/// 40..60 and deletes 3, 4 and 5.
fn int_keys(g: u32) -> Vec<u64> {
    let top = if g == 1 { 40 } else { 60 };
    (0..top).filter(|k| !(g >= 2 && (3..=5).contains(k))).collect()
}

fn str_keys(g: u32) -> Vec<String> {
    let mut keys: Vec<String> = [
        "", "a", "a\0b", "\0\0", "doc/0001/profile", "a\\b/c", "naïve-ключ-🔑", "z\u{10FFFF}",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if g >= 2 {
        keys.push("gen2/\0/é".to_string());
    }
    keys
}

fn str_val(k: &str) -> Vec<u8> {
    let seed = k
        .bytes()
        .fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    noise(64 + k.len(), seed)
}

fn body(g: u32) -> String {
    let mut s = String::from("→ héllo 🌍 world");
    if g >= 2 {
        s.push_str(" · gen2 ü");
    }
    s
}

fn ints(e: &RedbEngine) -> Collection<u64, Vec<u8>> {
    Collection::open_or_create_with(e, provider(), "ints", 1, Compression::default()).unwrap()
}

fn strs(e: &RedbEngine) -> Collection<String, Vec<u8>> {
    Collection::open_or_create_with(e, provider(), "strs", 1, Compression::Off).unwrap()
}

fn plain() -> Table<u64, String> {
    Table::new("plain")
}

fn check(e: &RedbEngine, g: u32) {
    let (c, s, t) = (ints(e), strs(e), plain());
    let r = e.begin_read().unwrap();
    let want = int_keys(g);
    for k in 0..80u64 {
        let present = want.contains(&k);
        assert_eq!(c.get(&r, &k).unwrap(), present.then(|| int_row(k)), "ints[{k}]");
        assert_eq!(t.get(&r, &k).unwrap(), present.then(|| format!("plain-{k}-ü")), "plain[{k}]");
    }
    let ranged: Vec<u64> = c
        .range(&r, &0, &u64::MAX)
        .unwrap()
        .into_iter()
        .map(|(k, v)| {
            assert_eq!(v, int_row(k));
            k
        })
        .collect();
    assert_eq!(ranged, want, "ints range");
    let mut skeys = str_keys(g);
    for k in &skeys {
        assert_eq!(s.get(&r, k).unwrap(), Some(str_val(k)), "strs[{k:?}]");
    }
    skeys.sort();
    let sr: Vec<String> = s
        .range(&r, &String::new(), &"\u{10FFFF}\u{10FFFF}".to_string())
        .unwrap()
        .into_iter()
        .map(|(k, v)| {
            assert_eq!(v, str_val(&k));
            k
        })
        .collect();
    assert_eq!(sr, skeys, "strs range");
    drop(r);

    let store = CrdtStore::open(e, provider()).unwrap();
    let doc = store.load(e, "doc1", 9).unwrap();
    assert_eq!(doc.get_register::<String>("title").unwrap().as_deref(), Some("hello wörld"));
    assert_eq!(doc.counter("views"), if g >= 2 { 14 } else { 4 });
    // Generation 2 adds 10 to `big`, which wraps past i64::MAX.
    let big = if g >= 2 { (i64::MAX - 5).wrapping_add(10) } else { i64::MAX - 5 };
    assert_eq!(doc.counter("big"), big);
    assert_eq!(doc.text("body"), body(g));
    // Text length counts characters (0.7.6 counted bytes; the stored text is the same).
    assert_eq!(doc.text_len("body") as usize, body(g).chars().count());
    let mut tags = doc.set_members("tags");
    tags.sort();
    let mut want_tags = vec!["c".to_string(), "α".to_string()];
    if g >= 2 {
        want_tags.push("gen2".to_string());
    }
    want_tags.sort();
    assert_eq!(tags, want_tags);
    let d2 = store.load(e, "doc2", 9).unwrap();
    assert_eq!(d2.get_register::<u64>("n").unwrap(), Some(if g >= 2 { 3 } else { 2 }));
    assert_eq!(d2.counter("c"), 5);
}

fn extend_to_gen2(e: &RedbEngine) {
    let (c, s, t) = (ints(e), strs(e), plain());
    let mut w = e.begin_write(Durability::Immediate).unwrap();
    for k in 40..60u64 {
        c.put(&mut w, &k, &int_row(k)).unwrap();
        t.put(&mut w, &k, &format!("plain-{k}-ü")).unwrap();
    }
    let k = "gen2/\0/é".to_string();
    s.put(&mut w, &k, &str_val(&k)).unwrap();
    for k in 3..=5u64 {
        assert!(c.delete(&mut w, &k).unwrap());
        assert!(t.delete(&mut w, &k).unwrap());
    }
    w.commit().unwrap();

    let store = CrdtStore::open(e, provider()).unwrap();
    let doc = store.load(e, "doc1", 22).unwrap();
    doc.text_push("body", " · gen2 ü");
    doc.increment("views", 10);
    doc.increment("big", 10);
    doc.set_add("tags", "gen2");
    store.save(e, "doc1", &doc).unwrap();
    let d2 = store.load(e, "doc2", 22).unwrap();
    d2.set_register("n", &3u64).unwrap();
    store.save(e, "doc2", &d2).unwrap();
}

fn unpack_store(dir: &Path) -> RedbEngine {
    let z = std::fs::read(Path::new(FIXTURE).join("store.redb.zst")).unwrap();
    let raw = rusty_zstd::decompress(&z).unwrap();
    let path = dir.join("store.redb");
    std::fs::write(&path, raw).unwrap();
    RedbEngine::open(&path).unwrap()
}

#[test]
fn a_v0_7_6_store_opens_reads_and_takes_new_writes() {
    let dir = tempfile::tempdir().unwrap();
    let e = unpack_store(dir.path());
    check(&e, 1);
    extend_to_gen2(&e);
    check(&e, 2);
    drop(e);
    // And once more from a cold open of the file this version has written to.
    let e = RedbEngine::open(dir.path().join("store.redb")).unwrap();
    check(&e, 2);
}

#[test]
fn a_v0_7_6_peer_update_and_state_vector_apply() {
    let update = std::fs::read(Path::new(FIXTURE).join("doc1.update")).unwrap();
    let sv = std::fs::read(Path::new(FIXTURE).join("doc1.sv")).unwrap();
    let peer = CrdtDoc::new(10);
    peer.apply_update(&update).unwrap();
    assert_eq!(peer.text("body"), body(1));
    assert_eq!(peer.counter("views"), 4);
    assert_eq!(peer.counter("big"), i64::MAX - 5);

    // This version edits a copy and sends only what the 0.7.6 peer lacks.
    let mine = CrdtDoc::new(11);
    mine.apply_update(&update).unwrap();
    mine.text_push("body", " · gen2 ü");
    mine.increment("views", 10);
    let delta = mine.encode_update_since(&sv).unwrap();
    peer.apply_update(&delta).unwrap();
    assert_eq!(peer.text("body"), body(2));
    assert_eq!(peer.counter("views"), 14);
}
