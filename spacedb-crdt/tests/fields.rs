//! M2-S3: the richer field types (Y.Text, OR-Set), their tombstone/observed-
//! remove semantics, and content GC.

use std::sync::Arc;

use spacedb_crdt::{CrdtDoc, CrdtStore};
use spacedb_store::{KeyProvider, MemEngine, StaticKeyProvider};

fn warm() -> Arc<dyn KeyProvider> {
    Arc::new(StaticKeyProvider::new([5u8; 32]))
}

// ─── Y.Text ──────────────────────────────────────────────────────────────────

#[test]
fn text_push_insert_remove_and_read() {
    let d = CrdtDoc::new(1);
    d.text_push("body", "Hello");
    d.text_push("body", " World");
    assert_eq!(d.text("body"), "Hello World");
    assert_eq!(d.text_len("body"), 11);

    d.text_insert("body", 5, ",");
    assert_eq!(d.text("body"), "Hello, World");

    d.text_remove("body", 0, 5); // drop "Hello"
    assert_eq!(d.text("body"), ", World");
}

#[test]
fn text_remove_past_the_end_clamps_instead_of_panicking() {
    // Each of these panicked inside yrs ("Couldn't remove N elements ..."),
    // the second after deleting "b" inside the unwinding transaction.
    let d = CrdtDoc::new(1);
    d.text_push("t", "ab");
    let before = d.revision();
    d.text_remove("t", 5, 1); // starts past the end: nothing to remove
    assert_eq!(d.text("t"), "ab");
    assert_eq!(d.revision(), before, "nothing removed, nothing changed");
    d.text_remove("t", 1, 5); // runs past the end: removes what is there
    assert_eq!(d.text("t"), "a");
    assert_eq!(d.revision(), before + 1);
    d.text_remove("never-written", 0, 3);
    assert_eq!(d.text("never-written"), "");
    // An insert past the end appends, as it always has.
    d.text_insert("t", 9, "z");
    assert_eq!(d.text("t"), "az");
}

#[test]
fn a_stale_range_after_a_concurrent_shrink_does_not_panic() {
    let a = CrdtDoc::new(10);
    let b = CrdtDoc::new(20);
    a.text_push("doc", "hello");
    b.apply_update(&a.encode_full()).unwrap();
    // a reads a length, then b's concurrent removal arrives first.
    let len = a.text_len("doc");
    b.text_remove("doc", 0, 4);
    a.apply_update(&b.encode_full()).unwrap();
    a.text_remove("doc", len - 2, 2); // was valid when read; now past the end
    assert_eq!(a.text("doc"), "o");
    b.apply_update(&a.encode_full()).unwrap();
    assert_eq!(a.text("doc"), b.text("doc"));
}

#[test]
fn text_indices_and_length_count_characters() {
    // yrs addresses the text in UTF-8 bytes. Before, text_len("h\u{e9}llo")
    // was 6, and an index inside the two-byte "\u{e9}" panicked in yrs with a
    // subtract-with-overflow (an index past it landed one byte off).
    let d = CrdtDoc::new(1);
    d.text_push("t", "h\u{e9}llo");
    assert_eq!(d.text_len("t"), 5);
    d.text_insert("t", 2, "x");
    assert_eq!(d.text("t"), "h\u{e9}xllo");
    d.text_remove("t", 1, 1);
    assert_eq!(d.text("t"), "hxllo");

    // Four-byte characters, inserts at both ends and past the end.
    let e = CrdtDoc::new(2);
    e.text_push("t", "a\u{1F600}b\u{e9}");
    assert_eq!(e.text_len("t"), 4);
    e.text_insert("t", 2, "\u{e9}");
    assert_eq!(e.text("t"), "a\u{1F600}\u{e9}b\u{e9}");
    e.text_insert("t", 0, "<");
    e.text_insert("t", 6, ">");
    e.text_insert("t", 40, "!");
    assert_eq!(e.text("t"), "<a\u{1F600}\u{e9}b\u{e9}>!");
    assert_eq!(e.text_len("t"), 8);
    e.text_remove("t", 2, 2); // the emoji and the inserted e-acute
    assert_eq!(e.text("t"), "<ab\u{e9}>!");
    e.text_remove("t", 3, 50); // runs past the end, in characters
    assert_eq!(e.text("t"), "<ab");
    e.text_remove("t", 9, 1);
    assert_eq!(e.text("t"), "<ab");

    // Replicas agree on the characters.
    let f = CrdtDoc::new(3);
    f.apply_update(&e.encode_full()).unwrap();
    f.text_insert("t", 1, "\u{3b1}\u{3b2}");
    e.apply_update(&f.encode_full()).unwrap();
    assert_eq!(e.text("t"), "<\u{3b1}\u{3b2}ab");
    assert_eq!((e.text_len("t"), f.text_len("t")), (5, 5));
}

#[test]
fn text_missing_field_is_empty() {
    let d = CrdtDoc::new(1);
    assert_eq!(d.text("nope"), "");
    assert_eq!(d.text_len("nope"), 0);
}

#[test]
fn concurrent_text_edits_converge() {
    let a = CrdtDoc::new(10);
    let b = CrdtDoc::new(20);
    a.text_push("doc", "Hello ");
    b.text_push("doc", "World");
    // exchange
    b.apply_update(&a.encode_full()).unwrap();
    a.apply_update(&b.encode_full()).unwrap();
    assert_eq!(a.text("doc"), b.text("doc"), "text converges to one interleaving");
    assert!(a.text("doc").contains("Hello"));
    assert!(a.text("doc").contains("World"));
}

// ─── OR-Set ──────────────────────────────────────────────────────────────────

#[test]
fn set_add_contains_members_and_remove() {
    let d = CrdtDoc::new(1);
    d.set_add("tags", "a");
    d.set_add("tags", "b");
    d.set_add("tags", "a"); // duplicate add
    assert!(d.set_contains("tags", "a"));
    assert!(d.set_contains("tags", "b"));
    assert_eq!(d.set_members("tags"), vec!["a".to_string(), "b".to_string()]);

    // observed-remove drops every occurrence this replica saw
    d.set_remove("tags", "a");
    assert!(!d.set_contains("tags", "a"));
    assert_eq!(d.set_members("tags"), vec!["b".to_string()]);
}

#[test]
fn or_set_is_add_wins_on_concurrent_add_remove() {
    let a = CrdtDoc::new(10);
    let b = CrdtDoc::new(20);

    // both observe an initial add of "x"
    a.set_add("tags", "x");
    b.apply_update(&a.encode_full()).unwrap();
    a.apply_update(&b.encode_full()).unwrap();
    assert!(a.set_contains("tags", "x") && b.set_contains("tags", "x"));

    // concurrently: a removes the "x" it observed; b re-adds a fresh "x"
    let a_sv = a.state_vector();
    let b_sv = b.state_vector();
    a.set_remove("tags", "x");
    b.set_add("tags", "x");

    // exchange the deltas
    let a_delta = a.encode_update_since(&b_sv).unwrap();
    let b_delta = b.encode_update_since(&a_sv).unwrap();
    a.apply_update(&b_delta).unwrap();
    b.apply_update(&a_delta).unwrap();

    // the concurrent re-add the remover never saw survives — add wins
    assert!(a.set_contains("tags", "x"), "add-wins: concurrent re-add survives the remove");
    assert!(b.set_contains("tags", "x"));
    assert_eq!(a.set_members("tags"), b.set_members("tags"));
}

#[test]
fn set_removes_survive_reload() {
    let e = MemEngine::new();
    let store = CrdtStore::open(&e, warm()).unwrap();

    let d = CrdtDoc::new(1);
    d.set_add("tags", "keep");
    d.set_add("tags", "drop");
    d.set_remove("tags", "drop");
    store.save(&e, "s", &d).unwrap();

    let reloaded = store.load(&e, "s", 1).unwrap();
    assert!(reloaded.set_contains("tags", "keep"));
    assert!(!reloaded.set_contains("tags", "drop"), "tombstone must persist across reload");
    assert_eq!(reloaded.set_members("tags"), vec!["keep".to_string()]);
}

// ─── compaction / GC ─────────────────────────────────────────────────────────

#[test]
fn gc_frees_deleted_text_content() {
    let d = CrdtDoc::new(1);
    let big = "x".repeat(20_000);
    d.text_push("body", &big);
    let size_with_content = d.estimated_state_size();
    assert!(size_with_content > 20_000, "the text content is part of the state");

    d.text_remove("body", 0, 20_000);
    let size_after_delete = d.estimated_state_size();
    assert_eq!(d.text("body"), "");
    assert!(
        size_after_delete < size_with_content,
        "yrs GC must free deleted text content ({size_after_delete} !< {size_with_content})"
    );
}
