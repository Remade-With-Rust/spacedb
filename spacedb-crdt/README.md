# spacedb-crdt

[![crates.io](https://img.shields.io/crates/v/spacedb-crdt?logo=rust)](https://crates.io/crates/spacedb-crdt)
[![docs.rs](https://img.shields.io/docsrs/spacedb-crdt?logo=docsdotrs)](https://docs.rs/spacedb-crdt)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](https://github.com/Remade-With-Rust/spacedb/blob/HEAD/LICENSE-MIT)
[![Remade With Rust](https://img.shields.io/badge/Remade%20With-Rust-000?logo=rust&logoColor=fff)](https://github.com/Remade-With-Rust)
[![By Mata Network](https://img.shields.io/badge/by-Mata%20Network-5b2be0)](https://www.mata.network/)

**SpaceDB Layer 1 — convergent collections.**

The default data tier, and the reason SpaceDB survives a partition-prone mesh:
data is modeled as **Y-CRDT** (via [`yrs`](https://crates.io/crates/yrs)), so
every write is locally available and merges conflict-free with no coordination.
Writing offline on a Starlink-partitioned home is a non-event, not an error.

Part of [SpaceDB](https://github.com/Remade-With-Rust/spacedb/blob/HEAD/README.md). Dual-licensed **MIT OR Apache-2.0**.

```toml
[dependencies]
spacedb-crdt = "0.7"
```

## The model

A `CrdtDoc` is a document with a typed field → CRDT-type mapping. Pick the CRDT
per field; the merge rule follows from the type.

```rust
use spacedb_crdt::CrdtDoc;

let laptop = CrdtDoc::new(1);   // actor id
let phone  = CrdtDoc::new(2);

laptop.set_register("display_name", &"Ada").unwrap();  // LWW-Register
laptop.increment("visits", 1);                          // PN-Counter
laptop.text_push("bio", "building on SpaceDB");         // Y.Text
laptop.set_add("tags", "rust");                         // OR-Set

// Sync: exchange state vectors, ship only the delta they imply.
let delta = laptop.encode_update_since(&phone.state_vector()).unwrap();
phone.apply_update(&delta).unwrap();

assert_eq!(phone.get_register::<String>("display_name").unwrap().as_deref(), Some("Ada"));
assert_eq!(phone.counter("visits"), 1);
```

> **Direct peer-to-peer only.** `encode_update_since` is safe between the two
> replicas doing the merge. Do **not** re-encode deltas through a third "relay"
> doc (A → relay → B): for some actor-id orderings — exactly the orderings
> hash-derived device ids produce — the relay recomputes the delta from its own
> re-ordered state and can silently **drop a record**. For relayed topologies,
> ship each replica's raw local update bytes (`take_local_updates`) through an
> append-only log and apply them verbatim and idempotently; a relay keeps a
> queryable copy by replaying the same log. The rustdoc on `encode_update_since`
> and `tests/relay.rs` carry the full story.

| CRDT type | Field API | Merge rule |
|---|---|---|
| LWW-Register | `set_register` / `get_register` / `remove_register` | last writer wins |
| PN-Counter | `increment` / `counter` | sum of per-actor increments |
| Y.Text | `text_push` / `text_insert` / `text_remove` / `text` | character-level intent preservation |
| OR-Set | `set_add` / `set_remove` / `set_contains` / `set_members` | add wins over concurrent remove |

## Reactive queries

```rust
use spacedb_crdt::CrdtDoc;
let doc = CrdtDoc::new(1);
let watcher = doc.watch();
// ... after any local or merged write:
if watcher.drain_changed() { /* re-render */ }
```

`ReactiveQuery::poll` gives the same thing with a derived value: it recomputes
only when the document revision moves.

## Encrypted persistence

`CrdtStore` writes documents into a [`spacedb-store`](https://github.com/Remade-With-Rust/spacedb/tree/HEAD/spacedb-store) engine
behind the `KeyProvider` AEAD boundary — `save`, `load`, `apply_remote`,
`contains`. `compact_updates` folds an update log into one minimal update so a
long-lived document doesn't grow without bound.

## The convergence property

*The same updates, applied in any order, produce the same state.* That is the
guarantee everything above this layer depends on, and it is proven — not
asserted — by the fuzzed suite in [`tests/convergence.rs`](https://github.com/Remade-With-Rust/spacedb/blob/HEAD/spacedb-crdt/tests/convergence.rs),
which shuffles update orderings across replicas and requires byte-identical
final state.

`ops_behind` and `estimated_state_size` expose honest lag / size, which
[`spacedb-replica`](https://github.com/Remade-With-Rust/spacedb/tree/HEAD/spacedb-replica) turns into a `Freshness` verdict.

## Open-core boundary

Depends on `yrs` and `spacedb-store` — never on a MATA crate.

## Added in 0.8.1

- `CrdtDoc::for_each_register` visits the registers whose field starts with a
  prefix and lends each field and its stored JSON text, in one transaction and
  without a copy or a second lookup.
- `CrdtDoc::with_register` lends one register's stored JSON text.

## Performance (0.7.2)

Measured on exact instruction counts (callgrind) with deterministic drivers
whose outputs did not change; release build, 0.7.1 -> 0.7.2:
`ir_crdt` 146.3M -> 130.8M (-10.6%), `ir_ops` 33.9M -> 29.7M (-12.7%), `ir_batch` 15.5M -> 14.2M (-8.4%).

- No yrs cleanup observer: it cloned three structures per transaction. Each mutation now finishes its own transaction (revision and update log exactly as before), and a mutation known to insert skips the state-vector comparison.
- `CrdtDoc::batch` runs many mutations in one yrs transaction; the batch driver does the ops driver's work in under half the instructions.
- Counter keys and values are written on the stack without the formatter.
- `counter()` and set membership are remembered until the document's revision changes.
- `encode_update_since` remembers its last answer (up to 256 KiB) for the same revision and peer state vector; new `state_vector_is` and `state_vector_into` compare or write the state vector without allocating.
- `CrdtStore` lends document ids as `&str` keys to the store.

## Performance (0.7.0)

Measured on exact instruction counts (callgrind) with this crate's
deterministic driver, `examples/ir_crdt.rs`; outputs unchanged by every change.
Release build, 0.6.0 -> 0.7.0: **199.8M -> 151.1M instructions (-24.4%)**.

- Remote updates are no longer encoded for the local-update log on apply -
  they are already in the log they came from. Local writes still log exactly
  the bytes they did.
- `CrdtDoc::new_unlogged` for replicas that never relay raw updates (sync by
  state vector or full state): their writes skip the log entirely.
- Stored strings are read borrowed (counters, registers, sets); counter keys,
  values and type names are formatted on the stack.
- `state_vector` is reused while the document is unchanged; a causal read
  takes one state-vector walk (`caught_up_state_vector`). New:
  `tagged_state_vector(tag)` returns `tag ‖ vector` in one allocation, for a
  sender that frames it.
- `CrdtStore` merges a loaded state straight out of the decrypted row, and
  `contains` is a presence check (no vault unlock, no decryption).

## Testing

The workspace defaults to `wasm32`; this crate is native. Test on your host
triple:

```bash
cargo test -p spacedb-crdt --target aarch64-apple-darwin   # or your host triple
```

Suites: `convergence.rs` (fuzzed), `fields.rs`, `reactive.rs`, `persistence.rs`,
`compact.rs`, `lag.rs`.

## License

MIT OR Apache-2.0, at your option. See [LICENSE-MIT](https://github.com/Remade-With-Rust/spacedb/blob/HEAD/LICENSE-MIT) and
[LICENSE-APACHE](https://github.com/Remade-With-Rust/spacedb/blob/HEAD/LICENSE-APACHE).
