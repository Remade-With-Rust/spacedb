#![forbid(unsafe_code)]
//! # spacedb-store — SpaceDB Layer 0
//!
//! The per-node storage **primitive**: a typed, transactional, order-preserving
//! key/value store that everything else in SpaceDB rests on. Getting this small
//! and correct is the whole game — every layer above inherits its guarantees.
//!
//! ## What S1 ships
//!
//! - [`KvEngine`] — the engine seam, with two implementations that share
//!   identical transaction semantics: [`RedbEngine`] (durable) and [`MemEngine`]
//!   (in-memory, for tests).
//! - [`codec`] — a deterministic `postcard` value codec and an order-preserving
//!   key codec (`a < b ⟺ encode(a) < encode(b)`), each a verified bijection.
//! - [`Table`] — the typed `Table<K, V>` primitive that applies both codecs once
//!   so layers above never touch raw bytes.
//!
//! ## Guarantees
//!
//! - **Atomic multi-table writes.** One [`WriteTx`] spans many tables and commits
//!   all-or-nothing; dropping it rolls back.
//! - **Logical-order range scans**, courtesy of the order-preserving key codec.
//! - **Single-writer / snapshot reads**, identical across both engines.
//!
//! ## Open-core boundary
//!
//! `spacedb-store` is MIT and depends on **no** MATA crate. MATA-specific
//! capabilities (the vault key, identity, mesh replication, settlement) enter
//! later through *seams this crate defines* — e.g. the `KeyProvider` for the AEAD
//! boundary in S2 — which MATA implements in its proprietary hosted product. The
//! dependency arrow is MATA → SpaceDB, never the reverse.

// The portable BLAKE3 is always compiled so its tests run in every feature set;
// without `blake3-simd` it is the content hash.
#[cfg_attr(feature = "blake3-simd", allow(dead_code))]
mod blake3_portable;
mod error;
pub use error::{StoreError, StoreResult};

pub mod codec;
pub use codec::{
    decode_value, encode_value, prefix_successor, str_prefix_successor, Bytes, KeyDecode, KeyEncode,
    KeyLend,
};

pub mod engine;
pub use engine::{Durability, KvEngine, ReadTx, Readable, WriteTx};

pub mod mem_engine;
pub use mem_engine::MemEngine;

// Native-only: redb needs real file I/O. Wasm builds use `MemEngine`; the host
// environment persists snapshots (e.g. IndexedDB in a browser) via its own adapter.
#[cfg(not(target_arch = "wasm32"))]
pub mod redb_engine;
#[cfg(not(target_arch = "wasm32"))]
pub use redb_engine::RedbEngine;

pub mod table;
pub use table::Table;

pub mod crypto;
pub use crypto::{
    open_row, rewrap_dek, seal_row, unwrap_dek, wrap_fresh_dek, CryptoError, KeyProvider,
    StaticKeyProvider, WrappedDek, KEY_LEN, NONCE_LEN,
};
#[cfg(not(target_arch = "wasm32"))]
pub use crypto::load_or_create_key_file;

pub mod collection;
pub use collection::Collection;

pub mod compress;
pub use compress::{Compression, DEFAULT_COMPRESSION_LEVEL, DEFAULT_MIN_LEN, FORMAT_RAW, FORMAT_ZSTD};

pub mod meta;
pub use meta::{
    open_meta, open_meta_with, read_store_version, write_store_version, MetaStatus, Migration,
    STORE_FORMAT_VERSION,
};

pub mod extern_value;
pub use extern_value::{classify, content_hash, should_externalize, ExternRef, ValuePlacement};

/// Compiles the README's examples as doctests, so the documented API can never
/// drift from the real one. Not part of the public API, and not rendered into
/// the crate docs — it exists only under `cargo test --doc`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
