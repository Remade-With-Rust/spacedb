//! [`Collection<K, V>`] — the encrypted typed table.
//!
//! A `Collection` is a [`crate::Table`] whose values are sealed under a
//! per-collection DEK ([`crate::crypto`]): the engine only ever stores
//! `nonce ‖ ciphertext`, so a host that holds the bytes (a replica on a
//! stranger's machine, in later milestones) stores something it cannot read.
//!
//! The DEK is wrapped under the vault key and persisted in the reserved
//! `_dek_wrappings` table; the `Collection` caches that **ciphertext** wrapping.
//! On every row operation it fetches the vault key through the [`KeyProvider`]
//! seam and unwraps the DEK — so a vault that locks mid-session (cold-gate)
//! immediately blocks reads and writes, rather than being bypassed by a cached
//! plaintext key.
//!
//! Keys are **not** encrypted (the engine needs them in the clear to index and
//! range-scan); only values are. Key privacy, where needed, is achieved by
//! hashing the key before it reaches the store (the ADR 0005 `blake3(rp_origin)`
//! pattern) — a caller concern, not this layer's.

use std::borrow::Cow;
use std::marker::PhantomData;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde::{de::DeserializeOwned, Serialize};

use crate::codec::{decode_value, decode_value_borrowed, encode_value_into, Bytes, KeyDecode, KeyEncode, KeyLend};
use crate::compress::{pack_value_in_place, unpack_value, unpack_value_into, Compression};

use crate::crypto::{
    cipher_for, open_row_in_place_with, seal_row_in_place_with, unwrap_dek, wrap_fresh_dek,
    KeyProvider, RowCipher, RowOpener, WrappedDek, NONCE_LEN, TAG_LEN,
};
use crate::engine::{Durability, KvEngine, Readable, WriteTx};
use crate::error::{StoreError, StoreResult};
use crate::table::Table;

/// The reserved table that stores each collection's wrapped DEK, keyed by
/// collection name. Collection names may not collide with reserved (`_`-prefixed)
/// tables.
pub const DEK_WRAPPINGS_TABLE: &str = "_dek_wrappings";

/// The reserved table recording each collection's sealed-value format, keyed by
/// collection name. **Absent entry = legacy**: the sealed plaintext is the
/// encoded value verbatim (every pre-v2 collection). Value `2` = prefixed: the
/// sealed plaintext is `format_byte ‖ payload` ([`crate::compress`]). The entry
/// is plaintext metadata; tampering with it can only make rows fail to decode
/// (an attacker with engine write access can already destroy ciphertext), never
/// leak or forge a value — decode failures are loud ([`StoreError::Compression`]).
pub const COLLECTION_FORMATS_TABLE: &str = "_collection_formats";

/// The `_collection_formats` value for a prefixed collection.
const VALUE_FORMAT_PREFIXED: u8 = 2;

/// How a collection's sealed plaintexts are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValueFormat {
    /// Pre-v2: the sealed plaintext is the encoded value, verbatim.
    Legacy,
    /// v2+: the sealed plaintext is `format_byte ‖ payload`; rows may be
    /// zstd-compressed per the collection's write [`Compression`] policy.
    Prefixed,
}

fn wrappings_table() -> Table<String, WrappedDek> {
    Table::new(DEK_WRAPPINGS_TABLE)
}

fn formats_table() -> Table<String, u8> {
    Table::new(COLLECTION_FORMATS_TABLE)
}

fn read_format(tx: &impl Readable, name: &str) -> StoreResult<ValueFormat> {
    Ok(match formats_table().get(tx, &name.to_string())? {
        Some(VALUE_FORMAT_PREFIXED) => ValueFormat::Prefixed,
        // An unknown format number would mean a newer binary wrote this
        // collection — but that binary also bumped `STORE_FORMAT_VERSION`, so
        // the `_meta` gate refuses the whole store before we get here. Treat
        // anything else as legacy rather than inventing a second gate.
        _ => ValueFormat::Legacy,
    })
}

/// An encrypted, typed collection. Rows are AEAD-sealed under a per-collection
/// DEK; see the module docs for the trust model.
pub struct Collection<K, V> {
    name: String,
    schema_version: u32,
    /// The DEK wrapped under the vault key — ciphertext, safe to hold in memory.
    wrapped_dek: WrappedDek,
    key_provider: Arc<dyn KeyProvider>,
    /// How this collection's sealed plaintexts are laid out (fixed at creation).
    format: ValueFormat,
    /// Write-side compression policy; reads always honor the per-row format
    /// byte, so this can differ between openers without stranding rows.
    compression: Compression,
    /// Capacity for the next sealed row's buffer: the unpacked size of the
    /// last row this handle sealed (nonce, format byte, value and tag),
    /// between [`ROW_CAPACITY_HINT`] and [`ROW_CAPACITY_CAP`]. Rows of one
    /// collection are usually alike in size, so a row past the fixed hint no
    /// longer regrows 256 -> 512 -> 1024 -> ... on every put. Only a capacity:
    /// it never changes a byte.
    row_hint: AtomicUsize,
    _types: PhantomData<fn() -> (K, V)>,
}

/// Initial capacity of a sealed row's buffer (nonce, format byte, a typical
/// encoded value and the tag). Larger rows still grow; `put_raw_owned` trims.
const ROW_CAPACITY_HINT: usize = 256;

/// The most a sealed row's buffer reserves up front from the last row's size,
/// so one huge value does not make every small row after it reserve as much.
const ROW_CAPACITY_CAP: usize = 64 * 1024;

impl<K, V> std::fmt::Debug for Collection<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omits the key provider and the wrapped DEK.
        f.debug_struct("Collection")
            .field("name", &self.name)
            .field("schema_version", &self.schema_version)
            .finish_non_exhaustive()
    }
}

impl<K, V> Collection<K, V>
where
    K: KeyEncode + KeyDecode,
    V: Serialize + DeserializeOwned,
{
    /// Open an **existing** collection with the default write [`Compression`].
    /// Errors with [`StoreError::CollectionNotFound`] if no DEK wrapping has
    /// been provisioned. The collection's sealed-value format (legacy vs
    /// prefixed) was fixed at creation and is read from `_collection_formats`.
    pub fn open<E: KvEngine>(
        engine: &E,
        key_provider: Arc<dyn KeyProvider>,
        name: impl Into<String>,
        schema_version: u32,
    ) -> StoreResult<Self> {
        Self::open_with(engine, key_provider, name, schema_version, Compression::default())
    }

    /// [`Collection::open`] with an explicit write [`Compression`] policy.
    /// The policy affects only what this handle writes (and only on prefixed
    /// collections); reads always honor each row's own format byte.
    pub fn open_with<E: KvEngine>(
        engine: &E,
        key_provider: Arc<dyn KeyProvider>,
        name: impl Into<String>,
        schema_version: u32,
        compression: Compression,
    ) -> StoreResult<Self> {
        let name = Self::checked_name(name)?;
        let r = engine.begin_read()?;
        let wrapped = wrappings_table()
            .get(&r, &name)?
            .ok_or_else(|| StoreError::CollectionNotFound(name.clone()))?;
        let format = read_format(&r, &name)?;
        Ok(Self::assemble(name, schema_version, wrapped, key_provider, format, compression))
    }

    /// Open a collection with the default write [`Compression`], provisioning a
    /// fresh DEK on first use. The check and the create happen in one write
    /// transaction, so a collection is never double-provisioned with
    /// conflicting DEKs by a concurrent opener. A collection **created** here
    /// is prefixed (v2): its rows may compress. An existing collection keeps
    /// the format it was created with.
    pub fn open_or_create<E: KvEngine>(
        engine: &E,
        key_provider: Arc<dyn KeyProvider>,
        name: impl Into<String>,
        schema_version: u32,
    ) -> StoreResult<Self> {
        Self::open_or_create_with(engine, key_provider, name, schema_version, Compression::default())
    }

    /// [`Collection::open_or_create`] with an explicit write [`Compression`]
    /// policy. Use [`Compression::Off`] for collections whose rows mix
    /// user-secret and attacker-influenced bytes (the length side-channel rule
    /// in [`crate::compress`]).
    pub fn open_or_create_with<E: KvEngine>(
        engine: &E,
        key_provider: Arc<dyn KeyProvider>,
        name: impl Into<String>,
        schema_version: u32,
        compression: Compression,
    ) -> StoreResult<Self> {
        let name = Self::checked_name(name)?;
        let table = wrappings_table();

        let mut w = engine.begin_write(Durability::Immediate)?;
        if let Some(existing) = table.get(&w, &name)? {
            // Already provisioned — nothing to write. Drop the txn (no commit).
            let format = read_format(&w, &name)?;
            drop(w);
            return Ok(Self::assemble(name, schema_version, existing, key_provider, format, compression));
        }

        // First use: generate + wrap a fresh DEK under the vault key, and stamp
        // the collection as prefixed — same transaction, so a crash can't leave
        // a collection whose format is ambiguous.
        let vault_key = key_provider.vault_key()?;
        let (wrapped, _dek) = wrap_fresh_dek(&vault_key, &name)?;
        table.put(&mut w, &name, &wrapped)?;
        formats_table().put(&mut w, &name, &VALUE_FORMAT_PREFIXED)?;
        w.commit()?;

        Ok(Self::assemble(
            name,
            schema_version,
            wrapped,
            key_provider,
            ValueFormat::Prefixed,
            compression,
        ))
    }

    fn assemble(
        name: String,
        schema_version: u32,
        wrapped_dek: WrappedDek,
        key_provider: Arc<dyn KeyProvider>,
        format: ValueFormat,
        compression: Compression,
    ) -> Self {
        Self {
            name,
            schema_version,
            wrapped_dek,
            key_provider,
            format,
            compression,
            row_hint: AtomicUsize::new(ROW_CAPACITY_HINT),
            _types: PhantomData,
        }
    }

    fn checked_name(name: impl Into<String>) -> StoreResult<String> {
        let name = name.into();
        if name.starts_with('_') {
            return Err(StoreError::ReservedName(name));
        }
        Ok(name)
    }

    /// The collection's name (its table name).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The schema version bound into every row's AAD.
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Fetch the vault key (cold-gated), unwrap this collection's DEK and lend
    /// its cipher to `f`. Done per operation, and nothing is kept afterwards, so
    /// a mid-session lock takes effect immediately and no key material outlives
    /// the operation that needed it.
    fn with_cipher<R>(&self, f: impl FnOnce(&RowCipher) -> StoreResult<R>) -> StoreResult<R> {
        let vault_key = self.key_provider.vault_key()?;
        let dek = unwrap_dek(&vault_key, &self.name, &self.wrapped_dek)?;
        f(&cipher_for(&dek))
    }

    /// The sealed row for `value`: `nonce ‖ AEAD(plaintext)`, where the
    /// plaintext is the encoded value verbatim for legacy collections and
    /// `format_byte ‖ payload` (compressing per policy) for prefixed ones. It is
    /// built in one buffer — encoded straight after the nonce slot, packed and
    /// sealed in place — so the value is never copied between stages.
    fn seal_value(&self, cipher: &RowCipher, key_bytes: &[u8], value: &V) -> StoreResult<Vec<u8>> {
        // Room for a typical row up front, so encoding does not grow the buffer
        // 12 -> 24 -> 48 -> ... through a chain of reallocations: the size of
        // the last row sealed here, or the fixed hint for the first.
        let mut row = Vec::with_capacity(self.row_hint.load(Ordering::Relaxed));
        row.resize(NONCE_LEN, 0);
        match self.format {
            ValueFormat::Legacy => {
                row = encode_value_into(value, row)?;
                self.note_row_len(row.len());
            }
            ValueFormat::Prefixed => {
                row.push(0); // the format byte's slot
                row = encode_value_into(value, row)?;
                // Recorded before packing: a compressed row is smaller, but
                // the next value has to be encoded in full first.
                self.note_row_len(row.len());
                pack_value_in_place(&mut row, NONCE_LEN, self.compression);
            }
        }
        seal_row_in_place_with(cipher, &self.name, key_bytes, self.schema_version, &mut row)?;
        Ok(row)
    }

    /// Remember an unpacked row of `len` bytes (nonce, format byte, value) as
    /// the next row's capacity, with room for the tag the seal appends.
    fn note_row_len(&self, len: usize) {
        let hint = (len + TAG_LEN).clamp(ROW_CAPACITY_HINT, ROW_CAPACITY_CAP);
        self.row_hint.store(hint, Ordering::Relaxed);
    }

    /// Decode a sealed-and-opened plaintext back into a value.
    fn value_from_plaintext(&self, plain: &[u8]) -> StoreResult<V> {
        match self.format {
            ValueFormat::Legacy => decode_value(plain),
            ValueFormat::Prefixed => decode_value(&unpack_value(plain)?),
        }
    }

    /// [`value_from_plaintext`](Self::value_from_plaintext) for a scan: a
    /// compressed row decompresses into `scratch`, reused row after row.
    fn value_from_plaintext_into(&self, plain: &[u8], scratch: &mut Vec<u8>) -> StoreResult<V> {
        match self.format {
            ValueFormat::Legacy => decode_value(plain),
            ValueFormat::Prefixed => decode_value(unpack_value_into(plain, scratch)?),
        }
    }

    /// Fetch and decrypt the value for `key`, or `None` if absent. A missing row
    /// returns `None` **without** touching the vault — only a present row requires
    /// an unlock to decrypt.
    pub fn get(&self, tx: &impl Readable, key: &K) -> StoreResult<Option<V>> {
        let key_bytes = key.encode();
        let mut sealed = match tx.get_raw(&self.name, &key_bytes)? {
            Some(bytes) => bytes,
            None => return Ok(None),
        };
        let plain = self.with_cipher(|cipher| {
            open_row_in_place_with(cipher, &self.name, &key_bytes, self.schema_version, &mut sealed)
                .map_err(StoreError::from)
        })?;
        Ok(Some(self.value_from_plaintext(&sealed[plain])?))
    }

    /// Encrypt and store `value` under `key`.
    pub fn put(&self, tx: &mut impl WriteTx, key: &K, value: &V) -> StoreResult<()> {
        self.put_by(tx, key, value)
    }

    /// [`put`](Self::put) with the key in any form that encodes like `K` (see
    /// [`contains_key_by`](Self::contains_key_by)).
    pub fn put_by<Q: KeyEncode + ?Sized>(&self, tx: &mut impl WriteTx, key: &Q, value: &V) -> StoreResult<()> {
        let key_bytes = key.encode();
        let sealed = self.with_cipher(|cipher| self.seal_value(cipher, &key_bytes, value))?;
        tx.put_raw_owned(&self.name, key_bytes, sealed)
    }

    /// Whether `key` holds a row. Reads only the engine - no vault key, no
    /// decryption and no copy of the row - since a row's presence is visible to
    /// the engine anyway.
    pub fn contains_key(&self, tx: &impl Readable, key: &K) -> StoreResult<bool> {
        self.contains_key_by(tx, key)
    }

    /// [`contains_key`](Self::contains_key) with the key given in any form that
    /// encodes like `K` (a `&str` for a `String` key, say), so a caller holding
    /// a borrowed id need not build an owned key to ask.
    pub fn contains_key_by<Q: KeyEncode + ?Sized>(&self, tx: &impl Readable, key: &Q) -> StoreResult<bool> {
        tx.contains_raw(&self.name, &key.encode())
    }

    /// Remove `key`. Returns `true` if a value was present. No key material is
    /// needed to delete a ciphertext row.
    pub fn delete(&self, tx: &mut impl WriteTx, key: &K) -> StoreResult<bool> {
        tx.delete_raw(&self.name, &key.encode())
    }

    /// Decrypt and return the `(key, value)` pairs in `[lo, hi)`, in ascending
    /// logical key order. The DEK is unwrapped once for the whole scan.
    pub fn range(&self, tx: &impl Readable, lo: &K, hi: &K) -> StoreResult<Vec<(K, V)>> {
        // The engine lends each row: the key is decoded from the borrow, the
        // sealed value is copied once into a buffer reused for the whole scan
        // (decryption is in place) and decoded from there. The DEK is unwrapped
        // on the first row, so an empty range never touches the vault.
        let mut out = Vec::new();
        let mut opener: Option<RowOpener> = None;
        let mut row: Vec<u8> = Vec::new();
        let mut scratch: Vec<u8> = Vec::new();
        tx.range_with(&self.name, &lo.encode(), &hi.encode(), &mut |key_bytes, sealed| {
            let opener = match &mut opener {
                Some(o) => o,
                None => opener.insert(self.with_cipher(|c| Ok(RowOpener::from_cipher(c.clone())))?),
            };
            row.clear();
            row.extend_from_slice(sealed);
            let plain = opener.open_in_place(&self.name, key_bytes, self.schema_version, &mut row)?;
            out.push((K::decode(key_bytes)?, self.value_from_plaintext_into(&row[plain], &mut scratch)?));
            Ok(())
        })?;
        Ok(out)
    }
}

impl<K: KeyEncode + KeyDecode + KeyLend> Collection<K, String> {
    /// Visit the rows in `[lo, hi)` in ascending logical key order, lending the
    /// key and the value to `f` instead of building an owned row for each.
    ///
    /// The rows, their order and every check are those of
    /// [`range`](Collection::range): the caller's transaction, one DEK unwrap on
    /// the first row (an empty range never touches the vault), and
    /// authentication, decompression, key decoding and the UTF-8 check on each
    /// row visited. The bounds may be any form that encodes like `K` (a
    /// `(&str, &str)` for a `(String, String)` key).
    ///
    /// `f` returns [`ControlFlow::Continue`] for the next row, or
    /// [`ControlFlow::Break`] with a value of the caller's (an early result, or
    /// its own error) to stop; that value comes back as `Ok(Break(value))` and no
    /// later row is read or checked. `Ok(Continue(()))` means every row was
    /// visited. `Err` is a failure of the scan itself; the rows before the bad
    /// one have already been visited, so discard what `f` gathered from them.
    ///
    /// `f` must not use `tx`: the engine may hold it for the whole scan.
    ///
    /// ```
    /// use std::ops::ControlFlow;
    /// use std::sync::Arc;
    /// use spacedb_store::{Collection, Durability, KvEngine, MemEngine, StaticKeyProvider, WriteTx};
    ///
    /// # fn main() -> spacedb_store::StoreResult<()> {
    /// let engine = MemEngine::new();
    /// let keys = Arc::new(StaticKeyProvider::new([7; 32]));
    /// let notes: Collection<(String, String), String> =
    ///     Collection::open_or_create(&engine, keys, "notes", 1)?;
    /// let mut w = engine.begin_write(Durability::Immediate)?;
    /// notes.put(&mut w, &("ann".into(), "1".into()), &"milk".into())?;
    /// notes.put(&mut w, &("ann".into(), "2".into()), &"bread".into())?;
    /// w.commit()?;
    ///
    /// let tx = engine.begin_read()?;
    /// let mut bytes = 0;
    /// let done: ControlFlow<()> = notes.for_each(&tx, &("ann", ""), &("ano", ""), |(_owner, _id), text| {
    ///     bytes += text.len();
    ///     ControlFlow::Continue(())
    /// })?;
    /// assert!(done.is_continue());
    /// assert_eq!(bytes, 9);
    /// # Ok(())
    /// # }
    /// ```
    pub fn for_each<T, L, H, B, F>(&self, tx: &T, lo: &L, hi: &H, mut f: F) -> StoreResult<ControlFlow<B>>
    where
        T: Readable,
        L: KeyEncode + ?Sized,
        H: KeyEncode + ?Sized,
        F: for<'r> FnMut(K::Ref<'r>, &'r str) -> ControlFlow<B>,
    {
        let mut opener: Option<RowOpener> = None;
        let mut row: Vec<u8> = Vec::new();
        let mut scratch: Vec<u8> = Vec::new();
        let mut stopped: Option<B> = None;
        let walked = tx.range_with(&self.name, &lo.encode(), &hi.encode(), &mut |key_bytes, sealed| {
            let opener = match &mut opener {
                Some(o) => o,
                None => opener.insert(self.with_cipher(|c| Ok(RowOpener::from_cipher(c.clone())))?),
            };
            row.clear();
            row.extend_from_slice(sealed);
            let plain = opener.open_in_place(&self.name, key_bytes, self.schema_version, &mut row)?;
            let key = K::lend(key_bytes)?;
            let encoded: &[u8] = match self.format {
                ValueFormat::Legacy => &row[plain],
                ValueFormat::Prefixed => unpack_value_into(&row[plain], &mut scratch)?,
            };
            match f(key, decode_value_borrowed(encoded)?) {
                ControlFlow::Continue(()) => Ok(()),
                ControlFlow::Break(b) => {
                    stopped = Some(b);
                    // Only an error stops the engine's walk; it is dropped below.
                    Err(StoreError::Engine(String::new()))
                }
            }
        });
        match stopped {
            Some(b) => Ok(ControlFlow::Break(b)),
            None => walked.map(ControlFlow::Continue),
        }
    }
}

impl<K: KeyEncode + KeyDecode> Collection<K, Bytes> {
    /// [`get`](Collection::get), lending the value to `f` straight out of the
    /// decrypted row instead of copying it into an owned [`Bytes`] first - for a
    /// caller that only reads it (a document state it merges, a blob it hashes).
    pub fn get_with<R>(
        &self,
        tx: &impl Readable,
        key: &K,
        f: impl FnOnce(&[u8]) -> R,
    ) -> StoreResult<Option<R>> {
        self.get_with_by(tx, key, f)
    }

    /// [`get_with`](Self::get_with) with the key in any form that encodes like
    /// `K` (see [`contains_key_by`](Self::contains_key_by)).
    pub fn get_with_by<Q: KeyEncode + ?Sized, R>(
        &self,
        tx: &impl Readable,
        key: &Q,
        f: impl FnOnce(&[u8]) -> R,
    ) -> StoreResult<Option<R>> {
        let key_bytes = key.encode();
        let mut sealed = match tx.get_raw(&self.name, &key_bytes)? {
            Some(bytes) => bytes,
            None => return Ok(None),
        };
        let plain = self.with_cipher(|cipher| {
            open_row_in_place_with(cipher, &self.name, &key_bytes, self.schema_version, &mut sealed)
                .map_err(StoreError::from)
        })?;
        let plain = &sealed[plain];
        let encoded = match self.format {
            ValueFormat::Legacy => Cow::Borrowed(plain),
            ValueFormat::Prefixed => unpack_value(plain)?,
        };
        let bytes: &[u8] = decode_value_borrowed(&encoded)?;
        Ok(Some(f(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode_value;
    use crate::crypto::StaticKeyProvider;
    use crate::MemEngine;

    /// The row-capacity hint follows the last row and only ever changes a
    /// capacity: rows of every size (below the fixed hint, past it, past the
    /// cap, alternating) store exactly `nonce ‖ format ‖ encoded ‖ tag` and
    /// read back as written, compressed or not.
    #[test]
    fn row_hint_changes_no_row() {
        let engine = MemEngine::new();
        let provider: Arc<dyn KeyProvider> = Arc::new(StaticKeyProvider::new([7; 32]));
        let sizes = [0usize, 10, 300, 70_000, 5, 1000, 1000, 200_000, 3, 240, 241, 4096];
        for compression in [Compression::Off, Compression::default()] {
            let name = format!("hint{}", matches!(compression, Compression::Off));
            let col: Collection<u64, Bytes> =
                Collection::open_or_create_with(&engine, provider.clone(), name.as_str(), 1, compression)
                    .unwrap();
            let values: Vec<Bytes> = sizes
                .iter()
                .enumerate()
                .map(|(i, &n)| Bytes((0..n).map(|j| ((i * 31 + j * 7) % 251) as u8).collect()))
                .collect();
            let mut w = engine.begin_write(Durability::Immediate).unwrap();
            for (i, v) in values.iter().enumerate() {
                col.put(&mut w, &(i as u64), v).unwrap();
                let hint = col.row_hint.load(Ordering::Relaxed);
                assert!((ROW_CAPACITY_HINT..=ROW_CAPACITY_CAP).contains(&hint));
                if compression == Compression::Off {
                    let stored = w.get_raw(&name, &(i as u64).encode()).unwrap().unwrap();
                    let encoded = encode_value(v).unwrap();
                    assert_eq!(stored.len(), NONCE_LEN + 1 + encoded.len() + TAG_LEN, "row {i}");
                }
            }
            w.commit().unwrap();
            let r = engine.begin_read().unwrap();
            for (i, v) in values.iter().enumerate() {
                assert_eq!(col.get(&r, &(i as u64)).unwrap().as_ref(), Some(v), "row {i}");
            }
        }
    }
}
