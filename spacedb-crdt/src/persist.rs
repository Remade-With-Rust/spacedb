//! [`CrdtStore`] — persisting convergent documents into the encrypted store.
//!
//! This is where Layer 1 (CRDT) meets Layer 0 (storage). Each document's CRDT
//! state is stored as the value of a row in an **encrypted** `spacedb-store`
//! [`Collection`] keyed by document id — so the on-disk bytes are AEAD ciphertext
//! the engine cannot read (the zero-knowledge posture holds for CRDT data too).
//!
//! The write path is the mission's loop made concrete: a local mutation applies
//! to the in-memory [`CrdtDoc`], and [`CrdtStore::save`] persists the new state in
//! **one M1 write transaction**. The incremental update to ship to peers comes
//! from the doc's own [`CrdtDoc::encode_update_since`] — the anti-entropy
//! primitive — and [`CrdtStore::apply_remote`] is the receive side
//! (load → merge → re-persist).
//!
//! **S2 stores a full state snapshot per save.** That is simple and correct; the
//! op-log + convergent compaction that avoids re-encoding the whole document on
//! every write is M2-S3.

use std::sync::Arc;

use spacedb_store::{Bytes, Collection, Durability, KeyProvider, KvEngine, WriteTx};

use crate::{CrdtDoc, CrdtResult};

/// The encrypted collection that holds `doc_id → CRDT-state` rows.
pub const CRDT_DOCS_COLLECTION: &str = "crdt_docs";

/// The schema version bound into each persisted row's AEAD (see `spacedb-store`).
const SCHEMA_VERSION: u32 = 1;

/// Persists [`CrdtDoc`]s into an encrypted `spacedb-store` collection. Engine-
/// agnostic like the underlying [`Collection`]: the methods take the engine and
/// open their own transactions.
pub struct CrdtStore {
    /// `Bytes`, not `Vec<u8>`: the stored rows are identical (postcard encodes
    /// both as `varint(len) ‖ bytes`), but a full document state round-trips as
    /// one copy instead of one serde call per byte.
    docs: Collection<String, Bytes>,
}

impl CrdtStore {
    /// Open (or first-time provision) the CRDT document collection on `engine`.
    pub fn open<E: KvEngine>(engine: &E, key_provider: Arc<dyn KeyProvider>) -> CrdtResult<Self> {
        let docs =
            Collection::open_or_create(engine, key_provider, CRDT_DOCS_COLLECTION, SCHEMA_VERSION)?;
        Ok(Self { docs })
    }

    /// Persist `doc`'s full CRDT state under `doc_id`, encrypted, in a single
    /// write transaction.
    pub fn save<E: KvEngine>(&self, engine: &E, doc_id: &str, doc: &CrdtDoc) -> CrdtResult<()> {
        let state = Bytes(doc.encode_full());
        let mut w = engine.begin_write(Durability::Immediate)?;
        // The id is lent as a `&str`: it encodes exactly as the `String` key.
        self.docs.put_by(&mut w, doc_id, &state)?;
        w.commit()?;
        Ok(())
    }

    /// Load the document stored under `doc_id` for replica `actor_id`. Returns a
    /// fresh empty document if nothing has been persisted there yet (local-first:
    /// you can always start writing).
    pub fn load<E: KvEngine>(
        &self,
        engine: &E,
        doc_id: &str,
        actor_id: u64,
    ) -> CrdtResult<CrdtDoc> {
        // The yrs document is made where `CrdtDoc::new` made it, before the
        // read, so its fresh client id is drawn at the same point.
        let mut fresh = Some(yrs::Doc::new());
        let r = engine.begin_read()?;
        // The state is merged straight out of the decrypted row - no copy of
        // it - in the transaction that creates the document's root map.
        let loaded = self.docs.get_with_by(&r, doc_id, |state| {
            let doc = fresh.take().expect("a row is read at most once");
            CrdtDoc::from_doc_with_state(doc, actor_id, state)
        })?;
        match loaded {
            Some(doc) => doc,
            None => {
                let doc = fresh.take().expect("no row was read");
                Ok(CrdtDoc::from_doc(doc, actor_id, true))
            }
        }
    }

    /// Receive side of anti-entropy: merge a remote `update` into the persisted
    /// document and re-persist it (load → merge → save). Returns the merged doc.
    pub fn apply_remote<E: KvEngine>(
        &self,
        engine: &E,
        doc_id: &str,
        actor_id: u64,
        update: &[u8],
    ) -> CrdtResult<CrdtDoc> {
        let doc = self.load(engine, doc_id, actor_id)?;
        doc.apply_update(update)?;
        self.save(engine, doc_id, &doc)?;
        Ok(doc)
    }

    /// Whether a document has been persisted under `doc_id`. A presence check:
    /// it neither needs the vault unlocked nor decrypts and decodes the state.
    pub fn contains<E: KvEngine>(&self, engine: &E, doc_id: &str) -> CrdtResult<bool> {
        let r = engine.begin_read()?;
        Ok(self.docs.contains_key_by(&r, doc_id)?)
    }
}
