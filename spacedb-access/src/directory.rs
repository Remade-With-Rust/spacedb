//! The key-directory seam: DID → published verification key.
//!
//! This is the open-core boundary for identity. A verifier needs the issuer's
//! published key to check a capability's signature; how that key is discovered is
//! an operator concern. This crate ships [`MemKeyDirectory`]; MATA implements the
//! seam over its `did:mata` / IAMHUMAN directory (Supabase-hosted DID documents).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use crate::error::{AccessError, AccessResult};
use crate::identity::{Did, Identity};

/// Resolves a [`Did`] to its published SEC1 verification key.
pub trait KeyDirectory {
    /// The published key bytes for `did`, or `None` if the DID is unknown
    /// (an unknown issuer is a [`Deny`](crate::Decision), not an error).
    fn published_key(&self, did: &Did) -> AccessResult<Option<Vec<u8>>>;

    /// Whether `did`'s published key is exactly `key`. The default compares a
    /// copy from [`published_key`](Self::published_key); a directory holding
    /// the keys can compare in place.
    fn published_key_is(&self, did: &Did, key: &[u8]) -> AccessResult<bool> {
        Ok(self.published_key(did)?.as_deref() == Some(key))
    }

    /// A counter that changes whenever any published key changes, or `None` if
    /// the directory cannot say. A holder that verified under one generation
    /// may skip re-reading the key while the generation is unchanged.
    ///
    /// A holder is handed a directory per call and does not know which one it
    /// is, so a generation must never be equal to one another directory in the
    /// process reports: equal generations mean the same directory with no
    /// publish since.
    fn generation(&self) -> Option<u64> {
        None
    }
}

/// In-memory DID → key directory, for tests and single-machine use.
pub struct MemKeyDirectory {
    keys: RwLock<HashMap<Did, Vec<u8>>>,
    /// A fresh process-wide generation, taken at creation and on every
    /// publish; see [`KeyDirectory::generation`].
    generation: AtomicU64,
}

/// Every directory's generations come from this one counter, so no two
/// directories ever report the same generation. Per-directory counters
/// (each starting at 0) let a holder verified under one directory take another
/// at the same publish count for it, and allow without that directory knowing
/// the issuer, or holding a different key for it.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// A generation no directory has reported before.
fn fresh_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
}

impl Default for MemKeyDirectory {
    fn default() -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
            generation: AtomicU64::new(fresh_generation()),
        }
    }
}

impl MemKeyDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish an identity's DID → public key binding.
    pub fn publish(&self, identity: &Identity) -> AccessResult<()> {
        self.publish_key(identity.did().clone(), identity.public_key().to_vec())
    }

    /// Publish a raw DID → SEC1 key binding.
    pub fn publish_key(&self, did: Did, public_sec1: Vec<u8>) -> AccessResult<()> {
        self.keys
            .write()
            .map_err(|_| AccessError::Directory("lock poisoned".into()))?
            .insert(did, public_sec1);
        // After the insert: a reader that sees this generation sees the key.
        self.generation.store(fresh_generation(), Ordering::Release);
        Ok(())
    }
}

impl KeyDirectory for MemKeyDirectory {
    fn published_key(&self, did: &Did) -> AccessResult<Option<Vec<u8>>> {
        Ok(self
            .keys
            .read()
            .map_err(|_| AccessError::Directory("lock poisoned".into()))?
            .get(did)
            .cloned())
    }

    fn published_key_is(&self, did: &Did, key: &[u8]) -> AccessResult<bool> {
        Ok(self
            .keys
            .read()
            .map_err(|_| AccessError::Directory("lock poisoned".into()))?
            .get(did)
            .is_some_and(|k| k.as_slice() == key))
    }

    fn generation(&self) -> Option<u64> {
        Some(self.generation.load(Ordering::Acquire))
    }
}
