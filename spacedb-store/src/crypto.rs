//! The AEAD value boundary — the zero-knowledge linchpin.
//!
//! SpaceDB stores **opaque ciphertext**; the engine never sees plaintext. This
//! module owns the crypto that makes that true, mirroring the shipped, audited
//! MATA `dek_manager` envelope:
//!
//! - Each **collection** has a random 32-byte **DEK** (data encryption key) that
//!   encrypts its rows.
//! - The DEK is **wrapped** (AES-256-GCM) under the owner's **vault key**, with
//!   the collection id bound as AAD so a wrapping cannot be relocated to another
//!   collection. Rotating the passphrase/vault key **re-wraps the DEK**, never
//!   the rows ([`rewrap_dek`]).
//! - Rows are sealed under the DEK with a fresh nonce and an AAD that binds the
//!   row's **location** — `table ‖ key ‖ schema_version` — so a ciphertext can't
//!   be moved to a different key, table, or format version ([`seal_row`] /
//!   [`open_row`]). This follows the `file_id ‖ chunk_index` precedent and ADR
//!   0006 S2 ("AAD binds the field, not just the record").
//!
//! ## The open-core seam: [`KeyProvider`]
//!
//! `spacedb-store` does the wrapping itself but never *owns* the vault key — it
//! asks for it through [`KeyProvider`], a trait an operator implements. The
//! shipped [`StaticKeyProvider`] is enough for a local/self-hosted developer (who
//! supplies a key derived from their passphrase); MATA's hosted product
//! implements it against the Home Computer's cold-on-boot / warm-TTL vault
//! coordinator, so a locked vault returns [`CryptoError::Cold`] and no row can be
//! read. The key is fetched per operation precisely so that cold-gating is
//! honoured mid-session rather than bypassed by a cached key.

use std::ops::Range;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{AesGcm, Key, Nonce, Tag};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::error::StoreError;

/// AES-256-GCM key length (the DEK and the vault key are both this size).
pub const KEY_LEN: usize = 32;
/// AES-256-GCM nonce length.
pub const NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag length (appended to ciphertext).
pub const TAG_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum CryptoError {
    /// The vault is locked — no key material is available. Callers surface this
    /// as "the user must unlock from a paired device" rather than an error.
    #[error("vault is cold; unlock required")]
    Cold,
    /// AES-GCM encryption or, more importantly, **decryption/verification**
    /// failed — corrupted ciphertext, a wrong key, or an AAD mismatch (a
    /// ciphertext presented at the wrong location).
    #[error("AEAD failure: {0}")]
    Aead(String),
    /// An unwrapped DEK was not exactly [`KEY_LEN`] bytes — a sign of corruption
    /// or a wrap produced by a different scheme.
    #[error("unwrapped DEK has wrong length: expected {KEY_LEN}, got {0}")]
    BadDekLength(usize),
    /// A sealed row was shorter than a bare nonce — truncated/corrupt.
    #[error("sealed row too short: {0} bytes")]
    ShortRow(usize),
}

impl From<CryptoError> for StoreError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Cold => StoreError::Cold,
            other => StoreError::Crypto(other.to_string()),
        }
    }
}

/// The seam through which an operator supplies the vault key.
///
/// Object-safe on purpose: a [`crate::Collection`] holds an `Arc<dyn KeyProvider>`
/// so the store is not generic over the provider. Implementations MUST return
/// [`CryptoError::Cold`] when no key is currently available, and SHOULD hand back
/// a [`Zeroizing`] copy so the key is wiped when the borrow ends.
pub trait KeyProvider: Send + Sync {
    /// The 32-byte vault key, or [`CryptoError::Cold`] if the vault is locked.
    fn vault_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError>;
}

/// A fixed-key provider. Suitable for a local/self-hosted developer who derives a
/// 32-byte key from their passphrase (e.g. Argon2id) and holds it for the
/// session. `cold()` models a locked vault for tests and for "no key yet" states.
#[derive(Clone)]
pub struct StaticKeyProvider {
    key: Option<[u8; KEY_LEN]>,
}

impl StaticKeyProvider {
    /// A warm provider that always yields `key`.
    pub fn new(key: [u8; KEY_LEN]) -> Self {
        Self { key: Some(key) }
    }

    /// A cold provider that always returns [`CryptoError::Cold`].
    pub fn cold() -> Self {
        Self { key: None }
    }
}

impl KeyProvider for StaticKeyProvider {
    fn vault_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        self.key.map(Zeroizing::new).ok_or(CryptoError::Cold)
    }
}

/// A service's store key kept in a file beside its database: read if present
/// (it must be exactly [`KEY_LEN`] bytes), else generated and written.
///
/// The file is created owner-only (`0600` on Unix) and with `create_new`.
/// Every service used to write it with the default mode and narrow it
/// afterwards, ignoring a failed narrowing, so the key was readable by every
/// local user in between, or for good; `create_new` also refuses a file or
/// link that appeared after the read failed.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_or_create_key_file(path: &std::path::Path) -> std::io::Result<[u8; KEY_LEN]> {
    use std::io::{Error, ErrorKind, Write as _};
    match std::fs::read(path) {
        Ok(bytes) => {
            return bytes.try_into().map_err(|b: Vec<u8>| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!("{} is corrupt: {} bytes, expected {KEY_LEN}", path.display(), b.len()),
                )
            })
        }
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        Err(_) => {}
    }
    let mut key = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut key);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(&key)?;
    f.sync_all()?;
    Ok(key)
}

/// A DEK encrypted under the vault key. The collection id it is bound to is the
/// key it is stored under (in the reserved `_dek_wrappings` table), and is passed
/// explicitly as AAD to [`unwrap_dek`] — it is not stored in the struct.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedDek {
    /// The nonce used to wrap the DEK.
    pub wrap_nonce: [u8; NONCE_LEN],
    /// The wrapped DEK: `AES-256-GCM(vault_key, dek, aad = collection_id)`.
    /// `KEY_LEN + TAG_LEN` bytes.
    pub wrap_ciphertext: Vec<u8>,
}

/// AES-256-GCM over the encrypt-only AES-256. GCM never runs the block
/// cipher backwards (CTR mode and the GHASH key both encrypt), so the full
/// `Aes256` that `aes_gcm::Aes256Gcm` uses built a decryption key schedule
/// on every construction (13 `aesimc` and a 240-byte copy on the AES-NI
/// path) that nothing ever read. Same block cipher, so the same ciphertexts,
/// tags and errors.
pub(crate) type RowCipher = AesGcm<aes_gcm::aes::Aes256Enc, U12>;

/// The AES-256-GCM instance for a key: the AES key schedule plus the GHASH
/// key, which is what every seal and open would otherwise rebuild.
pub(crate) fn cipher_for(key: &[u8; KEY_LEN]) -> RowCipher {
    RowCipher::new(Key::<RowCipher>::from_slice(key.as_slice()))
}

/// Generate a fresh random DEK and wrap it under `vault_key`, binding
/// `collection_id` as AAD. Returns the wrapping (to persist) and the raw DEK (to
/// use for the current operation, then drop — it zeroizes).
pub fn wrap_fresh_dek(
    vault_key: &[u8; KEY_LEN],
    collection_id: &str,
) -> Result<(WrappedDek, Zeroizing<[u8; KEY_LEN]>), CryptoError> {
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(dek.as_mut());

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = cipher_for(vault_key)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: dek.as_slice(),
                aad: collection_id.as_bytes(),
            },
        )
        .map_err(|e| CryptoError::Aead(format!("wrap: {e}")))?;

    Ok((
        WrappedDek {
            wrap_nonce: nonce,
            wrap_ciphertext: ciphertext,
        },
        dek,
    ))
}

/// Unwrap a DEK with `vault_key`, verifying it was bound to `collection_id`.
/// Fails with [`CryptoError::Aead`] on a wrong key, tampered bytes, or a
/// collection-id (AAD) mismatch.
pub fn unwrap_dek(
    vault_key: &[u8; KEY_LEN],
    collection_id: &str,
    wrapped: &WrappedDek,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    // The well-formed case decrypts straight into the zeroizing key array: no
    // heap plaintext, no copy out of it.
    if wrapped.wrap_ciphertext.len() == KEY_LEN + TAG_LEN {
        let (body, tag) = wrapped.wrap_ciphertext.split_at(KEY_LEN);
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        dek.copy_from_slice(body);
        cipher_for(vault_key)
            .decrypt_in_place_detached(
                Nonce::from_slice(&wrapped.wrap_nonce),
                collection_id.as_bytes(),
                &mut dek[..],
                Tag::from_slice(tag),
            )
            .map_err(|e| CryptoError::Aead(format!("unwrap: {e}")))?;
        return Ok(dek);
    }
    // Any other length: the original path, so it fails exactly as before.
    let plaintext = Zeroizing::new(
        cipher_for(vault_key)
            .decrypt(
                Nonce::from_slice(&wrapped.wrap_nonce),
                Payload {
                    msg: &wrapped.wrap_ciphertext,
                    aad: collection_id.as_bytes(),
                },
            )
            .map_err(|e| CryptoError::Aead(format!("unwrap: {e}")))?,
    );
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::BadDekLength(plaintext.len()));
    }
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    dek.copy_from_slice(&plaintext);
    Ok(dek)
}

/// Re-wrap an existing DEK from `old_vault_key` to `new_vault_key` — the
/// passphrase/vault-key **rotation** primitive. The DEK (and therefore every row
/// encrypted under it) is unchanged, so rotation costs one re-wrap per collection
/// rather than re-encrypting the data (ADR 0006 S3/S4).
pub fn rewrap_dek(
    old_vault_key: &[u8; KEY_LEN],
    new_vault_key: &[u8; KEY_LEN],
    collection_id: &str,
    wrapped: &WrappedDek,
) -> Result<WrappedDek, CryptoError> {
    let dek = unwrap_dek(old_vault_key, collection_id, wrapped)?;

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher_for(new_vault_key)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: dek.as_slice(),
                aad: collection_id.as_bytes(),
            },
        )
        .map_err(|e| CryptoError::Aead(format!("rewrap: {e}")))?;

    Ok(WrappedDek {
        wrap_nonce: nonce,
        wrap_ciphertext: ciphertext,
    })
}

/// The AAD that binds a row's ciphertext to its **location**:
/// `len(table) ‖ table ‖ len(key) ‖ key ‖ schema_version`. Length-prefixing makes
/// the boundary between `table` and `key` unambiguous, so no two distinct
/// locations can produce the same AAD.
fn row_aad(table: &str, key: &[u8], schema_version: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + table.len() + 4 + key.len() + 4);
    write_row_aad(&mut aad, table, key, schema_version);
    aad
}

/// Run `f` on the row AAD, assembled on the stack when it fits (any table name
/// and key under ~240 bytes together - every realistic row) instead of in a
/// fresh heap buffer on every get and put. Same bytes as [`row_aad`]. Short
/// AADs (most keys) use a 64-byte buffer: the buffer is zeroed first, and a
/// 256-byte zeroing on every row was measurable (store driver -30,045 Ir).
fn with_row_aad<R>(table: &str, key: &[u8], schema_version: u32, f: impl FnOnce(&[u8]) -> R) -> R {
    let len = 4 + table.len() + 4 + key.len() + 4;
    if len <= 64 {
        aad_on_stack::<64, R>(table, key, schema_version, len, f)
    } else if len <= 256 {
        aad_on_stack::<256, R>(table, key, schema_version, len, f)
    } else {
        f(&row_aad(table, key, schema_version))
    }
}

fn aad_on_stack<const N: usize, R>(
    table: &str,
    key: &[u8],
    schema_version: u32,
    len: usize,
    f: impl FnOnce(&[u8]) -> R,
) -> R {
    let mut buf = [0u8; N];
    let mut at = 0;
    for part in [
        &(table.len() as u32).to_be_bytes()[..],
        table.as_bytes(),
        &(key.len() as u32).to_be_bytes(),
        key,
        &schema_version.to_be_bytes(),
    ] {
        buf[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    f(&buf[..len])
}

fn write_row_aad(aad: &mut Vec<u8>, table: &str, key: &[u8], schema_version: u32) {
    aad.extend_from_slice(&(table.len() as u32).to_be_bytes());
    aad.extend_from_slice(table.as_bytes());
    aad.extend_from_slice(&(key.len() as u32).to_be_bytes());
    aad.extend_from_slice(key);
    aad.extend_from_slice(&schema_version.to_be_bytes());
}

/// Seal a row's plaintext under the collection `dek`, binding its location. The
/// returned bytes are `nonce ‖ ciphertext` — what the engine stores.
pub fn seal_row(
    dek: &[u8; KEY_LEN],
    table: &str,
    key: &[u8],
    schema_version: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut row = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    row.resize(NONCE_LEN, 0);
    row.extend_from_slice(plaintext);
    seal_row_in_place(dek, table, key, schema_version, &mut row)?;
    Ok(row)
}

/// [`seal_row`] without a second buffer: `row` arrives as `[0; NONCE_LEN] ‖
/// plaintext` and leaves as `nonce ‖ ciphertext ‖ tag` — the same bytes
/// [`seal_row`] returns (AES-GCM's combined output is `ciphertext ‖ tag`), so
/// the caller can lay the plaintext out after the nonce slot and never copy it.
pub(crate) fn seal_row_in_place(
    dek: &[u8; KEY_LEN],
    table: &str,
    key: &[u8],
    schema_version: u32,
    row: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    seal_row_in_place_with(&cipher_for(dek), table, key, schema_version, row)
}

/// [`seal_row_in_place`] with the DEK's cipher already built (a collection
/// keeps it across rows). Same bytes.
pub(crate) fn seal_row_in_place_with(
    cipher: &RowCipher,
    table: &str,
    key: &[u8],
    schema_version: u32,
    row: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    row[..NONCE_LEN].copy_from_slice(&nonce);
    let tag = with_row_aad(table, key, schema_version, |aad| {
        cipher.encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut row[NONCE_LEN..])
    })
    .map_err(|e| CryptoError::Aead(format!("seal: {e}")))?;
    row.extend_from_slice(&tag);
    Ok(())
}

/// Open a `nonce ‖ ciphertext` row sealed by [`seal_row`], verifying it was
/// sealed at exactly this `(table, key, schema_version)`. An AAD mismatch (a row
/// presented at the wrong location) fails as [`CryptoError::Aead`].
pub fn open_row(
    dek: &[u8; KEY_LEN],
    table: &str,
    key: &[u8],
    schema_version: u32,
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    // Not routed through `RowOpener`: for one row, moving a built cipher into a
    // struct costs more than it saves (measured +443K Ir over 1,400 gets).
    if sealed.len() < NONCE_LEN {
        return Err(CryptoError::ShortRow(sealed.len()));
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let aad = row_aad(table, key, schema_version);
    cipher_for(dek)
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| CryptoError::Aead(format!("open: {e}")))
}

/// [`open_row`] on a row the caller owns, with the DEK's cipher already built
/// (a collection keeps it): decrypts in place and returns where the plaintext
/// sits inside `sealed` (between the nonce and the tag), so a get decodes
/// straight out of the buffer the engine handed back instead of allocating a
/// plaintext copy. Same checks, same errors, same plaintext.
pub(crate) fn open_row_in_place_with(
    cipher: &RowCipher,
    table: &str,
    key: &[u8],
    schema_version: u32,
    sealed: &mut [u8],
) -> Result<Range<usize>, CryptoError> {
    with_row_aad(table, key, schema_version, |aad| open_in_place_with(cipher, aad, sealed))
}

fn open_in_place_with(
    cipher: &RowCipher,
    aad: &[u8],
    sealed: &mut [u8],
) -> Result<Range<usize>, CryptoError> {
    if sealed.len() < NONCE_LEN {
        return Err(CryptoError::ShortRow(sealed.len()));
    }
    if sealed.len() < NONCE_LEN + TAG_LEN {
        // What `decrypt` reports for a ciphertext shorter than its tag.
        return Err(CryptoError::Aead(format!("open: {}", aes_gcm::aead::Error)));
    }
    let (nonce, rest) = sealed.split_at_mut(NONCE_LEN);
    let body_len = rest.len() - TAG_LEN;
    let (body, tag) = rest.split_at_mut(body_len);
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, body, Tag::from_slice(tag))
        .map_err(|e| CryptoError::Aead(format!("open: {e}")))?;
    Ok(NONCE_LEN..NONCE_LEN + body_len)
}

/// [`open_row`] for many rows under one DEK — a range scan. Building the cipher
/// is the AES-256 key expansion plus the GHASH key, so a scan does it once
/// rather than once per row, and reuses one AAD buffer. Each row opens
/// byte-for-byte as [`open_row`] would open it.
pub(crate) struct RowOpener {
    cipher: RowCipher,
    aad: Vec<u8>,
}

impl RowOpener {
    /// An opener around the DEK's already-built cipher.
    pub(crate) fn from_cipher(cipher: RowCipher) -> Self {
        Self {
            cipher,
            aad: Vec::new(),
        }
    }

    /// Open `sealed` in place; see [`open_row_in_place`].
    pub(crate) fn open_in_place(
        &mut self,
        table: &str,
        key: &[u8],
        schema_version: u32,
        sealed: &mut [u8],
    ) -> Result<Range<usize>, CryptoError> {
        self.aad.clear();
        write_row_aad(&mut self.aad, table, key, schema_version);
        open_in_place_with(&self.cipher, &self.aad, sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VK_A: [u8; KEY_LEN] = [0xAA; KEY_LEN];
    const VK_B: [u8; KEY_LEN] = [0xBB; KEY_LEN];

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_key_file_is_created_owner_only_and_read_back() {
        let dir = std::env::temp_dir().join(format!("spacedb-keyfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.key");
        let _ = std::fs::remove_file(&path);
        let k = load_or_create_key_file(&path).unwrap();
        assert_eq!(load_or_create_key_file(&path).unwrap(), k, "the second open reads the first key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "created readable by others");
        }
        std::fs::write(&path, [1u8; 5]).unwrap();
        assert_eq!(load_or_create_key_file(&path).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_schedules_are_wiped_on_drop() {
        // Every cipher built here expands the vault key or a DEK into an AES
        // key schedule whose first two round keys are the key itself. aes
        // wipes it on drop only with its `zeroize` feature, and marks that
        // with `ZeroizeOnDrop`: without the feature this does not compile.
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<aes_gcm::aes::Aes256Enc>();
        wiped_on_drop::<aes_gcm::aes::Aes256>();
        // And the row cipher still works with the wiping on.
        let sealed = seal_row(&[0x33; KEY_LEN], "t", b"k", 1, b"secret").unwrap();
        assert_eq!(open_row(&[0x33; KEY_LEN], "t", b"k", 1, &sealed).unwrap(), b"secret");
    }

    #[test]
    fn encrypt_only_cipher_matches_aes256gcm() {
        // The row cipher must be AES-256-GCM bit for bit: same ciphertext and
        // tag as the crate's own Aes256Gcm, each opening what the other sealed.
        use aes_gcm::Aes256Gcm;
        for i in 0..96usize {
            let key: [u8; KEY_LEN] = std::array::from_fn(|j| (i * 131 + j * 17 + (i ^ j)) as u8);
            let nonce: [u8; NONCE_LEN] = std::array::from_fn(|j| (i * 7 + j * 29) as u8);
            let msg: Vec<u8> = (0..(i * 5) % 211).map(|j| (j * 13 + i) as u8).collect();
            let aad: Vec<u8> = (0..i % 37).map(|j| (j * 3 + 1) as u8).collect();
            let ours = cipher_for(&key);
            let theirs = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
            let payload = || Payload { msg: &msg, aad: &aad };
            let a = ours.encrypt(Nonce::from_slice(&nonce), payload()).unwrap();
            let b = theirs.encrypt(Nonce::from_slice(&nonce), payload()).unwrap();
            assert_eq!(a, b, "case {i}");
            let back = ours.decrypt(Nonce::from_slice(&nonce), Payload { msg: &b, aad: &aad }).unwrap();
            assert_eq!(back, msg, "case {i}");
            let mut bad = a.clone();
            bad[0] ^= 1;
            assert!(ours.decrypt(Nonce::from_slice(&nonce), Payload { msg: &bad, aad: &aad }).is_err());
            assert!(theirs.decrypt(Nonce::from_slice(&nonce), Payload { msg: &bad, aad: &aad }).is_err());
        }
    }

    #[test]
    fn stack_aad_matches_heap_aad_at_every_size() {
        // "people" + 12 framing bytes: keys of 46 / 47 and 238 / 239 bytes sit
        // on the 64- and 256-byte buffer edges.
        for key_len in [0, 1, 45, 46, 47, 100, 237, 238, 239, 400] {
            let key = vec![0x5A; key_len];
            let stack = with_row_aad("people", &key, 7, <[u8]>::to_vec);
            assert_eq!(stack, row_aad("people", &key, 7), "key length {key_len}");
        }
    }

    // --- DEK envelope ---

    #[test]
    fn wrap_then_unwrap_yields_same_dek() {
        let (w, dek) = wrap_fresh_dek(&VK_A, "people").unwrap();
        let dek2 = unwrap_dek(&VK_A, "people", &w).unwrap();
        assert_eq!(dek.as_slice(), dek2.as_slice());
    }

    #[test]
    fn fresh_dek_is_not_all_zero() {
        let (_w, dek) = wrap_fresh_dek(&VK_A, "c").unwrap();
        assert!(dek.iter().any(|b| *b != 0));
    }

    #[test]
    fn different_collections_get_different_deks() {
        let (_w1, d1) = wrap_fresh_dek(&VK_A, "c1").unwrap();
        let (_w2, d2) = wrap_fresh_dek(&VK_A, "c2").unwrap();
        assert_ne!(d1.as_slice(), d2.as_slice());
    }

    #[test]
    fn unwrap_with_wrong_vault_key_fails() {
        let (w, _dek) = wrap_fresh_dek(&VK_A, "c").unwrap();
        let err = unwrap_dek(&VK_B, "c", &w).unwrap_err();
        assert!(matches!(err, CryptoError::Aead(_)));
    }

    #[test]
    fn unwrap_with_wrong_collection_id_fails_on_aad() {
        let (w, _dek) = wrap_fresh_dek(&VK_A, "people").unwrap();
        let err = unwrap_dek(&VK_A, "passwords", &w).unwrap_err();
        assert!(matches!(err, CryptoError::Aead(_)));
    }

    #[test]
    fn tampered_wrap_ciphertext_fails() {
        let (mut w, _dek) = wrap_fresh_dek(&VK_A, "c").unwrap();
        w.wrap_ciphertext[0] ^= 0x01;
        let err = unwrap_dek(&VK_A, "c", &w).unwrap_err();
        assert!(matches!(err, CryptoError::Aead(_)));
    }

    #[test]
    fn rewrap_rotates_vault_key_without_changing_the_dek() {
        let (w_a, dek_a) = wrap_fresh_dek(&VK_A, "c").unwrap();
        let w_b = rewrap_dek(&VK_A, &VK_B, "c", &w_a).unwrap();
        // old key no longer opens the new wrapping
        assert!(unwrap_dek(&VK_A, "c", &w_b).is_err());
        // new key opens it to the SAME dek (so existing rows still decrypt)
        let dek_b = unwrap_dek(&VK_B, "c", &w_b).unwrap();
        assert_eq!(dek_a.as_slice(), dek_b.as_slice());
    }

    // --- row seal/open ---

    #[test]
    fn seal_then_open_round_trips() {
        let dek = [0x11; KEY_LEN];
        let sealed = seal_row(&dek, "people", b"alice", 1, b"payload").unwrap();
        assert!(!sealed
            .windows(b"payload".len())
            .any(|w| w == b"payload"), "engine bytes must be ciphertext");
        let opened = open_row(&dek, "people", b"alice", 1, &sealed).unwrap();
        assert_eq!(opened, b"payload");
    }

    #[test]
    fn row_with_wrong_dek_fails() {
        let sealed = seal_row(&[0x11; KEY_LEN], "t", b"k", 1, b"v").unwrap();
        let err = open_row(&[0x22; KEY_LEN], "t", b"k", 1, &sealed).unwrap_err();
        assert!(matches!(err, CryptoError::Aead(_)));
    }

    #[test]
    fn row_relocated_to_different_key_fails_on_aad() {
        let dek = [0x11; KEY_LEN];
        let sealed = seal_row(&dek, "t", b"key1", 1, b"v").unwrap();
        assert!(open_row(&dek, "t", b"key2", 1, &sealed).is_err());
    }

    #[test]
    fn row_relocated_to_different_table_fails_on_aad() {
        let dek = [0x11; KEY_LEN];
        let sealed = seal_row(&dek, "table_a", b"k", 1, b"v").unwrap();
        assert!(open_row(&dek, "table_b", b"k", 1, &sealed).is_err());
    }

    #[test]
    fn row_with_wrong_schema_version_fails_on_aad() {
        let dek = [0x11; KEY_LEN];
        let sealed = seal_row(&dek, "t", b"k", 1, b"v").unwrap();
        assert!(open_row(&dek, "t", b"k", 2, &sealed).is_err());
    }

    #[test]
    fn tampered_row_fails() {
        let dek = [0x11; KEY_LEN];
        let mut sealed = seal_row(&dek, "t", b"k", 1, b"v").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01; // flip a tag byte
        assert!(open_row(&dek, "t", b"k", 1, &sealed).is_err());
    }

    #[test]
    fn open_short_row_is_typed_error() {
        let err = open_row(&[0; KEY_LEN], "t", b"k", 1, &[0u8; 4]).unwrap_err();
        assert!(matches!(err, CryptoError::ShortRow(4)));
    }

    // --- key provider ---

    #[test]
    fn static_provider_warm_and_cold() {
        assert_eq!(StaticKeyProvider::new(VK_A).vault_key().unwrap().as_slice(), &VK_A);
        assert!(matches!(
            StaticKeyProvider::cold().vault_key().unwrap_err(),
            CryptoError::Cold
        ));
    }
}
