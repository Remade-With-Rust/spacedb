//! Identities and signing — ECDSA P-256 (ES256), the curve mID uses.
//!
//! A [`Did`] is an opaque identifier (e.g. `did:mata:…`, `did:agent:…`); its
//! published verification key is resolved through the [`KeyDirectory`] seam, so
//! MATA can map `did:mata` via IAMHUMAN while a self-hoster uses the in-memory
//! directory. An [`Identity`] is a keypair: it signs (capabilities, sub-grants)
//! and publishes its SEC1 public key.
//!
//! [`KeyDirectory`]: crate::KeyDirectory

use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::{Mutex, OnceLock};

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{AccessError, AccessResult};

/// An identity reference: who an issuer/bearer is. Resolved to a key via the
/// directory.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Did(pub String);

impl From<&str> for Did {
    fn from(s: &str) -> Self {
        Did(s.to_string())
    }
}

impl From<String> for Did {
    fn from(s: String) -> Self {
        Did(s)
    }
}

impl std::fmt::Display for Did {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A P-256 keypair bound to a [`Did`]. Signs capabilities and sub-grants; its
/// public key is published to a directory for verifiers.
pub struct Identity {
    did: Did,
    signing_key: SigningKey,
    public_sec1: Vec<u8>,
}

impl Identity {
    /// Generate a fresh keypair for `did` using OS randomness.
    pub fn generate(did: impl Into<Did>) -> AccessResult<Self> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| AccessError::KeyGen(e.to_string()))?;
        let signing_key = SigningKey::from_bytes((&raw).into())
            .map_err(|e| AccessError::KeyGen(e.to_string()))?;
        let public_sec1 = signing_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        Ok(Self {
            did: did.into(),
            signing_key,
            public_sec1,
        })
    }

    /// This identity's DID.
    pub fn did(&self) -> &Did {
        &self.did
    }

    /// This identity's published SEC1 public key (compressed, 33 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public_sec1
    }

    /// Sign `message`, returning a DER-encoded ECDSA signature.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.signing_key.sign(message);
        signature.to_der().as_bytes().to_vec()
    }
}

/// Verify a DER signature `sig_der` over `message` against a SEC1 public key.
/// Returns `false` (not an error) on any parse or verification failure — a bad
/// signature is a [`Deny`](crate::Decision), not a system error.
pub(crate) fn verify_sec1(public_sec1: &[u8], message: &[u8], sig_der: &[u8]) -> bool {
    // The exact bytes of a recent success first: no hash at all.
    if recently_verified(public_sec1, message, sig_der) {
        return true;
    }
    // One BLAKE3 over (key, message, signature). The audit log keys its entries
    // by the message DIGEST instead (it has one already); the two id spaces are
    // distinct by their length prefixes and never look each other up.
    let id = message_verification_id(public_sec1, message, sig_der);
    if already_verified(&id) {
        remember_recent(public_sec1, message, sig_der);
        return true;
    }
    let ok = match parse_sec1(public_sec1) {
        Some(key) => verify_with_key(&key, message, sig_der),
        None => false,
    };
    if ok {
        remember_verified(id);
        remember_recent(public_sec1, message, sig_der);
    }
    ok
}

// ─── recent verified triples ─────────────────────────────────────────────────
//
// A request path re-checks the same few capability signatures over and over,
// and even a hit in the id set below pays a BLAKE3 of the whole triple (about
// four compressions) to find out. So the last few triples that verified are
// kept as their exact bytes, and a call matching one byte for byte is a success
// with no hash: equality with bytes that verified is a stronger proof than an
// equal BLAKE3 id. Only successes enter, a fixed number of slots each bounded
// in size, overwritten round-robin; a miss falls through to the id set.

/// Triples kept.
const RECENT_SLOTS: usize = 8;
/// A triple longer than this (key + message + signature) is not kept.
const RECENT_MAX_BYTES: usize = 512;

/// One verified triple: `bytes` is the key, then the message, then the
/// signature.
struct RecentTriple {
    key_len: usize,
    msg_len: usize,
    bytes: Vec<u8>,
}

impl RecentTriple {
    /// Exactly this triple: every length and every byte equal. The signature is
    /// compared first, since it is what differs between two grants by one key.
    fn is(&self, public_sec1: &[u8], message: &[u8], sig_der: &[u8]) -> bool {
        let (key, rest) = self.bytes.split_at(self.key_len);
        let (msg, sig) = rest.split_at(self.msg_len);
        sig == sig_der && msg == message && key == public_sec1
    }
}

struct Recent {
    triples: Vec<RecentTriple>,
    /// The slot the next success overwrites.
    next: usize,
}

static RECENT: Mutex<Recent> = Mutex::new(Recent {
    triples: Vec::new(),
    next: 0,
});

fn recently_verified(public_sec1: &[u8], message: &[u8], sig_der: &[u8]) -> bool {
    RECENT
        .lock()
        .map(|r| {
            r.triples
                .iter()
                .any(|t| t.is(public_sec1, message, sig_der))
        })
        .unwrap_or(false)
}

fn remember_recent(public_sec1: &[u8], message: &[u8], sig_der: &[u8]) {
    let total = public_sec1
        .len()
        .saturating_add(message.len())
        .saturating_add(sig_der.len());
    if total > RECENT_MAX_BYTES {
        return;
    }
    if let Ok(mut r) = RECENT.lock() {
        let at = r.next;
        r.next = (at + 1) % RECENT_SLOTS;
        if at == r.triples.len() {
            r.triples.push(RecentTriple {
                key_len: 0,
                msg_len: 0,
                bytes: Vec::with_capacity(total),
            });
        }
        let t = &mut r.triples[at];
        t.key_len = public_sec1.len();
        t.msg_len = message.len();
        t.bytes.clear();
        t.bytes.extend_from_slice(public_sec1);
        t.bytes.extend_from_slice(message);
        t.bytes.extend_from_slice(sig_der);
    }
}

// ─── verified-signature cache ────────────────────────────────────────────────
//
// Authorization re-verifies the same capability signatures on every request,
// and an audit log re-verifies every entry on every walk. A P-256 verify is a
// pair of scalar multiplications (~5M instructions); the cache check is one
// BLAKE3 of a few hundred bytes. The identity binds all three inputs, so only a
// BLAKE3 collision could make a different (key, message, signature) look
// verified. Only successes are kept: a bad signature is re-checked, and costs
// the same, every time. Bounded, and cleared when full.

const VERIFIED_CAP: usize = 4096;

/// The set's hasher takes 8 bytes of the id: a verification id is a BLAKE3
/// output, already uniform, so SipHash-ing it again bought nothing.
type VerifiedSet = HashSet<[u8; 32], BuildHasherDefault<IdHasher>>;

#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn write(&mut self, bytes: &[u8]) {
        // `[u8; 32]` hashes as its length (`write_usize`) then its bytes.
        let mut word = [0u8; 8];
        let n = bytes.len().min(8);
        word[..n].copy_from_slice(&bytes[..n]);
        self.0 ^= u64::from_le_bytes(word);
    }

    fn write_usize(&mut self, _len: usize) {}

    fn finish(&self) -> u64 {
        self.0
    }
}

fn verified() -> &'static Mutex<VerifiedSet> {
    static VERIFIED: OnceLock<Mutex<VerifiedSet>> = OnceLock::new();
    VERIFIED.get_or_init(Default::default)
}

/// The cache identity of one verification: the key, the message's BLAKE3 and
/// the signature, each length-prefixed so no two triples share an encoding.
pub(crate) fn verification_id(public_sec1: &[u8], message_digest: &[u8; 32], sig_der: &[u8]) -> [u8; 32] {
    let mut h = crate::blake3_portable::Hasher::new();
    h.update(&(public_sec1.len() as u64).to_le_bytes());
    h.update(public_sec1);
    h.update(message_digest);
    h.update(&(sig_der.len() as u64).to_le_bytes());
    h.update(sig_der);
    h.finalize()
}

/// The cache identity of a verification keyed by the message itself: the key,
/// the message and the signature, each length-prefixed. One hash where
/// [`verification_id`] needs the message hashed first.
pub(crate) fn message_verification_id(public_sec1: &[u8], message: &[u8], sig_der: &[u8]) -> [u8; 32] {
    let mut h = crate::blake3_portable::Hasher::new();
    h.update(&(public_sec1.len() as u64).to_le_bytes());
    h.update(public_sec1);
    h.update(&(message.len() as u64).to_le_bytes());
    h.update(message);
    h.update(&(sig_der.len() as u64).to_le_bytes());
    h.update(sig_der);
    h.finalize()
}

pub(crate) fn already_verified(id: &[u8; 32]) -> bool {
    verified().lock().map(|s| s.contains(id)).unwrap_or(false)
}

pub(crate) fn remember_verified(id: [u8; 32]) {
    if let Ok(mut s) = verified().lock() {
        if s.len() >= VERIFIED_CAP {
            s.clear();
        }
        s.insert(id);
    }
}

/// Parse a SEC1 public key, `None` if it is not a valid P-256 point. A
/// compressed key costs a point decompression (a field square root), so a caller
/// verifying many signatures under one key parses it once.
pub(crate) fn parse_sec1(public_sec1: &[u8]) -> Option<VerifyingKey> {
    VerifyingKey::from_sec1_bytes(public_sec1).ok()
}

/// [`verify_sec1`] against an already-parsed key.
pub(crate) fn verify_with_key(key: &VerifyingKey, message: &[u8], sig_der: &[u8]) -> bool {
    match Signature::from_der(sig_der) {
        Ok(signature) => key.verify(message, &signature).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod known_answer {
    use super::*;

    /// The recent-triple front cache never changes a decision: over a signed
    /// triple and every one-byte change, truncation and boundary shift of it
    /// (moving a byte between key and message, or message and signature),
    /// verify_sec1 agrees with a fresh parse and verify, asked twice and in
    /// both orders, and a good triple stays good after many others pass by.
    #[test]
    fn recent_triples_match_a_fresh_verify() {
        let key = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let pk = VerifyingKey::from(&key)
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        fn fresh(k: &[u8], m: &[u8], s: &[u8]) -> bool {
            parse_sec1(k).is_some_and(|key| verify_with_key(&key, m, s))
        }
        let mut cases: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = Vec::new();
        for n in 0..12u8 {
            let msg: Vec<u8> = (0..40 + n).map(|i| i ^ n).collect();
            let sig: Signature = key.sign(&msg);
            let sig = sig.to_der().as_bytes().to_vec();
            cases.push((pk.clone(), msg.clone(), sig.clone()));
            for at in [0, 1, msg.len() / 2, msg.len() - 1] {
                let mut m = msg.clone();
                m[at] ^= 1;
                cases.push((pk.clone(), m, sig.clone()));
            }
            for at in [0, 5, sig.len() - 1] {
                let mut s = sig.clone();
                s[at] ^= 0x80;
                cases.push((pk.clone(), msg.clone(), s));
            }
            let mut k = pk.clone();
            k[1] ^= 1;
            cases.push((k, msg.clone(), sig.clone()));
            // Boundary shifts: the same concatenated bytes, split differently.
            let mut m = msg.clone();
            m.insert(0, pk[pk.len() - 1]);
            cases.push((pk[..pk.len() - 1].to_vec(), m, sig.clone()));
            let mut m = msg.clone();
            m.push(sig[0]);
            cases.push((pk.clone(), m, sig[1..].to_vec()));
            cases.push((pk.clone(), msg[..msg.len() - 1].to_vec(), sig.clone()));
            cases.push((pk.clone(), msg.clone(), Vec::new()));
        }
        for _ in 0..2 {
            for (k, m, s) in cases.iter().chain(cases.iter().rev()) {
                assert_eq!(verify_sec1(k, m, s), fresh(k, m, s));
            }
        }
        // A triple too long to keep still verifies (through the id set).
        let long: Vec<u8> = vec![3u8; RECENT_MAX_BYTES];
        let sig: Signature = key.sign(&long);
        let sig = sig.to_der().as_bytes().to_vec();
        assert!(verify_sec1(&pk, &long, &sig));
        assert!(verify_sec1(&pk, &long, &sig));
        assert!(!recently_verified(&pk, &long, &sig));
    }

    /// RFC 6979 makes signing deterministic: this DER signature of a fixed
    /// message under a fixed key must never change, whatever the scalar
    /// multiplication underneath does (captured before the fixed-base table).
    #[test]
    fn signature_matches_the_captured_vector() {
        let key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let sig: Signature = key.sign(b"spacedb known answer");
        let der = sig.to_der();
        let hex: String = der.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, KNOWN_DER, "signature bytes moved");
        let vk = VerifyingKey::from(&key);
        assert!(vk.verify(b"spacedb known answer", &sig).is_ok());
    }

    const KNOWN_DER: &str = "3045022060a71d44070484f94957d81a9d3a4cdf04dea73e2a00f366957a4ce01c7c595502210098042e28c46549e0c7e4058aaede8154799df8f0e8de48ca9ce6c9f2d57d1569";
}
