//! Content-addressed, Reed-Solomon erasure-coded snapshots — the foundation of
//! mesh durability.
//!
//! A **snapshot** is opaque bytes (in the real system, the AEAD-sealed state of a
//! dataset — already ciphertext, so erasure operates on ciphertext and every
//! shard is unreadable to whoever holds it). [`encode_snapshot`] splits it into
//! `k` data shards and adds `parity` parity shards (`n = k + parity` total); any
//! **`k` of the `n`** shards reconstruct the original, so up to `parity` shards
//! can be lost. [`reconstruct_snapshot`] rebuilds from the survivors and verifies
//! every byte against the [`Manifest`].
//!
//! The manifest is the small, durable description of how to rebuild: the
//! snapshot's BLAKE3 hash and length, the `(k, parity)` parameters, the shard
//! length, and each shard's BLAKE3 hash. Shards are content-addressed, so a
//! corrupt or tampered shard is detected (by hash) *before* it can poison
//! reconstruction, and the rebuilt snapshot is itself hash-verified.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::error::{DurabilityError, DurabilityResult};

/// Maximum total shards for the GF(2^8) Reed-Solomon field.
const MAX_TOTAL_SHARDS: usize = 256;

pub(crate) fn content_hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// One erasure-coded shard: its position in the code and its bytes (a ciphertext
/// fragment). Stored on a host, which cannot read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shard {
    /// Position in the code, `0..n` (data shards first, then parity).
    pub index: u16,
    /// The shard bytes (all shards in a snapshot share the same length).
    pub bytes: Vec<u8>,
}

/// A manifest's reference to one shard: its index and content hash. This is how a
/// provided shard is verified before use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardRef {
    pub index: u16,
    pub hash: [u8; 32],
}

/// The durable description of an erasure-coded snapshot — everything needed to
/// verify and reconstruct it from a sufficient subset of shards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// BLAKE3 hash of the original snapshot bytes.
    pub snapshot_hash: [u8; 32],
    /// Length of the original snapshot in bytes (shards are zero-padded to a
    /// multiple of the shard length; this is the truncation point on rebuild).
    pub snapshot_len: u64,
    /// `k` — the number of data shards; also the number required to reconstruct.
    pub data_shards: u16,
    /// `n - k` — the number of parity shards; also the number of losses tolerated.
    pub parity_shards: u16,
    /// The length of every shard in bytes.
    pub shard_len: u64,
    /// One reference per shard, ordered by index (`0..n`).
    pub shards: Vec<ShardRef>,
}

impl Manifest {
    /// Total shards `n = k + parity`.
    pub fn total_shards(&self) -> usize {
        self.data_shards as usize + self.parity_shards as usize
    }

    /// Shards required to reconstruct (`k`).
    pub fn shards_needed(&self) -> usize {
        self.data_shards as usize
    }

    /// How many shard losses can be tolerated (`n - k = parity`).
    pub fn fault_tolerance(&self) -> usize {
        self.parity_shards as usize
    }

    /// Check the manifest holds exactly one ref per shard, in index order
    /// (`shards[i].index == i` for `i` in `0..n`): the shape
    /// [`encode_snapshot`] writes and that health and repair count and index
    /// by. A manifest read back from storage or built by hand may not.
    pub(crate) fn check_shape(&self) -> DurabilityResult<()> {
        let total = self.total_shards();
        if self.shards.len() != total {
            return Err(DurabilityError::Manifest(format!(
                "{} shard refs for {total} shards",
                self.shards.len()
            )));
        }
        for (position, shard_ref) in self.shards.iter().enumerate() {
            if shard_ref.index as usize != position {
                return Err(DurabilityError::Manifest(format!(
                    "shard ref {position} names shard {}",
                    shard_ref.index
                )));
            }
        }
        Ok(())
    }

    /// Serialize the manifest (postcard).
    pub fn encode(&self) -> DurabilityResult<Vec<u8>> {
        postcard::to_allocvec(self).map_err(|e| DurabilityError::Manifest(e.to_string()))
    }

    /// Deserialize a manifest (postcard).
    pub fn decode(bytes: &[u8]) -> DurabilityResult<Self> {
        postcard::from_bytes(bytes).map_err(|e| DurabilityError::Manifest(e.to_string()))
    }
}

/// One geometry's coder, with the decode plans built for it so far.
struct Geometry {
    key: (usize, usize),
    coder: Arc<rusty_erasure::Coder>,
    /// Decode plans by present-shard mask (bit `i` set = shard `i` present).
    /// A plan is a pure function of the coder and the mask: its survivors are
    /// the first `k` present shards and its rebuild set is the missing data
    /// shards, both read off the mask. Kept beside the coder whose kernel
    /// set built the tables (table formats are kernel-private).
    plans: HashMap<[u64; 4], Arc<rusty_erasure::DecodePlan>>,
    /// Decode coefficients held by `plans` (each expands to a 32-byte table at
    /// most), bounding the memory a geometry's plans can take.
    plan_coeffs: usize,
}

/// Built coders by `(data_shards, parity_shards)`, searched in order: a fleet
/// uses one to three geometries and the list is capped at 16, so a linear scan
/// of two-word keys beats hashing the key (SipHash) on every encode and
/// rebuild.
type CoderCache = Vec<Geometry>;

/// Plans kept per geometry before they are dropped and rebuilt on demand.
const MAX_PLANS: usize = 64;
/// Decode coefficients kept per geometry (16 Ki x 32-byte tables = 512 KiB).
const MAX_PLAN_COEFFS: usize = 16 * 1024;

/// Run `f` on the cache entry for a geometry, building its coder on a miss.
fn with_geometry<R>(
    data_shards: usize,
    parity_shards: usize,
    f: impl FnOnce(&mut Geometry) -> DurabilityResult<R>,
) -> DurabilityResult<R> {
    static CODERS: OnceLock<Mutex<CoderCache>> = OnceLock::new();
    let mut coders = CODERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let key = (data_shards, parity_shards);
    if let Some(geometry) = coders.iter_mut().find(|g| g.key == key) {
        return f(geometry);
    }
    let matrix = rusty_erasure::compat::reed_solomon_erasure_matrix(data_shards, parity_shards)
        .map_err(|e| DurabilityError::Erasure(e.to_string()))?;
    let coder = Arc::new(
        rusty_erasure::coder(matrix).map_err(|e| DurabilityError::Erasure(e.to_string()))?,
    );
    if coders.len() >= 16 {
        coders.clear();
    }
    coders.push(Geometry {
        key,
        coder,
        plans: HashMap::new(),
        plan_coeffs: 0,
    });
    let last = coders.len() - 1;
    f(&mut coders[last])
}

/// The coder for a `(data_shards, parity_shards)` geometry, built once per
/// process. Building one constructs the encode matrix (a GF(2^8) inversion)
/// and expands its multiplication tables — work that depends only on the
/// geometry, yet ran on every encode and every reconstruct. A fleet uses one or
/// two geometries, so the cache stays tiny; it is capped regardless.
///
/// The klauspost-construction matrix keeps this byte-compatible (both
/// directions) with the `reed-solomon-erasure` crate that produced every shard
/// written before the rusty_erasure migration — same field (GF(2^8)/0x11d),
/// same parity bytes, no wire-format break.
fn coder_for(
    data_shards: usize,
    parity_shards: usize,
) -> DurabilityResult<Arc<rusty_erasure::Coder>> {
    with_geometry(data_shards, parity_shards, |g| Ok(Arc::clone(&g.coder)))
}

/// The coder and the decode plan for rebuilding the missing data shards
/// `rebuild` from `slots`. `Coder::recover` re-derived the plan (survivor
/// selection, submatrix inversion, coefficient rows, table expansion, half a
/// dozen allocations) on every call, though it depends only on the geometry
/// and which slots are present; a repair sweep after one home dies repeats
/// the same pattern for every snapshot.
///
/// `slots` holds `k + p` entries, at least `k` present and all one length,
/// and `rebuild` is exactly the empty data slots in ascending order - what
/// `reconstruct_snapshot` has already checked - so `decode_plan`'s checks pass
/// as `recover`'s did, and any matrix error it returns is the one `recover`
/// returned for the same survivors.
fn decode_plan_for(
    data_shards: usize,
    parity_shards: usize,
    slots: &[Option<&[u8]>],
    rebuild: &[usize],
) -> DurabilityResult<(Arc<rusty_erasure::Coder>, Arc<rusty_erasure::DecodePlan>)> {
    with_geometry(data_shards, parity_shards, |g| {
        // The coder exists, so `k + p <= 256` and the mask has room for
        // every slot.
        let mut mask = [0u64; 4];
        for (i, slot) in slots.iter().enumerate() {
            if slot.is_some() {
                if let Some(word) = mask.get_mut(i / 64) {
                    *word |= 1u64 << (i % 64);
                }
            }
        }
        if let Some(plan) = g.plans.get(&mask) {
            return Ok((Arc::clone(&g.coder), Arc::clone(plan)));
        }
        let present: Vec<bool> = slots.iter().map(Option::is_some).collect();
        let plan = Arc::new(
            g.coder
                .decode_plan(&present, rebuild)
                .map_err(|e| DurabilityError::Erasure(e.to_string()))?,
        );
        let cost = rebuild.len() * data_shards;
        if cost <= MAX_PLAN_COEFFS {
            if g.plans.len() >= MAX_PLANS || g.plan_coeffs + cost > MAX_PLAN_COEFFS {
                g.plans.clear();
                g.plan_coeffs = 0;
            }
            g.plans.insert(mask, Arc::clone(&plan));
            g.plan_coeffs += cost;
        }
        Ok((Arc::clone(&g.coder), plan))
    })
}

/// The parameter checks every encode runs first, in this order and with these
/// messages. Returns `n = data_shards + parity_shards`.
fn check_params(data_shards: usize, parity_shards: usize) -> DurabilityResult<usize> {
    if data_shards < 1 {
        return Err(DurabilityError::InvalidParams("need at least 1 data shard".into()));
    }
    if parity_shards < 1 {
        return Err(DurabilityError::InvalidParams(
            "need at least 1 parity shard (no redundancy otherwise)".into(),
        ));
    }
    let total = data_shards + parity_shards;
    if total > MAX_TOTAL_SHARDS {
        return Err(DurabilityError::InvalidParams(format!(
            "data + parity = {total} exceeds the {MAX_TOTAL_SHARDS}-shard limit"
        )));
    }
    Ok(total)
}

/// Data shard `i` of `snapshot`: its slice, zero-padded to `shard_len`.
#[inline]
fn data_shard(snapshot: &[u8], i: usize, shard_len: usize) -> Vec<u8> {
    // Copy this shard's slice of the snapshot, then zero only the padding
    // (was: zero the whole shard, then overwrite all but the padding).
    let snapshot_len = snapshot.len();
    let mut shard = Vec::with_capacity(shard_len);
    let start = (i * shard_len).min(snapshot_len);
    let end = (start + shard_len).min(snapshot_len);
    shard.extend_from_slice(&snapshot[start..end]);
    shard.resize(shard_len, 0);
    shard
}

/// Erasure-code `snapshot` into `data_shards` data + `parity_shards` parity
/// shards, returning the [`Manifest`] and the `n` shards. Any `data_shards` of
/// them reconstruct the original.
pub fn encode_snapshot(
    snapshot: &[u8],
    data_shards: usize,
    parity_shards: usize,
) -> DurabilityResult<(Manifest, Vec<Shard>)> {
    let total = check_params(data_shards, parity_shards)?;

    let coder = coder_for(data_shards, parity_shards)?;

    let snapshot_len = snapshot.len();
    // Every shard is the same length; the data is split across `k` shards and
    // zero-padded. At least 1 byte so the codec has something to work on.
    let shard_len = snapshot_len.div_ceil(data_shards).max(1);

    // Built as the output `Shard`s from the start: re-collecting a
    // `Vec<Vec<u8>>` into `Vec<Shard>` (a larger element) could not reuse
    // the allocation and moved every buffer.
    let mut out_shards: Vec<Shard> = Vec::with_capacity(total);
    for i in 0..data_shards {
        out_shards.push(Shard {
            index: i as u16,
            bytes: data_shard(snapshot, i, shard_len),
        });
    }
    for i in data_shards..total {
        out_shards.push(Shard {
            index: i as u16,
            bytes: vec![0u8; shard_len],
        });
    }

    {
        let (data, parity) = out_shards.split_at_mut(data_shards);
        let data_refs: Vec<&[u8]> = data.iter().map(|s| s.bytes.as_slice()).collect();
        let mut parity_refs: Vec<&mut [u8]> =
            parity.iter_mut().map(|s| s.bytes.as_mut_slice()).collect();
        coder
            .encode(&data_refs, &mut parity_refs)
            .map_err(|e| DurabilityError::Erasure(e.to_string()))?;
    }

    let shard_refs: Vec<ShardRef> = out_shards
        .iter()
        .map(|s| ShardRef {
            index: s.index,
            hash: content_hash(&s.bytes),
        })
        .collect();

    let manifest = Manifest {
        snapshot_hash: content_hash(snapshot),
        snapshot_len: snapshot_len as u64,
        data_shards: data_shards as u16,
        parity_shards: parity_shards as u16,
        shard_len: shard_len as u64,
        shards: shard_refs,
    };

    Ok((manifest, out_shards))
}

/// Regenerate only the shards `wanted` names, exactly as [`encode_snapshot`]
/// would produce them for the same `(snapshot, data_shards, parity_shards)`.
///
/// Returns `(hashes, bytes)`, each `n` long: slot `i` holds shard `i`'s content
/// hash and bytes when `i` is in `wanted`, and `[0; 32]` / an empty `Vec`
/// otherwise (indices `>= n` in `wanted` are ignored). Repair uses this: it
/// needs the one or two shards a dead home held, and the full encode copied
/// every data shard, encoded every parity row and hashed all `n` shards plus
/// the snapshot to hand them over.
///
/// Same checks first, same errors: the parameter checks, then the coder. A
/// wanted data shard is the same slice plus padding `encode_snapshot` builds;
/// parity (only when a parity shard is wanted) comes from the same coder over
/// the same data bytes, the complete data shards borrowed straight from the
/// snapshot. `Coder::encode` only fails on shard counts or lengths, which are
/// right by construction, so skipping it when no parity is wanted hides no
/// error.
pub(crate) fn regenerate_shards(
    snapshot: &[u8],
    data_shards: usize,
    parity_shards: usize,
    wanted: &[u16],
) -> DurabilityResult<(Vec<[u8; 32]>, Vec<Vec<u8>>)> {
    let total = check_params(data_shards, parity_shards)?;
    let coder = coder_for(data_shards, parity_shards)?;

    let snapshot_len = snapshot.len();
    let shard_len = snapshot_len.div_ceil(data_shards).max(1);

    let mut want = vec![false; total];
    for &index in wanted {
        if let Some(w) = want.get_mut(index as usize) {
            *w = true;
        }
    }

    let mut bytes: Vec<Vec<u8>> = vec![Vec::new(); total];
    for (i, slot) in bytes.iter_mut().enumerate().take(data_shards) {
        if want[i] {
            *slot = data_shard(snapshot, i, shard_len);
        }
    }
    if want[data_shards..].contains(&true) {
        // Shards wholly inside the snapshot are borrowed; only the tail ones
        // that need padding are copied.
        let full = (snapshot_len / shard_len).min(data_shards);
        let padded: Vec<Vec<u8>> = (full..data_shards)
            .map(|i| data_shard(snapshot, i, shard_len))
            .collect();
        let data_refs: Vec<&[u8]> = snapshot[..full * shard_len]
            .chunks_exact(shard_len)
            .chain(padded.iter().map(|s| s.as_slice()))
            .collect();
        let mut parity: Vec<Vec<u8>> = (0..parity_shards).map(|_| vec![0u8; shard_len]).collect();
        {
            let mut parity_refs: Vec<&mut [u8]> =
                parity.iter_mut().map(|s| s.as_mut_slice()).collect();
            coder
                .encode(&data_refs, &mut parity_refs)
                .map_err(|e| DurabilityError::Erasure(e.to_string()))?;
        }
        for (j, shard) in parity.into_iter().enumerate() {
            if want[data_shards + j] {
                bytes[data_shards + j] = shard;
            }
        }
    }

    let mut hashes = vec![[0u8; 32]; total];
    for ((hash, shard), &w) in hashes.iter_mut().zip(&bytes).zip(&want) {
        if w {
            *hash = content_hash(shard);
        }
    }
    Ok((hashes, bytes))
}

/// Reconstruct the original snapshot from `available` shards, using `manifest`.
/// Every provided shard is verified against the manifest (a tampered shard is
/// rejected before use), and the rebuilt snapshot is hash-verified. Errors with
/// [`DurabilityError::InsufficientShards`] if fewer than `k` distinct valid
/// shards are present.
pub fn reconstruct_snapshot(
    manifest: &Manifest,
    available: &[Shard],
) -> DurabilityResult<Vec<u8>> {
    let k = manifest.data_shards as usize;
    let total = manifest.total_shards();
    let shard_len = manifest.shard_len as usize;

    // Borrowed, not cloned: every shard is read in place, so the only copy of
    // the data is the snapshot assembled at the end.
    let mut slots: Vec<Option<&[u8]>> = vec![None; total];
    let mut have = 0usize;

    for shard in available {
        let index = shard.index as usize;
        if index >= total {
            return Err(DurabilityError::InvalidParams(format!(
                "shard index {index} is out of range for {total} shards"
            )));
        }
        if shard.bytes.len() != shard_len {
            return Err(DurabilityError::InvalidParams(format!(
                "shard {index} has length {} (expected {shard_len})",
                shard.bytes.len()
            )));
        }
        let expected = manifest
            .shards
            .get(index)
            .filter(|r| r.index as usize == index)
            .or_else(|| manifest.shards.iter().find(|r| r.index as usize == index))
            .ok_or_else(|| DurabilityError::Manifest(format!("no ref for shard {index}")))?;
        if content_hash(&shard.bytes) != expected.hash {
            return Err(DurabilityError::ShardHashMismatch { index: shard.index });
        }
        if slots[index].is_none() {
            have += 1;
        }
        slots[index] = Some(&shard.bytes);
    }

    if have < k {
        return Err(DurabilityError::InsufficientShards { have, need: k });
    }

    // Only missing DATA shards need rebuilding — the snapshot is assembled
    // from the first `k` slots; parity is never read again here.
    let rebuild: Vec<usize> = (0..k).filter(|&i| slots[i].is_none()).collect();

    // Lay the snapshot out once: present data shards copied in, a zeroed run
    // for each missing one - which the coder then rebuilds IN PLACE, so a
    // rebuilt shard is never staged in a scratch buffer and copied again.
    let mut snapshot = Vec::with_capacity(k * shard_len);
    for slot in slots.iter().take(k) {
        match slot {
            Some(bytes) => snapshot.extend_from_slice(bytes),
            None => snapshot.resize(snapshot.len() + shard_len, 0),
        }
    }
    if !rebuild.is_empty() {
        // `rebuild` lists exactly the empty data slots in ascending order, which
        // is the order these runs come out in.
        let mut out: Vec<&mut [u8]> = snapshot
            .chunks_exact_mut(shard_len)
            .enumerate()
            .filter(|(i, _)| slots[*i].is_none())
            .map(|(_, run)| run)
            .collect();
        let (coder, plan) =
            decode_plan_for(k, manifest.parity_shards as usize, &slots, &rebuild)?;
        coder
            .recover_with(&plan, &slots, &mut out)
            .map_err(|e| DurabilityError::Erasure(e.to_string()))?;
    }
    snapshot.truncate(manifest.snapshot_len as usize);

    if content_hash(&snapshot) != manifest.snapshot_hash {
        return Err(DurabilityError::SnapshotHashMismatch);
    }

    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(len: usize, salt: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 7 + salt * 13) % 251) as u8).collect()
    }

    /// `regenerate_shards` is `encode_snapshot` restricted to the wanted
    /// slots: same bytes, same hashes, nothing else filled in.
    #[test]
    fn regenerate_matches_full_encode_on_every_slot() {
        let lens = [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 13, 63, 64, 65, 100, 799, 800, 801, 4000];
        let geometries = [(1usize, 1usize), (2, 1), (3, 2), (4, 4), (5, 3), (8, 4), (10, 6)];
        for (salt, &len) in lens.iter().enumerate() {
            for zeros in [false, true] {
                let snap = if zeros { vec![0u8; len] } else { snapshot(len, salt) };
                for &(k, p) in &geometries {
                    let n = k + p;
                    let (manifest, shards) = encode_snapshot(&snap, k, p).unwrap();
                    let mut wanted_sets: Vec<Vec<u16>> = (0..n as u16).map(|i| vec![i]).collect();
                    wanted_sets.push((0..n as u16).collect());
                    wanted_sets.push(vec![]);
                    wanted_sets.push(vec![(n - 1) as u16, 0, (n - 1) as u16]);
                    wanted_sets.push(vec![k as u16, n as u16 + 3, 1 % n as u16]);
                    wanted_sets.push((0..k as u16).collect());
                    wanted_sets.push((k as u16..n as u16).collect());
                    for wanted in &wanted_sets {
                        let (hashes, bytes) = regenerate_shards(&snap, k, p, wanted).unwrap();
                        assert_eq!(hashes.len(), n);
                        assert_eq!(bytes.len(), n);
                        for i in 0..n {
                            if wanted.contains(&(i as u16)) {
                                assert_eq!(bytes[i], shards[i].bytes, "len {len} ({k},{p}) shard {i}");
                                assert_eq!(hashes[i], manifest.shards[i].hash, "len {len} ({k},{p}) shard {i}");
                            } else {
                                assert!(bytes[i].is_empty());
                                assert_eq!(hashes[i], [0u8; 32]);
                            }
                        }
                    }
                }
            }
        }
    }

    /// A cached decode plan rebuilds exactly what the one-shot
    /// `Coder::recover` rebuilds, for every loss pattern of several
    /// geometries, on the first call (plan built) and the repeat (plan hit).
    #[test]
    fn cached_decode_plan_matches_one_shot_recover() {
        for &(k, p) in &[(1usize, 1usize), (2, 1), (3, 2), (4, 2), (5, 3), (4, 4)] {
            let n = k + p;
            for len in [1usize, 5, 37, 800] {
                let snap = snapshot(len, k * 7 + p);
                let (manifest, shards) = encode_snapshot(&snap, k, p).unwrap();
                for present_bits in 0u32..(1 << n) {
                    if (present_bits.count_ones() as usize) < k {
                        continue;
                    }
                    let available: Vec<Shard> = shards
                        .iter()
                        .filter(|s| present_bits & (1 << s.index) != 0)
                        .cloned()
                        .collect();
                    for _ in 0..2 {
                        assert_eq!(reconstruct_snapshot(&manifest, &available).unwrap(), snap);
                    }
                    let slots: Vec<Option<&[u8]>> = (0..n)
                        .map(|i| {
                            (present_bits & (1 << i) != 0).then(|| shards[i].bytes.as_slice())
                        })
                        .collect();
                    let rebuild: Vec<usize> = (0..k).filter(|&i| slots[i].is_none()).collect();
                    if rebuild.is_empty() {
                        continue;
                    }
                    let shard_len = manifest.shard_len as usize;
                    let mut one_shot = vec![vec![0u8; shard_len]; rebuild.len()];
                    {
                        let mut out: Vec<&mut [u8]> =
                            one_shot.iter_mut().map(|b| b.as_mut_slice()).collect();
                        coder_for(k, p).unwrap().recover(&slots, &rebuild, &mut out).unwrap();
                    }
                    for _ in 0..2 {
                        let mut planned = vec![vec![0u8; shard_len]; rebuild.len()];
                        {
                            let mut out: Vec<&mut [u8]> =
                                planned.iter_mut().map(|b| b.as_mut_slice()).collect();
                            let (coder, plan) = decode_plan_for(k, p, &slots, &rebuild).unwrap();
                            coder.recover_with(&plan, &slots, &mut out).unwrap();
                        }
                        assert_eq!(planned, one_shot, "({k},{p}) len {len} present {present_bits:b}");
                        for (r, &i) in rebuild.iter().enumerate() {
                            assert_eq!(planned[r], shards[i].bytes);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn regenerate_fails_exactly_as_encode_does() {
        for (k, p) in [(0usize, 1usize), (1, 0), (0, 0), (200, 100), (256, 1)] {
            let a = encode_snapshot(b"abc", k, p).unwrap_err().to_string();
            let b = regenerate_shards(b"abc", k, p, &[0]).unwrap_err().to_string();
            assert_eq!(a, b);
        }
    }
}
