//! Replica-count health — the honest durability state of a snapshot.
//!
//! A snapshot's durability is "how many of its shards are still reachable." This
//! is the signal the repair loop ([`crate::repair`]) acts on, and the honest
//! state an operator surfaces: full redundancy, degraded-but-recoverable, or
//! lost.

use crate::erasure::{Manifest, ShardRef};
use crate::error::DurabilityResult;
use crate::fleet::Fleet;
use crate::placement::{Placement, TargetId};

/// How many of a snapshot's shards are currently reachable — placed on an online
/// home that actually holds the bytes. Errors with
/// [`DurabilityError::Manifest`](crate::DurabilityError::Manifest) unless the
/// manifest holds exactly one ref per shard in index order (a count over any
/// other list would not be a count of the `n` shards).
pub fn reachable_shard_count(
    manifest: &Manifest,
    placement: &Placement,
    fleet: &Fleet,
) -> DurabilityResult<usize> {
    manifest.check_shape()?;
    let mut reachable = 0;
    for shard_ref in &manifest.shards {
        let target = match placement.target_for(shard_ref.index) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if let Some(node) = fleet.node(target) {
            if node.is_online() && node.store().has(&shard_ref.hash)? {
                reachable += 1;
            }
        }
    }
    Ok(reachable)
}

/// For each shard ref, the position of the first ref with the same content
/// hash, or `None` when every hash is distinct (the usual case). Stores key
/// shards by content, so refs with equal hashes are ONE blob wherever they are
/// placed; equal hashes come from repetitive data (zero data gives zero
/// parity) or a snapshot short enough that several data shards are all
/// padding.
pub(crate) fn same_bytes_leaders(refs: &[ShardRef]) -> Option<Vec<usize>> {
    let mut leaders: Option<Vec<usize>> = None;
    for i in 1..refs.len() {
        if let Some(first) = refs[..i].iter().position(|r| r.hash == refs[i].hash) {
            leaders.get_or_insert_with(|| (0..refs.len()).collect())[i] = first;
        }
    }
    leaders
}

/// The homes a placement puts one blob on.
pub(crate) enum PlacedHomes<'a> {
    /// The blob belongs to one shard ref.
    One(&'a TargetId),
    /// The blob is the bytes of several shard refs.
    Many(Vec<&'a TargetId>),
}

impl PlacedHomes<'_> {
    pub(crate) fn contains(&self, id: &TargetId) -> bool {
        match self {
            PlacedHomes::One(placed) => *placed == id,
            PlacedHomes::Many(placed) => placed.iter().any(|p| *p == id),
        }
    }
}

/// The homes the placement puts the bytes of ref `i` on: its own placed home
/// and those of every other ref with the same hash. `None` when nothing with
/// these bytes is placed, or when an earlier ref has the same bytes (the blob
/// is accounted for there).
pub(crate) fn placed_homes<'a>(
    manifest: &Manifest,
    placement: &'a Placement,
    leaders: Option<&[usize]>,
    i: usize,
) -> Option<PlacedHomes<'a>> {
    match leaders {
        None => placement
            .target_for(manifest.shards[i].index)
            .ok()
            .map(PlacedHomes::One),
        Some(leaders) => {
            if leaders[i] != i {
                return None;
            }
            let homes: Vec<&TargetId> = (i..leaders.len())
                .filter(|&j| leaders[j] == i)
                .filter_map(|j| placement.target_for(manifest.shards[j].index).ok())
                .collect();
            if homes.is_empty() {
                None
            } else {
                Some(PlacedHomes::Many(homes))
            }
        }
    }
}

/// How many **surplus** copies of a snapshot's shards exist — bytes held by an
/// online home that the placement does not reference (e.g. a repaired-away shard
/// whose original home rejoined). These are reclaimable cost, orthogonal to the
/// under-replication [`HealthStatus`]: a fully `Healthy` snapshot can still carry
/// surplus copies worth dropping ([`crate::reclaim`]).
///
/// Shards with identical bytes are one blob in a content-addressed store: a
/// home holding it is surplus only when no shard with those bytes is placed
/// there, and it counts once.
pub fn surplus_shard_count(
    manifest: &Manifest,
    placement: &Placement,
    fleet: &Fleet,
) -> DurabilityResult<usize> {
    let leaders = same_bytes_leaders(&manifest.shards);
    // Each blob to look for, with the homes it is placed on.
    let blobs: Vec<(&[u8; 32], PlacedHomes<'_>)> = manifest
        .shards
        .iter()
        .enumerate()
        .filter_map(|(i, shard_ref)| {
            placed_homes(manifest, placement, leaders.as_deref(), i)
                .map(|homes| (&shard_ref.hash, homes))
        })
        .collect();
    // Home by home, so each store answers for all the blobs it is asked about
    // in one call (one lock) instead of one `has` per (shard, home) pair. The
    // same pairs are counted; only the order of the questions changes.
    let mut probe: Vec<&[u8; 32]> = Vec::with_capacity(blobs.len());
    let mut surplus = 0;
    for node in fleet.online_nodes() {
        probe.clear();
        probe.extend(
            blobs
                .iter()
                .filter(|(_, homes)| !homes.contains(&node.id))
                .map(|(hash, _)| *hash),
        );
        if probe.is_empty() {
            continue;
        }
        match node.store().count_held(&probe) {
            Ok(held) => surplus += held,
            // Report what the shard-by-shard scan reports: its first error.
            Err(_) => return surplus_by_shard(manifest, placement, fleet, leaders.as_deref()),
        }
    }
    Ok(surplus)
}

/// [`surplus_shard_count`] asked shard by shard, then home by home: the order
/// that decides which store error is reported.
fn surplus_by_shard(
    manifest: &Manifest,
    placement: &Placement,
    fleet: &Fleet,
    leaders: Option<&[usize]>,
) -> DurabilityResult<usize> {
    let mut surplus = 0;
    for (i, shard_ref) in manifest.shards.iter().enumerate() {
        let homes = match placed_homes(manifest, placement, leaders, i) {
            Some(homes) => homes,
            None => continue,
        };
        for node in fleet.online_nodes() {
            if homes.contains(&node.id) {
                continue;
            }
            if node.store().has(&shard_ref.hash)? {
                surplus += 1;
            }
        }
    }
    Ok(surplus)
}

/// The durability status of a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealthStatus {
    /// Full redundancy: every shard is reachable.
    Healthy,
    /// Recoverable, but redundancy is reduced — `missing` shards need re-placing.
    Degraded { missing: usize },
    /// Below the reconstruction threshold: fewer than `k` shards survive, so the
    /// snapshot cannot be rebuilt from shards.
    Lost,
}

/// A snapshot's replica-count health.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaHealth {
    /// Total shards `n`.
    pub total_shards: usize,
    /// Shards required to reconstruct `k`.
    pub shards_needed: usize,
    /// Shards currently reachable.
    pub reachable: usize,
    /// The overall status.
    pub status: HealthStatus,
}

impl ReplicaHealth {
    /// How many more shard losses can be tolerated before data loss
    /// (`reachable - k`, floored at 0).
    pub fn slack(&self) -> usize {
        self.reachable.saturating_sub(self.shards_needed)
    }

    /// Whether the snapshot can still be reconstructed (and therefore repaired).
    pub fn is_repairable(&self) -> bool {
        self.reachable >= self.shards_needed
    }
}

/// Assess a snapshot's replica-count health against the current fleet.
pub fn health(
    manifest: &Manifest,
    placement: &Placement,
    fleet: &Fleet,
) -> DurabilityResult<ReplicaHealth> {
    let reachable = reachable_shard_count(manifest, placement, fleet)?;
    let total = manifest.total_shards();
    let needed = manifest.shards_needed();

    let status = if reachable < needed {
        HealthStatus::Lost
    } else if reachable == total {
        HealthStatus::Healthy
    } else {
        HealthStatus::Degraded {
            missing: total - reachable,
        }
    };

    Ok(ReplicaHealth {
        total_shards: total,
        shards_needed: needed,
        reachable,
        status,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::distribute::distribute;
    use crate::erasure::encode_snapshot;
    use crate::error::DurabilityError;
    use crate::fleet::Node;
    use crate::placement::{allocate, TargetId};
    use crate::shard_store::{MemShardStore, ShardStore};

    /// A store whose `has` fails, naming itself, for hashes starting with
    /// chosen bytes. Keeps the default `count_held` (`has` in order).
    struct Flaky {
        name: String,
        inner: MemShardStore,
        fail_on: HashSet<u8>,
    }

    impl ShardStore for Flaky {
        fn put(&self, hash: &[u8; 32], bytes: &[u8]) -> DurabilityResult<()> {
            self.inner.put(hash, bytes)
        }
        fn get(&self, hash: &[u8; 32]) -> DurabilityResult<Option<Vec<u8>>> {
            self.inner.get(hash)
        }
        fn has(&self, hash: &[u8; 32]) -> DurabilityResult<bool> {
            if self.fail_on.contains(&hash[0]) {
                return Err(DurabilityError::Store(format!("{} on {}", self.name, hash[0])));
            }
            self.inner.has(hash)
        }
        fn delete(&self, hash: &[u8; 32]) -> DurabilityResult<()> {
            self.inner.delete(hash)
        }
    }

    struct Lcg(u64);
    impl Lcg {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % n.max(1)
        }
    }

    /// The home-by-home count equals the shard-by-shard count, value or
    /// error, on random fleets: orphans, dead homes, identical shards, and
    /// stores that fail (in memory and through the default `count_held`).
    #[test]
    fn home_by_home_surplus_matches_shard_by_shard() {
        let mut rng = Lcg(7);
        let mut errors = 0;
        for trial in 0..400 {
            let (k, p) = [(2usize, 1usize), (3, 2), (4, 2), (5, 3)][rng.below(4) as usize];
            let n = k + p;
            let data: Vec<u8> = match rng.below(3) {
                0 => vec![0u8; rng.below(600) as usize],
                1 => (0..rng.below(4)).map(|i| i as u8 + 1).collect(),
                _ => (0..200 + rng.below(800)).map(|i| (i * 31 + trial) as u8).collect(),
            };
            let (manifest, shards) = encode_snapshot(&data, k, p).unwrap();
            let homes = n + rng.below(4) as usize;
            let mut fleet = Fleet::new();
            for h in 0..homes {
                let mut fail_on = HashSet::new();
                if rng.below(6) == 0 {
                    fail_on.insert(manifest.shards[rng.below(n as u64) as usize].hash[0]);
                }
                let store = Flaky {
                    name: format!("h{h}"),
                    inner: MemShardStore::new(),
                    fail_on,
                };
                fleet.add(Node::new(format!("h{h}"), format!("d{}", rng.below(3)), store));
            }
            let placement = allocate(n, &fleet.online_targets()).unwrap();
            for shard in &shards {
                let target = placement.target_for(shard.index).unwrap();
                let store = fleet.node(target).unwrap().store();
                store.put(&manifest.shards[shard.index as usize].hash, &shard.bytes).unwrap();
            }
            // Orphans: random shards copied onto random homes.
            for _ in 0..rng.below(2 * n as u64) {
                let shard = &shards[rng.below(n as u64) as usize];
                let home: TargetId = format!("h{}", rng.below(homes as u64)).into();
                fleet
                    .node(&home)
                    .unwrap()
                    .store()
                    .put(&manifest.shards[shard.index as usize].hash, &shard.bytes)
                    .unwrap();
            }
            for _ in 0..rng.below(3) {
                let home: TargetId = format!("h{}", rng.below(homes as u64)).into();
                fleet.kill(&home);
            }
            let leaders = same_bytes_leaders(&manifest.shards);
            let fast = surplus_shard_count(&manifest, &placement, &fleet);
            let slow = surplus_by_shard(&manifest, &placement, &fleet, leaders.as_deref());
            match (fast, slow) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "trial {trial}"),
                (Err(a), Err(b)) => {
                    errors += 1;
                    assert_eq!(a.to_string(), b.to_string(), "trial {trial}");
                }
                (a, b) => panic!("trial {trial}: {a:?} vs {b:?}"),
            }
        }
        assert!(errors > 0, "the error path was never exercised");
        // The plain in-memory store (its own `count_held`) agrees too.
        let data: Vec<u8> = (0..900u32).map(|i| (i * 7) as u8).collect();
        let (manifest, shards) = encode_snapshot(&data, 4, 2).unwrap();
        let mut fleet = Fleet::new();
        for h in 0..8 {
            fleet.add(Node::new(format!("m{h}"), format!("d{}", h % 3), MemShardStore::new()));
        }
        let placement = allocate(6, &fleet.online_targets()).unwrap();
        distribute(&manifest, &shards, &placement, &fleet).unwrap();
        for (h, shard) in [(6usize, 0usize), (7, 3), (7, 5), (0, 1)] {
            let home: TargetId = format!("m{h}").into();
            fleet
                .node(&home)
                .unwrap()
                .store()
                .put(&manifest.shards[shard].hash, &shards[shard].bytes)
                .unwrap();
        }
        let leaders = same_bytes_leaders(&manifest.shards);
        let slow = surplus_by_shard(&manifest, &placement, &fleet, leaders.as_deref()).unwrap();
        assert_eq!(surplus_shard_count(&manifest, &placement, &fleet).unwrap(), slow);
        assert!(slow >= 3);
    }
}
