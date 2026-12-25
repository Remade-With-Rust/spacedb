//! The Strong (linearizable) tier — a quorum that **fails safe** under partition.
//!
//! Only the genuine minority of data that CRDTs cannot express needs this:
//! **uniqueness** (one username, one seat), **non-negative invariants** (don't
//! oversell), **money**. The mechanism is a per-key **quorum** of members, each
//! holding a versioned register; a write is a compare-and-set that commits only if
//! a **majority** agrees, so:
//!
//! - Concurrent writers race on the version: exactly one wins; the loser is
//!   refused, never double-committed (no two usernames, no oversold seat).
//! - **Under partition the quorum is unreachable → the op returns
//!   [`StrongResult::Unavailable`] and commits nothing.** It fails safe, not open —
//!   a minority side can never diverge, because only a majority side can commit
//!   and there is at most one majority side.
//!
//! This is the in-process consensus core (2-of-3 happy path + the fail-safe
//! partition behaviour, which is Phase-1 scope). The scheduler-placed, anti-affine
//! membership and the cross-host transport are the M3/M4 seams; production
//! reconfiguration-under-churn is Phase 2.

use std::collections::HashMap;

use crate::outcome::{Outcome, UnavailableReason};
use crate::tier::Tier;

/// Why a strong op was refused by the invariant (the quorum *was* reached).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    /// A uniqueness key is already owned.
    AlreadyClaimed,
    /// A non-negative resource is exhausted.
    Exhausted,
    /// A concurrent writer already advanced the version (this CAS lost the race).
    VersionConflict,
}

/// The result of a strong op. `Committed`/`Rejected` mean the quorum was reached
/// and gave a definitive, linearizable answer; `Unavailable` means it was not
/// reached and **nothing was committed**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StrongResult {
    Committed,
    Rejected(RejectReason),
    Unavailable(UnavailableReason),
}

impl StrongResult {
    pub fn is_committed(&self) -> bool {
        matches!(self, StrongResult::Committed)
    }

    /// Whether the quorum was reached (a definitive answer, committed or refused).
    pub fn is_linearizable(&self) -> bool {
        !matches!(self, StrongResult::Unavailable(_))
    }

    /// Map to the honesty contract's consistency level: a reached quorum is
    /// `Committed(Strong)` (linearizably decided); otherwise `Unavailable`.
    pub fn consistency(&self) -> Outcome {
        match self {
            StrongResult::Committed | StrongResult::Rejected(_) => Outcome::Committed(Tier::Strong),
            StrongResult::Unavailable(reason) => Outcome::Unavailable(*reason),
        }
    }
}

#[derive(Clone, Debug)]
struct Member {
    id: String,
    online: bool,
}

/// One member's register for one key: `(value, version)`, `None` where that
/// member has never stored the key.
type Slot = Option<(Vec<u8>, u64)>;
/// One key's registers: slot `i` is member `i`'s.
type Slots = Vec<Slot>;

/// A quorum of members holding versioned registers for strong-tier keys.
///
/// Every op reads one key across all members together, so the registers are
/// laid out by key (one map, a slot per member in member order) rather than by
/// member (a map each): one hash of the key per op, not one per member.
pub struct QuorumGroup {
    members: Vec<Member>,
    /// key → one register slot per member, in member order.
    registers: HashMap<String, Slots>,
}

/// The latest `(value, version)` across the online members' slots: the
/// highest version, the last of equal ones (member order), `(None, 0)` when no
/// online member holds the key.
fn latest_in<'a>(members: &[Member], slots: &'a [Slot]) -> (Option<&'a [u8]>, u64) {
    let best = members
        .iter()
        .zip(slots)
        .filter(|(m, _)| m.online)
        .filter_map(|(_, slot)| slot.as_ref())
        .max_by_key(|(_, version)| *version);
    match best {
        Some((value, version)) => (Some(value.as_slice()), *version),
        None => (None, 0),
    }
}

/// Write `value` at `new_version` into every online member's slot, in member
/// order: every member but the last gets a copy, the last takes the value.
fn commit_in(members: &[Member], slots: &mut [Slot], new_version: u64, value: Vec<u8>) {
    let mut online = members
        .iter()
        .zip(slots.iter_mut())
        .filter(|(m, _)| m.online)
        .peekable();
    let mut value = Some(value);
    while let Some((_, slot)) = online.next() {
        let v = if online.peek().is_some() {
            value.clone().expect("taken only by the last member")
        } else {
            value.take().expect("taken only by the last member")
        };
        *slot = Some((v, new_version));
    }
}

impl QuorumGroup {
    /// A group of the given members, all initially reachable.
    pub fn new<I, S>(member_ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let members = member_ids
            .into_iter()
            .map(|id| Member {
                id: id.into(),
                online: true,
            })
            .collect();
        Self {
            members,
            registers: HashMap::new(),
        }
    }

    pub fn size(&self) -> usize {
        self.members.len()
    }

    /// The number of members that must agree (a strict majority).
    pub fn majority(&self) -> usize {
        self.members.len() / 2 + 1
    }

    pub fn online_count(&self) -> usize {
        self.members.iter().filter(|m| m.online).count()
    }

    /// Take a member offline (simulate it being on the far side of a partition).
    pub fn partition(&mut self, member_id: &str) -> bool {
        self.set_online(member_id, false)
    }

    /// Bring a member back online.
    pub fn heal(&mut self, member_id: &str) -> bool {
        self.set_online(member_id, true)
    }

    fn set_online(&mut self, member_id: &str, online: bool) -> bool {
        match self.members.iter_mut().find(|m| m.id == member_id) {
            Some(m) => {
                m.online = online;
                true
            }
            None => false,
        }
    }

    /// A fresh slot vector for a key no member has stored yet.
    fn empty_slots(&self) -> Slots {
        (0..self.members.len()).map(|_| None).collect()
    }

    /// [`read`](Self::read), borrowing the winning value instead of cloning it.
    fn latest(&self, key: &str) -> Result<(Option<&[u8]>, u64), UnavailableReason> {
        if self.online_count() < self.majority() {
            return Err(UnavailableReason::QuorumUnreachable);
        }
        Ok(match self.registers.get(key) {
            Some(slots) => latest_in(&self.members, slots),
            None => (None, 0),
        })
    }

    /// Commit `value` at `new_version` to the online members for `key`, adding
    /// the key (one copy of it) on first sight. The caller has checked the
    /// quorum and the version.
    fn commit(&mut self, key: &str, new_version: u64, value: Vec<u8>) {
        match self.registers.get_mut(key) {
            Some(slots) => commit_in(&self.members, slots, new_version, value),
            None => {
                let mut slots = self.empty_slots();
                commit_in(&self.members, &mut slots, new_version, value);
                self.registers.insert(key.to_string(), slots);
            }
        }
    }

    /// Read the latest committed `(value, version)` for `key` from a quorum. The
    /// highest version across any reachable majority is the latest committed
    /// value (any two majorities overlap). Errors if a majority isn't reachable.
    pub fn read(&self, key: &str) -> Result<(Option<Vec<u8>>, u64), UnavailableReason> {
        let (value, version) = self.latest(key)?;
        Ok((value.map(<[u8]>::to_vec), version))
    }

    /// Compare-and-set: commit `new_value` at `expected_version + 1` to a majority,
    /// but only if the current committed version is still `expected_version`.
    /// `Unavailable` if no majority is reachable (nothing is written); `Rejected`
    /// if a concurrent writer already advanced the version.
    pub fn cas(&mut self, key: &str, expected_version: u64, new_value: Vec<u8>) -> StrongResult {
        if self.online_count() < self.majority() {
            return StrongResult::Unavailable(UnavailableReason::QuorumUnreachable);
        }
        let members = &self.members;
        match self.registers.get_mut(key) {
            Some(slots) => {
                let current = members
                    .iter()
                    .zip(slots.iter())
                    .filter(|(m, _)| m.online)
                    .filter_map(|(_, slot)| slot.as_ref().map(|(_, v)| *v))
                    .max()
                    .unwrap_or(0);
                if current != expected_version {
                    return StrongResult::Rejected(RejectReason::VersionConflict);
                }
                commit_in(members, slots, expected_version + 1, new_value);
            }
            None => {
                if expected_version != 0 {
                    return StrongResult::Rejected(RejectReason::VersionConflict);
                }
                let mut slots = self.empty_slots();
                commit_in(&self.members, &mut slots, expected_version + 1, new_value);
                self.registers.insert(key.to_string(), slots);
            }
        }
        StrongResult::Committed
    }

    /// Claim a uniqueness `key` for `owner`. Succeeds only if unclaimed; a second
    /// claimant is [`RejectReason::AlreadyClaimed`].
    pub fn claim_unique(&mut self, key: &str, owner: &[u8]) -> StrongResult {
        if self.online_count() < self.majority() {
            return StrongResult::Unavailable(UnavailableReason::QuorumUnreachable);
        }
        // One lookup decides and writes: the version `cas` would re-check is the
        // one just read under the same `&mut self`, so it always agrees.
        let members = &self.members;
        match self.registers.get_mut(key) {
            Some(slots) => {
                let (current, version) = latest_in(members, slots);
                if current.is_some() {
                    return StrongResult::Rejected(RejectReason::AlreadyClaimed);
                }
                commit_in(members, slots, version + 1, owner.to_vec());
            }
            None => {
                let mut slots = self.empty_slots();
                commit_in(&self.members, &mut slots, 1, owner.to_vec());
                self.registers.insert(key.to_string(), slots);
            }
        }
        StrongResult::Committed
    }

    /// Initialize a non-negative resource `key` with `count` units.
    pub fn init_seats(&mut self, key: &str, count: u64) -> StrongResult {
        let version = match self.latest(key) {
            Ok((_, version)) => version,
            Err(reason) => return StrongResult::Unavailable(reason),
        };
        // `cas` at the version just read always commits.
        self.commit(key, version + 1, count.to_le_bytes().to_vec());
        StrongResult::Committed
    }

    /// Acquire one unit of a non-negative resource. [`RejectReason::Exhausted`] at
    /// zero — never oversells.
    pub fn acquire_seat(&mut self, key: &str) -> StrongResult {
        if self.online_count() < self.majority() {
            return StrongResult::Unavailable(UnavailableReason::QuorumUnreachable);
        }
        let members = &self.members;
        // A key no member holds has zero units.
        let Some(slots) = self.registers.get_mut(key) else {
            return StrongResult::Rejected(RejectReason::Exhausted);
        };
        let (current, version) = latest_in(members, slots);
        let remaining = decode_count(current);
        if remaining == 0 {
            return StrongResult::Rejected(RejectReason::Exhausted);
        }
        commit_in(
            members,
            slots,
            version + 1,
            (remaining - 1).to_le_bytes().to_vec(),
        );
        StrongResult::Committed
    }

    /// The units remaining for a resource `key`.
    pub fn seats_remaining(&self, key: &str) -> Result<u64, UnavailableReason> {
        let (current, _) = self.latest(key)?;
        Ok(decode_count(current))
    }
}

fn decode_count(bytes: Option<&[u8]>) -> u64 {
    match bytes {
        Some(b) if b.len() == 8 => u64::from_le_bytes(b.try_into().unwrap()),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The member-major layout this file had before (one map per member),
    /// the same logic, kept as the oracle for the key-major one.
    struct OldMember {
        id: String,
        online: bool,
        store: HashMap<String, (Vec<u8>, u64)>,
    }

    struct OldGroup {
        members: Vec<OldMember>,
    }

    impl OldGroup {
        fn new(ids: &[&str]) -> Self {
            let members = ids
                .iter()
                .map(|id| OldMember {
                    id: id.to_string(),
                    online: true,
                    store: HashMap::new(),
                })
                .collect();
            Self { members }
        }

        fn majority(&self) -> usize {
            self.members.len() / 2 + 1
        }

        fn online_count(&self) -> usize {
            self.members.iter().filter(|m| m.online).count()
        }

        fn set_online(&mut self, member_id: &str, online: bool) -> bool {
            match self.members.iter_mut().find(|m| m.id == member_id) {
                Some(m) => {
                    m.online = online;
                    true
                }
                None => false,
            }
        }

        fn latest(&self, key: &str) -> Result<(Option<&[u8]>, u64), UnavailableReason> {
            if self.online_count() < self.majority() {
                return Err(UnavailableReason::QuorumUnreachable);
            }
            let best = self
                .members
                .iter()
                .filter(|m| m.online)
                .filter_map(|m| m.store.get(key))
                .max_by_key(|(_, version)| *version);
            Ok(match best {
                Some((value, version)) => (Some(value.as_slice()), *version),
                None => (None, 0),
            })
        }

        fn read(&self, key: &str) -> Result<(Option<Vec<u8>>, u64), UnavailableReason> {
            let (value, version) = self.latest(key)?;
            Ok((value.map(<[u8]>::to_vec), version))
        }

        fn cas(&mut self, key: &str, expected_version: u64, new_value: Vec<u8>) -> StrongResult {
            if self.online_count() < self.majority() {
                return StrongResult::Unavailable(UnavailableReason::QuorumUnreachable);
            }
            let current = self
                .members
                .iter()
                .filter(|m| m.online)
                .filter_map(|m| m.store.get(key).map(|(_, v)| *v))
                .max()
                .unwrap_or(0);
            if current != expected_version {
                return StrongResult::Rejected(RejectReason::VersionConflict);
            }
            let new_version = expected_version + 1;
            for member in self.members.iter_mut().filter(|m| m.online) {
                member
                    .store
                    .insert(key.to_string(), (new_value.clone(), new_version));
            }
            StrongResult::Committed
        }

        fn claim_unique(&mut self, key: &str, owner: &[u8]) -> StrongResult {
            let (claimed, version) = match self.latest(key) {
                Ok((current, version)) => (current.is_some(), version),
                Err(reason) => return StrongResult::Unavailable(reason),
            };
            if claimed {
                return StrongResult::Rejected(RejectReason::AlreadyClaimed);
            }
            self.cas(key, version, owner.to_vec())
        }

        fn init_seats(&mut self, key: &str, count: u64) -> StrongResult {
            let (_, version) = match self.read(key) {
                Ok(read) => read,
                Err(reason) => return StrongResult::Unavailable(reason),
            };
            self.cas(key, version, count.to_le_bytes().to_vec())
        }

        fn acquire_seat(&mut self, key: &str) -> StrongResult {
            let (remaining, version) = match self.latest(key) {
                Ok((current, version)) => (decode_count(current), version),
                Err(reason) => return StrongResult::Unavailable(reason),
            };
            if remaining == 0 {
                return StrongResult::Rejected(RejectReason::Exhausted);
            }
            self.cas(key, version, (remaining - 1).to_le_bytes().to_vec())
        }

        fn seats_remaining(&self, key: &str) -> Result<u64, UnavailableReason> {
            let (current, _) = self.read(key)?;
            Ok(decode_count(current.as_deref()))
        }
    }

    /// The new layout against the old on long random runs: every op's result,
    /// every read (value and version) and every member's register agree, over
    /// partitions and heals that leave members stale, for 1 to 6 members.
    #[test]
    fn key_major_registers_match_the_member_major_layout() {
        let ids = ["m0", "m1", "m2", "m3", "m4", "m5"];
        let keys = ["a", "b", "seats", "user/1", ""];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for size in 1..=ids.len() {
            for _run in 0..20 {
                let mut new = QuorumGroup::new(ids[..size].iter().copied());
                let mut old = OldGroup::new(&ids[..size]);
                for _ in 0..300 {
                    let key = keys[next(keys.len() as u64) as usize];
                    // Now and then a member the group does not have.
                    let at = next(size as u64 + 1) as usize;
                    let member = if at < size { ids[at] } else { "nobody" };
                    let byte = next(4) as u8;
                    match next(9) {
                        0 => assert_eq!(new.partition(member), old.set_online(member, false)),
                        1 => assert_eq!(new.heal(member), old.set_online(member, true)),
                        2 => {
                            let v = next(6);
                            assert_eq!(new.cas(key, v, vec![byte]), old.cas(key, v, vec![byte]));
                        }
                        3 => {
                            let owner = [byte; 3];
                            assert_eq!(
                                new.claim_unique(key, &owner),
                                old.claim_unique(key, &owner)
                            );
                        }
                        4 => {
                            let n = next(4);
                            assert_eq!(new.init_seats(key, n), old.init_seats(key, n));
                        }
                        5 => assert_eq!(new.acquire_seat(key), old.acquire_seat(key)),
                        6 => assert_eq!(new.seats_remaining(key), old.seats_remaining(key)),
                        7 => assert_eq!(new.online_count(), old.online_count()),
                        _ => assert_eq!(new.read(key), old.read(key)),
                    }
                    for k in keys {
                        assert_eq!(new.read(k), old.read(k));
                        for (i, m) in old.members.iter().enumerate() {
                            let slot = new.registers.get(k).and_then(|s| s[i].as_ref());
                            assert_eq!(slot, m.store.get(k));
                        }
                    }
                }
            }
        }
    }
}
