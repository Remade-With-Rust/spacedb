//! The virtual clock + discrete-event queue.
//!
//! Time only advances when an event is popped, so a simulated week runs in
//! milliseconds. Events are ordered by `(at, seq)` — a monotonic `seq` breaks ties,
//! giving a *total* order that never depends on wall-clock or map iteration, so the
//! whole run is reproducible.
//!
//! Almost every delay the twins use is small (gossip, latency, repair and reclaim
//! intervals are all a few dozen ticks), so the queue is a calendar: a ring of
//! `WINDOW` buckets, one per tick in `[now, now + WINDOW)`, each a FIFO, plus a
//! bitmap of the non-empty buckets. Events further out wait in a heap ordered by
//! `(at, seq)` and move into their bucket the moment the window reaches them.
//! Because `seq` is a global insertion counter, `(at, seq)` order is exactly
//! "earliest `at`, then first scheduled", which is what the buckets yield: an
//! event moved in from the heap was scheduled before any event pushed straight
//! into the same bucket (the window only reaches a tick inside `pop`, and the
//! move happens there, before the caller can schedule again).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, VecDeque};

/// Ticks covered by the ring: one bucket per tick, one bit per bucket.
const WINDOW: u64 = 64;
const SLOT: u64 = WINDOW - 1;

struct Scheduled<E> {
    at: u64,
    seq: u64,
    event: E,
}

impl<E> PartialEq for Scheduled<E> {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}
impl<E> Eq for Scheduled<E> {}

impl<E> Ord for Scheduled<E> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reversed so the max-heap yields the *earliest* event first.
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}
impl<E> PartialOrd for Scheduled<E> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A virtual-time event scheduler.
pub struct Scheduler<E> {
    now: u64,
    seq: u64,
    /// Bucket `t & SLOT` holds, first scheduled first, every event due at tick
    /// `t` for `t` in `[now, now + WINDOW)`.
    ring: Box<[VecDeque<E>; WINDOW as usize]>,
    /// Bit `b` is set exactly when `ring[b]` is non-empty.
    occupied: u64,
    /// Events due at `now + WINDOW` or later, earliest `(at, seq)` on top.
    far: BinaryHeap<Scheduled<E>>,
}

impl<E> Default for Scheduler<E> {
    fn default() -> Self {
        Self {
            now: 0,
            seq: 0,
            ring: Box::new(std::array::from_fn(|_| VecDeque::new())),
            occupied: 0,
            far: BinaryHeap::new(),
        }
    }
}

impl<E> Scheduler<E> {
    pub fn new() -> Self {
        Self::default()
    }

    /// The current virtual time.
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Schedule `event` to fire `delay` ticks from now.
    pub fn schedule(&mut self, delay: u64, event: E) {
        let at = self.now + delay;
        self.schedule_at(at, event);
    }

    /// Schedule `event` to fire at absolute time `at` (clamped to not precede now).
    pub fn schedule_at(&mut self, at: u64, event: E) {
        let at = at.max(self.now);
        if at - self.now < WINDOW {
            let slot = (at & SLOT) as usize;
            self.ring[slot].push_back(event);
            self.occupied |= 1u64 << slot;
        } else {
            self.far.push(Scheduled {
                at,
                seq: self.seq,
                event,
            });
        }
        self.seq += 1;
    }

    /// Pop the next event, advancing the clock to its time.
    pub fn pop(&mut self) -> Option<E> {
        if self.occupied != 0 {
            // Every ring event is due before every far one, so the earliest
            // non-empty bucket (counting from `now`'s) holds the next event.
            let ahead = self
                .occupied
                .rotate_right((self.now & SLOT) as u32)
                .trailing_zeros() as u64;
            let at = self.now + ahead;
            let slot = (at & SLOT) as usize;
            let event = self.ring[slot].pop_front();
            if self.ring[slot].is_empty() {
                self.occupied &= !(1u64 << slot);
            }
            if ahead != 0 {
                self.now = at;
                self.pull_into_window();
            }
            event
        } else {
            let next = self.far.pop()?;
            self.now = next.at;
            self.pull_into_window();
            Some(next.event)
        }
    }

    /// Move every far event the window now covers into its bucket, in
    /// `(at, seq)` order — before any later `schedule` can push behind them.
    fn pull_into_window(&mut self) {
        while self
            .far
            .peek()
            .is_some_and(|next| next.at - self.now < WINDOW)
        {
            if let Some(next) = self.far.pop() {
                let slot = (next.at & SLOT) as usize;
                self.ring[slot].push_back(next.event);
                self.occupied |= 1u64 << slot;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Rng;

    /// The scheduler as it was before the calendar ring: one binary heap of
    /// `(at, seq)`. The oracle every pop sequence is checked against.
    struct HeapScheduler<E> {
        now: u64,
        seq: u64,
        heap: BinaryHeap<Scheduled<E>>,
    }

    impl<E> HeapScheduler<E> {
        fn new() -> Self {
            Self {
                now: 0,
                seq: 0,
                heap: BinaryHeap::new(),
            }
        }
        fn schedule(&mut self, delay: u64, event: E) {
            let at = self.now + delay;
            self.schedule_at(at, event);
        }
        fn schedule_at(&mut self, at: u64, event: E) {
            let at = at.max(self.now);
            self.heap.push(Scheduled {
                at,
                seq: self.seq,
                event,
            });
            self.seq += 1;
        }
        fn pop(&mut self) -> Option<E> {
            self.heap.pop().map(|s| {
                self.now = s.at;
                s.event
            })
        }
    }

    fn delay(rng: &mut Rng) -> u64 {
        match rng.below(8) {
            0 => 0,
            1 | 2 => rng.below(8),
            3 | 4 => rng.below(70),
            5 => WINDOW - 1 + rng.below(3),
            6 => rng.below(400),
            _ => rng.below(20_000),
        }
    }

    #[test]
    fn calendar_pops_exactly_what_the_heap_pops() {
        for seed in 0..64u64 {
            let mut rng = Rng::seed(seed);
            let mut new: Scheduler<u64> = Scheduler::new();
            let mut old: HeapScheduler<u64> = HeapScheduler::new();
            let mut id = 0u64;
            // Alternate pop-heavy and push-heavy phases, then drain.
            for step in 0..6_000u32 {
                let push_bias: u64 = if (step / 1_000) % 2 == 0 { 3 } else { 6 };
                let op = rng.below(10);
                if op < push_bias {
                    let d = delay(&mut rng);
                    new.schedule(d, id);
                    old.schedule(d, id);
                    id += 1;
                } else if op == push_bias {
                    // Absolute times, often in the past (clamped to now).
                    let at = match rng.below(3) {
                        0 => old.now.saturating_sub(rng.below(100)),
                        1 => old.now + rng.below(WINDOW * 2),
                        _ => rng.below(old.now + 50_000),
                    };
                    new.schedule_at(at, id);
                    old.schedule_at(at, id);
                    id += 1;
                } else {
                    assert_eq!(new.pop(), old.pop(), "seed {seed} step {step}");
                }
                assert_eq!(new.now(), old.now, "seed {seed} step {step}");
            }
            loop {
                let (a, b) = (new.pop(), old.pop());
                assert_eq!(a, b, "seed {seed} drain");
                assert_eq!(new.now(), old.now, "seed {seed} drain");
                if a.is_none() {
                    break;
                }
            }
            // An empty queue stays at the last time and keeps working.
            new.schedule(3, id);
            old.schedule(3, id);
            assert_eq!(new.pop(), old.pop());
            assert_eq!(new.now(), old.now);
        }
    }

    #[test]
    fn same_tick_is_first_scheduled_first_across_the_window_edge() {
        let mut s = Scheduler::new();
        // Far (heap) events for tick 100, then the window reaches 100 and more
        // events for tick 100 arrive directly: the far ones still fire first.
        s.schedule_at(100, "far-a");
        s.schedule_at(100, "far-b");
        s.schedule_at(50, "step");
        assert_eq!(s.pop(), Some("step"));
        assert_eq!(s.now(), 50);
        s.schedule_at(100, "near-c");
        s.schedule_at(20, "past"); // clamped to now = 50
        assert_eq!(s.pop(), Some("past"));
        assert_eq!(s.now(), 50);
        assert_eq!(s.pop(), Some("far-a"));
        assert_eq!(s.pop(), Some("far-b"));
        assert_eq!(s.pop(), Some("near-c"));
        assert_eq!(s.now(), 100);
        assert_eq!(s.pop(), None);
        assert_eq!(s.now(), 100);
    }
}
