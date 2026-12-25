//! The transport seam, and an in-process implementation.
//!
//! [`Transport`] is the open-core boundary: a byte pipe to a peer. The crate
//! ships [`InProcessTransport`] (channel-backed, with a partition switch) so the
//! whole sync protocol can be proven in a single process / in CI. MATA implements
//! `Transport` over its iroh + relay + roster-auth stack; a self-hoster can
//! implement it over plain iroh. Neither lives here — only the seam and the test
//! double do.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use crate::error::ReplicaResult;

/// A byte pipe to a peer. `send` delivers a frame; `drain` returns any frames
/// that have arrived (non-blocking). Implementations decide ordering/reliability;
/// the sync protocol tolerates dropped and reordered frames (it reconciles via
/// state vectors), so a best-effort transport is sufficient.
pub trait Transport {
    /// Deliver a frame toward the peer. A transient failure should be surfaced;
    /// a partitioned link may silently drop (the protocol heals on reconnect).
    fn send(&self, frame: &[u8]) -> ReplicaResult<()>;

    /// [`send`](Self::send) taking ownership, for a caller that built the
    /// frame only to send it: a transport that queues owned frames moves it in
    /// instead of copying. The default copies, as `send` does.
    fn send_owned(&self, frame: Vec<u8>) -> ReplicaResult<()> {
        self.send(&frame)
    }

    /// Return all frames that have arrived since the last call.
    fn drain(&self) -> Vec<Vec<u8>>;

    /// [`drain`](Self::drain), appending the frames to `out` in the order
    /// `drain` returns them, for a caller that keeps one inbox across calls:
    /// a transport that hands frames over one at a time fills it without a
    /// fresh `Vec` per call. The default appends what `drain` returns.
    fn drain_into(&self, out: &mut Vec<Vec<u8>>) {
        out.extend(self.drain());
    }

    /// Whether the link to the peer is currently up. Used for honest freshness
    /// reporting (a partitioned link reads as `Partitioned`, not silently stale).
    /// Defaults to always-connected for transports that can't tell.
    fn is_connected(&self) -> bool {
        true
    }
}

/// A controllable in-process link: flip it to simulate a network partition.
#[derive(Clone)]
pub struct Link {
    connected: Arc<AtomicBool>,
}

impl Link {
    /// Drop the link — subsequent sends on both endpoints are discarded.
    pub fn partition(&self) {
        self.connected.store(false, Ordering::Relaxed);
    }

    /// Restore the link.
    pub fn heal(&self) {
        self.connected.store(true, Ordering::Relaxed);
    }

    /// Whether the link is currently connected.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }
}

/// One endpoint of an in-process link. Created in pairs by [`connected_pair`].
pub struct InProcessTransport {
    outbound: Sender<Vec<u8>>,
    inbound: Receiver<Vec<u8>>,
    connected: Arc<AtomicBool>,
}

impl Transport for InProcessTransport {
    fn send(&self, frame: &[u8]) -> ReplicaResult<()> {
        if self.connected.load(Ordering::Relaxed) {
            // A dropped receiver (peer gone) behaves like a dead link — ignored,
            // exactly as a best-effort network transport would.
            let _ = self.outbound.send(frame.to_vec());
        }
        Ok(())
    }

    fn send_owned(&self, frame: Vec<u8>) -> ReplicaResult<()> {
        if self.connected.load(Ordering::Relaxed) {
            let _ = self.outbound.send(frame);
        }
        Ok(())
    }

    fn drain(&self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        self.drain_into(&mut frames);
        frames
    }

    fn drain_into(&self, out: &mut Vec<Vec<u8>>) {
        while let Ok(frame) = self.inbound.try_recv() {
            out.push(frame);
        }
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }
}

/// Create two cross-wired endpoints and the [`Link`] that controls them. Both
/// endpoints share one connectivity flag, so [`Link::partition`] cuts the link in
/// both directions (as a real partition does).
pub fn connected_pair() -> (InProcessTransport, InProcessTransport, Link) {
    let (tx_ab, rx_ab) = channel();
    let (tx_ba, rx_ba) = channel();
    let connected = Arc::new(AtomicBool::new(true));
    let a = InProcessTransport {
        outbound: tx_ab,
        inbound: rx_ba,
        connected: Arc::clone(&connected),
    };
    let b = InProcessTransport {
        outbound: tx_ba,
        inbound: rx_ab,
        connected: Arc::clone(&connected),
    };
    (a, b, Link { connected })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the required methods: `drain_into` is the trait's default.
    struct DrainOnly(InProcessTransport);

    impl Transport for DrainOnly {
        fn send(&self, frame: &[u8]) -> ReplicaResult<()> {
            self.0.send(frame)
        }

        fn drain(&self) -> Vec<Vec<u8>> {
            self.0.drain()
        }
    }

    #[test]
    fn drain_into_appends_what_drain_returns() {
        let (a1, b1, _l1) = connected_pair();
        let (a2, b2, _l2) = connected_pair();
        let (a3, b3, _l3) = connected_pair();
        let b3 = DrainOnly(b3);
        for burst in 0..5u32 {
            for i in 0..(burst * 9) {
                let frame: Vec<u8> = (0..(i % 7)).map(|j| (i * 31 + j + burst) as u8).collect();
                for a in [&a1, &a2, &a3] {
                    a.send(&frame).unwrap();
                }
            }
            let want = b1.drain();
            // Appended after what the caller already holds, in order.
            let mut got = vec![vec![0xEE]];
            b2.drain_into(&mut got);
            assert_eq!(got[0], vec![0xEE]);
            assert_eq!(&got[1..], &want[..], "burst {burst}");
            let mut got = Vec::new();
            b3.drain_into(&mut got);
            assert_eq!(got, want, "burst {burst}, default drain_into");
        }
    }
}
