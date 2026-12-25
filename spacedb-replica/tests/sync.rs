//! M3-S1: live convergence and partition recovery between two replicas, over the
//! in-process transport. This is the M3 ship criterion proven in one process: a
//! write on one replica reaches the other, and a partition heals with no lost
//! writes.

use spacedb_crdt::CrdtDoc;
use spacedb_replica::{connected_pair, InProcessTransport, SyncSession, Transport};

/// Drive both sessions to quiescence: announce current frontiers, then pump until
/// no further state-vector answers or merges happen.
fn reconcile(a: &SyncSession<InProcessTransport>, b: &SyncSession<InProcessTransport>) {
    a.announce().unwrap();
    b.announce().unwrap();
    for _ in 0..16 {
        let progressed = a.pump().unwrap() + b.pump().unwrap();
        if progressed == 0 {
            break;
        }
    }
}

fn pair() -> (SyncSession<InProcessTransport>, SyncSession<InProcessTransport>, spacedb_replica::Link) {
    let (ta, tb, link) = connected_pair();
    let a = SyncSession::new(CrdtDoc::new(10), ta);
    let b = SyncSession::new(CrdtDoc::new(20), tb);
    (a, b, link)
}

#[test]
fn a_write_propagates_to_the_peer() {
    let (a, b, _link) = pair();
    a.doc().set_register("title", &"hello".to_string()).unwrap();
    a.doc().increment("views", 5);
    reconcile(&a, &b);
    assert_eq!(b.doc().get_register::<String>("title").unwrap(), Some("hello".to_string()));
    assert_eq!(b.doc().counter("views"), 5);
}

#[test]
fn concurrent_edits_converge_bidirectionally() {
    let (a, b, _link) = pair();
    // both edit before any sync
    a.doc().set_register("status", &"from-a".to_string()).unwrap();
    a.doc().increment("n", 3);
    b.doc().set_register("status", &"from-b".to_string()).unwrap();
    b.doc().increment("n", 5);

    reconcile(&a, &b);

    // counter merges by sum; register resolves to the same LWW winner
    assert_eq!(a.doc().counter("n"), 8);
    assert_eq!(b.doc().counter("n"), 8);
    assert_eq!(
        a.doc().get_register::<String>("status").unwrap(),
        b.doc().get_register::<String>("status").unwrap()
    );
}

#[test]
fn incremental_change_after_initial_sync_propagates() {
    let (a, b, _link) = pair();
    a.doc().set_register("k", &1u64).unwrap();
    reconcile(&a, &b);
    assert_eq!(b.doc().get_register::<u64>("k").unwrap(), Some(1));

    // a further local change reaches the peer on the next reconcile
    a.doc().set_register("k", &2u64).unwrap();
    a.doc().text_push("body", "hi");
    reconcile(&a, &b);
    assert_eq!(b.doc().get_register::<u64>("k").unwrap(), Some(2));
    assert_eq!(b.doc().text("body"), "hi");
}

#[test]
fn partition_heals_with_no_lost_writes() {
    let (a, b, link) = pair();

    // establish a shared baseline
    a.doc().set_register("shared", &"base".to_string()).unwrap();
    reconcile(&a, &b);
    assert_eq!(b.doc().get_register::<String>("shared").unwrap(), Some("base".to_string()));

    // PARTITION: the link is cut; both sides keep working offline
    link.partition();
    assert!(!link.is_connected());

    a.doc().increment("n", 10);
    a.doc().set_register("only_a", &"a".to_string()).unwrap();
    a.doc().set_add("tags", "alpha");
    a.doc().text_push("log", "A-wrote ");

    b.doc().increment("n", 7);
    b.doc().set_register("only_b", &"b".to_string()).unwrap();
    b.doc().set_add("tags", "beta");
    b.doc().text_push("log", "B-wrote ");

    // sends during the partition are dropped; nothing crosses
    a.announce().unwrap();
    b.announce().unwrap();
    assert_eq!(a.pump().unwrap(), 0);
    assert_eq!(b.pump().unwrap(), 0);
    // each side still only sees its own offline writes
    assert_eq!(a.doc().counter("n"), 10);
    assert_eq!(b.doc().counter("n"), 7);

    // HEAL: reconnect and reconcile
    link.heal();
    reconcile(&a, &b);

    // no lost writes: every offline edit from both sides survived and converged
    assert_eq!(a.doc().counter("n"), 17, "counter is the sum of both sides' offline increments");
    assert_eq!(b.doc().counter("n"), 17);

    for s in [&a, &b] {
        assert_eq!(s.doc().get_register::<String>("only_a").unwrap(), Some("a".to_string()));
        assert_eq!(s.doc().get_register::<String>("only_b").unwrap(), Some("b".to_string()));
        assert_eq!(s.doc().set_members("tags"), vec!["alpha".to_string(), "beta".to_string()]);
        assert_eq!(s.doc().text("log"), a.doc().text("log")); // same converged interleaving
        assert!(s.doc().text("log").contains("A-wrote"));
        assert!(s.doc().text("log").contains("B-wrote"));
    }
}

/// The in-process transport with only the trait's required methods, so the
/// session drains it through the default `drain_into`.
struct RequiredOnly(InProcessTransport);

impl Transport for RequiredOnly {
    fn send(&self, frame: &[u8]) -> spacedb_replica::ReplicaResult<()> {
        self.0.send(frame)
    }

    fn drain(&self) -> Vec<Vec<u8>> {
        self.0.drain()
    }
}

#[test]
fn pumps_act_the_same_through_the_default_drain_into() {
    let (ta, tb, _l1) = connected_pair();
    let (tc, td, _l2) = connected_pair();
    let a = SyncSession::new(CrdtDoc::new(10), ta);
    let b = SyncSession::new(CrdtDoc::new(20), tb);
    let c = SyncSession::new(CrdtDoc::new(10), RequiredOnly(tc));
    let d = SyncSession::new(CrdtDoc::new(20), RequiredOnly(td));
    let mut counts = (Vec::new(), Vec::new());
    for round in 0..40i64 {
        for (x, y) in [(a.doc(), b.doc()), (c.doc(), d.doc())] {
            x.increment("n", round % 4);
            if round % 3 == 0 {
                y.set_register(&format!("r{}", round % 5), &round).unwrap();
            }
        }
        a.announce().unwrap();
        b.announce().unwrap();
        c.announce().unwrap();
        d.announce().unwrap();
        // Extra announces so some pumps carry several frames at once.
        if round % 4 == 0 {
            // From the same position in both pairs (pumped first), so the two
            // pairs see the same frames and only the drain differs.
            a.announce().unwrap();
            c.announce().unwrap();
        }
        for _ in 0..6 {
            counts.0.push(a.pump().unwrap() + b.pump().unwrap());
            counts.1.push(c.pump().unwrap() + d.pump().unwrap());
        }
    }
    assert_eq!(counts.0, counts.1);
    for (x, y) in [(a.doc(), c.doc()), (b.doc(), d.doc())] {
        assert_eq!(x.counter("n"), y.counter("n"));
        for r in 0..5 {
            let field = format!("r{r}");
            assert_eq!(
                x.get_register::<i64>(&field).unwrap(),
                y.get_register::<i64>(&field).unwrap()
            );
        }
    }
    assert_eq!(a.doc().counter("n"), b.doc().counter("n"));
}

#[test]
fn a_malformed_frame_fails_the_pump_and_drops_the_rest_of_its_inbox() {
    let (a, b, _link) = pair();
    a.doc().increment("n", 1);
    a.transport().send(&[]).unwrap(); // no tag byte: malformed
    a.announce().unwrap(); // arrives in the same pump, after the bad frame
    assert!(b.pump().is_err());
    // The announce went with the failed pump, as it always has: nothing is
    // left to act on, and nothing was answered.
    assert_eq!(b.pump().unwrap(), 0);
    assert_eq!(a.pump().unwrap(), 0);
    // A fresh round still syncs through the kept inbox.
    reconcile(&a, &b);
    assert_eq!(b.doc().counter("n"), 1);
}

#[test]
fn lag_follows_the_latest_frontier_as_it_grows_and_shrinks() {
    use spacedb_replica::{Freshness, SyncMessage};
    let (a, b, _link) = pair();
    for _ in 0..3 {
        a.doc().increment("n", 1);
    }
    a.announce().unwrap();
    b.pump().unwrap(); // records a's frontier; a's ops are not merged yet
    assert_eq!(b.lag(), 3);
    assert_eq!(b.freshness(), Freshness::Stale { lag_ops: 3 });

    // A longer frontier (a second client) replaces it in place.
    let c = CrdtDoc::new(30);
    for _ in 0..5 {
        c.increment("m", 1);
    }
    a.doc().apply_update(&c.encode_full()).unwrap();
    a.announce().unwrap();
    b.pump().unwrap();
    assert_eq!(b.lag(), 8);
    assert_eq!(b.lag(), b.doc().ops_behind(&a.doc().state_vector()).unwrap());

    // A shorter one (an empty frontier) replaces it too.
    a.transport()
        .send(&SyncMessage::state_vector_frame(&CrdtDoc::new(40)))
        .unwrap();
    b.pump().unwrap();
    assert_eq!(b.lag(), 0);
    assert_eq!(b.freshness(), Freshness::Live);

    // And the full frontier again.
    a.announce().unwrap();
    b.pump().unwrap();
    assert_eq!(b.lag(), 8);
    reconcile(&a, &b);
    assert_eq!(b.lag(), 0);
    assert_eq!((b.doc().counter("n"), b.doc().counter("m")), (3, 5));
}
