//! M5-S3: the signed, content-addressed, append-only audit log.

use spacedb_access::{AuditDecision, AuditError, AuditLog, DenyReason, Did, Identity, Ops, Scope};

fn node() -> Identity {
    Identity::generate("did:mata:node").unwrap()
}

fn scope() -> Scope {
    Scope::Collection("notes".into())
}

#[test]
fn records_and_verifies() {
    let node = node();
    let agent = Did::from("did:agent:bot");
    let mut log = AuditLog::new();
    log.record(&node, 100, &agent, &scope(), Ops::READ, Some([1u8; 16]), AuditDecision::Allowed).unwrap();
    log.record(
        &node,
        101,
        &agent,
        &scope(),
        Ops::WRITE,
        None,
        AuditDecision::Denied(DenyReason::OpNotGranted),
    )
    .unwrap();

    assert_eq!(log.len(), 2);
    log.verify(node.public_key()).unwrap();
    assert_eq!(log.entries()[0].decision, AuditDecision::Allowed);
    assert_eq!(
        log.entries()[1].decision,
        AuditDecision::Denied(DenyReason::OpNotGranted)
    );
}

#[test]
fn tampering_a_field_is_detected() {
    let node = node();
    let agent = Did::from("did:agent:bot");
    let mut log = AuditLog::new();
    log.record(&node, 100, &agent, &scope(), Ops::READ, None, AuditDecision::Allowed).unwrap();
    log.record(&node, 101, &agent, &scope(), Ops::READ, None, AuditDecision::Allowed).unwrap();

    let mut entries = log.entries().to_vec();
    entries[0].at_unix = 999; // rewrite history
    let tampered = AuditLog::from_entries(entries);
    assert!(matches!(
        tampered.verify(node.public_key()),
        Err(AuditError::HashMismatch(0))
    ));
}

#[test]
fn breaking_the_chain_is_detected() {
    let node = node();
    let agent = Did::from("did:agent:bot");
    let mut log = AuditLog::new();
    log.record(&node, 100, &agent, &scope(), Ops::READ, None, AuditDecision::Allowed).unwrap();
    log.record(&node, 101, &agent, &scope(), Ops::READ, None, AuditDecision::Allowed).unwrap();

    let mut entries = log.entries().to_vec();
    entries[1].prev_hash = [0xFF; 32]; // unlink the chain
    let tampered = AuditLog::from_entries(entries);
    assert!(matches!(
        tampered.verify(node.public_key()),
        Err(AuditError::BrokenChain(1))
    ));
}

#[test]
fn a_wrong_node_key_fails_verification() {
    let node = node();
    let other = Identity::generate("did:mata:other").unwrap();
    let agent = Did::from("did:agent:bot");
    let mut log = AuditLog::new();
    log.record(&node, 100, &agent, &scope(), Ops::READ, None, AuditDecision::Allowed).unwrap();
    assert!(matches!(
        log.verify(other.public_key()),
        Err(AuditError::BadSignature(0))
    ));
}

/// A log's own entries skip the sequence, link and content-hash re-derivation
/// in `verify`. The result must be exactly the one a full re-walk of the same
/// entries gives (`from_entries` checks everything): for self-made, handed-in
/// and mixed logs, tampered and re-chained prefixes, and right, wrong and
/// unparsable keys. The bookkeeping field stays out of `Debug`.
#[test]
fn own_entries_verify_as_a_full_rewalk() {
    let node = node();
    let other = Identity::generate("did:mata:other").unwrap();
    let agent = Did::from("did:agent:bot");
    let record = |log: &mut AuditLog, from: u64, n: u64| {
        for i in from..from + n {
            let decision = if i % 3 == 0 {
                AuditDecision::Denied(DenyReason::OpNotGranted)
            } else {
                AuditDecision::Allowed
            };
            log.record(&node, 100 + i, &agent, &scope(), Ops::READ, Some([i as u8; 16]), decision)
                .unwrap();
        }
    };
    let mut own = AuditLog::new();
    record(&mut own, 0, 6);

    let mut mixed = AuditLog::from_entries(own.entries()[..3].to_vec());
    record(&mut mixed, 3, 3);

    let mut tampered = own.entries()[..3].to_vec();
    tampered[1].at_unix = 999;
    let mut tampered = AuditLog::from_entries(tampered);
    record(&mut tampered, 3, 2);

    let mut swapped = own.entries()[..3].to_vec();
    swapped.swap(0, 1);
    let mut swapped = AuditLog::from_entries(swapped);
    record(&mut swapped, 3, 2);

    let mut resigned = own.entries()[..2].to_vec();
    resigned[1].node_signature = other_signature(&other);
    let mut resigned = AuditLog::from_entries(resigned);
    record(&mut resigned, 2, 2);

    let cloned = own.clone();
    let empty = AuditLog::new();
    let keys: [&[u8]; 4] = [node.public_key(), other.public_key(), &[2, 7, 7], &[]];
    for log in [&own, &mixed, &tampered, &swapped, &resigned, &cloned, &empty] {
        for key in keys {
            let rewalk = AuditLog::from_entries(log.entries().to_vec());
            assert_eq!(format!("{:?}", log.verify(key)), format!("{:?}", rewalk.verify(key)));
        }
        assert!(!format!("{log:?}").contains("self_made_from"));
    }
    own.verify(node.public_key()).unwrap();
    mixed.verify(node.public_key()).unwrap();
}

fn other_signature(other: &Identity) -> Vec<u8> {
    other.sign(b"not this entry")
}
