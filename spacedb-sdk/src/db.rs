//! The [`Database`] — the offline-first local replica a developer holds.
//!
//! It owns the local CRDT documents (one per collection), a strong-tier quorum, an
//! mID key directory + revocation set, and a rate card. Every mutating op runs the
//! same spine: **authorize** (mID), **charge** (budget), **route by tier**, and
//! **return the honest [`Outcome`]** of what was actually achieved. Reads are local
//! and always available; sync is explicit CRDT merge, so the whole thing works with
//! no network at all.

use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use crate::names::NameMap;
use std::hash::{Hash, Hasher};

use spacedb_access::{Decision, Identity, MemKeyDirectory, Ops, RevocationSet, SignedCapability};
use spacedb_consistency::{Outcome, QuorumGroup, StrongResult, Tier};
use spacedb_crdt::{CrdtDoc, CrdtError, Watcher};
use spacedb_meter::{MeterError, RateCard, Usage};

use crate::error::{SdkError, SdkResult};
use crate::schema::{CrdtType, FieldSpec, Schema};
use crate::session::Session;

/// Fuel charged per mutating op (a flat, deterministic write cost for the demo;
/// a real deployment would meter actual work).
const WRITE_FUEL: u64 = 1_000;

/// An offline-first SpaceDB replica.
pub struct Database {
    node: Identity,
    actor_id: u64,
    directory: MemKeyDirectory,
    revocations: RevocationSet,
    rate_card: RateCard,
    clock: u64,
    /// Each collection's schema and document under one name, so a write
    /// finds both with one lookup.
    collections: NameMap<Collection>,
    quorum: QuorumGroup,
}

impl Database {
    /// Open a local replica for `node`. In-memory and offline by construction;
    /// durability via `spacedb-store` and a real placed quorum are wiring the host
    /// supplies.
    pub fn open(node: Identity) -> Self {
        let actor_id = actor_id_for(&node.did().0);
        Self {
            node,
            actor_id,
            directory: MemKeyDirectory::new(),
            revocations: RevocationSet::new(),
            rate_card: default_rate_card(),
            clock: 0,
            collections: NameMap::default(),
            // a self-hosted 3-member strong-tier quorum (placement is the M4 seam)
            quorum: QuorumGroup::new(["q0", "q1", "q2"]),
        }
    }

    /// This replica's mID.
    pub fn node(&self) -> &Identity {
        &self.node
    }

    /// Publish an identity's key so capabilities it issues can be verified.
    pub fn register_identity(&self, identity: &Identity) -> SdkResult<()> {
        self.directory
            .publish(identity)
            .map_err(|e| SdkError::Auth(e.to_string()))
    }

    /// Register a collection's schema.
    pub fn define(&mut self, schema: Schema) {
        // Replaces an earlier schema; a document already there is kept.
        match self.collections.get_mut(schema.collection()) {
            Some(entry) => entry.schema = Some(schema),
            None => {
                let name = schema.collection().to_string();
                self.collections.insert(
                    name,
                    Collection {
                        schema: Some(schema),
                        doc: None,
                    },
                );
            }
        }
    }

    /// Set the logical clock used for capability expiry checks.
    pub fn set_clock(&mut self, now_unix: u64) {
        self.clock = now_unix;
    }

    /// The micro-`$MATA` cost of one mutating op under the current rate card.
    pub fn write_cost(&self) -> u64 {
        write_cost(&self.rate_card)
    }

    /// Begin a session for the holder of `capability`.
    pub fn session(&self, capability: SignedCapability) -> Session {
        Session::from_capability(capability)
    }

    /// Revoke a capability by id (mID kill-switch).
    pub fn revoke(&mut self, capability_id: [u8; 16]) {
        self.revocations.revoke(capability_id);
    }

    // ── convergent / causal writes ──────────────────────────────────────────

    /// Set a `Register` field. Returns the honest [`Outcome`] (`Local` for
    /// convergent/causal — durable here, converging outward).
    pub fn put_register(
        &mut self,
        session: &mut Session,
        collection: &str,
        field: &str,
        value: &str,
    ) -> SdkResult<Outcome> {
        let (tier, doc) = self.begin_write(session, collection, field, CrdtType::Register)?;
        doc.set_register(field, &value).map_err(crdt_err)?;
        Ok(local_outcome(tier, session, doc))
    }

    /// Add `delta` to a `Counter` field.
    pub fn increment(
        &mut self,
        session: &mut Session,
        collection: &str,
        field: &str,
        delta: i64,
    ) -> SdkResult<Outcome> {
        let (tier, doc) = self.begin_write(session, collection, field, CrdtType::Counter)?;
        doc.increment(field, delta);
        Ok(local_outcome(tier, session, doc))
    }

    /// Append to a `Text` field.
    pub fn append_text(
        &mut self,
        session: &mut Session,
        collection: &str,
        field: &str,
        text: &str,
    ) -> SdkResult<Outcome> {
        let (tier, doc) = self.begin_write(session, collection, field, CrdtType::Text)?;
        doc.text_push(field, text);
        Ok(local_outcome(tier, session, doc))
    }

    /// Add an element to a `Set` field.
    pub fn add_to_set(
        &mut self,
        session: &mut Session,
        collection: &str,
        field: &str,
        element: &str,
    ) -> SdkResult<Outcome> {
        let (tier, doc) = self.begin_write(session, collection, field, CrdtType::Set)?;
        doc.set_add(field, element);
        Ok(local_outcome(tier, session, doc))
    }

    // ── strong writes ───────────────────────────────────────────────────────

    /// Claim a globally-unique `value` for a strong-tier field (e.g. a username).
    /// Returns the quorum's honest [`StrongResult`]: `Committed`, `Rejected`
    /// (already taken), or `Unavailable` (no quorum — fails safe, commits nothing).
    pub fn claim_unique(
        &mut self,
        session: &mut Session,
        collection: &str,
        field: &str,
        value: &str,
    ) -> SdkResult<StrongResult> {
        let spec = self.require_field(collection, field, CrdtType::Register)?;
        if spec.tier != Tier::Strong {
            return Err(SdkError::WrongType {
                field: field.to_string(),
                expected: CrdtType::Register,
                found: spec.crdt,
            });
        }
        self.authorize_op(session, collection, Ops::WRITE)?;
        self.charge(session)?;
        // The quorum copies the owner when it stores it; lend it the bytes.
        let owner = session.actor.0.as_bytes();
        let quorum = &mut self.quorum;
        Ok(with_unique_key(collection, field, value, |key| quorum.claim_unique(key, owner)))
    }

    /// Who owns a claimed unique `value`, if anyone (a quorum read).
    pub fn unique_owner(
        &self,
        collection: &str,
        field: &str,
        value: &str,
    ) -> Option<String> {
        match with_unique_key(collection, field, value, |key| self.quorum.read(key)) {
            Ok((Some(bytes), _)) => Some(
                String::from_utf8(bytes)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
            ),
            _ => None,
        }
    }

    /// Partition a strong-tier quorum member (testing / chaos).
    pub fn quorum_partition(&mut self, member: &str) -> bool {
        self.quorum.partition(member)
    }

    /// Heal a strong-tier quorum member.
    pub fn quorum_heal(&mut self, member: &str) -> bool {
        self.quorum.heal(member)
    }

    // ── reads ───────────────────────────────────────────────────────────────

    /// Read a `Register`, with the honest consistency [`Outcome`] of the read.
    /// Requires read authorization.
    pub fn read_register(
        &self,
        session: &mut Session,
        collection: &str,
        field: &str,
    ) -> SdkResult<(Option<String>, Outcome)> {
        let entry = self.collections.get(collection);
        let spec = field_spec(entry, collection, field, CrdtType::Register)?;
        self.authorize_op(session, collection, Ops::READ)?;
        let doc = entry.and_then(|c| c.doc.as_ref());
        let value = match doc {
            Some(d) => d.get_register::<String>(field).map_err(crdt_err)?,
            None => None,
        };
        let outcome = match (spec.tier, doc) {
            (Tier::Causal, Some(d)) => session.causal.read(d),
            (Tier::Causal, None) => Outcome::Committed(Tier::Causal),
            (tier, _) => Outcome::Committed(tier),
        };
        Ok((value, outcome))
    }

    /// Local (always-available) reads — the convergent view on this replica.
    pub fn counter(&self, collection: &str, field: &str) -> i64 {
        self.doc(collection).map_or(0, |d| d.counter(field))
    }

    pub fn text(&self, collection: &str, field: &str) -> String {
        self.doc(collection)
            .map_or_else(String::new, |d| d.text(field))
    }

    pub fn set_members(&self, collection: &str, field: &str) -> Vec<String> {
        self.doc(collection)
            .map_or_else(Vec::new, |d| d.set_members(field))
    }

    // ── reactive + sync ─────────────────────────────────────────────────────

    /// A reactive watcher for a collection: `drain_changed()` returns true after
    /// any local or merged change.
    pub fn watch(&mut self, collection: &str) -> Watcher {
        self.doc_mut(collection).watch()
    }

    /// Export this replica's state for a collection (offline sync).
    pub fn export(&self, collection: &str) -> Vec<u8> {
        self.doc(collection)
            .map_or_else(Vec::new, |d| d.encode_full())
    }

    /// Merge another replica's exported state into this one (convergent).
    pub fn import(&mut self, collection: &str, update: &[u8]) -> SdkResult<()> {
        self.doc_mut(collection).apply_update(update).map_err(crdt_err)
    }

    // ── internals ───────────────────────────────────────────────────────────

    fn require_field(
        &self,
        collection: &str,
        field: &str,
        expected: CrdtType,
    ) -> SdkResult<FieldSpec> {
        field_spec(
            self.collections.get(collection),
            collection,
            field,
            expected,
        )
    }

    /// The shared write prologue, on one lookup of the collection: check the
    /// field, reject strong puts, authorize, charge, then the collection's
    /// document (created on its first write). Returns the field's tier for
    /// outcome routing, and the document.
    fn begin_write(
        &mut self,
        session: &mut Session,
        collection: &str,
        field: &str,
        expected: CrdtType,
    ) -> SdkResult<(Tier, &CrdtDoc)> {
        let actor = self.actor_id;
        let entry = self.collections.get_mut(collection);
        let spec = field_spec(entry.as_deref(), collection, field, expected)?;
        if spec.tier == Tier::Strong {
            return Err(SdkError::StrongFieldNeedsClaim(collection.to_string()));
        }
        authorize(
            &self.directory,
            self.clock,
            &self.revocations,
            session,
            collection,
            Ops::WRITE,
        )?;
        charge(&self.rate_card, session)?;
        let entry = entry.expect("the field has a schema, so its collection is here");
        let doc: &CrdtDoc = entry.doc.get_or_insert_with(|| new_doc(actor));
        Ok((spec.tier, doc))
    }

    fn authorize_op(&self, session: &mut Session, collection: &str, op: Ops) -> SdkResult<()> {
        authorize(
            &self.directory,
            self.clock,
            &self.revocations,
            session,
            collection,
            op,
        )
    }

    fn charge(&self, session: &mut Session) -> SdkResult<()> {
        charge(&self.rate_card, session)
    }

    /// A collection's document, if it has one.
    fn doc(&self, collection: &str) -> Option<&CrdtDoc> {
        self.collections
            .get(collection)
            .and_then(|c| c.doc.as_ref())
    }

    /// A collection's document, created (with its entry) on first use.
    fn doc_mut(&mut self, collection: &str) -> &CrdtDoc {
        let actor = self.actor_id;
        self.collections
            .entry(collection.to_string())
            .or_insert_with(|| Collection {
                schema: None,
                doc: None,
            })
            .doc
            .get_or_insert_with(|| new_doc(actor))
    }
}

/// A collection's schema (once defined) and document (once first written,
/// watched or imported into). An entry with no schema is a collection that was
/// never defined, exactly as an absent one.
struct Collection {
    schema: Option<Schema>,
    doc: Option<CrdtDoc>,
}

/// A collection's document. Unlogged: the SDK never drains take_local_updates,
/// so a logged document would encode every write into a buffer nobody reads
/// (and grow it forever).
fn new_doc(actor: u64) -> CrdtDoc {
    CrdtDoc::new_unlogged(actor)
}

/// `field`'s spec in `collection`'s schema, checked to be an `expected` CRDT.
fn field_spec(
    entry: Option<&Collection>,
    collection: &str,
    field: &str,
    expected: CrdtType,
) -> SdkResult<FieldSpec> {
    let schema = entry
        .and_then(|c| c.schema.as_ref())
        .ok_or_else(|| SdkError::UnknownCollection(collection.to_string()))?;
    let spec = schema.spec(field).ok_or_else(|| SdkError::UnknownField {
        collection: collection.to_string(),
        field: field.to_string(),
    })?;
    if spec.crdt != expected {
        return Err(SdkError::WrongType {
            field: field.to_string(),
            expected,
            found: spec.crdt,
        });
    }
    Ok(spec)
}

/// Authorize `op` on `collection` for the session's actor.
fn authorize(
    directory: &MemKeyDirectory,
    clock: u64,
    revocations: &RevocationSet,
    session: &mut Session,
    collection: &str,
    op: Ops,
) -> SdkResult<()> {
    // The collection is passed as a name: no `Scope` (and no owned copy of
    // the name) is built per op. Round 1 measured a cached Scope as worse
    // than the copy; this has neither.
    match session.capability.authorize_collection(
        &session.actor,
        collection,
        op,
        directory,
        clock,
        revocations,
    ) {
        Ok(Decision::Allow) => Ok(()),
        Ok(Decision::Deny(reason)) => Err(SdkError::Denied(reason)),
        Err(e) => Err(SdkError::Auth(e.to_string())),
    }
}

/// Charge the session one mutating op under `rate_card`.
fn charge(rate_card: &RateCard, session: &mut Session) -> SdkResult<()> {
    let cost = write_cost(rate_card);
    session.budget.charge(cost).map_err(|e| match e {
        MeterError::OverBudget { cost, remaining } => SdkError::OverBudget { cost, remaining },
        other => SdkError::Auth(other.to_string()),
    })
}

/// The micro-`$MATA` cost of one mutating op under `rate_card`.
fn write_cost(rate_card: &RateCard) -> u64 {
    rate_card.price(&Usage::compute(WRITE_FUEL, 1))
}

/// Convergent/causal writes are locally durable (`Local`); a causal field also
/// advances the session's causal token so it reads its own write.
fn local_outcome(tier: Tier, session: &mut Session, doc: &CrdtDoc) -> Outcome {
    match tier {
        Tier::Causal => session.causal.record_write(doc),
        _ => Outcome::Local,
    }
}

thread_local! {
    /// The buffer [`with_unique_key`] joins keys into, reused across calls.
    static UNIQUE_KEY: RefCell<String> = const { RefCell::new(String::new()) };
}

/// The largest buffer [`UNIQUE_KEY`] keeps between calls, in bytes.
const UNIQUE_KEY_KEEP: usize = 1024;

/// Run `f` on the quorum key `collection/field/value` - the quorum only reads
/// it (and copies it itself the first time it stores it). In the collection
/// and the field, every `/` and `\` is escaped with a `\` (see
/// [`push_key_part`]), so the first unescaped `/` ends the collection and the
/// next the field, and two different (collection, field, value) triples never
/// share a key; names without either character join exactly as before.
///
/// The key is joined into a reused per-thread `String`: pushing `&str` parts
/// needs no UTF-8 check, where a stack buffer had to be zeroed and then
/// validated with `from_utf8` (the crate forbids `unsafe`). A thread-local
/// rather than a field keeps `Database` `Sync`; `f` (quorum code) never
/// re-enters here, and a re-entrant call would still be correct, through a
/// fresh `String`.
fn with_unique_key<R>(collection: &str, field: &str, value: &str, f: impl FnOnce(&str) -> R) -> R {
    let join = |key: &mut String| {
        key.clear();
        push_key_part(key, collection);
        key.push('/');
        push_key_part(key, field);
        key.push('/');
        key.push_str(value);
    };
    UNIQUE_KEY.with(|cell| match cell.try_borrow_mut() {
        Ok(mut key) => {
            join(&mut *key);
            let r = f(key.as_str());
            // An outsized value's key is not kept for the life of the thread.
            if key.capacity() > UNIQUE_KEY_KEEP {
                *key = String::new();
            }
            r
        }
        Err(_) => {
            let mut key = String::new();
            join(&mut key);
            f(key.as_str())
        }
    })
}

/// Push a collection or field name into a quorum key with `/` and `\`
/// escaped by a `\`. A plain `collection/field/value` join was ambiguous:
/// ("a/b", "c", v) and ("a", "b/c", v) both made "a/b/c/v", so a claim in one
/// field refused the other's and `unique_owner` answered for the wrong field.
fn push_key_part(key: &mut String, part: &str) {
    if !part.bytes().any(|b| b == b'/' || b == b'\\') {
        key.push_str(part);
        return;
    }
    for ch in part.chars() {
        if ch == '/' || ch == '\\' {
            key.push('\\');
        }
        key.push(ch);
    }
}

fn actor_id_for(did: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    did.hash(&mut hasher);
    hasher.finish() | 1 // never 0
}

fn default_rate_card() -> RateCard {
    RateCard {
        storage_per_gib_month: 5_000_000,
        compute_per_megafuel: 1_000_000,
        compute_per_invocation: 1_000,
        transit_per_gib: 1_000_000,
    }
}

fn crdt_err(e: CrdtError) -> SdkError {
    SdkError::Crdt(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key as the quorum sees it, decoded back: the collection and the
    /// field up to their unescaped `/`, the value the rest.
    fn decode(key: &str) -> (String, String, String) {
        let mut parts = [String::new(), String::new()];
        let mut chars = key.chars();
        for part in &mut parts {
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => part.push(chars.next().expect("an escape escapes something")),
                    '/' => break,
                    other => part.push(other),
                }
            }
        }
        let [c, f] = parts;
        (c, f, chars.as_str().to_string())
    }

    /// The key is the plain `collection/field/value` text when neither name
    /// holds a `/` or `\`, and always decodes back to its own triple, so no
    /// two triples share a key: for parts empty, short, long (past the old
    /// 128-byte stack buffer), non-ASCII and full of separators, called back to
    /// back (the buffer is reused) and nested.
    #[test]
    fn unique_key_is_unambiguous_and_plain_for_plain_names() {
        let long = "x".repeat(200);
        let parts = [
            "",
            "a",
            "users",
            "user/name",
            "/",
            "\\",
            "a\\/b",
            "\u{e9}\u{2014}\u{fc}",
            long.as_str(),
        ];
        let mut seen = std::collections::HashMap::new();
        for c in parts {
            for f in parts {
                for v in parts {
                    let key = with_unique_key(c, f, v, str::to_string);
                    let plain = |s: &str| !s.contains('/') && !s.contains('\\');
                    if plain(c) && plain(f) {
                        assert_eq!(key, format!("{c}/{f}/{v}"));
                    }
                    assert_eq!(decode(&key), (c.to_string(), f.to_string(), v.to_string()));
                    assert_eq!(seen.insert(key.clone(), (c, f, v)), None, "{key}");
                    let nested = with_unique_key(c, f, v, |outer| {
                        let inner = with_unique_key(v, f, c, str::to_string);
                        (outer.to_string(), inner)
                    });
                    assert_eq!(nested.0, key);
                    assert_eq!(decode(&nested.1), (v.to_string(), f.to_string(), c.to_string()));
                }
            }
        }
        // The colliding pair from the bug report.
        assert_ne!(
            with_unique_key("a/b", "c", "x", str::to_string),
            with_unique_key("a", "b/c", "x", str::to_string)
        );
    }
}
