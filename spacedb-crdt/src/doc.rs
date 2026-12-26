//! [`CrdtDoc`] — a convergent document with a typed field→CRDT-type mapping.
//!
//! A document is a yrs `Doc` (the Y-CRDT engine that guarantees convergence). On
//! top of it we expose a small set of **field types**, each chosen by the schema
//! for the merge behaviour it wants — this typed mapping is the genuinely new
//! work of M2; yrs handles the hard part (conflict-free merge).
//!
//! S1 ships two field types with deliberately different merge semantics:
//!
//! - **LWW-Register** — a scalar whose concurrent writes resolve last-writer-wins
//!   by the CRDT's logical clock (not wall time). The ~95% case: names, statuses,
//!   any "the latest value wins" field. Stored as a JSON string in a yrs map, so a
//!   register can hold any `serde` type.
//! - **PN-Counter** — a tally that merges by **summation**: each actor keeps its
//!   own running subtotal under its own key, and the value is the sum. Concurrent
//!   increments from different actors don't conflict; they add up. (Counters give
//!   a convergent *total*, not a non-negative invariant — that's a strong-tier,
//!   L3 concern.)
//!
//! ## Local-first
//!
//! Every mutation applies to the in-memory document and returns immediately —
//! there is no coordination on the write path. Changes are shipped as **updates**
//! ([`CrdtDoc::encode_update_since`]) and merged on other replicas
//! ([`CrdtDoc::apply_update`]); the merge is order-independent (the convergence
//! property test proves it). Persistence into the encrypted store is M2-S2.
//!
//! ## Actor id
//!
//! Each replica has an **actor id** — in production derived from the writer's
//! device/mID key so provenance is intrinsic. Two replicas must not share an
//! actor id.
//!
//! It is **not** the yrs client id, and the two must not be bound together. A
//! yrs client id identifies a document *instance*: the clock is per client and
//! a freshly constructed `Doc` starts at zero, so a reloaded document that
//! reuses its actor id as its client id writes over clocks its own imported
//! blocks already hold. See [`CrdtDoc::new`].

use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{de::DeserializeOwned, Serialize};
use yrs::encoding::write::Write as _;
use yrs::updates::decoder::Decode;
use yrs::updates::encoder::Encode;
use yrs::{
    Any, Array, ArrayRef, Doc, GetString, Map, MapRef, Out, ReadTxn, StateVector, Text, TextRef,
    Transact, TransactionMut, Update, WriteTxn,
};

use crate::error::{CrdtError, CrdtResult};
use crate::reactive::Watcher;

/// The single root map that holds register values and per-actor counter subtotals.
const FIELDS_MAP: &str = "_fields";

/// Separator that namespaces counter subtotal keys away from register keys.
/// `0x01` is not expected in field names, so `register("x")` (key `"x"`) and
/// `counter("x")` (keys `"\u{1}c\u{1}x\u{1}<actor>"`) never collide.
const SEP: char = '\u{1}';

/// Run `f` on a stored value's text. Everything this document writes is a string
/// (`Any::String`), whose text is borrowed rather than copied; anything else
/// falls back to `Out::to_string`, exactly what the callers did before.
fn with_text<R, T: ReadTxn>(out: Out, txn: &T, f: impl FnOnce(&str) -> R) -> R {
    match out {
        Out::Any(Any::String(s)) => f(&s),
        other => f(&other.to_string(txn)),
    }
}

thread_local! {
    /// The buffer [`register_json`] serializes into, kept per thread.
    static REGISTER_JSON: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A register buffer that grew past this is not kept.
const REGISTER_JSON_KEEP_MAX: usize = 64 * 1024;

/// `serde_json::to_string(value)` as the `Arc<str>` the map stores it in.
/// `to_string` is `to_writer` into a fresh `Vec` (then `String`), and the map
/// copied that `String` into a new `Arc<str>` and freed it; this writes into
/// one reused per-thread buffer and makes only the `Arc`. Same bytes, same
/// error (the same serializer runs; a `Vec` writer cannot fail). If the buffer
/// is busy (a `Serialize` impl writing a register) or gone (thread teardown),
/// it is `to_string` as before.
fn register_json<T: Serialize>(value: &T) -> serde_json::Result<Arc<str>> {
    let reused = REGISTER_JSON.try_with(|buf| {
        let mut buf = buf.try_borrow_mut().ok()?;
        buf.clear();
        let result = match serde_json::to_writer(&mut *buf, value) {
            Ok(()) => std::str::from_utf8(&buf).ok().map(|json| Ok(Arc::<str>::from(json))),
            Err(e) => Some(Err(e)),
        };
        if buf.capacity() > REGISTER_JSON_KEEP_MAX {
            *buf = Vec::new();
        }
        result
    });
    match reused {
        Ok(Some(result)) => result,
        _ => serde_json::to_string(value).map(Arc::<str>::from),
    }
}

/// A set of owned strings [`add_member_text`] adds to.
trait MemberSet {
    fn has(&self, s: &str) -> bool;
    fn add(&mut self, s: String);
}

impl MemberSet for std::collections::HashSet<String> {
    #[inline]
    fn has(&self, s: &str) -> bool {
        self.contains(s)
    }

    #[inline]
    fn add(&mut self, s: String) {
        self.insert(s);
    }
}

impl MemberSet for std::collections::BTreeSet<String> {
    #[inline]
    fn has(&self, s: &str) -> bool {
        self.contains(s)
    }

    #[inline]
    fn add(&mut self, s: String) {
        self.insert(s);
    }
}

/// `members.insert(out.to_string(txn))`, borrowing the element's text: an
/// element already in the set (most of an add-log's entries are repeats) is
/// a lookup, not a formatted copy that the set then drops. A string's
/// `to_string` is its `Display`, `f.write_str(value)`, so `to_owned` is the
/// same `String`; anything else still goes through `to_string`.
#[inline]
fn add_member_text<S: MemberSet, T: ReadTxn>(members: &mut S, out: Out, txn: &T) {
    with_text(out, txn, |s| {
        if !members.has(s) {
            members.add(s.to_owned());
        }
    });
}

/// A short string formatted into a fixed stack buffer - writing past `N` bytes
/// fails rather than allocating, so the caller can fall back to a `String`.
struct StackStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackStr<N> {
    fn new() -> Self {
        Self { buf: [0; N], len: 0 }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).expect("written only from &str")
    }
}

impl<const N: usize> fmt::Write for StackStr<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }

    // The default goes through `encode_utf8` and `write_str`: a runtime-length
    // copy of one byte for every separator.
    fn write_char(&mut self, c: char) -> fmt::Result {
        if c.is_ascii() {
            *self.buf.get_mut(self.len).ok_or(fmt::Error)? = c as u8;
            self.len += 1;
            Ok(())
        } else {
            self.write_str(c.encode_utf8(&mut [0; 4]))
        }
    }
}

impl<const N: usize> StackStr<N> {
    /// Append the decimal form of `v`, the way `write!("{v}")` would, without
    /// the formatter: a `Display` round trip through `fmt::write` and
    /// `pad_integral` was a third of every counter increment's self cost.
    #[inline]
    fn push_i64(&mut self, v: i64) -> fmt::Result {
        if v < 0 {
            self.write_char('-')?;
        }
        self.push_u64(v.unsigned_abs())
    }

    #[inline]
    fn push_u64(&mut self, mut v: u64) -> fmt::Result {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        let text = &digits[at..];
        if self.len + text.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + text.len()].copy_from_slice(text);
        self.len += text.len();
        Ok(())
    }

    /// `write_str` for the three one-byte separators and the field name: the
    /// same bytes `write!` produces, by direct copy.
    #[inline]
    fn push_counter_key(&mut self, field: &str, actor: u64) -> fmt::Result {
        self.write_char(SEP)?;
        self.write_char('c')?;
        self.write_char(SEP)?;
        self.write_str(field)?;
        self.write_char(SEP)?;
        self.push_u64(actor)
    }
}

/// A derived root/key name (`text<SEP>field`, ...), formatted on the stack when
/// it fits - it is only ever looked up by `&str` - and on the heap when not.
enum Name {
    Stack(StackStr<96>),
    Heap(String),
}

impl Name {
    /// `prefix<SEP>field`: the bytes `format!("{prefix}{SEP}{field}")` makes,
    /// copied in directly. The formatter's `{SEP}` is `write_char` and its
    /// `{field}` (no width, no precision) is `write_str`, so this is the same
    /// string without `fmt::write`.
    #[inline]
    fn root(prefix: &str, field: &str) -> Self {
        let mut s = StackStr::new();
        if s.write_str(prefix).is_ok() && s.write_char(SEP).is_ok() && s.write_str(field).is_ok() {
            Name::Stack(s)
        } else {
            let mut heap = String::with_capacity(prefix.len() + SEP.len_utf8() + field.len());
            heap.push_str(prefix);
            heap.push(SEP);
            heap.push_str(field);
            Name::Heap(heap)
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Name::Stack(s) => s.as_str(),
            Name::Heap(s) => s,
        }
    }
}

/// A convergent document: a yrs CRDT plus a typed field API.
pub struct CrdtDoc {
    doc: Doc,
    fields: MapRef,
    actor: u64,
    /// Bumped on every mutating transaction (local or remote-applied) by
    /// [`finish`](Self::finish) — the basis for reactive queries.
    revision: Arc<AtomicU64>,
    /// The raw v1 update bytes of every **local** mutation, buffered for broadcast.
    /// Shipping these verbatim (rather than re-encoding a delta or a snapshot) is the
    /// canonical, merge-defect-free way to replicate: each atomic update is applied
    /// exactly once on every peer, so there is no partial-overlap re-merge that the
    /// underlying engine mishandles for some actor-id orderings. Drained by
    /// [`CrdtDoc::take_local_updates`].
    pending: Mutex<Vec<Vec<u8>>>,
    /// Whether local mutations are buffered into `pending` at all (see
    /// [`new_unlogged`](Self::new_unlogged)).
    log_local_updates: bool,
    /// The last [`state_vector`](Self::state_vector) encoding and the revision
    /// it was taken at: the vector only changes when the document does, and
    /// every change bumps the revision.
    sv_cache: Mutex<Option<(u64, Vec<u8>)>>,
    /// Recent [`counter`](Self::counter) totals as `(revision, field, total)`:
    /// a total only changes when the document does, and every change bumps the
    /// revision, so a hit skips the walk over every key and the parse of every
    /// subtotal. A few slots cover the fields a caller polls between writes.
    counter_memo: Mutex<Vec<(u64, String, i64)>>,
    /// The members of the last OR-Set field queried by
    /// [`set_contains`](Self::set_contains), as `(revision, field, members)`:
    /// rebuilt when the document changes, so repeated membership tests are a
    /// hash lookup instead of a string compare against every element.
    set_memo: Mutex<Option<(u64, String, std::collections::HashSet<String>)>>,
    /// The last delta [`encode_update_since`](Self::encode_update_since)
    /// produced, as `(revision, peer state vector, update)`. A delta is a pure
    /// function of the document's state and the peer's vector: while neither
    /// moves, the same bytes come back from here instead of a walk over every
    /// block of the store (the delete set is re-derived from all of them on
    /// each encode). Anti-entropy rounds between converged replicas ask the
    /// same question again and again.
    delta_memo: Mutex<Option<(u64, Vec<u8>, Vec<u8>)>>,
    /// What this document resolved for its hottest fields, kept so the next
    /// write to the same field skips resolving it again; see [`Handles`].
    handles: Mutex<Handles>,
}

/// Deltas longer than this are not remembered (one buffer per document).
const DELTA_MEMO_MAX: usize = 256 * 1024;

/// How many fields of each kind [`Handles`] remembers. A field past it is
/// resolved on every call, exactly as before.
const HANDLE_SLOTS: usize = 8;

/// Per-field values that depend only on the field name (and the document's
/// fixed actor id), resolved on a field's first write and reused after it.
/// Entries are only ever added, never changed, so a hit is the value a fresh
/// resolution would produce.
#[derive(Default)]
struct Handles {
    /// `(field, counter_key(field, actor))`. yrs keeps a map key as an
    /// `Arc<str>` and makes a new one from a `&str` on every insert; handing
    /// it this one is the same key bytes without the allocation and copy (yrs
    /// compares keys only by value), and without rebuilding the key.
    counter_keys: Vec<(Box<str>, Arc<str>)>,
    /// `(field, root text "text<SEP>field")`. A root type lives as long as
    /// its document (yrs never removes one from the store), so the handle a
    /// write resolved is the one every later lookup returns. Filled only by
    /// the creating lookup, which also settles the root's type.
    texts: Vec<(Box<str>, TextRef)>,
    /// `(field, root array "set<SEP>field")`, as `texts`.
    sets: Vec<(Box<str>, ArrayRef)>,
}

/// The entry for `field` in a [`Handles`] list.
#[inline]
fn handle_for<'a, H>(slots: &'a [(Box<str>, H)], field: &str) -> Option<&'a H> {
    slots.iter().find(|(f, _)| &**f == field).map(|(_, h)| h)
}

/// How many counter fields the read memo remembers.
const COUNTER_MEMO_SLOTS: usize = 4;

impl CrdtDoc {
    /// Create a document for the replica identified by `actor_id` (the yrs client
    /// id). Two replicas must use distinct ids.
    pub fn new(actor_id: u64) -> Self {
        Self::with_update_log(actor_id, true)
    }

    /// [`new`](Self::new) for a replica that never relays its local updates
    /// verbatim - one that syncs only by state-vector anti-entropy
    /// ([`state_vector`](Self::state_vector) / [`encode_update_since`](Self::encode_update_since))
    /// or by full state. Its local writes skip encoding an update nobody will
    /// drain (and the buffer that would otherwise grow for the document's life);
    /// [`take_local_updates`](Self::take_local_updates) always returns nothing.
    /// Everything else, the revision counter included, behaves as for `new`.
    pub fn new_unlogged(actor_id: u64) -> Self {
        Self::with_update_log(actor_id, false)
    }

    fn with_update_log(actor_id: u64, log_local_updates: bool) -> Self {
        // A FRESH yrs client id, deliberately not `actor_id`.
        //
        // These are two different things and binding them together loses data.
        // A yrs client id identifies a document INSTANCE, because the clock is
        // per client and a newly constructed `Doc` starts its clock at zero.
        // An actor id identifies a replica across its whole life.
        //
        // Reuse the actor id as the client id and every reload is a new
        // document claiming to be the same client with a rewound clock: the
        // blocks it imports occupy clocks 0..n for that client, and the first
        // local write afterwards takes a clock already spoken for. The document
        // that results cannot be imported again - measured, it fails on the
        // third load, and `yrs` panics with a divide-by-zero in `find_pivot`
        // rather than reporting anything.
        //
        // Fresh-id-per-instance is the ordinary way to load a persisted yrs
        // document: prior blocks keep the client id they were written under and
        // new writes get their own, which is what makes the merge well-defined.
        //
        // `actor_id` is still the replica's identity and still what counter
        // subtotals are keyed by - see `counter_key` - so provenance and the
        // "two replicas must not share an actor id" invariant are unchanged.
        Self::from_doc(Doc::new(), actor_id, log_local_updates)
    }

    /// [`with_update_log`](Self::with_update_log) on a `Doc` the caller made
    /// (see there for why it must be a fresh one).
    #[inline]
    pub(crate) fn from_doc(doc: Doc, actor_id: u64, log_local_updates: bool) -> Self {
        // Create the root field map before attaching the observer, so its
        // one-time creation isn't counted as a content change.
        let fields = doc.transact_mut().get_or_insert_map(FIELDS_MAP);
        Self::assemble(doc, fields, actor_id, log_local_updates)
    }

    /// A logged document on the fresh `doc` with the update `state` merged
    /// in: [`from_doc`](Self::from_doc) and then
    /// [`apply_update`](Self::apply_update), in ONE yrs transaction instead of
    /// two. Creating the root map writes no block, deletes nothing and does
    /// not move the state vector, so the merged state, the revision (bumped
    /// once if the update changed anything) and the empty update log are
    /// what the two transactions left; the errors are the same, in the same
    /// order (decode, then apply).
    pub(crate) fn from_doc_with_state(doc: Doc, actor_id: u64, state: &[u8]) -> CrdtResult<Self> {
        let (fields, changed) = {
            let mut txn = doc.transact_mut();
            let fields = txn.get_or_insert_map(FIELDS_MAP);
            let update = Update::decode_v1(state)
                .map_err(|e| CrdtError::DecodeUpdate(e.to_string()))?;
            txn.apply_update(update)
                .map_err(|e| CrdtError::ApplyUpdate(e.to_string()))?;
            // `finish`'s test, for a remote integration (never logged).
            txn.commit();
            let unchanged =
                txn.delete_set().is_empty() && txn.after_state() == txn.before_state();
            (fields, !unchanged)
        };
        let this = Self::assemble(doc, fields, actor_id, true);
        if changed {
            this.revision.fetch_add(1, Ordering::Relaxed);
        }
        Ok(this)
    }

    #[inline]
    fn assemble(doc: Doc, fields: MapRef, actor_id: u64, log_local_updates: bool) -> Self {
        // No yrs observer. Every transaction on this document is opened by a
        // method of this type, and each of them ends in `finish`, which does
        // what the transaction-cleanup observer used to: the "anything
        // changed" test, the revision bump and, for a logged document, the
        // raw-update encoding of a local mutation. The observer cost every
        // commit a cloned before-state, after-state and delete set (for the
        // event it was handed) plus an atomic flag to tell local from remote;
        // here the transaction is read in place and locality is known at the
        // call site.
        Self {
            doc,
            fields,
            actor: actor_id,
            revision: Arc::new(AtomicU64::new(0)),
            pending: Mutex::new(Vec::new()),
            log_local_updates,
            sv_cache: Mutex::new(None),
            counter_memo: Mutex::new(Vec::new()),
            set_memo: Mutex::new(None),
            delta_memo: Mutex::new(None),
            handles: Mutex::new(Handles::default()),
        }
    }

    /// Commit `txn` and account for it: a transaction that changed nothing
    /// (no block integrated, nothing deleted) leaves the document as it was;
    /// one that did bumps the revision and, when it was a `local` mutation on
    /// a logged document, buffers its raw update for broadcast. A remote apply
    /// is already in the log it came from. `encode_update_v1` after the commit
    /// is byte-for-byte what yrs itself would have encoded for an update
    /// observer: the same store, after the same block squashing.
    fn finish(&self, txn: &mut TransactionMut, local: bool) {
        txn.commit();
        if txn.delete_set().is_empty() && txn.after_state() == txn.before_state() {
            return;
        }
        self.revision.fetch_add(1, Ordering::Relaxed);
        if local && self.log_local_updates {
            self.pending.lock().unwrap().push(txn.encode_update_v1());
        }
    }

    /// [`finish`](Self::finish) for a local mutation KNOWN to have integrated
    /// a block - a map insert, an array push, a non-empty text insert: yrs
    /// creates an item for each of these unconditionally, so the after-state
    /// has moved and the comparison of the two state vectors (a hash lookup
    /// per client the document has ever seen) is skipped.
    fn finish_changed(&self, txn: &mut TransactionMut) {
        txn.commit();
        self.revision.fetch_add(1, Ordering::Relaxed);
        if self.log_local_updates {
            self.pending.lock().unwrap().push(txn.encode_update_v1());
        }
    }

    /// Drain the raw v1 update bytes of every local mutation since the last drain —
    /// the deltas to broadcast to peers / append to the sync log. Each is applied
    /// verbatim (and idempotently) by every other replica.
    pub fn take_local_updates(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.pending.lock().unwrap())
    }

    /// This replica's actor id. Not the yrs client id - see [`CrdtDoc::new`].
    pub fn actor_id(&self) -> u64 {
        self.actor
    }

    /// A monotonic revision counter, bumped on every change to the document
    /// (local mutation or applied remote update). Reads never bump it.
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    /// Start watching this document for changes — the basis for reactive queries.
    /// The returned [`Watcher`] owns a handle to the revision counter, so it is
    /// independent of any borrow of the document.
    pub fn watch(&self) -> Watcher {
        Watcher::new(Arc::clone(&self.revision))
    }

    // ─── LWW-Register ────────────────────────────────────────────────────────

    /// Set a last-writer-wins register field to `value`.
    pub fn set_register<T: Serialize>(&self, field: &str, value: &T) -> CrdtResult<()> {
        let mut txn = self.doc.transact_mut();
        let result = self.set_register_in(&mut txn, field, value);
        // A value that failed to encode inserted nothing.
        if result.is_ok() {
            self.finish_changed(&mut txn);
        } else {
            self.finish(&mut txn, true);
        }
        result
    }

    // The body of the per-op method and of its batch twin; one caller is hot,
    // so it is inlined into both rather than paying a frame at each.
    #[inline(always)]
    fn set_register_in<T: Serialize>(
        &self,
        txn: &mut TransactionMut,
        field: &str,
        value: &T,
    ) -> CrdtResult<()> {
        let json = register_json(value).map_err(|source| CrdtError::ValueCodec {
            field: field.to_string(),
            source,
        })?;
        self.fields.insert(txn, field, Any::String(json));
        Ok(())
    }

    // ─── batches ─────────────────────────────────────────────────────────────

    /// Run several mutations in ONE yrs transaction. Each mutator on this
    /// document opens and commits its own transaction, and the commit - the
    /// observer event, the revision bump and (for a logged document) the update
    /// encoding - is most of a small write's cost. A batch pays it once: the
    /// converged state is identical, and a logged document buffers one update
    /// for the whole batch instead of one per mutation.
    pub fn batch<R>(&self, f: impl FnOnce(&mut Batch<'_>) -> R) -> R {
        let txn = self.doc.transact_mut();
        let mut batch = Batch { doc: self, txn };
        let result = f(&mut batch);
        self.finish(&mut batch.txn, true);
        result
    }

    /// Every register field currently set — the keys of the single root map (internal
    /// counter keys excluded). Unlike a per-field set (a separate root array), the one
    /// root map merges cleanly across replicas through any relay, so enumerating
    /// records this way is convergence-safe.
    pub fn register_keys(&self) -> Vec<String> {
        let txn = self.doc.transact();
        self.fields
            .iter(&txn)
            .filter(|(k, _)| !k.starts_with(SEP))
            .map(|(k, _)| k.to_string())
            .collect()
    }

    /// Visit the registers whose field starts with `prefix`, lending each field and its
    /// stored JSON text: the fields of [`register_keys`](Self::register_keys), in the same
    /// order, in one transaction and without a copy or a second lookup of each. `f` must
    /// not use this document.
    pub fn for_each_register(&self, prefix: &str, mut f: impl FnMut(&str, &str)) {
        let txn = self.doc.transact();
        for (field, out) in self.fields.iter(&txn) {
            if field.starts_with(prefix) && !field.starts_with(SEP) {
                with_text(out, &txn, |text| f(field, text));
            }
        }
    }

    /// Lend the stored JSON text of one register to `f`, or `None` if it was never set.
    /// `f` must not use this document.
    pub fn with_register<R>(&self, field: &str, f: impl FnOnce(&str) -> R) -> Option<R> {
        let txn = self.doc.transact();
        let out = self.fields.get(&txn, field)?;
        Some(with_text(out, &txn, f))
    }

    /// Clear a register field (remove it from the root map).
    pub fn remove_register(&self, field: &str) {
        let mut txn = self.doc.transact_mut();
        self.fields.remove(&mut txn, field);
        self.finish(&mut txn, true);
    }

    /// Read a register field, or `None` if it was never set.
    pub fn get_register<T: DeserializeOwned>(&self, field: &str) -> CrdtResult<Option<T>> {
        let txn = self.doc.transact();
        match self.fields.get(&txn, field) {
            None => Ok(None),
            Some(out) => {
                let value = with_text(out, &txn, |s| serde_json::from_str(s)).map_err(|source| {
                    CrdtError::ValueCodec {
                        field: field.to_string(),
                        source,
                    }
                })?;
                Ok(Some(value))
            }
        }
    }

    // ─── PN-Counter ──────────────────────────────────────────────────────────

    fn counter_key(field: &str, actor: u64) -> String {
        format!("{SEP}c{SEP}{field}{SEP}{actor}")
    }

    // Stays a `String`: `counter` runs this once per read over every key, and
    // the stack `Name` measured +523K Ir on the sim's convergence probes.
    fn counter_prefix(field: &str) -> String {
        format!("{SEP}c{SEP}{field}{SEP}")
    }

    /// Add `delta` (which may be negative) to a PN-counter field. Each actor
    /// accumulates into its own subtotal, so concurrent increments merge by sum.
    pub fn increment(&self, field: &str, delta: i64) {
        let mut txn = self.doc.transact_mut();
        self.increment_in(&mut txn, field, delta);
        self.finish_changed(&mut txn);
    }

    // The body of the per-op method and of its batch twin; one caller is hot,
    // so it is inlined into both rather than paying a frame at each.
    #[inline(always)]
    fn increment_in(&self, txn: &mut TransactionMut, field: &str, delta: i64) {
        let key = self.counter_key_handle(field);
        let current: i64 = match self.fields.get(txn, &key) {
            Some(out) => with_text(out, txn, |s| s.parse().unwrap_or(0)),
            None => 0,
        };
        // Stored as a decimal string (everything in the map is a string), so the
        // value codec stays uniform with registers. An i64 is at most 20 digits.
        // Two's-complement wrapping, as `counter` sums: see `sum_counter`.
        let mut value = StackStr::<24>::new();
        value.push_i64(current.wrapping_add(delta)).expect("an i64 fits in 24 bytes");
        // The key is moved in: yrs takes it as the item's own `Arc<str>`.
        self.fields.insert(txn, key, value.as_str());
    }

    /// This replica's subtotal key for counter `field`
    /// ([`counter_key`](Self::counter_key)'s bytes), shared from
    /// [`Handles`] once the field has been written.
    #[inline]
    fn counter_key_handle(&self, field: &str) -> Arc<str> {
        let mut handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(key) = handle_for(&handles.counter_keys, field) {
            return Arc::clone(key);
        }
        self.counter_key_miss(&mut handles.counter_keys, field)
    }

    /// Build the key as the increment always did (on the stack, else through
    /// the formatter) and remember it while there is room.
    #[cold]
    #[inline(never)]
    fn counter_key_miss(&self, slots: &mut Vec<(Box<str>, Arc<str>)>, field: &str) -> Arc<str> {
        let mut on_stack = StackStr::<96>::new();
        let key: Arc<str> = if on_stack.push_counter_key(field, self.actor).is_ok() {
            Arc::from(on_stack.as_str())
        } else {
            Arc::from(Self::counter_key(field, self.actor))
        };
        if slots.len() < HANDLE_SLOTS {
            slots.push((field.into(), Arc::clone(&key)));
        }
        key
    }

    /// The current value of a PN-counter field: the sum of every actor's subtotal.
    pub fn counter(&self, field: &str) -> i64 {
        let revision = self.revision();
        let mut memo = self.counter_memo.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, _, total)) = memo
            .iter()
            .find(|(at, f, _)| *at == revision && f == field)
        {
            return *total;
        }
        let total = self.sum_counter(field);
        // Replace this field's stale entry, else the stalest entry, else append.
        if let Some(slot) = memo.iter_mut().find(|(_, f, _)| f == field) {
            *slot = (revision, std::mem::take(&mut slot.1), total);
        } else if memo.len() < COUNTER_MEMO_SLOTS {
            memo.push((revision, field.to_string(), total));
        } else if let Some(slot) = memo.iter_mut().min_by_key(|(at, _, _)| *at) {
            slot.0 = revision;
            slot.1.clear();
            slot.1.push_str(field);
            slot.2 = total;
        }
        total
    }

    /// The walk behind [`counter`](Self::counter): every subtotal under the field's prefix.
    ///
    /// Summed with two's-complement wrapping, which is what a release build's
    /// `+` already did. A checked sum panicked in any build with overflow
    /// checks, and any peer can write a subtotal near `i64::MAX`; wrapping
    /// addition is also associative, so every replica gets the same total
    /// whatever order its map yields the subtotals in.
    fn sum_counter(&self, field: &str) -> i64 {
        let prefix = Self::counter_prefix(field);
        let txn = self.doc.transact();
        self.fields
            .iter(&txn)
            .filter(|(k, _)| is_subtotal_key(k, &prefix))
            .map(|(_, v)| with_text(v, &txn, |s| s.parse::<i64>().unwrap_or(0)))
            .fold(0i64, i64::wrapping_add)
    }

    // ─── Y.Text (collaborative sequence) ─────────────────────────────────────

    fn text_name(field: &str) -> Name {
        Name::root("text", field)
    }

    /// Append `content` to a collaborative text field.
    pub fn text_push(&self, field: &str, content: &str) {
        let mut txn = self.doc.transact_mut();
        self.text_push_in(&mut txn, field, content);
        if content.is_empty() {
            self.finish(&mut txn, true);
        } else {
            self.finish_changed(&mut txn);
        }
    }

    // The body of the per-op method and of its batch twin; one caller is hot,
    // so it is inlined into both rather than paying a frame at each.
    #[inline(always)]
    fn text_push_in(&self, txn: &mut TransactionMut, field: &str, content: &str) {
        let text = self.text_root(txn, field);
        text.push(txn, content);
    }

    /// `txn.get_or_insert_text(text_name(field))`, served from [`Handles`]
    /// once this document has resolved it.
    #[inline]
    fn text_root(&self, txn: &mut TransactionMut, field: &str) -> TextRef {
        let mut handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(text) = handle_for(&handles.texts, field) {
            return text.clone();
        }
        Self::text_root_miss(&mut handles.texts, txn, field)
    }

    #[cold]
    #[inline(never)]
    fn text_root_miss(
        slots: &mut Vec<(Box<str>, TextRef)>,
        txn: &mut TransactionMut,
        field: &str,
    ) -> TextRef {
        let text = txn.get_or_insert_text(Self::text_name(field).as_str());
        if slots.len() < HANDLE_SLOTS {
            slots.push((field.into(), text.clone()));
        }
        text
    }

    /// `txn.get_text(text_name(field))`: a handle a write resolved, else the
    /// lookup itself. A read never fills [`Handles`]: a root that exists only
    /// because a remote update named it has no settled type yet, and the
    /// creating lookup that settles it must still run on its first write.
    fn text_root_get<T: ReadTxn>(&self, txn: &T, field: &str) -> Option<TextRef> {
        let handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(text) = handle_for(&handles.texts, field) {
            return Some(text.clone());
        }
        drop(handles);
        txn.get_text(Self::text_name(field).as_str())
    }

    /// Insert `content` at character `index` in a collaborative text field.
    /// An `index` past the end appends.
    pub fn text_insert(&self, field: &str, index: u32, content: &str) {
        let mut txn = self.doc.transact_mut();
        let text = self.text_root(&mut txn, field);
        // yrs addresses this document's text in UTF-8 bytes; see `char_to_byte`.
        let at = if index == 0 {
            0
        } else {
            char_to_byte(&text.get_string(&txn), index)
        };
        text.insert(&mut txn, at, content);
        self.finish(&mut txn, true);
    }

    /// Remove `len` characters starting at `index` from a collaborative text
    /// field. The removed run becomes a tombstone (yrs handles convergence).
    /// A range that runs past the end removes what is there: an index read
    /// before a concurrent removal arrived may no longer be in range.
    pub fn text_remove(&self, field: &str, index: u32, len: u32) {
        let mut txn = self.doc.transact_mut();
        let text = self.text_root(&mut txn, field);
        // yrs panics on a range past the end (after deleting what it could,
        // inside the transaction): clamp it to the text first. An in-range
        // call passes the same index and length as before.
        let have = text.len(&txn);
        let s = text.get_string(&txn);
        let (start, len) = if s.is_ascii() {
            // A character is a byte: yrs's units already.
            let start = index.min(have);
            (start, len.min(have - start))
        } else {
            // Clamp in characters, then address the run in bytes.
            let chars = have - continuation_bytes(&s);
            let start = index.min(chars);
            let end = start + len.min(chars - start);
            let from = char_to_byte(&s, start);
            (from, char_to_byte(&s, end) - from)
        };
        text.remove_range(&mut txn, start, len);
        self.finish(&mut txn, true);
    }

    /// The current contents of a collaborative text field (empty if never set).
    pub fn text(&self, field: &str) -> String {
        let txn = self.doc.transact();
        match self.text_root_get(&txn, field) {
            Some(t) => t.get_string(&txn),
            None => String::new(),
        }
    }

    /// The character length of a collaborative text field.
    pub fn text_len(&self, field: &str) -> u32 {
        let txn = self.doc.transact();
        self.text_root_get(&txn, field)
            // yrs's length is in UTF-8 bytes: a character's continuation
            // bytes are not characters.
            .map(|t| t.len(&txn) - continuation_bytes(&t.get_string(&txn)))
            .unwrap_or(0)
    }

    // ─── OR-Set (add-wins, observed-remove) ──────────────────────────────────
    //
    // Backed by a yrs Array used as an add-log: each `add` appends the element
    // (yrs gives every insert a unique block id), and `remove` deletes the
    // occurrences this replica currently observes. A concurrent add the remover
    // never saw is a different block, so it survives — add-wins. Tombstones for
    // removed occurrences are yrs's job.

    fn set_name(field: &str) -> Name {
        Name::root("set", field)
    }

    /// Add `element` to an OR-Set field.
    pub fn set_add(&self, field: &str, element: &str) {
        let mut txn = self.doc.transact_mut();
        self.set_add_in(&mut txn, field, element);
        self.finish_changed(&mut txn);
    }

    // The body of the per-op method and of its batch twin; one caller is hot,
    // so it is inlined into both rather than paying a frame at each.
    #[inline(always)]
    fn set_add_in(&self, txn: &mut TransactionMut, field: &str, element: &str) {
        let arr = self.set_root(txn, field);
        // `&str` becomes the same `Any::String` a `String` would, minus the copy.
        arr.push_back(txn, element);
    }

    /// `txn.get_or_insert_array(set_name(field))`, served from [`Handles`]
    /// once this document has resolved it.
    #[inline]
    fn set_root(&self, txn: &mut TransactionMut, field: &str) -> ArrayRef {
        let mut handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(arr) = handle_for(&handles.sets, field) {
            return arr.clone();
        }
        Self::set_root_miss(&mut handles.sets, txn, field)
    }

    #[cold]
    #[inline(never)]
    fn set_root_miss(
        slots: &mut Vec<(Box<str>, ArrayRef)>,
        txn: &mut TransactionMut,
        field: &str,
    ) -> ArrayRef {
        let arr = txn.get_or_insert_array(Self::set_name(field).as_str());
        if slots.len() < HANDLE_SLOTS {
            slots.push((field.into(), arr.clone()));
        }
        arr
    }

    /// `txn.get_array(set_name(field))`, as [`text_root_get`](Self::text_root_get).
    fn set_root_get<T: ReadTxn>(&self, txn: &T, field: &str) -> Option<ArrayRef> {
        let handles = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(arr) = handle_for(&handles.sets, field) {
            return Some(arr.clone());
        }
        drop(handles);
        txn.get_array(Self::set_name(field).as_str())
    }

    /// Remove every currently-observed occurrence of `element` from an OR-Set
    /// field. A concurrent add this replica hasn't seen survives (add-wins).
    pub fn set_remove(&self, field: &str, element: &str) {
        let mut txn = self.doc.transact_mut();
        let arr = self.set_root(&mut txn, field);
        // Collect matching indices, then delete from the back so earlier indices
        // stay valid as we remove.
        let mut matches = Vec::new();
        for (i, out) in arr.iter(&txn).enumerate() {
            if with_text(out, &txn, |s| s == element) {
                matches.push(i as u32);
            }
        }
        for &i in matches.iter().rev() {
            arr.remove_range(&mut txn, i, 1);
        }
        self.finish(&mut txn, true);
    }

    /// Whether `element` is currently in an OR-Set field.
    pub fn set_contains(&self, field: &str, element: &str) -> bool {
        let revision = self.revision();
        let mut memo = self.set_memo.lock().unwrap_or_else(|p| p.into_inner());
        match &*memo {
            Some((at, f, members)) if *at == revision && f == field => members.contains(element),
            _ => {
                let txn = self.doc.transact();
                let mut members = std::collections::HashSet::<String>::new();
                if let Some(arr) = self.set_root_get(&txn, field) {
                    for out in arr.iter(&txn) {
                        add_member_text(&mut members, out, &txn);
                    }
                }
                let present = members.contains(element);
                *memo = Some((revision, field.to_string(), members));
                present
            }
        }
    }

    /// The members of an OR-Set field, deduplicated and sorted.
    pub fn set_members(&self, field: &str) -> Vec<String> {
        let txn = self.doc.transact();
        let mut members = std::collections::BTreeSet::<String>::new();
        if let Some(arr) = self.set_root_get(&txn, field) {
            for out in arr.iter(&txn) {
                add_member_text(&mut members, out, &txn);
            }
        }
        members.into_iter().collect()
    }

    // ─── compaction & size ───────────────────────────────────────────────────

    /// The size, in bytes, of this document's full-state encoding — exactly what
    /// a fresh peer would have to receive. Use it as a **size advisory**: sequence
    /// fields (Y.Text, OR-Set) carry the most per-item metadata, so a very large
    /// ordered collection grows this faster than the same data in registers.
    ///
    /// ## Compaction posture
    ///
    /// yrs garbage collection is **on by default**, so deleted *content* (e.g. the
    /// bytes of removed text) is collected automatically — `text_remove` of a
    /// large run shrinks this number. What remains are small structural deletion
    /// markers, kept so convergence is safe. Pruning *those* markers — the
    /// "drop causally-stable history once every replica has acked a frontier"
    /// compaction — requires the universally-acked-frontier protocol and is
    /// deferred to a later phase (the mission flags production compaction hardening
    /// as Phase 2). We do not fake it here.
    pub fn estimated_state_size(&self) -> usize {
        self.encode_full().len()
    }

    // ─── sync primitives ─────────────────────────────────────────────────────

    /// This document's state vector (the per-actor version frontier), v1-encoded.
    /// A peer sends this to ask "what have I not seen?"
    pub fn state_vector(&self) -> Vec<u8> {
        self.cached_state_vector(Vec::clone)
    }

    /// Whether `bytes` is exactly this document's current state-vector encoding
    /// (the bytes [`state_vector`](Self::state_vector) would return). Served from
    /// the cache: a session whose causal token is this document's own frontier
    /// learns it is caught up without decoding anything.
    pub fn state_vector_is(&self, bytes: &[u8]) -> bool {
        // Answered from the cache only: a stale cache means the document moved
        // since the vector was taken, and this says "no" without rebuilding it
        // (the caller's slow path will, in its own single transaction).
        let revision = self.revision();
        let cache = self.sv_cache.lock().unwrap_or_else(|p| p.into_inner());
        matches!(&*cache, Some((at, sv)) if *at == revision && sv.as_slice() == bytes)
    }

    /// [`state_vector`](Self::state_vector) written into `out` (cleared first),
    /// reusing its allocation.
    pub fn state_vector_into(&self, out: &mut Vec<u8>) {
        self.cached_state_vector(|sv| out.clone_from(sv))
    }

    /// `tag ‖ `[`state_vector`](Self::state_vector) in one allocation, for a
    /// sender that frames the vector behind a tag byte: it is copied once, not
    /// twice.
    pub fn tagged_state_vector(&self, tag: u8) -> Vec<u8> {
        self.cached_state_vector(|sv| {
            let mut out = Vec::with_capacity(1 + sv.len());
            out.push(tag);
            out.extend_from_slice(sv);
            out
        })
    }

    /// Runs `f` on the current state vector's encoding, re-encoding only if the
    /// document changed since the last call. The cache stays locked while `f`
    /// runs, so `f` must not come back to this document.
    fn cached_state_vector<R>(&self, f: impl FnOnce(&Vec<u8>) -> R) -> R {
        let revision = self.revision();
        let mut cache = self.sv_cache.lock().unwrap_or_else(|p| p.into_inner());
        let sv = match &mut *cache {
            Some((at, sv)) if *at == revision => sv,
            slot => {
                // Re-encoded into the cached buffer: `encode_v1` would make a
                // fresh 1 KiB encoder buffer and the old one would be freed.
                let vector = self.doc.transact().state_vector();
                let (at, buf) = slot.get_or_insert_with(|| (revision, Vec::new()));
                *at = revision;
                buf.clear();
                write_state_vector(&vector, buf);
                buf
            }
        };
        f(&*sv)
    }

    /// Encode the updates this document has that a peer at `their_state_vector`
    /// does not — the delta to bring that peer up to date (anti-entropy).
    ///
    /// **Only encode from the document that actually owns the data.** This is the
    /// correct anti-entropy primitive when a replica answers a peer's state vector
    /// with a delta from its *own* store. Do **not** use it to build a relay or
    /// fan-out — i.e. do not apply deltas into a separate "relay" document and then
    /// re-encode them with this method. Re-encoding state through a relay doc can
    /// silently **drop a record** for some actor-id orderings, because the relay
    /// recomputes the delta from its own (re-ordered) state instead of forwarding
    /// what it received. For relay / fan-out / append-to-a-sync-log scenarios, use
    /// [`take_local_updates`](Self::take_local_updates) and forward each raw update
    /// **verbatim** — those apply idempotently and never re-encode.
    pub fn encode_update_since(&self, their_state_vector: &[u8]) -> CrdtResult<Vec<u8>> {
        let revision = self.revision();
        let mut memo = self.delta_memo.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, sv, update)) = &*memo {
            if *at == revision && sv.as_slice() == their_state_vector {
                return Ok(update.clone());
            }
        }
        let sv = StateVector::decode_v1(their_state_vector)
            .map_err(|e| CrdtError::DecodeStateVector(e.to_string()))?;
        let update = self.doc.transact().encode_state_as_update_v1(&sv);
        if update.len() <= DELTA_MEMO_MAX {
            match &mut *memo {
                Some((at, sv, kept)) => {
                    *at = revision;
                    sv.clear();
                    sv.extend_from_slice(their_state_vector);
                    kept.clone_from(&update);
                }
                slot => *slot = Some((revision, their_state_vector.to_vec(), update.clone())),
            }
        }
        Ok(update)
    }

    /// Encode the document's entire state as a single update (the delta from
    /// empty) — used to seed a fresh replica.
    pub fn encode_full(&self) -> Vec<u8> {
        self.doc
            .transact()
            .encode_state_as_update_v1(&StateVector::default())
    }

    /// Merge a remote update into this document. Conflict-free and
    /// order-independent: applying the same set of updates in any order converges
    /// to the same state.
    pub fn apply_update(&self, update: &[u8]) -> CrdtResult<()> {
        let update =
            Update::decode_v1(update).map_err(|e| CrdtError::DecodeUpdate(e.to_string()))?;
        let mut txn = self.doc.transact_mut();
        let result = txn
            .apply_update(update)
            .map_err(|e| CrdtError::ApplyUpdate(e.to_string()));
        // A remote integration: accounted for, never re-buffered as local.
        self.finish(&mut txn, false);
        result
    }

    /// A causal read's question in one transaction: `Ok(state_vector)` if this
    /// document has caught up to `peer_state_vector` (the same bytes
    /// [`state_vector`](Self::state_vector) returns), else `Err(lag)` with
    /// [`ops_behind`](Self::ops_behind)'s count. Asking the two separately
    /// opened two transactions and built this document's state vector twice.
    pub fn caught_up_state_vector(
        &self,
        peer_state_vector: &[u8],
    ) -> CrdtResult<Result<Vec<u8>, usize>> {
        let peer = StateVector::decode_v1(peer_state_vector)
            .map_err(|e| CrdtError::DecodeStateVector(e.to_string()))?;
        let txn = self.doc.transact();
        let mine = txn.state_vector();
        let missing = missing_ops(&peer, &mine);
        Ok(if missing == 0 { Ok(mine.encode_v1()) } else { Err(missing) })
    }

    /// **Convergence lag**: how many operations a peer (described by its
    /// `peer_state_vector`) has that this replica has not yet seen. Zero means
    /// this replica is caught up to the peer's announced frontier. The replica
    /// layer uses this to report honest read freshness (`Live` vs `Stale{lag}`).
    pub fn ops_behind(&self, peer_state_vector: &[u8]) -> CrdtResult<usize> {
        let peer = StateVector::decode_v1(peer_state_vector)
            .map_err(|e| CrdtError::DecodeStateVector(e.to_string()))?;
        let txn = self.doc.transact();
        Ok(missing_ops(&peer, &txn.state_vector()))
    }
}

/// Several mutations inside one transaction; see [`CrdtDoc::batch`]. The
/// transaction commits when the batch is dropped, at the end of the closure.
pub struct Batch<'d> {
    doc: &'d CrdtDoc,
    txn: TransactionMut<'d>,
}

impl Batch<'_> {
    /// [`CrdtDoc::set_register`] inside the batch.
    pub fn set_register<T: Serialize>(&mut self, field: &str, value: &T) -> CrdtResult<()> {
        self.doc.set_register_in(&mut self.txn, field, value)
    }

    /// [`CrdtDoc::increment`] inside the batch.
    pub fn increment(&mut self, field: &str, delta: i64) {
        self.doc.increment_in(&mut self.txn, field, delta);
    }

    /// [`CrdtDoc::text_push`] inside the batch.
    pub fn text_push(&mut self, field: &str, content: &str) {
        self.doc.text_push_in(&mut self.txn, field, content);
    }

    /// [`CrdtDoc::set_add`] inside the batch.
    pub fn set_add(&mut self, field: &str, element: &str) {
        self.doc.set_add_in(&mut self.txn, field, element);
    }
}

/// Append `vector.encode_v1()`'s bytes to `out`. That is `StateVector::encode`
/// (yrs `state_vector.rs`) driving an `EncoderV1`, whose writes forward to its
/// `Vec`: the count, then each `(client, clock)` in the map's own iteration
/// order, through the same varint writers - minus the encoder's 1 KiB buffer.
fn write_state_vector(vector: &StateVector, out: &mut Vec<u8>) {
    out.write_var(vector.len());
    for (&client, &clock) in vector.iter() {
        out.write_var(client);
        out.write_var(clock);
    }
}

/// Whether map key `key` is a subtotal of the counter whose
/// [`counter_prefix`](CrdtDoc::counter_prefix) is `prefix`: the prefix
/// followed by an actor id, which is only ever decimal digits. A bare prefix
/// test also took the subtotals of any field named `<field>\u{1}...`
/// (`"a\u{1}b"`'s keys start with `"a"`'s prefix), because nothing keeps
/// the separator out of field names.
fn is_subtotal_key(key: &str, prefix: &str) -> bool {
    match key.strip_prefix(prefix) {
        Some(actor) => !actor.is_empty() && actor.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// The byte offset of character `chars` in `s`: the units yrs addresses this
/// document's text in (`Doc::new` keeps yrs's default `OffsetKind::Bytes`),
/// where this crate's text API counts characters. A byte offset inside a
/// multi-byte character made yrs panic (a `u32` underflow splitting it).
///
/// ASCII text is returned as given: a character is a byte. Past the end it is
/// as many bytes past `s.len()` as `chars` is characters past the end, so yrs
/// sees an out-of-range index exactly when the caller passed one.
fn char_to_byte(s: &str, chars: u32) -> u32 {
    if s.is_ascii() {
        return chars;
    }
    let mut seen = 0u32;
    for (at, _) in s.char_indices() {
        if seen == chars {
            return at as u32;
        }
        seen += 1;
    }
    (s.len() as u32).saturating_add(chars - seen)
}

/// How many more UTF-8 bytes than characters `s` has.
fn continuation_bytes(s: &str) -> u32 {
    (s.len() - s.chars().count()) as u32
}

/// How many operations `peer` has that `mine` lacks. Saturating: the peer's
/// clocks come off the wire, and on a 32-bit target two clients near
/// `u32::MAX` overflow a `usize` (a 64-bit sum of `u32` gaps cannot).
fn missing_ops(peer: &StateVector, mine: &StateVector) -> usize {
    let mut missing = 0usize;
    for (client, peer_clock) in peer.iter() {
        let my_clock = mine.get(client);
        if *peer_clock > my_clock {
            missing = missing.saturating_add((*peer_clock - my_clock) as usize);
        }
    }
    missing
}

#[cfg(test)]
mod register_walk_tests {
    use super::CrdtDoc;

    /// The walk visits what listing the fields and reading each one gives, in that order.
    #[test]
    fn the_walk_is_the_listing_and_the_reads() {
        let doc = CrdtDoc::new(3);
        for i in 0..40 {
            doc.set_register(&format!("c:a:{i}"), &vec![i as u8; i]).unwrap();
            doc.set_register(&format!("c:ab:{i}"), &format!("text \"{i}\"")).unwrap();
        }
        doc.set_register("c:a:0", &Vec::<u8>::new()).unwrap();
        doc.remove_register("c:a:7");
        doc.increment("c:a:", 5);
        doc.increment("visits", 5);
        for prefix in ["", "c:a:", "c:ab:", "c:a", "c:none:", "\u{1}c"] {
            let mut want = Vec::new();
            for field in doc.register_keys().into_iter().filter(|k| k.starts_with(prefix)) {
                let value: serde_json::Value = doc.get_register(&field).unwrap().unwrap();
                assert_eq!(doc.with_register(&field, |text| serde_json::from_str::<serde_json::Value>(text).unwrap()), Some(value.clone()));
                want.push((field, value));
            }
            let mut got = Vec::new();
            doc.for_each_register(prefix, |field, text| {
                got.push((field.to_string(), serde_json::from_str::<serde_json::Value>(text).unwrap()));
            });
            assert_eq!(got, want, "{prefix:?}");
        }
        assert_eq!(doc.with_register("c:a:7", str::len), None, "a removed register");
        assert_eq!(doc.with_register("c:none", str::len), None);
    }
}

#[cfg(test)]
mod stack_str_tests {
    #[test]
    fn stack_decimal_matches_display() {
        for v in [
            0i64, 1, -1, 9, 10, -10, 99, 100, 12345, -12345, i64::MAX, i64::MIN,
            i64::MIN + 1, 1_000_000_007, -999_999_999_999,
        ] {
            let mut s = super::StackStr::<24>::new();
            s.push_i64(v).unwrap();
            assert_eq!(s.as_str(), v.to_string(), "{v}");
        }
        let mut key = super::StackStr::<96>::new();
        key.push_counter_key("visits", 18446744073709551615).unwrap();
        assert_eq!(key.as_str(), super::CrdtDoc::counter_key("visits", u64::MAX));
        // Too long for the stack: an error, not a truncated key.
        let mut small = super::StackStr::<8>::new();
        assert!(small.push_counter_key("visits", 7).is_err());
    }
}

#[cfg(test)]
mod name_tests {
    use super::{Name, SEP};

    #[test]
    fn root_names_match_the_formatter() {
        let mut fields: Vec<String> = vec![
            String::new(),
            "bio".into(),
            "tags".into(),
            "caf\u{e9} \u{1F600}".into(),
            "a\u{1}b".into(),
        ];
        // Every length across the 96-byte stack boundary, for both prefixes.
        for n in 85..100 {
            fields.push("x".repeat(n));
            fields.push(format!("{}\u{e9}", "y".repeat(n)));
        }
        for field in &fields {
            for (prefix, name) in [
                ("text", Name::root("text", field)),
                ("set", Name::root("set", field)),
            ] {
                assert_eq!(name.as_str(), format!("{prefix}{SEP}{field}"), "{prefix} {field:?}");
            }
        }
    }
}

#[cfg(test)]
mod handle_tests {
    use super::{CrdtDoc, HANDLE_SLOTS};

    /// Field names past the slot count, past the 96-byte stack key, empty,
    /// non-ASCII, and prefixes of one another.
    fn fields() -> Vec<String> {
        let mut fields: Vec<String> = (0..HANDLE_SLOTS + 5).map(|i| format!("f{i}")).collect();
        fields.push(String::new());
        fields.push("v".repeat(120));
        fields.push("caf\u{e9} \u{1F600}".to_string());
        fields.push("f1".to_string());
        fields.push("f10".to_string());
        fields
    }

    #[test]
    fn counter_key_handle_matches_counter_key() {
        for actor in [0u64, 1, 7, u64::MAX] {
            let doc = CrdtDoc::new(actor);
            for round in 0..3 {
                for field in fields() {
                    assert_eq!(
                        &*doc.counter_key_handle(&field),
                        CrdtDoc::counter_key(&field, actor),
                        "actor {actor} round {round} field {field:?}"
                    );
                }
            }
            assert!(doc.handles.lock().unwrap().counter_keys.len() <= HANDLE_SLOTS);
        }
    }

    #[test]
    fn increments_through_handles_count_and_replicate() {
        let doc = CrdtDoc::new(3);
        let fields = fields();
        let mut want = std::collections::BTreeMap::<String, i64>::new();
        for i in 0..400usize {
            let field = &fields[(i * 7) % fields.len()];
            let delta = (i % 9) as i64 - 4;
            doc.increment(field, delta);
            *want.entry(field.clone()).or_default() += delta;
        }
        doc.batch(|b| {
            for (at, field) in fields.iter().enumerate() {
                b.increment(field, at as i64);
                *want.entry(field.clone()).or_default() += at as i64;
            }
        });
        let copy = CrdtDoc::new(4);
        copy.apply_update(&doc.encode_full()).unwrap();
        for (field, want) in &want {
            assert_eq!(doc.counter(field), *want, "{field:?}");
            assert_eq!(copy.counter(field), *want, "{field:?}");
        }
    }
}

#[cfg(test)]
mod root_handle_tests {
    use super::{CrdtDoc, HANDLE_SLOTS};
    use yrs::branch::Branch;
    use yrs::{ReadTxn, Transact, WriteTxn};

    fn same<A: AsRef<Branch>, B: AsRef<Branch>>(a: &A, b: &B) -> bool {
        std::ptr::eq(a.as_ref(), b.as_ref())
    }

    fn fields() -> Vec<String> {
        let mut fields: Vec<String> = (0..HANDLE_SLOTS + 4).map(|i| format!("f{i}")).collect();
        fields.push(String::new());
        fields.push("w".repeat(120));
        fields.push("\u{e9}t\u{e9}".to_string());
        fields
    }

    #[test]
    fn root_handles_are_the_roots_yrs_resolves() {
        let doc = CrdtDoc::new(1);
        for round in 0..3 {
            for field in fields() {
                let mut txn = doc.doc.transact_mut();
                let text = doc.text_root(&mut txn, &field);
                let arr = doc.set_root(&mut txn, &field);
                let want_text = txn.get_or_insert_text(CrdtDoc::text_name(&field).as_str());
                let want_arr = txn.get_or_insert_array(CrdtDoc::set_name(&field).as_str());
                assert!(same(&text, &want_text), "text {field:?} round {round}");
                assert!(same(&arr, &want_arr), "set {field:?} round {round}");
                drop(txn);
                let txn = doc.doc.transact();
                let got_text = doc.text_root_get(&txn, &field).unwrap();
                let got_arr = doc.set_root_get(&txn, &field).unwrap();
                assert!(same(&got_text, &want_text) && same(&got_arr, &want_arr));
            }
        }
        let handles = doc.handles.lock().unwrap();
        assert_eq!((handles.texts.len(), handles.sets.len()), (HANDLE_SLOTS, HANDLE_SLOTS));
    }

    #[test]
    fn reads_of_absent_roots_stay_absent_and_fill_nothing() {
        let doc = CrdtDoc::new(1);
        assert_eq!(doc.text("t"), "");
        assert_eq!(doc.text_len("t"), 0);
        assert!(!doc.set_contains("s", "x"));
        assert!(doc.set_members("s").is_empty());
        let txn = doc.doc.transact();
        assert!(txn.get_text(CrdtDoc::text_name("t").as_str()).is_none());
        assert!(txn.get_array(CrdtDoc::set_name("s").as_str()).is_none());
        let handles = doc.handles.lock().unwrap();
        assert!(handles.texts.is_empty() && handles.sets.is_empty());
    }

    #[test]
    fn text_and_sets_through_handles_read_and_replicate() {
        let doc = CrdtDoc::new(5);
        let fields = fields();
        for i in 0..240usize {
            let field = &fields[(i * 7) % fields.len()];
            doc.text_push(field, if i % 2 == 0 { "ab" } else { "c" });
            doc.set_add(field, &format!("m{}", i % 7));
        }
        doc.batch(|b| {
            for field in &fields {
                b.text_push(field, "z");
                b.set_add(field, "last");
            }
        });
        doc.set_remove(&fields[0], "m0");
        doc.text_insert(&fields[1], 0, ">");
        doc.text_remove(&fields[2], 0, 1);

        let copy = CrdtDoc::new(6);
        copy.apply_update(&doc.encode_full()).unwrap();
        // The copy's roots came from a remote update: its reads take the
        // lookup path, its first write the creating one.
        for field in &fields {
            assert_eq!(doc.text(field), copy.text(field), "{field:?}");
            assert_eq!(doc.text_len(field), copy.text_len(field), "{field:?}");
            assert_eq!(doc.set_members(field), copy.set_members(field), "{field:?}");
            assert!(doc.set_contains(field, "last") && copy.set_contains(field, "last"));
            copy.text_push(field, "!");
            copy.set_add(field, "copy");
        }
        doc.apply_update(&copy.encode_full()).unwrap();
        for field in &fields {
            assert_eq!(doc.text(field), copy.text(field), "{field:?}");
            assert!(doc.text(field).ends_with("z!"), "{field:?}");
            assert_eq!(doc.set_members(field), copy.set_members(field), "{field:?}");
            assert!(doc.set_contains(field, "copy"));
        }
        assert!(!doc.set_members(&fields[0]).contains(&"m0".to_string()));
        assert!(doc.text(&fields[1]).starts_with('>'));
    }
}

#[cfg(test)]
mod state_vector_tests {
    use super::{write_state_vector, CrdtDoc};
    use yrs::updates::encoder::Encode;
    use yrs::{ReadTxn, StateVector, Transact};

    #[test]
    fn written_state_vector_matches_encode_v1() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // One reused buffer, as the cache keeps it.
        let mut buf = vec![0xAB; 3];
        for size in 0..60usize {
            let mut vector = StateVector::default();
            for i in 0..size {
                let client = match i % 4 {
                    0 => next(),
                    1 => next() >> 40,
                    2 => i as u64,
                    _ => u64::MAX - i as u64,
                };
                let clock = match i % 3 {
                    0 => next() as u32,
                    1 => (next() >> 57) as u32,
                    _ => u32::MAX,
                };
                vector.set_max(client, clock);
            }
            buf.clear();
            write_state_vector(&vector, &mut buf);
            assert_eq!(buf, vector.encode_v1(), "size {size}");
        }
    }

    #[test]
    fn cached_state_vector_matches_the_documents_encoding() {
        let hub = CrdtDoc::new(1);
        let mut tagged = Vec::new();
        for actor in 0..30u64 {
            let d = CrdtDoc::new(100 + actor);
            for i in 0..(actor % 5 + 1) {
                d.increment("n", i as i64);
            }
            hub.apply_update(&d.encode_full()).unwrap();
            hub.increment("own", 1);
            for _ in 0..2 {
                let want = hub.doc.transact().state_vector().encode_v1();
                assert_eq!(hub.state_vector(), want, "actor {actor}");
                assert!(hub.state_vector_is(&want));
                let mut into = vec![7; 40];
                hub.state_vector_into(&mut into);
                assert_eq!(into, want);
                tagged.clear();
                tagged.push(9);
                tagged.extend_from_slice(&want);
                assert_eq!(hub.tagged_state_vector(9), tagged);
            }
        }
    }
}

#[cfg(test)]
mod member_text_tests {
    use super::CrdtDoc;
    use std::collections::{BTreeSet, HashSet};
    use yrs::{Any, Array, ReadTxn, Transact, WriteTxn};

    /// The members as the code before collected them: `to_string` of every
    /// element, deduplicated by the set.
    fn old_members(doc: &CrdtDoc, field: &str) -> BTreeSet<String> {
        let txn = doc.doc.transact();
        let mut members = BTreeSet::new();
        if let Some(arr) = txn.get_array(CrdtDoc::set_name(field).as_str()) {
            for out in arr.iter(&txn) {
                members.insert(out.to_string(&txn));
            }
        }
        members
    }

    #[test]
    fn members_match_to_string_collection() {
        let doc = CrdtDoc::new(1);
        // Duplicate-heavy, unique-heavy, empty strings, non-ASCII.
        for i in 0..300u32 {
            doc.set_add("dups", &format!("tag-{}", i % 7));
            doc.set_add("unique", &format!("u{i}-\u{e9}"));
            doc.set_add("odd", if i % 3 == 0 { "" } else { "x" });
        }
        // Elements another writer could store: not strings.
        {
            let mut txn = doc.doc.transact_mut();
            let arr = txn.get_or_insert_array(CrdtDoc::set_name("mixed").as_str());
            for any in [
                Any::Number(1.5),
                Any::BigInt(-7),
                Any::Bool(true),
                Any::Null,
                Any::String("1.5".into()),
                Any::Number(1.5),
                Any::String("true".into()),
                Any::Undefined,
            ] {
                arr.push_back(&mut txn, any);
            }
        }
        doc.set_remove("dups", "tag-3");
        for field in ["dups", "unique", "odd", "mixed", "absent"] {
            let want = old_members(&doc, field);
            let got = doc.set_members(field);
            assert_eq!(got, want.iter().cloned().collect::<Vec<_>>(), "{field}");
            let want_hash: HashSet<String> = want.iter().cloned().collect();
            for probe in want.iter().map(String::as_str).chain(["tag-3", "nope", "", "1.5", "null"]) {
                assert_eq!(doc.set_contains(field, probe), want_hash.contains(probe), "{field} {probe:?}");
            }
        }
    }
}

#[cfg(test)]
mod register_json_tests {
    use super::{register_json, CrdtDoc};
    use serde::{Serialize, Serializer};
    use std::collections::BTreeMap;

    #[derive(Serialize)]
    struct Profile {
        name: String,
        tags: Vec<String>,
        score: f64,
        id: u64,
        note: Option<String>,
    }

    /// Writes a register from inside its own serialization: the reused
    /// buffer is busy, so the inner write takes the fallback path.
    struct Nested(&'static str);

    impl Serialize for Nested {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let inner = register_json(&self.0).unwrap();
            assert_eq!(&*inner, serde_json::to_string(&self.0).unwrap());
            s.serialize_str(&inner)
        }
    }

    struct Fails;

    impl Serialize for Fails {
        fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("no value here"))
        }
    }

    fn same<T: Serialize>(value: &T) {
        match (register_json(value), serde_json::to_string(value)) {
            (Ok(got), Ok(want)) => assert_eq!(&*got, want),
            (Err(got), Err(want)) => assert_eq!(got.to_string(), want.to_string()),
            (got, want) => panic!("{:?} vs {:?}", got.map(|_| ()), want.map(|_| ())),
        }
    }

    #[test]
    fn register_json_matches_to_string() {
        same(&"plain");
        same(&"quotes \" backslash \\ newline \n tab \t nul \u{0} \u{1}");
        same(&"caf\u{e9} \u{1F600} \u{2028}");
        same(&String::new());
        for v in [0i64, -1, i64::MIN, i64::MAX] {
            same(&v);
        }
        for f in [0.0f64, -0.0, 1.5, 1e300, f64::MIN_POSITIVE, f64::NAN, f64::INFINITY] {
            same(&f);
        }
        same(&Option::<u8>::None);
        same(&vec![1u8, 2, 3]);
        same(&Profile {
            name: "Ada".into(),
            tags: vec!["a".into(), "\u{e9}".into()],
            score: 0.1 + 0.2,
            id: u64::MAX,
            note: None,
        });
        let mut map = BTreeMap::new();
        map.insert("k".to_string(), vec![Some(1), None]);
        same(&map);
        // Past the kept-buffer bound, then small again (a fresh buffer).
        same(&"x".repeat(200_000));
        same(&"after the big one");
        // Errors: a non-string map key, and a Serialize impl that fails.
        let mut bad = BTreeMap::new();
        bad.insert((1, 2), 3);
        same(&bad);
        same(&Fails);
        same(&"buffer still usable after an error");
        same(&Nested("inner \u{e9}"));
    }

    #[test]
    fn registers_written_through_the_buffer_read_back() {
        let doc = CrdtDoc::new(1);
        for i in 0..200u32 {
            doc.set_register(&format!("r{}", i % 13), &format!("value {i} \u{e9}\"")).unwrap();
        }
        doc.batch(|b| b.set_register("p", &vec![1.5f64, -2.0]).unwrap());
        let err = doc.set_register("bad", &Fails).unwrap_err().to_string();
        assert_eq!(
            err,
            format!("value codec for field `bad`: {}", serde_json::to_string(&Fails).unwrap_err())
        );
        let copy = CrdtDoc::new(2);
        copy.apply_update(&doc.encode_full()).unwrap();
        for d in [&doc, &copy] {
            for r in 0..13u32 {
                let last = (0..200u32).filter(|i| i % 13 == r).max().unwrap();
                assert_eq!(
                    d.get_register::<String>(&format!("r{r}")).unwrap(),
                    Some(format!("value {last} \u{e9}\""))
                );
            }
            assert_eq!(d.get_register::<Vec<f64>>("p").unwrap(), Some(vec![1.5, -2.0]));
            assert_eq!(d.get_register::<String>("bad").unwrap(), None);
        }
    }
}

#[cfg(test)]
mod missing_ops_tests {
    use super::missing_ops;
    use yrs::StateVector;

    #[test]
    fn missing_ops_saturates_instead_of_overflowing() {
        let mut peer = StateVector::default();
        for client in 1..=3u64 {
            peer.set_max(client, u32::MAX);
        }
        let mut mine = StateVector::default();
        mine.set_max(2, 7);
        let exact = 2 * u32::MAX as u64 + (u32::MAX - 7) as u64;
        let want = usize::try_from(exact).unwrap_or(usize::MAX);
        assert_eq!(missing_ops(&peer, &mine), want);
        assert_eq!(missing_ops(&mine, &peer), 0);
    }
}

#[cfg(test)]
mod load_tests {
    use super::CrdtDoc;
    use yrs::Doc;

    /// What `CrdtStore::load` did before: a new document, then a merge.
    fn two_transactions(actor: u64, state: &[u8]) -> Result<CrdtDoc, String> {
        let doc = CrdtDoc::new(actor);
        doc.apply_update(state).map_err(|e| e.to_string())?;
        Ok(doc)
    }

    fn sample_states() -> Vec<Vec<u8>> {
        let empty = CrdtDoc::new(1);
        let busy = CrdtDoc::new(2);
        for i in 0..60i64 {
            busy.increment(["a", "b", "c"][i as usize % 3], i - 20);
            busy.set_register(&format!("r{}", i % 7), &i).unwrap();
            busy.set_add("s", &format!("m{}", i % 9));
            busy.text_push("t", "ab\u{e9}");
        }
        busy.set_remove("s", "m3");
        busy.text_remove("t", 2, 10);
        busy.remove_register("r1");
        let merged = CrdtDoc::new(3);
        merged.apply_update(&busy.encode_full()).unwrap();
        merged.increment("a", 5);
        vec![
            empty.encode_full(),
            busy.encode_full(),
            merged.encode_full(),
            merged.encode_update_since(&busy.state_vector()).unwrap(),
        ]
    }

    #[test]
    fn one_transaction_load_matches_new_then_apply() {
        for (n, state) in sample_states().iter().enumerate() {
            let old = two_transactions(9, state).unwrap();
            let new = CrdtDoc::from_doc_with_state(Doc::new(), 9, state).unwrap();
            assert_eq!(new.encode_full(), old.encode_full(), "state {n}");
            assert_eq!(new.state_vector(), old.state_vector(), "state {n}");
            assert_eq!(new.revision(), old.revision(), "state {n}");
            assert!(new.take_local_updates().is_empty() && old.take_local_updates().is_empty());
            for field in ["a", "b", "c"] {
                assert_eq!(new.counter(field), old.counter(field));
            }
            // Root-map keys come out in yrs's HashMap order (a RandomState per
            // document), so compare them as sets.
            let keys = |d: &CrdtDoc| {
                let mut k = d.register_keys();
                k.sort_unstable();
                k
            };
            assert_eq!(keys(&new), keys(&old), "state {n}");
            assert_eq!(new.set_members("s"), old.set_members("s"));
            assert_eq!(new.text("t"), old.text("t"));
            // Both keep working as logged documents.
            new.increment("a", 1);
            old.increment("a", 1);
            assert_eq!(new.counter("a"), old.counter("a"));
            assert_eq!(new.take_local_updates().len(), 1);
            assert_eq!(new.revision(), old.revision());
        }
    }

    #[test]
    fn one_transaction_load_fails_as_new_then_apply() {
        let inputs: [&[u8]; 4] = [b"", b"\xff\xff\xff", b"\x01\x05\x00", b"\x00\x00\x07"];
        for bad in inputs {
            let old = two_transactions(9, bad).err();
            let new = CrdtDoc::from_doc_with_state(Doc::new(), 9, bad).err().map(|e| e.to_string());
            assert_eq!(new, old, "{bad:?}");
        }
    }
}
