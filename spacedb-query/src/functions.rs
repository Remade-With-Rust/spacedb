//! **Database Functions** — read-write compute-to-data (SpaceDB UX mission M4).
//!
//! A Database Function is developer-authored WASM that runs next to the data with a
//! host context: it **reads a pinned record snapshot** and **writes through a
//! buffered write-set** the caller applies only if the run succeeds. This is the
//! deliberate, designed extension of the runtime's "no host imports" rule — the
//! determinism contract survives because every host call is a pure function of
//! `(snapshot, the run's own prior writes, payload)`:
//!
//! > same module + same input + same snapshot ⇒ same output, same write-set,
//! > same fuel — on any host.
//!
//! Corroboration therefore extends to mutations: redundant executors must agree on
//! [`FunctionCtx::writes_digest`] as well as the output digest, and the caller
//! applies the write-set **once** (keyed by a deterministic run id) no matter how
//! many corroborating nodes ran it.
//!
//! ## The host ABI (one import)
//!
//! In addition to the base ABI (`memory` / `alloc` / `run`), a function module may
//! import exactly one host function:
//!
//! ```wat
//! (import "spacedb" "host_call" (func (param i32 i32 i32 i32) (result i64)))
//! ```
//!
//! `host_call(op_ptr, op_len, payload_ptr, payload_len)` returns the response slice
//! packed `(ptr << 32) | len` (written into guest memory via the guest's `alloc`).
//! Ops and their payloads (`\0` = a NUL byte; collections and record ids must be
//! NUL-free UTF-8):
//!
//! | op       | payload                    | response                                       |
//! |----------|----------------------------|------------------------------------------------|
//! | `get`    | `collection \0 id`         | `[0]` absent · `[1] ++ value` present          |
//! | `query`  | `collection`               | per record, sorted by id: `u32le(id_len) ++ id ++ u32le(val_len) ++ value` |
//! | `put`    | `collection \0 id \0 value`| empty (buffered)                               |
//! | `delete` | `collection \0 id`         | empty (buffered tombstone)                     |
//!
//! A rights violation, a zero-knowledge collection, or a malformed payload **traps
//! the run** — the write-set is discarded with it (all-or-nothing).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use wasmtime::{
    Caller, Engine, Instance, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
    TypedFunc,
};

use crate::corroborate::FunctionRun;
use crate::error::{QueryError, QueryResult};
use crate::runtime::{Execution, FunctionRuntime, HashOrigin, RunLimits};

/// A pinned record view: `(collection, record id) → value bytes`, materialized at
/// one frontier. `BTreeMap` so iteration (and every digest over it) is
/// deterministic on every host.
pub type RecordSnapshot = BTreeMap<(String, String), Vec<u8>>;

/// A [`RecordSnapshot`] shared between the functions that run over it, with its
/// content hash taken once. Every [`FunctionCtx`] built from it holds the same
/// records (no clone per run) and the same hash (no re-hash per run).
#[derive(Clone, Debug)]
pub struct PinnedRecords {
    records: Arc<RecordSnapshot>,
    hash: [u8; 32],
}

impl PinnedRecords {
    /// Pin `records`, hashing them once.
    pub fn new(records: RecordSnapshot) -> Self {
        let hash = hash_records(&records);
        Self {
            records: Arc::new(records),
            hash,
        }
    }

    /// The records.
    pub fn records(&self) -> &RecordSnapshot {
        &self.records
    }

    /// Content hash of the records (what [`FunctionCtx::snapshot_hash`] reports).
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

/// What the invoking capability lets the function do — checked on **every** host
/// call. A function has exactly the caller's rights, never more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtxRights {
    pub read: bool,
    pub write: bool,
}

/// The context one function invocation executes in: the pinned snapshot it reads,
/// the write-set it accumulates, the rights it may exercise, and the collections
/// it must be refused (zero-knowledge: the host holds ciphertext it provably
/// cannot compute on — serving it to server-side code would break that promise).
#[derive(Debug)]
pub struct FunctionCtx {
    snapshot: Arc<RecordSnapshot>,
    snapshot_hash: [u8; 32],
    /// This run's buffered mutations: `Some(value)` = put, `None` = tombstone.
    /// Overlaid on the snapshot for read-your-writes; applied by the caller only
    /// after a successful run.
    overlay: BTreeMap<(String, String), Option<Vec<u8>>>,
    rights: CtxRights,
    denied: BTreeSet<String>,
    /// Scratch `(collection, id)` for `get` lookups: the maps are keyed by owned
    /// strings, so a lookup needs one - reused rather than allocated per call.
    lookup: (String, String),
}

impl FunctionCtx {
    pub fn new(snapshot: RecordSnapshot, rights: CtxRights, denied: BTreeSet<String>) -> Self {
        Self::with_pinned(&PinnedRecords::new(snapshot), rights, denied)
    }

    /// A context over an already-pinned snapshot: the records are shared, not
    /// copied, and their hash is reused.
    pub fn with_pinned(pinned: &PinnedRecords, rights: CtxRights, denied: BTreeSet<String>) -> Self {
        Self {
            snapshot: Arc::clone(&pinned.records),
            snapshot_hash: pinned.hash,
            overlay: BTreeMap::new(),
            rights,
            denied,
            lookup: (String::new(), String::new()),
        }
    }

    /// Content hash of the pinned snapshot — bound into the run's `input_digest`
    /// so corroboration can only succeed between runs that saw the same data.
    pub fn snapshot_hash(&self) -> [u8; 32] {
        self.snapshot_hash
    }

    /// The buffered write-set in deterministic order (`Some` = put, `None` = delete).
    pub fn writes(&self) -> &BTreeMap<(String, String), Option<Vec<u8>>> {
        &self.overlay
    }

    /// Digest of the write-set — the second half of mutation corroboration
    /// (executors must agree on it, not just on the output).
    pub fn writes_digest(&self) -> [u8; 32] {
        let mut h = BatchHasher::with_capacity(0);
        for ((c, id), v) in &self.overlay {
            h.frame(c.as_bytes());
            h.frame(id.as_bytes());
            match v {
                Some(bytes) => {
                    h.byte(1);
                    h.frame(bytes);
                }
                None => {
                    h.byte(0);
                }
            }
        }
        h.finish()
    }

    /// Total key+value bytes the write-set will add to the store — what the caller
    /// bills as propagated transit when the writes replicate.
    pub fn write_bytes(&self) -> u64 {
        self.overlay
            .iter()
            .map(|((c, id), v)| {
                (c.len() + id.len() + v.as_ref().map(Vec::len).unwrap_or(0)) as u64
            })
            .sum()
    }

    /// Serve one host call into `out` (cleared first). Pure over `(snapshot,
    /// overlay-so-far, op, payload)` — the determinism contract's load-bearing
    /// property. Errors trap the run.
    fn dispatch(&mut self, op: &str, payload: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        out.clear();
        match op {
            "get" => {
                if !self.rights.read {
                    return Err("rights: get requires database:read".into());
                }
                let (c, id) = split2(payload).ok_or("get: payload must be collection\\0id")?;
                self.check_open(c)?;
                let (lc, lid) = &mut self.lookup;
                lc.clear();
                lc.push_str(c);
                lid.clear();
                lid.push_str(id);
                let value = match self.overlay.get(&self.lookup) {
                    Some(v) => v.as_deref(),                     // read-your-writes
                    None => self.snapshot.get(&self.lookup).map(Vec::as_slice),
                };
                match value {
                    Some(v) => {
                        out.push(1);
                        out.extend_from_slice(v);
                    }
                    None => out.push(0),
                }
                Ok(())
            }
            "query" => {
                if !self.rights.read {
                    return Err("rights: query requires database:read".into());
                }
                let c = std::str::from_utf8(payload).map_err(|_| "query: collection must be UTF-8")?;
                self.check_open(c)?;
                // Snapshot merged with this run's overlay, sorted by id.
                // Both maps order by (collection, id), so collection `c` is the
                // contiguous range starting at (c, "") - read just that.
                let (lc, lid) = &mut self.lookup;
                lc.clear();
                lc.push_str(c);
                lid.clear();
                frame_collection(&self.snapshot, &self.overlay, &self.lookup, out);
                Ok(())
            }
            "put" => {
                if !self.rights.write {
                    return Err("rights: put requires database:write".into());
                }
                let (c, id, value) =
                    split3(payload).ok_or("put: payload must be collection\\0id\\0value")?;
                self.check_open(c)?;
                self.overlay.insert((c.to_string(), id.to_string()), Some(value.to_vec()));
                Ok(())
            }
            "delete" => {
                if !self.rights.write {
                    return Err("rights: delete requires database:write".into());
                }
                let (c, id) = split2(payload).ok_or("delete: payload must be collection\\0id")?;
                self.check_open(c)?;
                self.overlay.insert((c.to_string(), id.to_string()), None);
                Ok(())
            }
            other => Err(format!("unknown host op `{other}`")),
        }
    }

    fn check_open(&self, collection: &str) -> Result<(), String> {
        if self.denied.contains(collection) {
            return Err(format!(
                "collection `{collection}` is zero-knowledge: the host cannot compute on it"
            ));
        }
        Ok(())
    }
}

/// One completed function invocation: the execution (output + attestation, with the
/// snapshot hash bound into `input_digest`) and the context carrying the write-set.
#[derive(Debug)]
pub struct FunctionOutcome {
    pub execution: Execution,
    pub ctx: FunctionCtx,
}

pub(crate) struct CtxHostState {
    limits: StoreLimits,
    ctx: FunctionCtx,
    /// The guest's `memory` and `alloc`, resolved once after instantiation so a
    /// host call does not look both up by name (and re-check `alloc`'s
    /// signature) every time. `None` only while the instance is still being
    /// built; `host_call` falls back to the by-name lookup then.
    memory: Option<Memory>,
    alloc: Option<TypedFunc<i32, i32>>,
    /// The response buffer, reused across this run's host calls.
    resp: Vec<u8>,
}

impl FunctionRuntime {
    /// Deploy-time validation: the module may import **only** `spacedb::host_call`
    /// (and must speak the base ABI). Anything else is rejected before it can ever
    /// run — the allowlist is what keeps "deterministic" checkable.
    pub fn validate_function(&self, module_wasm: &[u8]) -> QueryResult<()> {
        let module = Module::new(self.engine(), module_wasm)
            .map_err(|e| QueryError::Compile(e.to_string()))?;
        for import in module.imports() {
            if !(import.module() == "spacedb" && import.name() == "host_call") {
                return Err(QueryError::Abi(format!(
                    "forbidden import `{}::{}` — functions may import only spacedb::host_call",
                    import.module(),
                    import.name()
                )));
            }
        }
        for export in ["memory", "alloc", "run"] {
            if module.get_export(export).is_none() {
                return Err(QueryError::Abi(format!("missing required export `{export}`")));
            }
        }
        Ok(())
    }

    /// Run a Database Function over `input` with `ctx` under `limits`. Reads come
    /// from the pinned snapshot (+ the run's own writes); writes buffer into the
    /// ctx, returned for the caller to apply **once** on success. The attestation's
    /// `input_digest` is `hash(input ‖ snapshot_hash)` so corroboration binds to
    /// the exact data the run saw.
    pub fn run_with_ctx(
        &self,
        module_wasm: &[u8],
        input: &[u8],
        limits: &RunLimits,
        ctx: FunctionCtx,
    ) -> QueryResult<FunctionOutcome> {
        let workload_hash = hash(module_wasm);
        let input_digest = {
            let mut h = blake3::Hasher::new();
            h.update(input);
            h.update(&ctx.snapshot_hash());
            *h.finalize().as_bytes()
        };

        let module = self.module(&workload_hash, HashOrigin::Computed, module_wasm)?;

        let max_bytes = limits.max_mem_mb as usize * 1024 * 1024;
        let mut store = Store::new(
            self.engine(),
            CtxHostState {
                limits: StoreLimitsBuilder::new().memory_size(max_bytes).build(),
                ctx,
                memory: None,
                alloc: None,
                resp: Vec::new(),
            },
        );
        store.limiter(|h| &mut h.limits);
        store.set_fuel(limits.max_fuel).map_err(|e| QueryError::Fuel(e.to_string()))?;

        // The linker was built once with the runtime (`ctx_linker`): a run only
        // instantiates from it.
        let instance: Instance = self
            .ctx_linker()
            .instantiate(&mut store, &module)
            .map_err(|e| QueryError::Instantiate(e.to_string()))?;

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(QueryError::MissingExport("memory"))?;
        let alloc: TypedFunc<i32, i32> = instance
            .get_typed_func(&mut store, "alloc")
            .map_err(|_| QueryError::MissingExport("alloc"))?;
        let run: TypedFunc<(i32, i32), i64> = instance
            .get_typed_func(&mut store, "run")
            .map_err(|_| QueryError::MissingExport("run"))?;
        store.data_mut().memory = Some(memory);
        store.data_mut().alloc = Some(alloc.clone());

        let in_len =
            i32::try_from(input.len()).map_err(|_| QueryError::Abi("input too large".into()))?;
        let in_ptr = alloc.call(&mut store, in_len).map_err(|e| QueryError::Trap(e.to_string()))?;
        memory
            .write(&mut store, in_ptr as usize, input)
            .map_err(|e| QueryError::Abi(format!("input write: {e}")))?;

        let packed =
            run.call(&mut store, (in_ptr, in_len)).map_err(|e| QueryError::Trap(e.to_string()))?;
        let packed = packed as u64;
        let (out_ptr, out_len) = ((packed >> 32) as usize, (packed & 0xFFFF_FFFF) as usize);
        let output = read_output(memory.data(&store), out_ptr, out_len)?;
        let output_digest = hash(&output);

        let remaining = store.get_fuel().map_err(|e| QueryError::Fuel(e.to_string()))?;
        let fuel_used = limits.max_fuel.saturating_sub(remaining);
        let mem_peak_mb = (memory.data_size(&store) / (1024 * 1024)) as u32;

        Ok(FunctionOutcome {
            execution: Execution {
                output,
                run: FunctionRun {
                    workload_hash,
                    input_digest,
                    output_digest,
                    fuel_used,
                    mem_peak_mb,
                },
            },
            ctx: store.into_data().ctx,
        })
    }
}

/// The Database-Function linker: exactly one import, `spacedb::host_call`.
pub(crate) fn ctx_linker(engine: &Engine) -> QueryResult<Linker<CtxHostState>> {
    let mut linker: Linker<CtxHostState> = Linker::new(engine);
    linker
        .func_wrap("spacedb", "host_call", host_call)
        .map_err(|e| QueryError::Instantiate(e.to_string()))?;
    Ok(linker)
}

/// `spacedb::host_call(op_ptr, op_len, payload_ptr, payload_len) -> packed response`.
fn host_call(
    mut caller: Caller<'_, CtxHostState>,
    op_ptr: i32,
    op_len: i32,
    pay_ptr: i32,
    pay_len: i32,
) -> wasmtime::Result<i64> {
    let memory = match caller.data().memory {
        Some(memory) => memory,
        None => caller
            .get_export("memory")
            .and_then(|e| e.into_memory())
            .ok_or_else(|| wasmtime::Error::msg("host_call: no guest memory"))?,
    };

    // 1. Borrow op + payload straight out of guest memory and
    // 2. dispatch — pure over (snapshot, overlay, op, payload).
    // `data_and_store_mut` hands out the guest's bytes and the host state
    // together (disjoint borrows), so neither the op nor the payload is
    // copied out first.
    let resp = {
        let (data, state) = memory.data_and_store_mut(&mut caller);
        let data: &[u8] = data;
        // Guest pointers and lengths are wasm32 `i32`s read as unsigned, as
        // wasm itself reads them; the end is checked, so no guest value can
        // overflow it (a sign-extended negative `i32` used to, which panics
        // the host under overflow checks).
        let slice = |ptr: i32, len: i32| {
            let (ptr, len) = (ptr as u32 as usize, len as u32 as usize);
            ptr.checked_add(len)
                .and_then(|end| data.get(ptr..end))
                .ok_or_else(|| wasmtime::Error::msg("host_call: slice out of bounds"))
        };
        let op_bytes = slice(op_ptr, op_len)?;
        let payload = slice(pay_ptr, pay_len)?;
        let op = std::str::from_utf8(op_bytes)
            .map_err(|_| wasmtime::Error::msg("host_call: op must be UTF-8"))?;
        let mut resp = std::mem::take(&mut state.resp);
        state
            .ctx
            .dispatch(op, payload, &mut resp)
            .map_err(wasmtime::Error::msg)?;
        resp
    };

    // 3. Hand the response back through the guest's own allocator (a reentrant
    //    call — its fuel burns deterministically).
    let alloc: TypedFunc<i32, i32> = match caller.data().alloc.clone() {
        Some(alloc) => alloc,
        None => caller
            .get_export("alloc")
            .and_then(|e| e.into_func())
            .ok_or_else(|| wasmtime::Error::msg("host_call: no guest alloc"))?
            .typed(&caller)
            .map_err(|e| wasmtime::Error::msg(format!("host_call: alloc: {e}")))?,
    };
    let len = i32::try_from(resp.len())
        .map_err(|_| wasmtime::Error::msg("host_call: response too large"))?;
    let ptr = alloc.call(&mut caller, len)?;
    memory.write(&mut caller, ptr as usize, &resp)?;
    let packed = (((ptr as u32) as i64) << 32) | (resp.len() as u32) as i64;
    caller.data_mut().resp = resp; // keep the buffer for the next call
    Ok(packed)
}

// ── framing helpers ────────────────────────────────────────────────────────────

/// Copy the guest's `(out_ptr, out_len)` result slice out of its memory — one
/// copy, where a zeroed buffer filled by `Memory::read` was a memset and a copy.
pub(crate) fn read_output(data: &[u8], out_ptr: usize, out_len: usize) -> QueryResult<Vec<u8>> {
    out_ptr
        .checked_add(out_len)
        .and_then(|end| data.get(out_ptr..end))
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            // `Memory::read`'s error, word for word.
            QueryError::Abi(format!(
                "output read at {out_ptr}+{out_len}: out of bounds memory access"
            ))
        })
}

/// `collection \0 id` (both NUL-free UTF-8).
fn split2(payload: &[u8]) -> Option<(&str, &str)> {
    let nul = payload.iter().position(|b| *b == 0)?;
    let c = std::str::from_utf8(&payload[..nul]).ok()?;
    let id = std::str::from_utf8(&payload[nul + 1..]).ok()?;
    (!id.as_bytes().contains(&0)).then_some((c, id))
}

/// `collection \0 id \0 value` (value = arbitrary bytes, so it goes last).
fn split3(payload: &[u8]) -> Option<(&str, &str, &[u8])> {
    let first = payload.iter().position(|b| *b == 0)?;
    let rest = &payload[first + 1..];
    let second = rest.iter().position(|b| *b == 0)?;
    let c = std::str::from_utf8(&payload[..first]).ok()?;
    let id = std::str::from_utf8(&rest[..second]).ok()?;
    Some((c, id, &rest[second + 1..]))
}

/// Frame collection `from.0`'s records as the run sees them, ascending by id:
/// the snapshot's, with this run's overlay applied (a put replaces or adds a
/// record, a tombstone hides one). Both maps are already sorted by id within
/// the collection, so this merges the two ranges in one pass; on an id both
/// hold, the overlay's edit wins. The same records in the same order as
/// collecting the snapshot's range into a map and applying the overlay to it,
/// without building that map.
fn frame_collection(
    snapshot: &RecordSnapshot,
    overlay: &BTreeMap<(String, String), Option<Vec<u8>>>,
    from: &(String, String),
    out: &mut Vec<u8>,
) {
    let c = from.0.as_str();
    let mut base = snapshot
        .range::<(String, String), _>(from..)
        .take_while(|((col, _), _)| col == c)
        .map(|((_, id), v)| (id.as_str(), v.as_slice()))
        .peekable();
    let mut edits = overlay
        .range::<(String, String), _>(from..)
        .take_while(|((col, _), _)| col == c)
        .map(|((_, id), v)| (id.as_str(), v.as_deref()))
        .peekable();
    loop {
        let (id, value) = match (base.peek(), edits.peek()) {
            (None, None) => break,
            (Some(_), None) => base.next().map(|(id, v)| (id, Some(v))),
            (None, Some(_)) => edits.next(),
            (Some(&(b, _)), Some(&(e, _))) => match b.cmp(e) {
                Ordering::Less => base.next().map(|(id, v)| (id, Some(v))),
                Ordering::Greater => edits.next(),
                Ordering::Equal => {
                    base.next();
                    edits.next()
                }
            },
        }
        .expect("peeked");
        if let Some(v) = value {
            frame_into(out, id.as_bytes());
            frame_into(out, v);
        }
    }
}

/// Bytes gathered before they are hashed. A record's framed pieces are a
/// few bytes each, and each `Hasher::update` has a fixed cost of its own on
/// top of the hashing; a batch this size is hashed in whole BLAKE3 chunks.
const HASH_BATCH: usize = 4096;

/// A BLAKE3 hasher fed in batches: the pieces are gathered into one buffer
/// and hashed together, a piece of `HASH_BATCH` bytes or more directly. BLAKE3
/// hashes the concatenation of everything it is given, however it is split
/// across `update` calls, so the digest is the one hashing each piece on its
/// own gives.
struct BatchHasher {
    hasher: blake3::Hasher,
    batch: Vec<u8>,
}

impl BatchHasher {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            hasher: blake3::Hasher::new(),
            batch: Vec::with_capacity(capacity),
        }
    }

    fn byte(&mut self, b: u8) {
        self.batch.push(b);
    }

    /// `u32le(len) ++ bytes`.
    fn frame(&mut self, bytes: &[u8]) {
        self.batch.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        if bytes.len() >= HASH_BATCH {
            self.hasher.update(&self.batch);
            self.batch.clear();
            self.hasher.update(bytes);
        } else {
            self.batch.extend_from_slice(bytes);
            if self.batch.len() >= HASH_BATCH {
                self.hasher.update(&self.batch);
                self.batch.clear();
            }
        }
    }

    fn finish(mut self) -> [u8; 32] {
        self.hasher.update(&self.batch);
        *self.hasher.finalize().as_bytes()
    }
}

fn frame_into(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn hash_records(records: &RecordSnapshot) -> [u8; 32] {
    // The batch holds under HASH_BATCH bytes plus one framed piece of under
    // HASH_BATCH before it is flushed, so it never regrows.
    let mut h = BatchHasher::with_capacity(2 * HASH_BATCH + 16);
    for ((c, id), v) in records {
        h.frame(c.as_bytes());
        h.frame(id.as_bytes());
        h.frame(v);
    }
    h.finish()
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    type Overlay = BTreeMap<(String, String), Option<Vec<u8>>>;

    /// The form `frame_collection` replaced, kept as its oracle: collect the
    /// snapshot's range into a map, apply the overlay, frame the map.
    fn frame_collection_by_map(
        snapshot: &RecordSnapshot,
        overlay: &Overlay,
        from: &(String, String),
        out: &mut Vec<u8>,
    ) {
        let c = from.0.as_str();
        let mut live: BTreeMap<&str, &[u8]> = snapshot
            .range::<(String, String), _>(from..)
            .take_while(|((col, _), _)| col == c)
            .map(|((_, id), v)| (id.as_str(), v.as_slice()))
            .collect();
        for ((col, id), v) in overlay.range::<(String, String), _>(from..) {
            if col != c {
                break;
            }
            match v {
                Some(bytes) => {
                    live.insert(id.as_str(), bytes.as_slice());
                }
                None => {
                    live.remove(id.as_str());
                }
            }
        }
        for (id, v) in live {
            frame_into(out, id.as_bytes());
            frame_into(out, v);
        }
    }

    #[test]
    fn the_merged_query_frames_exactly_what_the_map_did() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let collections = ["", "a", "b", "bb", "c"];
        let ids = ["", "k", "k0", "k1", "k10", "k2", "z", "\u{e9}"];
        for trial in 0..400 {
            let mut snapshot = RecordSnapshot::new();
            let mut overlay = Overlay::new();
            for _ in 0..(next() % 24) {
                let c = collections[next() as usize % collections.len()];
                let id = ids[next() as usize % ids.len()];
                let v = vec![(next() % 251) as u8; (next() % 4) as usize];
                snapshot.insert((c.to_string(), id.to_string()), v);
            }
            for _ in 0..(next() % 12) {
                let c = collections[next() as usize % collections.len()];
                let id = ids[next() as usize % ids.len()];
                let edit = (next() % 3 != 0).then(|| vec![(next() % 251) as u8; (next() % 4) as usize]);
                overlay.insert((c.to_string(), id.to_string()), edit);
            }
            for c in collections.iter().chain(&["zz"]) {
                let from = (c.to_string(), String::new());
                let (mut merged, mut by_map) = (Vec::new(), Vec::new());
                frame_collection(&snapshot, &overlay, &from, &mut merged);
                frame_collection_by_map(&snapshot, &overlay, &from, &mut by_map);
                assert_eq!(merged, by_map, "trial {trial} collection {c:?}");
            }
        }
    }

    /// Through the host op: an overlay put before the first snapshot id, one
    /// on a snapshot id, one between, a tombstone on a snapshot id and one on
    /// an absent id, next to other collections.
    #[test]
    fn query_sees_puts_and_tombstones_interleaved_with_the_snapshot() {
        let snapshot: RecordSnapshot = [("b", "k2"), ("c", "k1"), ("c", "k3"), ("c", "k5"), ("d", "k1")]
            .into_iter()
            .map(|(c, id)| ((c.to_string(), id.to_string()), format!("{c}/{id}").into_bytes()))
            .collect();
        let rights = CtxRights { read: true, write: true };
        let mut ctx = FunctionCtx::new(snapshot, rights, BTreeSet::new());
        let mut out = Vec::new();
        let edits: [(&str, &[u8]); 6] = [
            ("put", b"c\0k0\0new0"),
            ("put", b"c\0k3\0new3"),
            ("put", b"c\0k4\0new4"),
            ("delete", b"c\0k5"),
            ("delete", b"c\0k9"),
            ("put", b"b\0k9\0other"),
        ];
        for (op, payload) in edits {
            ctx.dispatch(op, payload, &mut out).unwrap();
        }
        ctx.dispatch("query", b"c", &mut out).unwrap();
        let mut want = Vec::new();
        for (id, v) in [("k0", "new0"), ("k1", "c/k1"), ("k3", "new3"), ("k4", "new4")] {
            frame_into(&mut want, id.as_bytes());
            frame_into(&mut want, v.as_bytes());
        }
        assert_eq!(out, want);
    }

    /// The per-piece form the batch hasher replaced, kept as its oracle.
    fn frame_piecewise(h: &mut blake3::Hasher, bytes: &[u8]) {
        h.update(&(bytes.len() as u32).to_le_bytes());
        h.update(bytes);
    }

    fn hash_records_piecewise(records: &RecordSnapshot) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        for ((c, id), v) in records {
            frame_piecewise(&mut h, c.as_bytes());
            frame_piecewise(&mut h, id.as_bytes());
            frame_piecewise(&mut h, v);
        }
        *h.finalize().as_bytes()
    }

    fn writes_digest_piecewise(overlay: &Overlay) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        for ((c, id), v) in overlay {
            frame_piecewise(&mut h, c.as_bytes());
            frame_piecewise(&mut h, id.as_bytes());
            match v {
                Some(bytes) => {
                    h.update(&[1]);
                    frame_piecewise(&mut h, bytes);
                }
                None => {
                    h.update(&[0]);
                }
            }
        }
        *h.finalize().as_bytes()
    }

    /// The batched digests equal the per-piece ones: empty, tiny, many small
    /// records (several batches), and values on both sides of HASH_BATCH,
    /// which skip the batch.
    #[test]
    fn batched_digests_equal_the_per_piece_digests() {
        let mut s = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let sizes = [0usize, 1, 31, 32, 1023, 1024, 4091, 4095, 4096, 4097, 9000, 70_000];
        for trial in 0..60u32 {
            let mut records = RecordSnapshot::new();
            let mut overlay = Overlay::new();
            let n = match trial % 4 {
                0 => 0,
                1 => 3,
                2 => 600,
                _ => 40,
            };
            for i in 0..n {
                let len = if trial % 4 == 3 {
                    sizes[next() as usize % sizes.len()]
                } else {
                    (next() % 40) as usize
                };
                let v: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                let key = (format!("c{}", next() % 3), format!("k{i:04}"));
                if next() % 4 == 0 {
                    overlay.insert(key.clone(), None);
                } else {
                    overlay.insert(key.clone(), Some(v.clone()));
                }
                records.insert(key, v);
            }
            assert_eq!(hash_records(&records), hash_records_piecewise(&records), "trial {trial}");
            let rights = CtxRights { read: true, write: true };
            let mut ctx = FunctionCtx::new(RecordSnapshot::new(), rights, BTreeSet::new());
            ctx.overlay = overlay.clone();
            assert_eq!(ctx.writes_digest(), writes_digest_piecewise(&overlay), "trial {trial}");
        }
        // And one known answer: the empty snapshot is BLAKE3 of nothing.
        assert_eq!(hash_records(&RecordSnapshot::new()), *blake3::hash(b"").as_bytes());
    }
}
