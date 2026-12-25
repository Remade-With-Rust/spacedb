//! The deterministic, sandboxed WASM runtime that runs a function next to the data.
//!
//! Two rules make a result corroboratable:
//!
//! 1. **No ambient nondeterminism.** The module gets **no WASI** — no clock,
//!    randomness, network, or filesystem. Its only input is the bytes we hand it;
//!    its only output is the bytes it returns. So `f(input)` is pure: same module
//!    + input ⇒ same output, fuel, and peak memory on any host.
//! 2. **Bounded by fuel + memory, never by the wall clock.** Fuel is a
//!    deterministic instruction count, so every honest host either completes
//!    within the same budget or traps at the same point. A wall-clock timeout
//!    would make *completion itself* device-dependent and break corroboration.
//!
//! ## The function ABI (host ⇄ guest)
//!
//! A function module exports:
//! - `memory` — its linear memory,
//! - `alloc(len: i32) -> i32` — a guest allocator returning a writable offset,
//! - `run(in_ptr: i32, in_len: i32) -> i64` — the entry point; the `i64` packs the
//!   output slice as `(out_ptr as u32) << 32 | (out_len as u32)`.
//!
//! No host imports are required — which is exactly what keeps a function
//! deterministic and safe to run on a volunteer device.

use std::collections::HashMap;
use std::sync::Mutex;

use wasmtime::{
    Config, Engine, Instance, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc,
};

use crate::corroborate::FunctionRun;
use crate::error::{QueryError, QueryResult};
use crate::functions::CtxHostState;

/// Per-invocation bounds. Both are **deterministic** — fuel is an instruction
/// count; the memory cap is in whole MB — so they bound execution identically on
/// every host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunLimits {
    pub max_fuel: u64,
    pub max_mem_mb: u32,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000_000,
            max_mem_mb: 64,
        }
    }
}

/// One execution: the answer the function produced, and the attestation proving it.
#[derive(Clone, Debug)]
pub struct Execution {
    /// The output bytes — the answer that travels back.
    pub output: Vec<u8>,
    /// The deterministic, content-addressed attestation.
    pub run: FunctionRun,
}

/// Store data — holds the memory limiter the engine consults on every
/// `memory.grow`.
struct HostState {
    limits: StoreLimits,
}

/// How many compiled modules a runtime keeps. A query touches two (map and
/// reduce) and a node serves a handful of deployed functions; past this the
/// cache is simply cleared, so it can never grow without bound.
const MODULE_CACHE_CAP: usize = 64;

/// Where a workload hash came from. A hash this crate computed from the
/// module's bytes is the module's identity; one a caller hands in
/// ([`FunctionRuntime::run_prehashed`]) is only a claim, checked before a
/// module is compiled and cached under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashOrigin {
    Computed,
    Claimed,
}

/// A reusable compute-to-data engine. Construct once per host; [`run`](Self::run)
/// is stateless apart from a compile cache keyed by the workload hash.
pub struct FunctionRuntime {
    engine: Engine,
    /// Compiled modules by BLAKE3 of their bytes — the workload identity every
    /// run already computes. A map-reduce runs the same two modules once per
    /// shard and once per reduce step; compiling them each time was the whole
    /// cost of the query (cranelift dwarfs the guest's work). `Module` is a
    /// cheap `Arc` handle, and compilation is a pure function of the bytes and
    /// the engine config, so a cached module is indistinguishable from a fresh one.
    modules: Mutex<HashMap<[u8; 32], Module>>,
    /// The Database-Function linker (`spacedb::host_call`), built once: it
    /// depends only on the engine, and a run instantiates from it.
    ctx_linker: Linker<CtxHostState>,
}

impl FunctionRuntime {
    /// The shared wasmtime engine (fuel-metered, backtrace-free) — reused by the
    /// Database-Function path in [`crate::functions`].
    pub(crate) fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Construct the runtime. Fails as [`QueryError::Engine`] if wasmtime rejects
    /// the configuration on this host — a consumer gets an error to handle, not a
    /// panic.
    pub fn new() -> QueryResult<Self> {
        let mut config = Config::new();
        config.consume_fuel(true);
        // We only need traps as recoverable errors, not stack traces. Capturing a
        // wasm backtrace on trap walks native frames, which aborts on Windows with
        // this slim feature set — and a determinism-bound runtime has no use for it.
        config.wasm_backtrace(false);
        let engine = Engine::new(&config).map_err(|e| QueryError::Engine(e.to_string()))?;
        let ctx_linker = crate::functions::ctx_linker(&engine)?;
        Ok(Self {
            engine,
            modules: Mutex::new(HashMap::new()),
            ctx_linker,
        })
    }

    /// The linker every Database Function instantiates from.
    pub(crate) fn ctx_linker(&self) -> &Linker<CtxHostState> {
        &self.ctx_linker
    }

    /// The compiled module for `module_wasm`, whose hash is `workload_hash`.
    /// A claimed hash is checked against the bytes before they are compiled
    /// and cached under it, so the cache only ever holds a module under its
    /// own hash: one wrong claim cannot make later runs of the real module
    /// execute other code. A hit needs no check, since the cached module is
    /// the one with that hash.
    pub(crate) fn module(
        &self,
        workload_hash: &[u8; 32],
        origin: HashOrigin,
        module_wasm: &[u8],
    ) -> QueryResult<Module> {
        let mut modules = self.modules.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(module) = modules.get(workload_hash) {
            return Ok(module.clone());
        }
        if origin == HashOrigin::Claimed && hash(module_wasm) != *workload_hash {
            return Err(QueryError::Compile(
                "workload hash does not match the module's bytes".into(),
            ));
        }
        let module = Module::new(&self.engine, module_wasm)
            .map_err(|e| QueryError::Compile(e.to_string()))?;
        if modules.len() >= MODULE_CACHE_CAP {
            modules.clear();
        }
        modules.insert(*workload_hash, module.clone());
        Ok(module)
    }

    /// Run `module_wasm`'s `run` entry over `input` under `limits`, returning the
    /// output and its verifiable [`FunctionRun`]. `module_wasm` is the deployed
    /// `.wasm` (hashed as the workload identity).
    pub fn run(
        &self,
        module_wasm: &[u8],
        input: &[u8],
        limits: &RunLimits,
    ) -> QueryResult<Execution> {
        let workload_hash = hash(module_wasm);
        self.run_attested(
            &workload_hash,
            HashOrigin::Computed,
            module_wasm,
            input,
            None,
            limits,
        )
    }

    /// [`run`](Self::run) with the module's hash already known (a planner hashes
    /// each module once per query, not once per shard) and, when the caller has
    /// it, the input's digest too (a pinned snapshot carries its own). The
    /// attestation is identical: these are the same values `run` computes.
    ///
    /// `workload_hash` must be BLAKE3 of `module_wasm`. Before a module is
    /// compiled (and cached) under it, the hash is checked, and a mismatch is
    /// refused as [`QueryError::Compile`]. When the hash names a module the
    /// runtime has already compiled, that module runs, and the attestation
    /// names it.
    pub fn run_prehashed(
        &self,
        workload_hash: &[u8; 32],
        module_wasm: &[u8],
        input: &[u8],
        input_digest: Option<[u8; 32]>,
        limits: &RunLimits,
    ) -> QueryResult<Execution> {
        self.run_attested(
            workload_hash,
            HashOrigin::Claimed,
            module_wasm,
            input,
            input_digest,
            limits,
        )
    }

    /// The body of [`run`](Self::run) and [`run_prehashed`](Self::run_prehashed).
    pub(crate) fn run_attested(
        &self,
        workload_hash: &[u8; 32],
        origin: HashOrigin,
        module_wasm: &[u8],
        input: &[u8],
        input_digest: Option<[u8; 32]>,
        limits: &RunLimits,
    ) -> QueryResult<Execution> {
        let workload_hash = *workload_hash;
        let input_digest = input_digest.unwrap_or_else(|| hash(input));
        let (output, fuel_used, mem_peak_mb) =
            self.execute(&workload_hash, origin, module_wasm, input, limits)?;
        let output_digest = hash(&output);
        Ok(Execution {
            output,
            run: FunctionRun {
                workload_hash,
                input_digest,
                output_digest,
                fuel_used,
                mem_peak_mb,
            },
        })
    }

    /// [`run_prehashed`](Self::run_prehashed)'s output alone, for a caller
    /// that drops the attestation (a planner's reduce steps): the same
    /// execution, without hashing the input and the output for a
    /// [`FunctionRun`] nobody reads. `workload_hash` is one this crate
    /// computed from `module_wasm`.
    pub(crate) fn run_output(
        &self,
        workload_hash: &[u8; 32],
        module_wasm: &[u8],
        input: &[u8],
        limits: &RunLimits,
    ) -> QueryResult<Vec<u8>> {
        self.execute(workload_hash, HashOrigin::Computed, module_wasm, input, limits)
            .map(|(output, _, _)| output)
    }

    /// Instantiate and run the module over `input`: its output, the fuel it
    /// used and its peak memory in MB.
    fn execute(
        &self,
        workload_hash: &[u8; 32],
        origin: HashOrigin,
        module_wasm: &[u8],
        input: &[u8],
        limits: &RunLimits,
    ) -> QueryResult<(Vec<u8>, u64, u32)> {
        let module = self.module(workload_hash, origin, module_wasm)?;

        let max_bytes = limits.max_mem_mb as usize * 1024 * 1024;
        let mut store = Store::new(
            &self.engine,
            HostState {
                limits: StoreLimitsBuilder::new().memory_size(max_bytes).build(),
            },
        );
        store.limiter(|h| &mut h.limits);
        store
            .set_fuel(limits.max_fuel)
            .map_err(|e| QueryError::Fuel(e.to_string()))?;

        let instance = Instance::new(&mut store, &module, &[])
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

        // alloc + write the input
        let in_len =
            i32::try_from(input.len()).map_err(|_| QueryError::Abi("input too large".into()))?;
        let in_ptr = alloc
            .call(&mut store, in_len)
            .map_err(|e| QueryError::Trap(e.to_string()))?;
        memory
            .write(&mut store, in_ptr as usize, input)
            .map_err(|e| QueryError::Abi(format!("input write: {e}")))?;

        // run, then read the returned (out_ptr, out_len) slice
        let packed = run
            .call(&mut store, (in_ptr, in_len))
            .map_err(|e| QueryError::Trap(e.to_string()))?;
        let packed = packed as u64;
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xFFFF_FFFF) as usize;
        let output = crate::functions::read_output(memory.data(&store), out_ptr, out_len)?;

        // fuel consumed = budget − remaining; peak ≈ final size (functions don't
        // shrink memory within a single run)
        let remaining = store.get_fuel().map_err(|e| QueryError::Fuel(e.to_string()))?;
        let fuel_used = limits.max_fuel.saturating_sub(remaining);
        let mem_peak_mb = (memory.data_size(&store) / (1024 * 1024)) as u32;

        Ok((output, fuel_used, mem_peak_mb))
    }
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sums the input bytes into a 4-byte little-endian total.
    const SUM_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (global $bump (mut i32) (i32.const 1024))
          (func $alloc (export "alloc") (param $len i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $bump))
            (global.set $bump (i32.add (global.get $bump) (local.get $len)))
            (local.get $p))
          (func (export "run") (param $in_ptr i32) (param $in_len i32) (result i64)
            (local $i i32) (local $sum i32) (local $out i32)
            (block $done
              (loop $loop
                (br_if $done (i32.ge_u (local.get $i) (local.get $in_len)))
                (local.set $sum
                  (i32.add (local.get $sum)
                    (i32.load8_u (i32.add (local.get $in_ptr) (local.get $i)))))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $loop)))
            (local.set $out (call $alloc (i32.const 4)))
            (i32.store (local.get $out) (local.get $sum))
            (i64.or
              (i64.shl (i64.extend_i32_u (local.get $out)) (i64.const 32))
              (i64.extend_i32_u (i32.const 4)))))
    "#;

    /// `run_output` is `run_prehashed`'s output: the same bytes on success,
    /// the same error when the run fails.
    #[test]
    fn run_output_is_run_prehashed_without_the_attestation() {
        let rt = FunctionRuntime::new().unwrap();
        let sum = wat::parse_str(SUM_WAT).unwrap();
        let workload = hash(&sum);
        let limits = RunLimits::default();
        let inputs: [&[u8]; 4] = [b"", b"x", b"\xff\x01\x02", &[7u8; 3000]];
        for input in inputs {
            let attested = rt.run_prehashed(&workload, &sum, input, None, &limits).unwrap();
            assert_eq!(rt.run_output(&workload, &sum, input, &limits).unwrap(), attested.output);
        }
        let starved = RunLimits {
            max_fuel: 10,
            max_mem_mb: 64,
        };
        let input = &[7u8; 3000];
        assert_eq!(
            rt.run_output(&workload, &sum, input, &starved).unwrap_err().to_string(),
            rt.run_prehashed(&workload, &sum, input, None, &starved).unwrap_err().to_string()
        );
    }
}
