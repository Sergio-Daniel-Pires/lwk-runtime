# AGENTS.md

## Rules

- Use `/root/.pyenv/versions/3.10.14/bin/python3.10` for every Python command (this version has Triton installed).
- Verify it first with `/root/.pyenv/versions/3.10.14/bin/python3.10 --version`.
- Read the relevant current document in `docs/` before investigating.
- Before running any Python tool, check `lwk-tools/out/`, `proxy.md`, and the
  relevant canonical document for an existing output with the same
  input/parameters.
  Reuse it instead of rerunning an expensive trace or analysis. Only rerun when
  the input, parameters, or implementation changed, and record the reason.
- Keep the project tree clean: do not leave one-off scripts, generated traces,
  reports, scratch files, or versioned tool variants in the root. Put reusable
  reusable investigation tools in `lwk-tools/`, tool tests in
  `lwk-tools/tests/`, LWK runtime tests in
  `tests/`, and historical material in `archive/`.
- Before creating a new analysis script or test, check whether an existing
  canonical tool or test already covers the input and behavior. Extend it when
  practical instead of creating another version-specific file.
- Do not use the standard `read` tool on huge artifacts such as `events.jsonl`,
  `.htrace`, `.rktrace`, or large CSV/JSONL traces. Use `grep` for narrow
  searches, or a filtered Python 3.10 query that prints only matching records.
- Treat claims as proven facts, observations, or hypotheses; do not promote
  `OBSOLETE` or `INFERENCE` claims in `docs/d449_investigation.md`.
- Disk hygiene: a killed run can keep writing to a *deleted* log, so `df` never
  frees the space. Check `lsof +L1 | sort -k7 -rn | head` and kill the holders
  before blaming the tree. Cap diagnostic logs (`| head`, `timeout`, redirect
  to `lwk-tools/out/`), and prune exploratory `lwk-tools/out/<run>` dirs after
  the numbers are recorded in `docs/`.
- **`/mnt/lwk/store/@prefix/lwk-riot`** (symlink `/mnt/lwk/prefix/lwk-riot`) is
  the **principal** Riot/Vanguard/LoL prefix. Treat it as shared, read-only
  state: do **not** run invasive experiments, install/overwrite shims, mutate
  services/registry, or delete/modify anything inside it. Never delete the
  prefix or its files. For experiments use isolated copies/prefixes under
  `/tmp/opencode/`; read-only inspection and hashing of the installed binaries
  is allowed.
- Run heavy commands in tmux **and** wait for completion from a background
  shell:
  `tmux new-session -d -s NAME "CMD; tmux wait-for -S NAME"`, then
  `tmux wait-for NAME`. The session stays observable with
  `tmux capture-pane -pt NAME` or `tmux attach -t NAME`, closes by default when
  the command exits, and the waiting shell returns a completion callback. Do
  not leave a detached tmux session without a waiter.
- Native execution (`LWK_NO_SINGLE_STEP=1`) is the canonical/reference mode for
  functional runs; single-step (`LWK_TRACE_FROM_ENTRY=1`, without
  `LWK_NO_SINGLE_STEP`) is opt-in diagnostic. When changing tracing, instruction
  emulation, or fault handling, validate both: the native reference must not
  fault; if it faults while single-step completes, the harness is doing
  per-instruction work that native execution does not reproduce. Bisect where
  single-step is required with `lwk-tools/bisect_leak.sh` (see
  `docs/leak_bisection_sop.md`). Note that `LWK_TRACE_IGNORE_PAIRS` only turns
  off TF over a region (it does not skip instructions) and `LWK_RKTRACE` only
  controls the capture file, so neither disables single-step.

## Principal Riot/Vanguard prefix

The canonical prefix for the Riot/Vanguard/LoL laboratory and for static
inspection of the installed components is `/mnt/lwk/store/@prefix/lwk-riot`
(also reachable as `/mnt/lwk/prefix/lwk-riot`). It is **not** a disposable test
tree: do not run invasive tests in it, do not overwrite its binaries/registry/
services with shims, and do not delete it. Use copies under `/tmp/opencode/`
for any experiment. See `docs/LAB_ENVIRONMENT.md` §1.

## Objective

Do not treat `0xD4494E49` as the target to eliminate or force to zero. It is an
observed terminal symptom used to validate progress while investigating the
underlying LWK environmental/modeling contract. The investigation may fix the
environmental cause, but must not optimize for `STATUS_SUCCESS` or rerun broad
reducers/provenance/route analysis without a concrete environmental question.

The completed operational objective is to document and validate the guest
module-identity contract for the GS-derived `PcValue`:

```text
Windows field VA -> Windows module RVA -> guest field VA -> guest PcValue
PcValue belongs to the registered guest module
RtlPcToFileHeader resolves through the normal module registry
```

Record every target result as an observed terminal outcome, not as a success
criterion.  As of 2026-12-18 the modeled native target returns
`driver_status=0x00000000 (STATUS_SUCCESS)` with `D449 reached=NO`; that is the
return value of `DriverEntry` only (the 4 `PsCreateSystemThread` contexts are
created/enqueued but not scheduled, and the harness stops at the return gate).
Do not optimize for `STATUS_SUCCESS`; continue to fix environmental/model
causes and see `docs/d449_investigation.md §35` for scope and limits.

## Non-Regression Contracts

### Continuation Dispatch

`0x4BE84` is a continuation offset, never an absolute execution target. When
the continuation consumer is reached, require a nonzero base derived from the
registered target module and a target that belongs to that module. Do not
repair this by writing a literal base through `LWK_MUT_CONT_BASE`.

Before changing continuation behavior, verify the guest stack is registered as
`LWK_REGION_STACK`, `RtlPcToFileHeader` resolves normally, and the setup writer
path is observable. See `archive/docs/continuation_context.md`.

## Default Run (canonical daily / functional, native, real TSC and clock)

Use:

```text
GS_VARIANT=windows_minimal \
LWK_ADDRESS_MODE=hybrid \
LWK_NT_MODE=image \
LWK_NO_SINGLE_STEP=1 \
./build-opt/test_target_driver_entry_experimental
```

`LWK_NO_SINGLE_STEP=1` selects the canonical native execution path (TF/single-
step off). Single-step is opt-in diagnostic: use `LWK_TRACE_FROM_ENTRY=1`
**without** `LWK_NO_SINGLE_STEP` when a trace is required. The harness currently
still starts in traced mode when neither variable is set; the intended cleanup
is native default / single-step opt-in. The native path enables the directed
fast loops for `0x9F800`/`0x9F961` and `0x8E435`; they reproduce the modeled
memory semantics and are not status/route forcing.

This run uses the real cached/downloaded `ntoskrnl.exe` and real host
`RDTSC`/clock by default. Do **not** set `LWK_RDTSC_PIN`,
`LWK_DETERMINISM_PROFILE`, or `LWK_DETERMINISM` for the daily functional run:
those are comparison/reproducibility pins only (see "Canonical comparison run
(pinned)" below and `docs/determinism_notes.md §3.1`).
`LWK_NO_FAULT_ENTRY_LOG=1` may be added when the per-fault `[FAULT_ENTRY]` log
would be noisy; it is a presence flag that suppresses only that log line
(any value, including `0`, disables it) and has no semantic effect.

The default investigation uses the real cached/downloaded `ntoskrnl.exe`,
functional guest `#DB` return, and TF-hidden `PUSHFQ` virtualization.
`LWK_NT_MODE=image` uses the cached image when available; a standalone
investigation may rely on that, but any **comparison against Kernemul must pin
the kernel** (see "Canonical comparison run" below): `current.json` follows new
downloads and silently changes the image.
`LWK_TRACE_MAX_STEPS` and `LWK_RKTRACE` are optional diagnostics, not default
requirements.
`LWK_GUEST_DB_RETURN` and `LWK_TRACE_HIDE_TF_PUSHFQ` are enabled by default.
Set either variable to `0` only for an explicit A/B comparison, and record both
run parameters and artifacts.

Current functional result (2026-12-18, `/tmp/opencode/real_default_native.log`):
without `LWK_RDTSC_PIN`/`LWK_DETERMINISM*`/kernel-base pins, the native run
reaches `[NATIVE_DRIVER_ENTRY] ... gate_seen=1 gate_error=0 status=0x00000000`,
`driver_status=0x00000000 (STATUS_SUCCESS)`, `crashed=0`,
`STUB_CALL_COUNTS total=345 unique=32`, and `D449 reached=NO`. The process
`exit=4`/`environment_milestones=FAIL` is the legacy D449-path milestone gate,
not the guest status. This is the `DriverEntry` return only, not post-load
validation; see `docs/d449_investigation.md §35` for the thread/fast-path scope
caveats.

Use `LWK_MOCK_NTOSKRNL=1 LWK_NT_MODE=synthetic` only for an explicit A/B
comparison against the synthetic model. Do not treat a synthetic run as the
default image run.

### Time/TSC and logging environment variables

- `LWK_RDTSC_PIN=<value>` (comparison only): with `LWK_NO_SINGLE_STEP=1` arms
  `PR_SET_TSC(PR_TSC_SIGSEGV)` and emulates `RDTSC`/`RDTSCP` to a fixed
  `EDX:EAX` value; in TF mode rewrites the retired `RDTSC` result. Without it,
  `RDTSC` reads the real host TSC. Match `KERNEMUL_RDTSC_VALUE` for LWK×KE.
- `LWK_DETERMINISM_PROFILE=<json>` (comparison only): loads the deterministic
  clock/KUSER/QPC/build/cookie/CPU profile (for example
  `tests/profiles/determinism-ke.json`); the profile itself enables
  determinism.
- `LWK_DETERMINISM=1` (comparison fallback only): enables the internal default
  determinism profile when no `LWK_DETERMINISM_PROFILE` is set; redundant when
  a profile is loaded. Without either, stubs use the host clock/KUSER.
- `LWK_NO_FAULT_ENTRY_LOG`: log-only presence flag; any non-NULL value
  (including `0`) suppresses the `[FAULT_ENTRY]` line per fault.

## Canonical comparison run (pinned)

Every LWK × Kernemul chunk comparison uses `lwk-tools/run_pinned.sh`. The pins
are not optional knobs: with any of them unset the comparison measures a
different machine.

```text
lwk-tools/run_pinned.sh pins                  # print the pin table
lwk-tools/run_pinned.sh lwk lwk-tools/out/<run> [steps] # LWK chunk emitter
lwk-tools/run_pinned.sh ke  lwk-tools/out/<run>         # Kernemul (full guest)
lwk-tools/run_pinned.sh compare lwk-tools/out/<a> lwk-tools/out/<b>
```

The runner pins and checks:

- **kernel** `LWK_NTOSKRNL_PATH` = the Kernemul `fs_x86_64` ntoskrnl, with its
  `sha256` verified before either side runs (`71be168d…` for the reference
  image). `LWK_NT_MODE=image` alone is not reproducible.
- **TSC** `LWK_RDTSC_PIN` = `KERNEMUL_RDTSC_VALUE` = `0x186529B8A004E0`.
- **clock** `LWK_DETERMINISM=1` + `tests/profiles/determinism-ke.json` /
  `KERNEMUL_DETERMINISM=1`.
- **bases** module `0x140000000`, stack `0x600000000000` (KE entry
  `0x6000007EE0E0`), NT namespace `0xFFFFF80000000000`, KPCR and GS alias
  `0xFFFFF800019D1000`, GS lock-queue offset `0x8E80`.
- **pool** `LWK_POOL_GUEST_BASE=0xFFFFF80001460000`,
  `LWK_POOL_HEADER_SIZE=0x582FC0`.
- **imports** code `0xFFFFF8001F000000`, data `0xFFFFF8002F000000`.
- **emitter** `insn`, every 256, ignore `9C,9D`, image size `0x32EE000`,
  writes on, write log 256, and the class rules for the private memory region.

The comparison metric is reported per domain: `flow` first, then the symbolic
write digest (`writes_sym`). `cpu_sym` and other environment-bearing domains are
not part of the alignment number.

Reference (2026-11-25, pinned): 1M 6 divergent chunks (99.85%), 3M 6 (99.95%),
24M 699/93,593 (99.253%), `flow` 100%, terminal `0xC000007A`.


## Focused Loop Run

For the current LWK image loop investigation, `frame 14` is the operational
target. A finite `1,000,000`-step RKTRACE is the standard focused run:

```text
GS_VARIANT=windows_minimal \
LWK_ADDRESS_MODE=hybrid \
LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 \
LWK_TRACE_MAX_STEPS=1000000 \
LWK_RKTRACE=/tmp/lwk-image-1m-loop.rktrace \
./build-opt/test_target_driver_entry_experimental
```

This limit reaches frame 14 and exposes the stable loop without requiring a
10M capture. In the validated 10M run, frame 14 opened at step `685147` and
the stable repeated region began at `760285`. The representative cycle ends
at `1044937`, so use `LWK_TRACE_MAX_STEPS=1100000` only when a complete first
cycle is required. Do not use the 10M run as the default loop input.

### Skip The Two Dominant Loops

Two repeated regions dominate the full run; each contributes roughly 14M
steps, so when the question is outside them, skip both:

```text
LWK_TRACE_IGNORE_PAIRS=0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE
```

- `0x142D4AFA9:0x142CCBBDA` — **frame 14** A/B loop (HEAD_A `0x142D4AFA9`,
  back-edge `0x142CC30B8`). Pattern and historical counts are recorded in
  `docs/skipped_loops.md` (the older 16M capture output was pruned) as
  `[REPEAT x201] sequence len=5 idx=759974..819786`; the alternation is
  `0x142D4AFA9 -> 0x142CB66EA` (A) / `0x142D4AFF2 -> 0x142D0AD98` (B).
- `0x142D40488:0x142D1A7DE` — **frame 5** companion loop documented in
  `docs/project_findings.md` ("LOOP GRANDE", 248 A/B pairs). The frame 5 gate
  itself is `0x142D0B0D8 -> 0x142D4A00F` (which nests the frame 14 call).

A third loop dominates the single-stepped run with `LWK_POPFQ_VIRTUALIZE=1`
(and any path that diverges before frame 14): the `.riot1` trampoline loop,
entered/back-edged at `0x142DBE18D`, body `0x142DC0446..0x143084168`, exit
branch `jne 0x142CC3D75` (fall-through `0x142CC3D7B`). Observed as
`[REPEAT x137]` in the 1M feature-ON collapse and ~5237 iterations at 12M.
Skip it with:

```text
LWK_TRACE_IGNORE_PAIRS=0x142D4AFA9:0x142CCBBDA,0x142D40488:0x142D1A7DE,0x142DBE18D:0x142CC3D7B
```

`LWK_TRACE_IGNORE_PAIRS` only turns off TF over the region; it does not skip
instructions (`docs/leak_bisection_sop.md`).

## Unlimited Run

For an unlimited run using the real cached/downloaded Windows kernel image, use:

```text
GS_VARIANT=windows_minimal \
LWK_ADDRESS_MODE=hybrid \
LWK_NT_MODE=image \
LWK_RKTRACE=/tmp/lwk-unlimited-image.rktrace \
./build-opt/test_target_driver_entry_experimental
```

Do not set `LWK_TRACE_MAX_STEPS` for this run and do not set
`LWK_MOCK_NTOSKRNL=1`. `LWK_NT_MODE=image` uses the cached image when available;
set `LWK_NTOSKRNL_PATH` explicitly only when selecting a particular kernel PE.
The output must report `[NT_KERNEL_PE] ... mode=image`; a run reporting
`mode=synthetic` is not an image run, even if its trace is unlimited.

## Canonical Run Logs

The canonical run is expected to emit these compact health signals:

- `[NT_KERNEL_PE] ... mode=image`, confirming the real cached kernel image.
- `[MODULE_IDENTITY]`, confirming the GS-derived `PcValue` module/RVA path.
- `[GS_GUEST_ALIAS]`, confirming the guest-visible GS backing registration.
- `[HOST_LEAK_AUDIT] ... leaks=0`, confirming no modeled host pointer leak.
- `[STUB_CALL_COUNTS] total=<n> unique=<n>`, reporting all calls recorded by
  `runtime_trace_stub_call()` and the number of distinct stub names.
- `driver_status=0x...`, `crashed=0`, and `steps_captured=...` as the terminal
  execution result. `0xD4494E49` was the historical observed result; as of
  2026-12-18 the native target returns `driver_status=0x00000000
  (STATUS_SUCCESS)` with `D449 reached=NO`. Neither value is a success
  criterion; record the observed outcome and its scope (`DriverEntry` return,
  not post-load threads).

Per-step `[TF_DB_CLASSIFY]` and repeated `[GUEST_MEMORY_*]` diagnostics are
suppressed by default. Set `LWK_VERBOSE_DIAGNOSTICS=1` for those logs while
keeping the canonical health signals enabled.

## Investigation Order

```text
target run
  -> RKTRACE / milestones
  -> guest module identity and RVA rebasing
  -> normal `RtlPcToFileHeader` registry lookup
  -> isolate the next concrete environmental state/input
  -> document the observed D449 terminal path without forcing its value
```

For a concrete register or stack-slot writer, use the provenance tool with
`--at-rip` plus `--explain-reg` or `--explain-slot`. Do not use the semantic
block reducer as the primary writer-provenance tool; that reducer is for block
semantics and MemorySSA-oriented block analysis.

For any LWK x Kernemul divergence, follow
`docs/lwk_ke_comparison_sop.md`: pin the environment (kernel hash on both
sides), compare chunks, open a KE window for the failing chunk, classify the
condition, then use a windowed semantic trace plus `trace_provenance` before
proposing a cause.

The Windows reference is `real-800k.htrace` with exactly `800000` HTRACE V1
records. A corresponding mock capture used an `800000`-step cap and expanded
to `710206` events; these are different counts.

## Canonical References

- `docs/project_findings.md`: current operational findings and next steps.
- `docs/d449_investigation.md`: D449 investigation, normative claims, route-gate gap and
  canonical value comparison.
- `docs/trace_htrace_rktrace_comparison.md`: Windows/LWK trace alignment findings.
- `docs/threads_investigation.md`: escopo dedicado às 4 system threads
  pós-`DriverEntry` (instâncias, rotinas/blocos, scheduler, contratos de
  contexto e lacunas de runtime pós-load).
- `docs/named_blocks.md`: editable manual labels for the target trace.
- `docs/c365_investigation.md §11.1`: SOP for REA/Ghidra mapping of frames into
  `docs/frame_full_analysis.md` (static frame findings, Evidence IDs).
- `docs/deep_frame_search.md`: Deep Frame Search contract (`LWK_DEEPSEARCH=1`),
  native RUN + HWBP wake / STEP at frame boundaries, and the
  `lwk-tools/deep_search_report.py` frame-tree report.
- `proxy.md`: short current-state index (status, canonical-doc map, reference
  runs/artifacts). The full chronological log lives in git and
  `/tmp/opencode/proxy-full-backup-*.md`.

## Tools

- `lwk-tools/collapse_jumps_callstack.py`: `.trace64`, `.htrace`, `.rktrace` callstack reduction.
- `lwk-tools/deep_search_report.py`: reconstruct the Deep Frame Search tree
  (static frames, visits/returns/stepped counts, loops) from the `[DEEP_*]`
  log emitted by the harness with `LWK_DEEPSEARCH=1`; online frame topology
  without RKTRACE/collapse (see `docs/deep_frame_search.md`).
- `lwk-tools/semantic_block_reducer.py`: semantic block reduction and MemorySSA.
- `lwk-tools/trace_provenance.py`: register/memory provenance and
  reaching-writer explanations for `semantic_events.jsonl`; use
  `--at-rip ... --explain-reg ...` or `--explain-slot ...`.
- `archive/tools/trace_provenance_v5_trace64.py`: V5 provenance pipeline for
  `.trace64` semantic events, including register and stack-slot writers.
- `lwk-tools/apply_pe_patches.py`: semantic facts and indirect-target support used by the reducer.
- `lwk-tools/semantic_fact_engine.py`: proof-aware semantic fact library used by the patcher/reducer.
- `lwk-tools/griffin_memory_model.py`: versioned byte-addressable memory,
  SemIR→Z3 translation, alias/DIV queries and local-memory audit.
- `lwk-tools/griffin_golden_path_smt.py`: focal Golden Path SMT audit and
  non-empty SMT-LIB emission.
- `lwk-tools/griffin_depgraph_fixture.py`: P0.5 Miasm `DependencyGraph` fixtures.
- `lwk-tools/griffin_region_metrics.py`: per-region memory/expression metrics.
- `lwk-tools/griffin_slot_expansion.py`: targeted S/Q/L/U backward expansion.
- `lwk-tools/griffin_semantic_triage.py`: simplification/MUST_HOLD/boundary/caps
  triage and frontier-consumer ranking.
- `lwk-tools/griffin_region_composition.py`: explicit symbolic path composition
  and before/after pseudocode.
- `lwk-tools/griffin_expand_regions.py`: B1/B2/connector summary generation from
  existing CFG JSONs.
- `lwk-tools/griffin_global_baseline.py`: per-RVA structural/SemIR/memory/
  composition/validation baseline.
- `lwk-tools/griffin_stress_census.py`: `.grfn1` section census and
  family-stratified candidate entries from existing maps/RKTRACE.
- `lwk-tools/griffin_stress_run.py`: deterministic 1k/5k/10k CFG stress rounds.
- `lwk-tools/griffin_stress_metrics.py`: round coverage/connectivity/stage
  metrics and per-block index.
- `lwk-tools/griffin_stress_summarize_sample.py`: resumed canonical lowering of
  selected stress blocks.
- `lwk-tools/griffin_stress_summary_aggregate.py`: summary-level branch/call/
  memory/root aggregation.
- `lwk-tools/griffin_stress_regions.py`: per-region pseudocode packaging.
- `lwk-tools/griffin_stress_trace_path.py`: observed RKTRACE block-path
  extraction for the entry transition.
- `lwk-tools/griffin_edge_recovery.py`: joins already-proven summary roots
  (`jump(0x...)`) into derived CFG edges without new discovery.
- `lwk-tools/griffin_long_block_chunks.py`: checkpointed lowering of long
  observed blocks in canonical 1024-instruction chunks.
- `lwk-tools/griffin_chunk_state_bridge.py`: bridges adjacent long-block chunk
  summaries by register and frame-local slot, producing a symbolic DAG.
- `lwk-tools/griffin_predicate_provenance.py`: expands a predicate root from a
  summary and reports exact symbolic leaves; no runtime values injected.
- `lwk-tools/griffin_semantic_reduce.py`: proof-checked width/alias/MBA
  reductions over canonical pseudocode; no unproven rewrite is materialized.
- `lwk-tools/griffin_macro_census.py`: structural census of byte-fold chains
  (macro shape only; semantic proof remains separate).
- `lwk-tools/griffin_semantic_dag.py`: typed SemIR DAG -> single semantic C
  view with explicit inputs, def-use, topological order and materialization.
- `lwk-tools/requirements-griffin.txt`: Z3/Miasm/pytest versions for
  `.venv-griffin` (Python 3.10.14).
- `lwk-tools/rktrace.py`: RKTRACE reader/validation.
- `lwk-tools/validate_htrace.py`: Windows HTRACE V1 validation.
- `lwk-tools/compare_traces.py`: normalized execution-trace comparison.
- `lwk-tools/terminal_origin.py`: extract a diffable terminal record from an
  RKTRACE (status/carrier at the dispatch, first carrier value, the `.grfn1`
  handler blocks, milestone anchors); `--pe` classifies the sections.  Tests in
  `lwk-tools/tests/test_terminal_origin.py`.
- `tests/test_target_driver_entry_experimental.c`:
  `LWK_MUT_REG_AT=<rva>:<REG>:<value>[:<occurrence>]` overrides one register at
  an RVA before the step snapshot, for causality tests; inactive when unset.
  When the RVA is not single-stepped (native run, or an RVA outside every
  allow-pair region) the harness arms its own execute HWBP so the override also
  lands with `LWK_NO_SINGLE_STEP=1`; `[MUT_REG_AT_PATH]`/`via=` report which
  path delivered it.
- `lwk-tools/loop_inventory.py`: list every loop in an LWK RKTRACE by taken
  back-edge (`(source, target)` groups, iteration count, median body length,
  static span); the index in `docs/skipped_loops.md` comes from this.
- `lwk-tools/flow_check.c`: recompute the Kernemul per-chunk `flow64` (FNV-1a
  over the 15-byte window at RIP) from the loaded PE image (file + DIR64
  relocations) and compare it with `KERNEMUL_CHUNK_OUT`; `mismatches=0` proves no
  executed instruction byte differs from the loaded image (global SMC check).
  Build with `cc -O2 -o flow_check lwk-tools/flow_check.c`.
- `lwk-tools/rktrace_flag_oracle.py`: flag oracle (`<rva> <occurrence> <mask>
  <value>`) generated from an LWK RKTRACE for
  `KERNEMUL_FLAG_ORACLE`; use when `.riot1` hashes environment addresses into
  VM flags.
- `lwk-tools/rktrace_branch_index.py`: one-pass index of the flags observed at
  every executed conditional branch (`<rva> <count> <base64 uint16 flags>`).
- `lwk-tools/branch_index_to_oracle.py`: emit a `KERNEMUL_FLAG_ORACLE` table for
  selected RVAs from the branch index, without rescanning the trace.
- `lwk-tools/rktrace_chunk_map.py`: map `.lchunk` chunk indices to raw RKTRACE
  record indices; `--resume` extends an existing map from its last chunk.
- `lwk-tools/chunk_checkpoint.py`: build CV1 differential-execution
  checkpoints (flow/CPU digests, capability bits) from `.rktrace`, `.htrace`,
  or `.trace64`; PRE_STATE aware; `--kind insn|block`.
- `lwk-tools/chunk_verify.py`: compare CV1 checkpoints by domain, resynchronize
  by flow or block `first_rva`, report the first mismatch, and optionally
  refine to the first divergent step. See `docs/chunk_verifier_roadmap.md`.
  Domains beyond FLOW: `MEMORY` (the `watch` snapshot), `WRITES` (ordered
  `(EA,width,value)` digest, `--writes-only`, `--writes-ignore-region`) and
  `CTRL` (ordered indirect transfer targets, `--ctrl-only`,
  `--ctrl-ignore-region`), the last one distinguishing
  `CODE_TARGET_DIVERGENCE` from `ENVIRONMENT_TARGET`.
- `lwk-tools/chunk_domains.py`: decoders and digests shared by the emitters and
  the comparator (store/control decoding, `write_digest`, `ctrl_digest`,
  normalization); tests in `lwk-tools/tests/test_chunk_domains.py` and
  `test_chunk_ctrl.py`. See `docs/chunk_domains.md`.
- `lwk-tools/chunk_divergence_dump.py`: turn a comparison's failing chunk into
  the exact first divergent instruction with one Kernemul rerun (`--plan` emits
  the `KERNEMUL_CHUNK_DUMP_*` command); exit 0/2/3 = aligned/diverged/coverage.
- `lwk-tools/bisect_leak.sh`: binary-search the single-step prefix
  (`LWK_TRACE_MAX_STEPS=N`) where native execution first diverges; see
  `docs/leak_bisection_sop.md`.
- `lwk-tools/rea_boundary_scan.py` / `lwk-tools/rea_dispatch_map.py`: static REA
  recovery prototypes from `docs/c365_investigation.md §11.1` (Pass A boundary map;
  Pass B dispatch map: `jmp rel32` collapse, runtime `jmp reg` seeding, and
  anti-disassembly overlap markers such as the `EB FF` at `0x142CD1D41`).
- `lwk-tools/griffin_chain.py`: bounded static CFG chain resolver for
  `.grfn1`/VM wrappers (direct branches, `lea`/`mov` constant folding, call-tail
  resolvers, observed `--dispatches`, explicit unresolved frontiers).
- `archive/tools/compare_trace64_htrace.py`: legacy `.trace64` versus Windows HTRACE comparison.

## Concise Trace Investigation Workflow

Use this sequence for a concrete environmental/modeling question:

1. Read `docs/project_findings.md`, `docs/d449_investigation.md`,
   `docs/trace_htrace_rktrace_comparison.md`, and `proxy.md` before changing
   code. Check `lwk-tools/out/` and `/tmp/opencode/` for an existing artifact
   with the same input and parameters.
2. Verify Python before any Python command:
   ```text
   /root/.pyenv/versions/3.10.14/bin/python3.10 --version
   ```
3. Run the canonical target with:
   ```text
     LWK_MOCK_NTOSKRNL=1 LWK_ADDRESS_MODE=hybrid
   ```
   For HTRACE alignment, add `LWK_TRACE_FROM_ENTRY=1` and write a new
   `LWK_RKTRACE` to `/tmp`, not the repository root.
4. Validate the RKTRACE with `lwk-tools/rktrace.py` and compare it against
   `real-800k.htrace` using the correct image bases:
   ```text
   RKTRACE base  = 0x140000000
   HTRACE base   = 0xFFFFF802A31EC000
   ```
   Use `lwk-tools/compare_traces.py`; do not compare raw indices or
   confuse HTRACE records, RKTRACE steps, and expanded events.
5. Treat the first aligned divergence as the question. Print the relevant
   RIP/opcode/flags/registers and memory value on both sides. Do not patch a
   later crash before explaining that divergence.
6. For a concrete writer, use `lwk-tools/trace_provenance.py` with
   `--at-rip` and `--explain-reg` or `--explain-slot`. Do not use the semantic
   reducer as the primary writer-provenance tool.
7. Apply only the smallest correction backed by the comparison. Rebuild the
   target, rerun with a new RKTRACE, and require the first divergence to move
   later or the relevant milestone to pass. If it does not, revert the
   hypothesis, not unrelated user changes.
8. Record every confirmed correction and remaining failure in `proxy.md` and
   the relevant canonical document. Include exact artifact paths, run flags,
   counts, first-divergence RVAs, milestone values, and whether a claim is a
   fact, observation, or hypothesis.
9. Keep generated traces, logs, semantic events, and provenance under `/tmp`
   or `lwk-tools/out/`; do not leave one-off files or tool variants in the
   project root.

### HW write-watch and short probe trace

For state in a global/bitmask or a frame/stack slot, start with a hardware
write-watch on the concrete address (`LWK_HWWRITE_EA`, deferred post-driver arm
for thread stacks, CPUID HWBP-slot arbitration when `perf_event_open` returns
`ENOSPC`) before launching a broad RKTRACE. Follow the writer chain with short
probe-started traces (`LWK_EXEC_PROBE_RIP=...`,
`LWK_EXEC_PROBE_START_TRACE=1`, small `LWK_TRACE_MAX_STEPS`) and decode the
memory EAs with the same occurrence's registers. For `EXEC_PROBE_SET_REG`
mutations at an API return, only treat the result as causal if the value is
not a live variable spilled before the callout and restored after it; verify
the spill/restore explicitly (see `docs/grfn1_investigation_sop.md §7.4`).

### tmux with completion callback

For a long single run, keep the session observable and still get a callback:

```bash
tmux new-session -d -s NAME \
  "cd /root/workplace/lwk-runtime && timeout 3600 CMD > /tmp/NAME.log 2>&1; echo exit=\$? >> /tmp/NAME.log; tmux wait-for -S NAME"
tmux wait-for NAME
```

Run the two lines from a background shell (`background: true` in the harness).
Inspect while it runs with `tmux capture-pane -pt NAME` or
`tmux attach -t NAME`. The session closes on exit by default; if
`remain-on-exit` is enabled locally, disable it. The trailing `tmux wait-for -S`
must run even when the command fails or is killed, so keep it after `timeout`.

## Run Times

Harness (`./build-opt/test_target_driver_entry_experimental`):

```text
1M: 47.41s
```

Performance reference for the heavy tooling. Measured on this box (5.8 GB RAM,
only ~0.7-1.1 GB free with the environment running, plus an 8 GB swapfile), so
**a cgroup cap is mandatory** for anything above ~1M events - otherwise an
over-budget run swaps the whole machine instead of dying alone.

The cap is now **bounded RAM + bounded swap**, not "no swap". A hard
`MemorySwapMax=0` turns every run in the 3-7 GB class into an OOM kill even
though the box has 8 GB of swap and the run would finish; an *unbounded*
`MemorySwapMax` lets a runaway job thrash for hours. Both are wrong. Use:

```text
systemd-run --scope -p MemoryMax=3G -p MemorySwapMax=4G -p MemoryHigh=2G \
  --quiet -- python3 ...
```

- `MemoryMax=3G` - hard RAM ceiling; keeps the rest of the box usable.
- `MemorySwapMax=4G` - hard swap ceiling; total ceiling is 7 GB, so the run
  still **dies alone** instead of taking the machine down.
- `MemoryHigh=2G` - soft throttle before the hard limit, which makes a spill
  visible (ETA grows) instead of a sudden unexpected OOM.

Swap is a *ceiling*, not a target: a run that actually spills pays 5-50x the
wall time because the Python object graphs here are accessed randomly. Watch
`eta=` in the progress line; if it grows monotonically, kill the run and switch
to the windowed walk below rather than waiting it out.

Validated 2026-10-31: a 3.6 GB allocation that used to be OOM-killed under
`MemorySwapMax=0` now completes (`peak RSS 3064 MiB`, 2.6 GB in swap) - at
**2m01s wall for a purely sequential touch** (43s of it `sys`). That is the floor
cost of spilling; treat any random-access workload above ~3 GB as multiply worse.

Historical rows in the table and in `docs/c365_investigation.md` /
`docs/grfn1_investigation_sop.md` that say "sem swap" record what was run at the
time; do not rewrite them. New runs use the bounded-swap command above.

| tool | input | wall | peak RSS | outcome |
|---|---:|---:|---:|---|
| `triton_trace_semantics.py --jobs 2` | 1.17M records | -- | -- | ok |
| `triton_trace_semantics.py --jobs 2` | 1.47M records | -- | -- | ok |
| `triton_trace_semantics.py --jobs 2` | 5.67M records | ~20m | -- | ok |
| `triton_trace_semantics.py --jobs 2` | 6.99M records | -- | -- | ok (2 undecodable records skipped) |
| `trace_provenance.py --forward` | 1.17M events | 112s | 928 MB | ok |
| `trace_provenance.py --forward` | 1.28M events | 128s | 1.02 GB | ok |
| `trace_provenance.py --forward` | 1.47M events | 148s | 1.21 GB | ok |
| `trace_provenance.py --forward` | 6.99M events | -- | >5 GB | **OOM** (killed; no cap) |
| `trace_provenance.py --backward --explain-reg` | 4.10M events | -- | -- | ok (nodes=457,905) |
| `trace_provenance.py --backward --explain-reg` | 5.67M events | -- | ~2 GB | **cap hit** `nodes=1,500,000` -> `NOT FOUND` |

Rules of thumb (from the forward rows): **~0.1 s and ~0.85 GB RSS per 1M
events**. Consequences:

- above ~4M events the forward path does **not** fit; use the windowed walk:
  one `--start-idx/--end-idx` window per ~1.5M events, back to front, feeding
  each window the previous window's `.frontier.json` roots and reusing
  `--slot-cache` so an address is only ever analysed once;
- `--backward --explain-reg` does not OOM but stops at `--bw-max-nodes`
  (default 1,500,000) and then answers `NOT FOUND` - raise the cap or use the
  windowed forward walk when the dependency cone is broad;
- always enable `--progress-every` on a long run: every canonical tool reports
  `eta=` next to its progress line.

## REA Static Analysis Policy

REA/Ghidra is a STATIC oracle.

Runtime authority remains:
- LWK runtime
- RKTRACE
- HWBP
- HTRACE
- fault-transaction logs

For a runtime RIP:
1. identify module
2. normalize runtime VA to RVA
3. map RVA to analysis VA
4. request instruction context first
5. request procedure/function info second
6. decompile only when assembly is insufficient
7. request callers/callees/xrefs only when needed

Never infer runtime execution from static reachability.
Never label Ghidra pseudocode as proven runtime behavior.
Preserve REA Evidence IDs.
Prefer narrow function-level queries over whole-binary analysis.
Do not repeatedly request binary overview for the same artifact.

For mapping frames from `docs/frame_full_analysis.md` with REA/Ghidra, follow
`docs/c365_investigation.md §11.1`. REA is the requested tool there: do not block
the analysis on missing RKTRACE, Deep Search artifacts, `dump_image.bin`, or a
runtime hash.
