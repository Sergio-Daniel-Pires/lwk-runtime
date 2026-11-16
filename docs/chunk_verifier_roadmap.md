# Chunk Verifier Roadmap — LWK × Kernemul

Status: **CV1 + CV2 implemented offline** (`lwk-tools/chunk_checkpoint.py`,
`lwk-tools/chunk_verify.py`, `lwk-tools/tests/test_chunk_verify.py`).
**CV0–CV4 (LWK/Kernemul memory watch and ordered writes) and CV6 (CI)
implemented**; `H_NT` and CV5 deterministic replay remain planned.

Domains (MEMORY/WRITES/CTRL): `docs/chunk_domains.md`.
Comparison log: `docs/chunk_verifier_comparison.md`.

Resumo: comparar execuções por *checkpoints* de estado normalizado em vez de
milhões de registros por instrução. Cada checkpoint carrega fingerprints
independentes de fluxo, CPU, memória, escritas e serviços NT. O primeiro
checkpoint divergente é localizado; só o intervalo divergente é refinado até o
passo, e só então se paga o custo do single-step detalhado.

## 1. Goal and non-goals

Goal:

- Detect the first **logically meaningful** divergence between two executions
  (LWK, Kernemul, Windows HTRACE, or two LWK variants).
- Classify the divergence by domain: flow, CPU state, memory, transient writes,
  or NT-service behavior.
- Keep the per-step RKTRACE/HTRACE workflow as the final confirmation step.
- Work offline on existing `.rktrace`, `.htrace`, `.trace64` artifacts before
  any runtime change.

Non-goals:

- Do not replace RKTRACE/HTRACE or the provenance tools.
- Do not claim hash equality proves full instruction-by-instruction equality.
- Do not normalize away base-dependent arithmetic. Raw and symbolic CPU
  fingerprints are both reported.
- Do not force `STATUS_SUCCESS` or optimize for `0xD4494E49`.

## 2. Reference model

| Source | Borrowed idea |
|---|---|
| XiangShan DiffTest | Architectural-state contract, checkpoint comparison, replay/refine |
| DiffTest-H | Compare compressed checkpoints, recover granularity only on mismatch |
| QEMU `icount` | Instruction budget per translated block; exact stop at budget |
| rr | Memory checksums and control-flow comparison to isolate a divergence |
| Unicorn | Block hooks instead of per-instruction callbacks where possible |

The design follows the proposal: **same checkpoint protocol, different capture
mechanisms per executor**. LWK native may use stable anchors/exec-probes; LWK
translated and Kernemul Unicorn can use block budgets.

## 3. Architecture

```text
LWK translated  ─┐
LWK native      ─┼─> CV checkpoint stream (.chunk) ─┐
Kernemul Unicorn─┤                                  ├─> chunk_verify.py
Kernemul WHP    ─┤                                  │     ├─ align
Windows HTRACE  ─┘                                  │     ├─ compare domains
                                                    │     ├─ first mismatch
                                                    │     └─ refine window
                                                    └─> replay (RKTRACE/HWBP)
```

The verifier is a separate offline component. Executors only emit checkpoints.

## 4. State domains

Seven independent fingerprints, never a single opaque hash:

| Hash | Content | Question |
|---|---|---|
| `H_FLOW` | Ordered normalized `(RVA, opcode)` sequence and branch successors | Same path? |
| `H_CPU_RAW` | 64-bit RIP, RSP, GPRs and logical FLAGS at the boundary | Same literal CPU state? |
| `H_CPU_SYMBOLIC` | Proven module/stack pointers rewritten to `(id, offset)` | Same logical pointers? |
| `H_MEMORY` | Final state of monitored guest regions, per page/object | Same memory? |
| `H_WRITES` | Ordered guest writes `(address, width, value)` | Same intermediate effects? |
| `H_CTRL` | Ordered indirect transfer targets `(ordinal, class, target)` | Same handler chosen? |
| `H_NT` | NT-service calls, normalized args, results and effects | Same environment behavior? |

`H_CPU_RAW` and `H_CPU_SYMBOLIC` are both kept. A raw mismatch with a symbolic
match means "same logical object, different numeric address". A raw mismatch
with a symbolic mismatch is a real state difference — including address bits
used arithmetically (the C365 `r15.bit54` case).

A component with no evidence is `UNKNOWN`, never `MATCH`. A zero digest with
the capability bit clear is not equality.

## 5. Checkpoint schema v1 (CV1)

Implemented in `lwk-tools/chunk_checkpoint.py`.

```c
typedef struct {
    uint32_t version;        /* 1 */
    uint32_t capabilities;   /* CAP_* bitmask */
    uint64_t guest_steps;    /* source records consumed */
    uint64_t checkpoint_index;

    uint64_t module_id;      /* hashed module identity */
    uint64_t rip_rva;        /* first RVA of the chunk */

    uint8_t flow_hash[16];
    uint8_t cpu_raw_hash[16];
    uint8_t cpu_symbolic_hash[16];
    uint8_t memory_hash[16];
    uint8_t writes_hash[16];
    uint8_t nt_hash[16];
} CV_Checkpoint;
```

Actual on-disk format:

- Header (168 bytes): `CVCP`, version, header size, capability union, chunk
  kind, chunk size, blocks per chunk, hash algorithm, record size, image
  base/size, source record/chunk counts, module hash, chunking profile hash,
  determinism profile hash, source SHA-256.
- Fixed 160-byte records: index, first/last source sequence, first/last RVA,
  step/block counts, per-record capabilities, six 128-bit digests.
- Digests: BLAKE2b-128 with per-domain `person` tags.

Capabilities:

```text
CAP_FLOW            H_FLOW valid
CAP_CPU_RAW         H_CPU_RAW valid
CAP_CPU_SYMBOLIC    H_CPU_SYMBOLIC valid
CAP_CPU_FINAL       the chunk boundary state is known
CAP_MEMORY          H_MEMORY valid
CAP_WRITES          H_WRITES valid
CAP_CTRL            H_CTRL valid
CAP_NT              H_NT valid
CAP_SOURCE          source sequence numbers are valid
```

### PRE_STATE semantics

RKTRACE/HTRACE/trace64 records store the state **before** the instruction.
Therefore:

- The chunk `[s, s+N)` starts at `records[s].rip`.
- Its final architectural state is `records[s+N]` (the PRE_STATE of the next
  instruction, i.e. the POST_STATE of the last instruction).
- The final chunk of a stream has no next record: `CAP_CPU_FINAL` is clear and
  CPU hashes are `UNKNOWN`. The verifier must not fabricate a post-state.

## 6. Normalization rules

- `normalized_pc = (module_identity, RIP - module_base)`.
- Symbolic pointers only when proven:
  - inside the image → `(module, RVA)`;
  - inside a configured stack window → `(stack, offset)`;
  - otherwise raw.
- Raw CPU hash uses 64-bit values exactly as observed.
- Logical FLAGS mask: CF/PF/AF/ZF/SF/DF/OF (`0xCD5`). TF/RF/IF are tracer/host
  state and never enter the CPU hash.
- Absolute RIP/RSP are never used for cross-runtime alignment; only RVAs and
  configured stack windows.
- Base-dependent arithmetic is intentionally **not** canonicalized away.

Multi-module normalization (ntoskrnl, HAL, win32k) is a CV3 extension.

## 7. Chunk boundaries

| Kind | Boundary | Use |
|---|---|---|
| `insn` | every N source records | same-runtime regression; exact step parity |
| `block` | after K control-flow (or REP) instructions | cross-runtime; boundaries anchored by RVA |

Fixed-`insn` chunks desynchronize permanently after one extra instruction.
`block` chunks keep the next boundary at the same RVA when the extra
instruction is inside a block. The comparator therefore resynchronizes by
`first_rva`, not only by flow digest.

A pathological long block (for example a huge `REP MOVSQ`) is capped and split;
REP-prefixed string instructions are treated as boundaries.

## 8. Alignment algorithm (CV2)

1. Compare checkpoints at the current index.
2. A checkpoint matches when every **valid** domain matches; unknown domains do
   not force a mismatch.
3. On mismatch, look ahead `--lookahead` checkpoints on both sides:
   - first try an exact `flow` digest match;
   - then try a `first_rva` match (the block-anchored case).
4. Choose the smallest combined skip, record a `realignment` event, and
   continue. A realignment is not a failure: it is evidence of an extra
   instruction/stub before reconvergence.
5. If no anchor exists, stop at the first unalignable mismatch.

Reported classes:

| Observation | Class |
|---|---|
| `flow` mismatch + `cpu_raw` mismatch | `CONTROL_FLOW_OR_INDIRECT_TARGET` |
| `flow` match + `cpu_raw` mismatch + `cpu_symbolic` match | `ADDRESS_ONLY` |
| `flow` match + `cpu_raw` mismatch + `cpu_symbolic` mismatch | `ARCH_STATE` |
| `memory` mismatch | `MEMORY` |
| only `writes` mismatch | `TRANSIENT_WRITE` |
| `nt` mismatch | `ENVIRONMENT_NT` |
| required domain unknown | `INSUFFICIENT_EVIDENCE` |

## 9. Refinement

```text
chunk 4096
  -> chunk 256
  -> chunk 16
  -> 1 step (RKTRACE/HTRACE)
  -> trace_provenance / HWBP
```

Offline traces can be re-chunked without re-execution. Live executors need
deterministic replay or a snapshot. Until replay is proven, the tool must mark
refinement as `UNCONFIRMED` rather than presenting a bisection as authoritative.

## 10. Determinism profile (CV0) — prerequisite for cross-runtime

Non-deterministic stubs make chunks differ for reasons the guest never chose.
A shared profile is required before live comparison:

- `KeQuerySystemTimePrecise`, `KeQueryPerformanceCounter`,
  `SystemTimeOfDayInformation`, `NtQuerySystemTime`, KUSER time fields.
- Tick count, boot time, timezone bias, QPC frequency (LWK currently returns
  nanoseconds at `1e9`; Kernemul returns 100 ns at `1e7`).
- `RtlRandomEx`, `RtlGenRandom`/`BCryptGenRandom`, `RDRAND`/`RDSEED`.
- PID/TID, processor count, build number, CPUID/XGETBV, security cookie.
- Deterministic object/heap arena, or canonicalization by allocation id.
- Instruction-level cases (`RDTSC`, `RDTSCP`, `CPUID`, `XGETBV`) need trap
  emulation or a documented image patch.

Every mock call is logged as `MOCK V1 (seq, api, call_site_rva, args_hash,
value)` and contributes to a per-chunk `digest_mock`. A mock mismatch is an
environment difference; a CPU/flow mismatch with matching mocks is a logic
difference.

## 11. Phase plan

### CV0 — Determinism profile (LWK half implemented)

Implemented in LWK:

- `include/nt/determinism.h`, `src/nt/determinism.c`: flat-key JSON profile,
  virtual monotonic clock, KUSER values, deterministic RNG stream and mock log.
- `src/nt/time_stubs.c`: `KeQuerySystemTimePrecise`,
  `KeQueryPerformanceCounter`, `ExSystemTimeToLocalTime`.
- `src/nt/system_stubs.c`: `SystemTimeOfDayInformation`, processor count.
- `src/nt/kuser_shared_data.c`: system/boot time, tick multiplier, QPC
  frequency, build number, cookie, processor count.
- `tests/test_determinism.c`: clock progression, QPC units, bias, KUSER values,
  RNG replay, mock log, disabled fallback.
- `docs/determinism_profile.example.json`: canonical example.
- `chunk_checkpoint.py --determinism-profile` records the profile hash in the
  checkpoint header; `chunk_verify.py --determinism-profile` refuses a
  comparison with `DETERMINISM_MISMATCH` (exit 2) when the profiles differ.

Behaviour:

- Opt-in via `LWK_DETERMINISM_PROFILE=/path/profile.json` (or
  `LWK_DETERMINISM=1` for defaults). Without either, every stub keeps the
  original host-clock behaviour.
- Each successful time query advances one `clock_increment_100ns` quantum.
  `KeQueryPerformanceCounter` reports `perf_frequency` (default 10 MHz, 100 ns
  units), matching Kernemul and KUSER `QpcFrequency`.
- KUSER reads the current virtual time without advancing it; boot time and
  interrupt time are derived from the profile.
- `LWK_DET_LOG_MOCKS=1` emits `[DET_MOCK] seq=... api=... value=...`.

Kernemul half:

- `lwk-tools/patches/kernemul-cv0-cv3.patch` adds
  `src/kernel/win/determinism.hpp`, `src/chunk_emitter.hpp`, and wires them into
  `defs.hpp`
  (`win_system_time`), `nt_info_ops.cpp` (`KeQueryPerformanceCounter`,
  `KeQueryTimeIncrement`), `nt_sysinfo_ops.cpp` (`NtQuerySystemTime`,
  `NtQueryPerformanceCounter`, `SystemTimeOfDayInformation`), `win_kernel.hpp`
  (`boot_time`, KUSER build/processor count) and `user_setup.hpp` KUSER
  defaults (build, tick multiplier, processor count, cookie, timezone bias).
- Environment: `KERNEMUL_DETERMINISM_PROFILE` (or `KERNEMUL_DETERMINISM=1`);
  `KERNEMUL_DET_LOG_MOCKS=1` for the mock trace.
- Verified: two runs with the same profile print the same
  `[DETERMINISM] first system time=0x01DC000000002710`; without the profile no
  determinism line is emitted and the host clock is used.

Pending:

- RNG call-site integration (`RtlGenRandom`, `BCryptGenRandom`, `RDRAND`) where
  those stubs exist.
- `digest_mock` in the checkpoint (CV1 extension) and profile-hash comparison
  is implemented at the file level; per-chunk mock digests remain.
- Instruction-level `RDTSC`/`CPUID`/`XGETBV` handling.

Acceptance:

- Two runs of the same runtime with the same profile produce identical
  timestamp/RNG/ID values.
- LWK and Kernemul return the same units and frequency for the same API.

### CV1 — Checkpoint format (implemented)

Deliverables:

- `lwk-tools/chunk_checkpoint.py` (build/read `.chunk`).
- Header/record schema, capability bits, PRE_STATE handling.
- CLI from `.rktrace`, `.htrace`, `.trace64`.
- Windowed/split regeneration: `--start-record`/`--max-records` for a window
  and `--split-every N` for one-pass part files (`prefix-0000.chunk`, ...).

Acceptance:

- Round-trip preserves all fields.
- Last chunk reports `CPU_FINAL` unknown.
- Block chunking splits on control-flow and REP.

### CV2 — Offline comparator (implemented)

Deliverables:

- `lwk-tools/chunk_verify.py`.
- Component-wise status, resync by flow/first RVA, realignment events,
  first-mismatch report, optional step-level refinement.
- Text and JSON output.

Acceptance:

- Identical streams → `EXACT_MATCH`.
- Register change → `H_CPU_RAW` mismatch.
- Base-only pointer change → raw mismatch, symbolic match.
- Branch divergence → `H_FLOW` mismatch.
- Extra instruction inside a block → realignment, not a false divergence.
- Missing memory evidence → `UNKNOWN`, not `MATCH`.

### CV3 — Live checkpoint emission (both sides implemented)

Implemented (LWK):

- `include/trace/lwk_chunk.h`, `src/trace/lwk_chunk.c`: JSONL `lchunk-v1`
  emitted from `rktrace_emit_pre` on every traced instruction.
- `LWK_CHUNK_OUT`, `LWK_CHUNK_KIND=insn|block`, `LWK_CHUNK_EVERY`,
  `LWK_CHUNK_BLOCKS`, `LWK_CHUNK_IGNORE_OPCODES`, `LWK_CHUNK_MODULE`,
  `LWK_CHUNK_IMAGE_SIZE`; base comes from `g_image_base`.
- Verification: a 20,000-step traced run produced 5 checkpoints; the live
  `.lchunk` and an offline `.chunk` built from the same `.rktrace` compared
  `EXACT_MATCH` (5/5 chunks, FLOW + CPU + CPU_SYMBOLIC).
- Live emission requires tracing (it rides `rktrace_emit_pre`); the native
  no-single-step path emits no per-instruction checkpoints.

Implemented (Kernemul):

- `src/chunk_emitter.hpp` writes `kchunk-v1` JSONL at chunk boundaries.
- Enabled by `KERNEMUL_CHUNK_OUT`; `KERNEMUL_CHUNK_KIND=insn|block`,
  `KERNEMUL_CHUNK_EVERY`, `KERNEMUL_CHUNK_BLOCKS`,
  `KERNEMUL_CHUNK_IGNORE_OPCODES`, `KERNEMUL_CHUNK_BASE`,
  `KERNEMUL_CHUNK_MODULE`, `KERNEMUL_CHUNK_IMAGE_SIZE`.
- The emitter hashes the same fixed 15-byte instruction window as RKTRACE and
  uses the same FNV-1a 64 flow digest as the Python side.
- `lwk-tools/chunk_checkpoint.py` reads `.kchunk` files and computes the CPU
  BLAKE2b digests from the raw boundary registers.
- `--ignore-opcodes 9C,9D` excludes the tracer's `PUSHFQ/POPFQ` records from
  both sides. Without it, chunk 0 diverges at the first extra `PUSHFQ` (RVA
  `0x2D30A4C`); with it, the first 4096-instruction chunk has `FLOW MATCH`.

Implemented (Kernemul flag oracle):

- `KERNEMUL_FLAG_ORACLE=<path>` reads `<rva> <occurrence> <mask> <value>`
  lines and forces the masked flag bits at the n-th execution of that RVA.
- `lwk-tools/rktrace_flag_oracle.py` generates the table from an LWK RKTRACE.
- Motivation: `.riot1` hashes the image base and stack pointer into its
  simulated flag state.  LWK and Kernemul use different address ranges, so the
  restored ZF at RVA `0x2CC3D75` differs even though the instruction stream is
  identical.  The oracle follows the LWK side without changing either runtime.
- Measured: 3650 occurrences of `0x2CC3D75` in the 12M LWK trace (164 with
  ZF=1).  With the oracle the full 12M window aligns (`2929 compared`,
  `2928 aligned`, `LEFT_EXHAUSTED`).

Pending:

- LWK live emitter in `translated_exec`/native (CV3's other half).
- `UC_HOOK_BLOCK`/WHP controlled-exit integration; the current emitter rides
  the existing `hook_code` trace hook.
- Multi-module normalization; fault/REP/early-exit accounting.

Acceptance:

- A fixture corridor produces the same checkpoints from LWK translated and
  Kernemul Unicorn.
- A fault before commit is not counted as a completed step.

### CV4 — Incremental memory, writes, indirect targets and MBA (memory + writes + ctrl implemented)

Implemented (LWK):

- `LWK_CHUNK_WATCH=name:address:size,...` snapshots named guest regions at
  each chunk boundary. The address is runtime-specific, so the header records
  only `name:size`; the digest hashes `(name, bytes)`.
- `LWK_CHUNK_MBA=name:rva:register,...` captures the last value of the named
  register at the named module RVA in each chunk.
- `chunk_checkpoint.py` computes `H_MEMORY` (BLAKE2b-128 over sorted
  `name|bytes`) and `H_MBA` (BLAKE2b-128 over sorted `name|value`).
- `.lchunk`/`.kchunk` records carry `watch` and `mba` objects; missing
  evidence leaves the domain `UNKNOWN`.
- `LWK_CHUNK_WRITES=1` hashes the ordered guest writes of each chunk into
  `writes64` (`H_WRITES`); `LWK_CHUNK_WRITE_LOG=N` additionally emits the first
  N write records so a mismatch can name the first divergent write. The
  decoder covers `mov r/m,r` (0x88/0x89), `mov r/m,imm32` (0xC7 /0),
  `push r64` (0x50-0x57) and `call rel32` (0xE8); undecodable stores are
  counted in `writes_skipped`.
- Verified with `image:0x140000000:16` (MZ bytes) and a register MBA watch.

Implemented (Kernemul):

- `KERNEMUL_CHUNK_WATCH=name:address:size,...` reads the same snapshot through
  the live vcpu and emits the same `watch` object and header spec.
- `KERNEMUL_CHUNK_WRITES=1` / `KERNEMUL_CHUNK_WRITE_LOG=N` implement the same
  ordered-write decoder, field names and hash.
- `LWK_CHUNK_CTRL` / `KERNEMUL_CHUNK_CTRL` (with `*_CTRL_LOG`, `*_CTRL_STACK`,
  `*_CTRL_THUNK`, `*_CTRL_POOL`) emit the same ordered indirect-target digest,
  target classes and capped `ctlog` on both sides.

Comparator (`chunk_verify.py`):

- `MEMORY`: MATCH/MISMATCH/UNKNOWN plus the first differing watch name and
  byte offset; `--normalize-memory-rva` rebases aligned image pointers and
  reports `MATCH_NORMALIZED`.
- `WRITES`: MATCH/MISMATCH/UNKNOWN plus the first divergent write
  (sequence index, EA RVA, width, value); `--writes-only` mirrors
  `--flow-only`; `--writes-ignore-region` excludes a stack range; a stack/pool
  EA difference is classified `ENVIRONMENT_ADDRESS_DEPENDENT`.
- `CTRL`: MATCH/MISMATCH/UNKNOWN over the ordered indirect control-transfer
  targets (`H_CTRL`); the first divergent transfer is reported as
  `CODE_TARGET_DIVERGENCE`, `ENVIRONMENT_TARGET` or `UNREAD_TARGET`;
  `--ctrl-only` isolates the behavioural domain, `--ctrl-ignore-region`
  excludes placement ranges, and `--normalize-ctrl-rva` (default) compares
  module targets as RVAs. See `docs/chunk_domains.md` §4.

Pending:

- `H_NT`: normalized service-call sequence. The determinism mock log exists,
  but it is not yet folded into a per-chunk digest.
- Dirty-page tracking for host-binding writes; full-snapshot validation.

Acceptance:

- Write A then B → `H_WRITES` detects it even when final memory matches:
  implemented (write order changes `writes64`; unit-tested).
- Host binding writes are reflected in memory/dirty state.
- A missing region is `UNKNOWN`: implemented.

### CV5 — Deterministic replay/refinement (offline refinement implemented)

Implemented:

- `chunk_verify.py` refines a flow mismatch to the first differing step by
  re-reading the source traces and anchoring on `(RVA, opcode)`.
- Realignments are reported separately from unalignable divergence.

Pending:

- Re-run a live window with smaller chunk sizes.
- Snapshot or deterministic replay of NT runtime state.
- Mark `UNCONFIRMED` when replay inputs are non-deterministic.

Acceptance:

- Injected single-bit divergence is located to the exact RVA.
- Non-deterministic input is reported, not silently bisected.

### CV6 — CI and reporting (implemented)

- CMake test `chunk_verifier_python` runs
  `lwk-tools/tests/test_chunk_verify.py` with Python 3.10.14.
- `chunk-verifier` reports are JSON; generated traces stay under `/tmp` or
  `out/` and are not committed.
- `test_determinism` is also registered with CTest.

## 12. Test matrix

| Test | Required result | Status |
|---|---|---|
| Same execution, same inputs | all valid hashes match | implemented |
| One register changed | `H_CPU_RAW` detects | implemented |
| Pointer base changed only | raw mismatch, symbolic match | implemented |
| Pointer bit used in arithmetic | raw difference visible; symbolic does not hide it | implemented |
| Branch divergence | `H_FLOW` detects | implemented |
| Write A then restore B | `H_WRITES` detects | implemented (CV4) |
| Indirect target changed, same flow | `H_CTRL` detects, classifies CODE/ENVIRONMENT/UNREAD | implemented (CV4) |
| Different bases, same RVAs | normalized identity matches | implemented |
| Extra instruction inside a block | realignment by first RVA | implemented |
| Fault before commit | not counted as a step | planned (CV3) |
| Missing memory evidence | `UNKNOWN`, not `MATCH` | implemented |
| Replay with non-deterministic input | refinement marked `UNCONFIRMED` | planned (CV5) |
| Host binding writes memory | dirty tracking reflects it | planned (CV4) |

## 13. Metrics

Record on every real run:

- execution time without instrumentation (lower bound);
- time with CPU-only checkpoints;
- time with FLOW + CPU;
- time with incremental memory;
- time to first divergent chunk;
- time to first divergent RIP;
- checkpoint count and bytes per chunk size.

Initial reference points (historical, not chunk-verifier measurements):

- LWK ~47 s per 1M single-stepped records;
- HTRACE/RKTRACE ~43–46 bytes per step;
- proposed 160-byte checkpoint per 4096 steps ≈ 0.04 bytes/step.

Measured offline (2026-11-14, Python 3.10.14):

- `real-800k.htrace` (800,000 records, 36,874,926 bytes) → 268 block
  checkpoints, 43,032 bytes (~857× smaller), 28.9 s build, ~69 MB RSS.
- Comparing those 268 checkpoints (self vs self): 0.25 s, ~16 MB RSS,
  `EXACT_MATCH`.
- `real-800k.htrace` vs the first 40,000 records of `real-10m.htrace`:
  flow matches; CPU raw and symbolic differ and are classified `ARCH_STATE`
  (different stack/heap state). This is the expected cross-runtime result
  before stack normalization and the determinism profile.
- Observation for the 10M capture: the first record normalizes to RVA
  `0x2CBE13C` with base `0xFFFFF802AC6DC000`; the base recorded in
  `docs/trace_htrace_rktrace_comparison.md` (`0xFFFFF802BDE3C000`) does not
  place that first record inside the image. Record this as a capture-specific
  base observation, not a change to the canonical document.

## 14. Risks

- Pointer canonicalization can mask causal address bits; raw is always kept.
- Fixed-N chunks desynchronize after an insertion; block/CDC is required for
  cross-runtime.
- Dirty tracking must include host-binding writes, not only guest instructions.
- Hash equality is not proof of intermediate equality; `H_FLOW`/`H_WRITES` and
  final step-level confirmation are required.
- LWK native cannot count exact instructions without TF; use anchors until the
  translated executor is ready.
- Whether the Kernemul WHP dirty-bitmap API is usable depends on how its ranges
  are mapped; verify before relying on it.
- Time/random/ID determinism is a prerequisite; without CV0 the verifier will
  report environment noise as divergence.

## 15. Current implementation

Implemented now:

- `lwk-tools/chunk_checkpoint.py` — CV1 build/read, PRE_STATE handling,
  capability bits, block/insn chunking, BLAKE2b-128 domain digests.
- `lwk-tools/chunk_domains.py` — MEMORY watch digest/divergence and the
  ordered-writes store decoder, `H_WRITES` digest, log parsing and
  first-divergent-write comparison.
- `lwk-tools/chunk_verify.py` — CV2 component comparison, resync, realignment
  events, text/JSON report, optional step-level refinement, MEMORY/WRITES
  detail, `--writes-only` and `--normalize-memory-rva`.
- `lwk-tools/tests/test_chunk_verify.py`, `lwk-tools/tests/test_chunk_domains.py`
  — the implemented rows of the test matrix.
- `include/nt/determinism.h`, `src/nt/determinism.c` — CV0 LWK virtual clock,
  KUSER values, RNG and mock log.
- `tests/test_determinism.c` — CV0 LWK acceptance tests.
- `lwk-tools/patches/kernemul-cv0-cv3.patch` — CV0 Kernemul profile loader,
  time/KUSER integration, and the `kchunk-v1` emitter.
- `include/trace/lwk_chunk.h`, `src/trace/lwk_chunk.c` — LWK `lchunk-v1` live
  emitter.
- `chunk_checkpoint.py` `.kchunk`/`.lchunk` readers, `--ignore-opcodes`,
  FNV-1a 64 flow digests, and `H_MEMORY`/`H_MBA` from watch specs.
- `tests/test_determinism.c` and CTest `determinism`.
- CTest `chunk_verifier_python`.

Not implemented yet: `H_NT` and CV5 deterministic replay. The Kernemul MBA
watch is not implemented (only the memory watch); ordered `H_WRITES` is.
The translated executor was not changed.
