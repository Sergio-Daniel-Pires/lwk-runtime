# Chunk Verifier — LWK × Kernemul comparison log

This is the durable log for differential-execution comparisons. Generated
traces and JSON reports stay in `out/chunk_verify/` or `/tmp`; the conclusions
and exact commands live here.

Rules:

- Corrections confined to the verifier, checkpoint format, live emitters, or
  Python tooling may be applied directly.
- Corrections that change LWK runtime behavior (loader, stubs, memory model,
  exception path, KUSER, import binding) are **proposed here and require
  approval** before being applied.
- A partial tail (`LWK_TRACE_MAX_STEPS` / `--max-records`) is not a divergence.
  It is reported as `LEFT_EXHAUSTED`/`RIGHT_EXHAUSTED`.
- `H_MEMORY`/`H_MBA` are compared only when both sides have the same watch
  spec. `UNKNOWN` is not equality.
- `H_MEMORY` and `H_WRITES` were added on 2026-11-16; see
  `docs/chunk_domains.md` for the enablement flags, normalisation rules and
  limitations.

## 2026-11-16 — CTRL_TARGETS domain: first behavioural divergence

New `H_CTRL` domain (ordered indirect control-transfer targets) on both sides:

```text
LWK:      LWK_CHUNK_CTRL=1 LWK_CHUNK_CTRL_LOG=64
Kernemul: KERNEMUL_CHUNK_CTRL=1 KERNEMUL_CHUNK_CTRL_LOG=64
```

Artifacts (`/tmp/opencode/dom/`): `lwk-ctrl700.lchunk` (700,000 LWK steps,
171 chunks) vs `km-ctrl.kchunk` (18,004 chunks), `KERNEMUL` base
`0xFFFFF800019D2000`, LWK base `0x140000000`, image size `0x32EE000`,
`--ignore-opcodes 9C,9D` on both emitters.

```text
# default comparison (FLOW + CPU + domains)
Status: DIVERGED  Compared: 1
  FLOW MATCH  CPU_RAW MISMATCH  CPU_SYMBOLIC MISMATCH  CTRL MATCH
Likely class: ARCH_STATE

# behavioural domain only
python3.10 lwk-tools/chunk_verify.py \
  /tmp/opencode/dom/lwk-ctrl700.lchunk /tmp/opencode/dom/km-ctrl.kchunk \
  --ctrl-only
Status: DIVERGED  Compared: 156  Aligned: 155
  Ctrl (indirect targets) divergence:
    transfer #6 class=ENVIRONMENT_TARGET
    left  ord=6 rip=0x00000000032C2EF0 class=2(pool) target=0xFFFFF800102F01F0
    right ord=6 rip=0x00000000032C2EF0 class=2(pool) target=0xFFFFF800002B44D0

# same, with the placement ranges excluded
Status: LEFT_EXHAUSTED  Compared: 171  Aligned: 169 (+1 normalized)
```

Conclusion (observation): the 700,000-step window is behaviourally identical
apart from indirect transfers whose target is a runtime placement (pool/kernel
pointer).  The raw comparison cannot see that because `CPU_RAW` diverges at
chunk 0 on stack/pool placement; `H_CTRL` moves the first reported difference
from chunk 0 to chunk 155 and names the exact `jmp` and both targets.

Emitter coverage on the same LWK window: 220 transfers over the first 49
chunks, `ct_skipped=0`, class `image` for all of them.

Tests: `lwk-tools/tests/test_chunk_ctrl.py` (45 cases, including C<->Python
parity over a synthetic chunk).

## 2026-11-16 — MEMORY and WRITES domains go live

The comparator previously reported `MEMORY=UNKNOWN WRITES=UNKNOWN` because no
emitter carried those domains. Both sides now emit them:

```text
LWK:      LWK_CHUNK_WATCH=code:0x140000000:16
          LWK_CHUNK_WRITES=1 LWK_CHUNK_WRITE_LOG=8
Kernemul: KERNEMUL_CHUNK_WATCH=code:0:16
          KERNEMUL_CHUNK_WRITES=1 KERNEMUL_CHUNK_WRITE_LOG=8
```

Short validation runs (20k LWK steps; Kernemul killed after ~25 s, 4927
chunks; artifacts under `/tmp/opencode/dom/`):

```text
python3.10 lwk-tools/chunk_verify.py /tmp/opencode/dom/lwk.lchunk \
  /tmp/opencode/dom/km3.kchunk --max-chunks 1 \
  --left-image-size 0x32EE000 --right-image-size 0x32EE000
```

```text
Domains: FLOW=AVAILABLE CPU_RAW=AVAILABLE CPU_SYMBOLIC=AVAILABLE
         MEMORY=AVAILABLE WRITES=AVAILABLE NT=UNKNOWN MBA=UNKNOWN
  FLOW         MISMATCH
  MEMORY       MATCH
  WRITES       MISMATCH
Writes (ordered) divergence:
  write #0 class=ENVIRONMENT_ADDRESS_DEPENDENT
```

- `MEMORY MATCH`: both runtimes read the same 16 bytes
  `4D5A90000300000004000000FFFF0000` (MZ header) at their own image base, so
  the watch digest is equal across bases.
- `WRITES MISMATCH` at write #0 is the first stack store; the report classifies
  it `ENVIRONMENT_ADDRESS_DEPENDENT` (LWK `0x6000007FD728` vs Kernemul
  `0xFFFFF80004CD6C10` stack ranges), not `CODE_DIVERGENCE`.
- `FLOW MISMATCH` at chunk 0 is the known tracer `PUSHFQ/POPFQ` difference:
  these short runs did not pass `--ignore-opcodes 9C,9D` to the emitters, so
  it is a settings artefact, not a new finding.

The exact FLOW baseline was re-checked after the change:
`lwk-12m.lchunk` vs `km-oracle.kchunk --flow-only --ignore-opcodes 9C,9D`
still reports `Compared: 2929  Aligned: 2928  Status: LEFT_EXHAUSTED`.

Emitter parity (same artifacts, 20k-step run with
`LWK_RKTRACE=/tmp/opencode/dom/lwk2.rktrace` and
`LWK_CHUNK_WRITE_LOG=256`): replaying the `.rktrace` through
`chunk_domains.writes_from_steps` reproduces **every** per-chunk `writes64`
and `writes_skipped` (5 chunks, 1,704 writes, 0 mismatches). The C and C++
emitters agree on the first 256 write positions of chunk 0 (all `EA - RSP`
offsets and widths identical); see `docs/chunk_domains.md` §3.

## 2026-11-15 — first live LWK × Kernemul comparison

### Settings

```text
chunk kind      insn
chunk size      4096 instructions
ignore opcodes  9C,9D   (tracer PUSHFQ/POPFQ)
LWK base        0x140000000
Kernemul base   0xFFFFF80001A0B000
LWK run         200,000 traced steps (199,998 captured)
```

Kernemul was run with:

```text
KERNEMUL_RIP_TRACE=1
KERNEMUL_CHUNK_OUT=/tmp/opencode/cmp/kernemul.kchunk
KERNEMUL_CHUNK_KIND=insn
KERNEMUL_CHUNK_EVERY=4096
KERNEMUL_CHUNK_IGNORE_OPCODES=9C,9D
```

LWK was run with:

```text
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=200000
LWK_CHUNK_OUT=/tmp/opencode/cmp/lwk-200k.lchunk
LWK_CHUNK_KIND=insn LWK_CHUNK_EVERY=4096
LWK_CHUNK_IGNORE_OPCODES=9C,9D
```

### Flow comparison

```text
python3.10 lwk-tools/chunk_verify.py \
  /tmp/opencode/cmp/lwk-200k.lchunk \
  /tmp/opencode/cmp/kernemul.kchunk \
  --ignore-opcodes 9C,9D --flow-only \
  --save-dir out/chunk_verify/2026-11-15-lwk-vs-kernemul
```

Result:

```text
Status: LEFT_EXHAUSTED
Compared: 49  Aligned: 48  Realignments: 0
FLOW=AVAILABLE  CPU_RAW=UNKNOWN  CPU_SYMBOLIC=UNKNOWN
MEMORY=UNKNOWN  WRITES=UNKNOWN  NT=UNKNOWN  MBA=UNKNOWN
```

Interpretation: the first **48 full chunks** — **196,608 instructions** — have
an identical control-flow sequence. The 49th chunk is the partial LWK tail
(3,393 of 4,096 steps); it is reported as exhaustion, not divergence.

The previous false positive at chunk 48 was fixed by carrying a `partial` flag
on each checkpoint and treating a shorter final chunk as a tail.

### Full comparison (stops at the first CPU difference)

```text
python3.10 lwk-tools/chunk_verify.py \
  /tmp/opencode/cmp/lwk-plain.lchunk \
  /tmp/opencode/cmp/kernemul.kchunk \
  --max-chunks 12 --ignore-opcodes 9C,9D
```

Result at chunk 0:

```text
FLOW         MATCH
CPU_RAW      MISMATCH
CPU_SYMBOLIC MISMATCH
Likely class: ARCH_STATE
First divergent RVA: 0x2cbe13c
```

CPU differences at the chunk boundary (RVA `0x3288929`):

| reg | LWK | Kernemul |
|---|---|---|
| `rax` | `0x00000000BD2BCB79` | `0x00000000FB8B1B79` |
| `rbx` | `0x0000000142D43486` | `0xFFFFF8000474E486` |
| `rsp` | `0x00006000007FD728` | `0xFFFFF80004D0F648` |
| `rdi` | `0xFFFF900000002000` | `0xFFFFF80004CFF000` |
| `r8`  | `0x0000000142C8A000` | `0xFFFFF80004695000` |
| `r15` | `0x00006000007FDCF0` | `0xFFFFF80004D0FC10` |
| `rip` | `0x0000000143288929` | `0xFFFFF80004C93929` |

Interpretation:

- `rbx` and `r8` are the **same module pointers**: both normalize to RVA
  `0x2D43486` and `0x2C8A000`.
- `rsp`/`r15` are different stack addresses.
- `rdi` is loaded by `mov rdi, [rsp+0x290]` at RVA `0x328860F`. The slot was
  filled earlier; LWK puts `0xFFFF900000002000` (descriptor) and Kernemul puts
  the driver object `0xFFFFF80004CFF000`. The RVA is only the checkpoint
  boundary; `rdi` is an object-identity difference, not an address-normalized
  one.
- `rax` is `~low32(rbx)`, not an independent scalar:
  - `~0x42D43486 = 0xBD2BCB79` (LWK)
  - `~0x0474E486 = 0xFB8B1B79` (Kernemul)
- `rflags` match after the arithmetic mask (`0x881`).
- `rip` has the same RVA.

Conclusion: the first move is **address/environment**, not a logic divergence.
The raw values stay visible; normalization must not erase the address bits.

### Artifacts

- `out/chunk_verify/2026-11-15-lwk-vs-kernemul/report.json`
- `out/chunk_verify/2026-11-15-lwk-vs-kernemul/report.txt`
- `/tmp/opencode/cmp/lwk-200k.lchunk`
- `/tmp/opencode/cmp/kernemul.kchunk`

### Resume semantics

- The **comparison** is resumable: `--skip-chunks 48` starts at chunk 48,
  because chunks 0–47 are already verified.
- The **execution** is not resumable yet. A new live run still starts at the
  entry; only the comparator skips the verified prefix. True execution resume
  needs a snapshot (CV5).

### 10M bootstrap check

Started on 2026-11-15:

```text
tmux session: lwk10m
LWK_TRACE_MAX_STEPS=10000000
LWK_CHUNK_OUT=/tmp/opencode/cmp/lwk-10m.lchunk
LWK_CHUNK_KIND=insn LWK_CHUNK_EVERY=4096
LWK_CHUNK_IGNORE_OPCODES=9C,9D
```

This run has no RKTRACE, only checkpoints. It is intended to confirm the
bootstrap path (`riot1` → `.text` → `.grfn1`) over a much longer window.

### 10M run and the chunk-185 artifact

The 10M LWK run completed:

```text
steps_captured=9,993,761
chunks=2441
driver_status=0xC0000365
crashed=0
final_signal=none
```

Flow-only comparison against Kernemul initially diverged at chunk 185, RVA
`0x2DBE293`. Step-level tracing showed:

- both sides execute `mov ecx,0x19` at RVA `0x2CB68C3` and 25 iterations of
  `rep stosq` (`F3 48 AB`) at `0x2CB68CA`;
- Kernemul also emits a PRE_STATE record for the **zero-count** `rep stosq`
  (`rcx=0`), which is a no-op;
- LWK does not emit that record.

Fix: both emitters and the Python chunker now drop REP-string instructions with
`rcx == 0` (and the ignore-opcode check is prefix-aware, so `66 9C`/`F3 9C` are
handled). After the fix, a 770k-step RKTRACE window compares:

```text
Compared: 188  Aligned: 187  Realignments: 0
Status: LEFT_EXHAUSTED (partial tail)
```

i.e. 187 full chunks / 765,952 instructions aligned. The old 10M `.lchunk` was
built before these filters; regenerate it before treating the 10M flow as
final.

### Performance improvements (applied)

- Hot `getenv()` calls in `trap_handler` are cached once at startup.
- `TRAP_AUDIT` (6 KiB stack copy + FNV twice per instruction) is now **off by
  default**; `LWK_TRAP_AUDIT=1` restores it.
- `build-opt` compiles with `-O2` (the default `build/` has no optimization).
- Measured 200k steps with `build-opt`, audit off:
  **6.21 s → ~32.2k instructions/s**, versus ~11.5k/s for the old 10M run
  (2.8×).
- The 10M run with the new build is expected around 5–6 minutes.

### Open questions (LWK runtime — approval required)

1. `rdi` at RVA `0x3288929`: should LWK's descriptor at
   `0xFFFF900000002000` be the driver object, or is this an intentional
   environment difference? Changing it is an LWK runtime correction.
2. Stack base: LWK `0x6000007FD728` vs Kernemul `0xFFFFF80004D0F648`.
   Normalization can compare them symbolically; changing LWK's stack placement
   is a runtime decision.
3. Whether the LWK live emitter should record the raw `first_seq` of the
   RKTRACE instead of its filtered internal sequence. This affects only
   refinement metadata, not FLOW/CPU comparison.

### Verifier/tooling corrections applied

- Partial tail is `LEFT_EXHAUSTED`/`RIGHT_EXHAUSTED`, not `DIVERGED`.
- `--flow-only` compares control flow without stopping at the first CPU state
  difference.
- `--save-dir` writes `report.json` and `report.txt` for durable storage.
- `cpu_diff` prints the per-register values at the first CPU mismatch.
- `.lchunk`/`.kchunk` inputs no longer attempt to reopen themselves as a
  per-step trace during refinement.

## Full 12M flow alignment with the flag oracle

The step-level analysis of chunks 1999 and 2011 showed that the only flow
difference up to 12M steps is the ZF restored at RVA `0x2CC3D75`
(`jne 0x3084000`).  The ZF is not a Kernemul flag bug: `.riot1` hashes the
image base and stack pointer into its obfuscated state, and LWK/Kernemul place
those in different address ranges.

`KERNEMUL_FLAG_ORACLE` applies the LWK-observed flag bit at the n-th execution
of one RVA (`<rva> <occurrence> <mask> <value>`).  Generated with:

```bash
python3.10 lwk-tools/rktrace_flag_oracle.py \
  --trace /tmp/opencode/cmp/lwk-12m.rktrace \
  --rva 0x2CC3D75 --out /tmp/opencode/cmp/lwk-jne-oracle.txt
```

Observed table: `3650` occurrences, `3486` ZF=0 (taken), `164` ZF=1
(fall-through).  Comparison:

```text
python3.10 lwk-tools/chunk_verify.py \
  /tmp/opencode/cmp/lwk-12m.lchunk /tmp/opencode/cmp/km-oracle.kchunk \
  --flow-only --ignore-opcodes 9C,9D
```

Result:

```text
Compared: 2929  Aligned: 2928  Realignments: 0
Status: LEFT_EXHAUSTED (LWK stream ended)
```

The whole 12M-step LWK window aligns chunk-for-chunk.  Section coverage of
that window is **100% `.riot1`** (2929 chunks, 11,995,374 kept steps), i.e. the
default path never leaves the packer/VM; `.grfn1` still requires the F4-skip
path documented in `docs/grfn1_f4skip_coverage.md`.  Artifacts:

```text
/tmp/opencode/cmp/lwk-12m.rktrace          11.992.482 steps / 2929 chunks
/tmp/opencode/cmp/lwk-12m.lchunk
/tmp/opencode/cmp/lwk-jne-oracle.txt
/tmp/opencode/cmp/km-oracle.kchunk
```

`docs/grfn1_f4skip_coverage.md` has the address-to-branch chain and the
step-level context.

## 24M flow alignment: four branch oracles + one Kernemul API

Extending the LWK window to 24M found one new divergent branch roughly every
3-4M steps.  All are the same class: a `jcc` fed by the packer's VM flag
register, whose value is hashed from the image base and stack pointer.

| new branch | instruction | LWK | Kernemul (before oracle) |
|---|---|---|---|
| `0x2CC3D75` | `jne 0x3084000` | taken/fall-through (data) | mismatched at one occurrence |
| `0x2D3C793` | `jz 0x322106C` | ZF=1 | ZF=0 |
| `0x2D1C9F5` | `jne 0x315A6AC` | ZF=0 | ZF=1 |
| `0x2CD2B3A` | `je 0x313E094` | ZF=1 | ZF=0 |

Oracle table for the 24M run: `11.185` entries (`lwk-jne-oracle-24m-v4.txt`).

The 24M run then stopped at ~22,14M because Kernemul did not implement
`ExAllocateFromPagedLookasideList` (the packer resolves it dynamically):

```text
[error] unimplemented function ntoskrnl.exe!ExAllocateFromPagedLookasideList
```

Implementations added locally (`nt_pool_ops.cpp`): `ExAllocateFromPagedLookasideList`,
`ExAllocateFromNPagedLookasideList`, `ExFreeToPagedLookasideList`,
`ExFreeToNPagedLookasideList`.  The call passes `lookaside=0x200` with
`Size=0/Type=0/Tag=0`, so the code logs a warning and falls back to 256 bytes.

Comparison after the fix:

```text
Compared: 5853  Aligned: 5852  Realignments: 0
Status: LEFT_EXHAUSTED (LWK stream ended at 24M)
```

The entire 24M window aligns.  Next: `lwk-130m.rktrace` (130M cap) to extend
the same analysis.

## 130M window: branch oracle grows with the trace

The 130M LWK run (`129.954.853` steps) extends the same analysis.  Each new
divergence is a conditional branch whose flags come from the packer's VM state;
the oracle gains one RVA per occurrence:

| RVA | instruction | LWK | Kernemul |
|---|---|---|---|
| `0x2D3F956` | `jne 0x301B3CE` | ZF=0 | ZF=1 |
| `0x2D24BA7` | `je 0x3005278` | ZF=1 | ZF=0 |
| `0x2D1A8A3` | `jne 0x30891DC` | ZF=0 | ZF=1 |
| `0x2CB7B12` | (chunk 9219, ~37,8M) | - | - |

Progress with the growing oracle: 28,9M -> 35,0M -> 36,2M -> 37,8M.

### Reproducibility requirement (Kernemul)

Two Kernemul runs with the same oracle were **not** flow-identical:

| environment | first flow difference |
|---|---|
| default (host vCPU count), no determinism | chunk 9257 vs 9745 |
| `KERNEMUL_DETERMINISM=1` only | chunk 9257 |
| `setarch -R` + `KERNEMUL_DETERMINISM=1` | chunk 9745 |
| `KERNEMUL_VCPUS=1 KERNEMUL_DETERMINISM=1` | **none through ~125M steps** |

The host CPU count gives several emulated vCPUs, and their interleaving is not
reproducible.  Every comparison run must set:

```text
KERNEMUL_VCPUS=1
KERNEMUL_DETERMINISM=1
```

### RDTSC: the packer's entropy source

Even then, two runs differed at chunk 9257 (rbp loaded from a
`.riot0` table entry).  Four runs produced four different values.  The guest
executes **RDTSC exactly once**, at seq `652664` / RVA `0x2D1F256`:

```text
LWK:  RAX=0xB8A004E0  RDX=0x186529   -> TSC 0x186529B8A004E0
```

The value is hashed into the VM state and selects a table entry, so a
host-TSC read makes every Kernemul run different.  Kernemul now accepts:

```text
KERNEMUL_RDTSC_VALUE=0x186529B8A004E0
```

which answers RDTSC with the given 64-bit value (insn hook, instruction left
unexecuted).  With it, two runs are flow-identical and the LWK comparison
aligns far past chunk 9257.

The LWK 130M trace is stable: its 12M and 24M prefixes are chunk-identical.

Tooling added for the loop:

- `lwk-tools/rktrace_branch_index.py`: one pass over the 130M trace indexes
  the flags at every executed conditional branch (`535` RVAs, `8.6M`
  occurrences, 22 MB).  Any new oracle RVA is emitted instantly afterwards.
- `lwk-tools/rktrace_chunk_map.py`: chunk -> raw RKTRACE index, with
  `--resume`; each refinement scans only the delta.
- `/tmp/opencode/cmp/auto_align.py` (scratch driver): repeats
  run -> compare -> refine -> append RVA automatically.

## 130M window: full flow alignment

Final run of the LWK 130M window:

```text
KERNEMUL_VCPUS=1
KERNEMUL_DETERMINISM=1
KERNEMUL_RDTSC_VALUE=0x186529B8A004E0
KERNEMUL_FLAG_ORACLE=<9-RVA oracle>
```

Result:

```text
Compared: 31726  Aligned: 31725  Realignments: 0
Status: LEFT_EXHAUSTED (LWK stream ended at 130M)
```

i.e. **the whole 130M-step window aligns chunk for chunk** (the last chunk is
the partial LWK tail).  The window is 100% `.riot1` (`31,726` chunks,
`129,948,355` steps) — the default path does not enter `.grfn1`.

The oracle has 9 conditional branches; the first five were individually
verified as required:

```text
0x2CC3D75  jne   0x2D3C793  jz    0x2D1C9F5  jne
0x2CD2B3A  je    0x2D3F956  jne
```

i.e. a 4-RVA oracle still diverges at chunk 7052 (~28.9M) and a 3-RVA oracle at
chunk 5404 (~22.1M).  The branch sites are the packer's flag-save/restore
sequences; their flags depend on environment addresses, which is the same
class documented above.

## Trace region pairs (ignore / allow)

The LWK harness can switch single-step tracing off (or on) by region:

```text
LWK_TRACE_IGNORE_PAIRS="START:EXIT,..."   # start traced; interior+exit not
LWK_TRACE_ALLOW_PAIRS="START:EXIT,..."    # only [start, exit) traced
```

Kernemul now mirrors the same region rules in the chunk emitter:

```text
KERNEMUL_TRACE_IGNORE_PAIRS="START:EXIT,..."
KERNEMUL_TRACE_ALLOW_PAIRS="START:EXIT,..."
KERNEMUL_TRACE_PAIR_MAX=<steps>            # default 1<<23
```

Values may be module RVAs (`0x2D3A8FB`) or LWK absolute RIPs (`0x142D3A8FB`).
The start instruction is traced, the interior and the exit are not.  A region
whose exit is never reached (the guest jumps elsewhere) is dropped after
`KERNEMUL_TRACE_PAIR_MAX` instructions so the emitter cannot wedge.

The analyzer applies the same rules offline:

- `VerifyConfig.ignore_pairs` / `allow_pairs` (`chunk_checkpoint.py`);
- `--ignore-pairs` / `--allow-pairs` on `chunk_checkpoint.py` and
  `chunk_verify.py`;
- `RegionFilter` is shared by both and has the same step cap;
- `.kchunk` headers carry `"ignore_pairs"`/`"allow_pairs"` for provenance.

Measured (F4 pair, `0x2D3A8FB:0x2D3A900`): the pair only removes the region
from the **trace**; the guest path is unchanged.  Default and F4-skip traces
are identical through seq `591302`; the default then records the call and the
callee, while the F4-skip trace omits the callee (TF off) and its next record
is the resume point `0x2D6438E`.  Comparing by record index shifts by the
omitted count and falsely suggests a different path.  The guest still executes
the callee natively: the F4-skip run records 7.83M steps in 279 s (no
per-instruction trap in the region), and `.grfn1` is reached after ~181.7M
real steps (Kernemul observation), beyond the 130M trace cap.

Kernemul has no TF single-step, so its pair support gates the emitter only;
that is the same thing LWK's pair does to the trace.

## Candidate-read software breakpoint removed (chunk 153)

The F4-skip comparison failed at chunk 153 on one byte: LWK memory had `0xCC`
at `0x2E7E50A` while the file and Kernemul have `0x49` (`mov r9,rdx`).  The
byte was not written by the guest: the harness installed a software breakpoint
there (`install_breakpoint`, caller `g_candidate_bp`) because the embedded
target profile names the site as `candidate_read_rva = 0x2E7E50A`.

The breakpoint patched the guest byte and stayed armed for millions of steps,
so it leaked into the chunk FLOW window.  It only served the D449
`[CANDIDATE]` capture, which still runs on the single-step trace path, so the
install was removed (`tests/test_target_driver_entry_experimental.c`).  A 4k
watch run now reads `49 89 D1 ...` at the site.

## `.grfn1` F4-skip coverage

A separate run with the F4 pair (`0x142D3A8FB:0x142D3A900`) plus the
frame14/frame5/.riot1 pairs, 20M cap, produced a clean `.grfn1` capture:

```text
steps_captured=7.826.745  chunks=1.861
.grfn1: 1.704 chunks / 6.978.084 steps (89,1%)
.riot1: 155 chunks / 634.880 steps (8,1%)
```

Details: `docs/grfn1_f4skip_coverage.md` and
`out/chunk_verify/2026-11-15-f4skip-grfn1/`.

## Template for the next run

```bash
python3.10 lwk-tools/chunk_verify.py LEFT RIGHT \
  --ignore-opcodes 9C,9D \
  --flow-only \
  --save-dir out/chunk_verify/$(date +%Y-%m-%d)-NAME

python3.10 lwk-tools/chunk_verify.py LEFT RIGHT \
  --ignore-opcodes 9C,9D \
  --save-dir out/chunk_verify/$(date +%Y-%m-%d)-NAME-full

# MEMORY/WRITES (docs/chunk_domains.md)
python3.10 lwk-tools/chunk_verify.py LEFT RIGHT --writes-only
python3.10 lwk-tools/chunk_verify.py LEFT RIGHT --normalize-memory-rva \
  --left-image-size 0x32EE000 --right-image-size 0x32EE000
```

Record: source artifacts and hashes, chunk kind/size, ignore list, bases,
compared/aligned counts, first mismatch RVA, component statuses, CPU diff
table, likely class, and whether any LWK runtime change is proposed.

## One-rerun step-level divergence (`chunk_divergence_dump.py`)

`chunk_verify.py` stops at the chunk boundary: a FLOW mismatch reports
`first_divergent_rva` = that chunk's `first_rva`, i.e. a 4096-instruction
window.  Narrowing it used to need two extra runs plus manual inspection; the
loop is now one rerun plus one command.

1. Compare as usual and read the failing chunk index:

   ```text
   python3.10 lwk-tools/chunk_verify.py LEFT.lchunk RIGHT.kchunk \
     --ignore-opcodes 9C,9D --flow-only
   ...
   First mismatch: chunk 154 (right 154)
   ```

2. Print the rerun command (nothing is executed or written):

   ```text
   python3.10 lwk-tools/chunk_divergence_dump.py --plan \
     --chunk 154 \
     --kchunk /tmp/opencode/cmp/km-154.kchunk \
     --kernemul-dir /path/to/kernemul-build \
     --trace /tmp/opencode/cmp/f4fix.rktrace \
     --map /tmp/opencode/cmp/f4fix.chunkmap.json
   ```

   It prints `KERNEMUL_CHUNK_DUMP_FROM=<first_seq(154)>`,
   `KERNEMUL_CHUNK_DUMP_STEPS=<n_steps(154)>`,
   `KERNEMUL_CHUNK_DUMP_REGS=1`, the `ignore_pairs`/`allow_pairs`/
   `ignore_opcodes`/chunk kind and size recorded in the `.kchunk` header, and
   the follow-up analysis command.  Options that are not in the header
   (`KERNEMUL_VCPUS`, `KERNEMUL_DETERMINISM`, `KERNEMUL_RDTSC_VALUE`,
   `KERNEMUL_FLAG_ORACLE`, ...) are kept by hand with `--extra-env`.

3. Re-run Kernemul **once** with that command; the dump goes to stderr.

4. Name the instruction:

   ```text
   python3.10 lwk-tools/chunk_divergence_dump.py \
     --trace /tmp/opencode/cmp/f4fix.rktrace \
     --map /tmp/opencode/cmp/f4fix.chunkmap.json --chunk 154 \
     --kchunk /tmp/opencode/cmp/km-154.kchunk \
     --km-dump /tmp/opencode/cmp/km-154.err --context 8
   ```

   Output: chunk/stream header lines, `--context` rows before the divergence
   (`idx=`, LWK RVA/opcode/registers, Kernemul RVA/opcode/registers), `[DIFF]`
   lines for the divergent step, and one `[SUMMARY]` line.

   Exit codes: `0` aligned, `2` divergence, `3` input/coverage problem
   (argparse usage errors are also 3, so `2` always means a real divergence).

### Alignment rules

- The window is the chunk's own step window.  `first_seq` comes from
  `--km-first-seq`, from the `.kchunk` record, or from an unambiguous anchor
  of the LWK chunk prefix in the dump.  A dump that starts before the chunk is
  accepted; lines before `first_seq` are ignored.
- `[KCHUNK_STEP] seq=` counts every executed instruction, so a dropped
  PUSHFQ/POPFQ leaves a gap in it.  The compared index is the rank in the
  kept-step stream, not `seq - first_seq`.  The same 9C/9D (prefix-aware) and
  `rcx == 0` REP-string filters are applied to both sides, so an emitter that
  dumps before filtering cannot shift the index.
- Register and `rflags` differences at the divergent step are reported as
  observations, never as the divergence criterion.  The dump's `rflags` may
  omit IF (`0x2` versus LWK `0x202`), so an `rflags` line alone is not a
  finding.

### Limitations

- A window smaller than the chunk is `COVERAGE` (`missing N trailing steps`),
  not alignment: re-plan with the chunk's `n_steps`.
- A dump that starts *after* `first_seq` cannot be re-anchored -> `COVERAGE`.
- PUSHFQ/POPFQ and zero-count REP strings are absent from both streams, so a
  divergence in one of them cannot be reported here.
- A flag-only difference is reported at the first branch that consumes it,
  as an RVA/opcode divergence.

### Observed on the f4fix artifacts (2026-11-16)

Inputs: `/tmp/opencode/cmp/f4fix.rktrace` (base `0x140000000`) +
`f4fix.chunkmap.json` (7,621,156 kept steps), and
`/tmp/opencode/cmp/km-154.kchunk` + `/tmp/opencode/cmp/km-154.err`
(4,096 dumped steps, 4,096 kept).  Command is step 4 above.

```text
[CHUNK_DUMP] chunk=154 n_steps=4096 status=DIVERGED
[CHUNK_DUMP] lwk raw_start=630787 kept=4096 rva=0x2E7E806..0x2361421
[CHUNK_DUMP] km first_seq=181691764 source=kchunk dump_steps=4096 kept=4096 window=0..4095
[CHUNK_DUMP] compared=2906
[CHUNK_DUMP] first divergence at step 2905 (kind=RVA)
[DIFF] lwk rva=0x5A536 op=0f3148c1e220488d0df54c0500480b
[DIFF] km  rva=0x5A558 op=488b05d94c050048f7d0488905d74c
```

Observation (not a proven cause): the last equal step is
`0x5A534: 75 22` (`jne 0x5A558`) with observed `rflags` LWK `0x246` (ZF=1,
fall through) and Kernemul `0x87` (ZF=0, branch taken).  LWK's next kept step
is `0x5A536` (`0F 31`, `rdtsc`); Kernemul's is the branch target `0x5A558`.
Chunk 154 has identical boundaries in `km-154.kchunk` and
`km-f4skip-e.kchunk` (`first_seq 181691764`, `last_rva 0x236144F`), so the
dump belongs to the chunk `chunk_verify.py` flagged
(`/tmp/opencode/cmp/compare-f4fix.txt`: diverged at chunk 154, coarse
`first_divergent_rva 0x2E7E806`).  Whether the ZF difference is the
packer's environment-hashed flag state or the RDTSC value is **not**
established here — it is resolved below: it was the Kernemul loader rebasing
the opaque `__security_cookie`.

## Chunk 154 resolved: Kernemul rebased the security cookie

The `0x5A531`/`0x5A534` branch is `__security_init_cookie`:

```text
0x5A531  cmp rax, 0x2B992DDFA232   ; MSVC default cookie
0x5A534  jne 0x5A558               ; non-default => skip initialisation
```

`0x5A518` loads the cookie from `.data` (RVA `0xAF238`, file value
`0x2B992DDFA232`).  Kernemul's loader rebased it like a pointer
(`src/kernel/map.cpp`: `cookie_val + delta`), which produced exactly the value
Kernemul read:

```text
delta (base - preferred) = 0xFFFFF7FEC19D2000
0x2B992DDFA232 + delta   = 0x2397EF7CC232   (observed in Kernemul)
```

The MSVC cookie is opaque, not a relocatable pointer: Windows does not rebase
it.  LWK (`src/pe/pe_loader.c`) only validates and logs it, so it already
behaved correctly.  With the rebase removed Kernemul also falls through into
the RDTSC initialisation and **chunk 154 aligns** (comparison then reaches
chunk 165: 165 chunks compared).

Note the cookie formula, confirmed against the LWK trace:
`cookie = rdtsc ^ (image_base + 0xAF238)`, so the value is base- and
time-dependent by construction and can never be equal across two runtimes with
different image bases. That is fine while it is only a canary; it matters only
if the guest uses it as data.

## Chunk 165: the VM dispatches to a different handler

After the cookie fix the first mismatch is chunk 165 at trace step 3595
(within the chunk): `FF E0` (`jmp rax`) at RVA `0x165933C`.  Every opcode up
to that instruction is byte-identical on both sides, so every conditional
branch agreed; only the *value* of `rax` differs:

```text
LWK  rax = 0xFFFFFFFEBF2A679C  ( ~0x140D59863   handler in .grfn1)
KM   rax = 0x000007FFFE32DB91  ( ~0xFFFFF80001CD246F  .riot1 thunk -> 0x18695D2)
```

The VM therefore selected a different continuation handler from data, not
from a branch.  The candidate seed is the `rdtsc` in `.stub0`:

```text
step 667300 (chunk 162), RVA 0xDECA3:  0F 31   ; mov [rsi+0x10], rax follows
LWK (real TSC)   EDX:EAX = 0x18D05B : B005E4
KM  (pinned)     EDX:EAX = 0x186529 : B8A004E0   (KERNEMUL_RDTSC_VALUE)
```

Three chunks later the dispatch differs.  LWK has no RDTSC emulation, so each
LWK trace reads a different TSC; this is also why LWK traces are not
reproducible.  Kernemul is deterministic here (two independent runs produced
the same chunk-165 `flow64 = 0x557C509B96038B38`).

### The RDTSC hypothesis was tested and is WRONG

`LWK_RDTSC_PIN=0x186529B8A004E0` was implemented in the harness (rewrite
`RAX/RDX` after a traced `0F 31`, before the guest resumes) and a full
F4-skip stream was regenerated (`/tmp/opencode/cmp/pin.lchunk`,
`pin.rktrace`).  The pin fired four times
(`0x5A536`, `0xDECA3`, `0xE0E7B`, `0x29ED7A`) and the comparison **still
diverges at chunk 165, at the same instruction, with the same targets**
(`0xA593F4` apart, LWK `0xD59863` vs Kernemul `0x30046F`).  So the handler
choice is **not** seeded by the RDTSC value; pinning is still worth keeping
(it makes LWK traces reproducible), but it does not explain this divergence.

What the step dump actually shows (mixing only registers the Kernemul dump
prints: `rcx rdi rax rbx rbp rsp r8 r9 rflags`):

- At step 915 (RVA `0x1658F17`) both sides hold the **same** table entry
  `rax = 0x14030046F` — a *preferred-base* pointer (`0x140000000 + 0x30046F`).
- At step 917 the first *value* divergence appears, right after
  `mov rax,[rsp+rax+0x4A0]` with `rax = 0xB0` on both sides: the slot holds
  `0x2ABA93E073ED4779` (LWK) vs `0x7FACBBE173ED4679` (Kernemul).  That is a
  runtime-built table in the VM context, not file content.
- At step 3535 Kernemul holds the image delta in `rcx`
  (`0xFFFFF7FEC19D2000`) where LWK holds `0` (LWK is loaded at its preferred
  base), and the next instructions add it to a preferred-base pointer.  So the
  packer rebases its own dispatch table by `delta = base - preferred`.
- Kernemul's final target `0xFFFFF80001CD246F` is exactly
  `0x14030046F + delta`; LWK's target `0x140D59863` is `0x14030046F + 0xA593F4`.
  Both interpret the table, but they end up with different RVAs.

Next candidate: make both runtimes use the **same image base** (Kernemul at the
PE `ImageBase` `0x140000000`, or LWK at Kernemul's base).  With `delta = 0` on
both sides the packer's rebasing arithmetic is identical and the table entry
cannot diverge for that reason.  That is a runtime decision, not a normalization.

### Constraints found while setting up the base experiment

- **The Windows HTRACE cannot arbitrate this site.** `real-800k.htrace` has
  800,000 records whose RVA range is `0x2CB1FEF..0x32C2EF0` — 100% `.riot1`
  (the packer's first phase).  It never reaches `.grfn1` `0x1658F17`, so it has
  no equivalent of the dispatch-table slot.
- **LWK cannot load at a kernel-space base.** `LWK_IMAGE_BASE=<va>` was added to
  `src/pe/pe_loader.c` (explicit `MAP_FIXED_NOREPLACE` mapping, `fixed_base=0`
  so relocations run, and `guest_base` set to the requested base).  Setting it
  to Kernemul's `0xFFFFF800019D2000` fails: a user-space process cannot map
  above the canonical user limit (`LWK_IMAGE_BASE=0xfffff800019d2000
  unavailable (base=(nil))`).  So LWK can only use user-space bases; aligning on
  a kernel VA is impossible by construction.
- **Therefore the alignment has to happen on the Kernemul side.** `map_img` now
  accepts `KERNEMUL_IMAGE_BASE=<va>` (`KERNEMUL_IMAGE_BASE_MODULE`, default
  `target_driver`) and maps the module under test at that base through a new
  `addr_space::alloc_at` (x86 implementation in `src/emu/x86/mmu.cpp`).
  With `KERNEMUL_IMAGE_BASE=0x140000000` the driver runs at its PE `ImageBase`,
  i.e. `delta = 0`, exactly like LWK.


### Results: the base does not matter, the stack does

Three controlled experiments on the chunk-165 divergence:

1. **Image base — no effect.** Kernemul now accepts `KERNEMUL_IMAGE_BASE=<va>`
   (`KERNEMUL_IMAGE_BASE_MODULE`, default `target_driver`; new
   `addr_space::alloc_at`).  A full F4-skip run with
   `KERNEMUL_IMAGE_BASE=0x140000000` (the PE `ImageBase`, `delta = 0`) produced
   **47,604/47,604 chunks with a flow64 identical** to the run at
   `0xFFFFF800019D2000` (`delta != 0`), including chunk 165.  So the packer's
   dispatch does **not** depend on the image base or on the delta, and the
   earlier `rcx = delta` observation was data it never used for selection.
   (The Windows HTRACE cannot arbitrate this either: `real-800k.htrace` has
   800,000 records with RVA range `0x2CB1FEF..0x32C2EF0`, i.e. 100% `.riot1`;
   it never reaches `.grfn1 0x1658F17`.)
2. **RDTSC — no effect** (`LWK_RDTSC_PIN`, see above).
3. **Stack address — yes.** Re-running LWK with
   `LWK_STACK_BASE=0x500000000000` (instead of `0x600000000000`) keeps chunks
   0..174 identical and moves the first flow difference to **chunk 175**
   (`0x206E3A5`), where the default stack still matches Kernemul.  So the VM's
   dispatch is keyed on the **stack address**, which is why the divergent value
   appears in a runtime-built table (`[rsp+0xB0+0x4A0]`, step 917) rather than
   in file content.

The step-165 registers confirm that reading: at step 853 LWK holds
`0xFFFF9FFFFF80270F` where Kernemul holds `0x7FFFB3297EF`, and each is the
complement of **its own** stack pointer (`0x600000007FD8F0` vs
`0xFFFFF80004CD6810`).  The packer hashes the stack pointer into its VM state,
so two runtimes with different stacks derive different (both valid) dispatch
tables.

**Consequence.** LWK is a user-space process and cannot bind either the image
or the guest stack to a kernel-space VA (`LWK_IMAGE_BASE=0xFFFFF800019D2000`
→ `unavailable`; `LWK_STACK_BASE=0xFFFFF80004CD0000` →
`GUEST_STACK_MAP_FAILED ... Cannot allocate memory`), while a real kernel driver
runs with exactly such addresses.  Kernelemul can, because it owns its address
space.  Therefore:

- byte-exact FLOW equality in `.grfn1` is **not** attainable by matching the
  environment while LWK's guest VAs remain host VAs;
- `.riot1` and `.text`/CRT remain byte-comparable (they were aligned to 130M
  steps);
- `.grfn1` has to be compared **semantically** (state at frame boundaries,
  memory effects, the C365 selector) unless LWK's hybrid mode stops binding
  guest VAs to host VAs for the image and the stack — which is the real "gap"
  this divergence exposed.

## CTRL_TARGETS on the real F4-skip comparison (2026-11-16)

Streams: `ctrl.lchunk` (LWK, 700k steps, CTRL=1 LOG=64) vs `ctrl.kchunk`
(Kernemul, same pairs/oracle, stop at kept 700k).

- Without region filtering: first CTRL mismatch at **chunk 156**, transfer #3
  at RVA `0x294DEE`, both targets class *pool*
  (`0xFFFFF80010942F10` vs `0xFFFFF80000918DC0`) →
  `ENVIRONMENT_TARGET` (import/pool placement, not code).
- Ignoring the kernel placement range (`--*-ctrl-ignore-region
  0xFFFFF80000000000:0x100000000`, which only filters non-image targets):

```text
Compared: 166   Aligned (domain-normalized): 165
First mismatch: chunk 165   CTRL MISMATCH   CODE_TARGET_DIVERGENCE
transfer #6  rip=0x165933C
  LWK  target=0x140D59863 (rva 0xD59863)
  KE   target=0xFFFFF80001CD246F (rva 0x30046F)
last equal anchor: chunk 164 (0x21688A6)
```

That is the known `jmp rax` divergence, now classified as a **code** target
divergence (both sides jump to a module RVA) instead of being buried under the
raw environmental differences at chunk 0. The domain answers "em que chunk
começa a ficar errado" in behavioural terms: **165**, with chunk 156 being pure
placement noise.

## 2026-11-19: LWK × KE em 1M — taxonomia das diferenças de valor

Comparação: `out/uni8/lwk.lchunk` (LWK, `LWK_DETERMINISM=1` +
`LWK_RDTSC_PIN=0x186529B8A004E0`) contra `out/uni7/ke.kchunk` (KE a partir de
`kernemul/run-lwkernel/` — **o mesmo ntoskrnl.exe**, `KERNEMUL_DETERMINISM=1`,
`KERNEMUL_RDTSC_VALUE` igual, `KERNEMUL_IMAGE_BASE=0x140000000`,
`KERNEMUL_STACK_BASE=0x6000007EE000`), 3904 chunks.

### Progressão medida

| configuração | `flow` | `writes_sym` |
|---|---:|---:|
| entry scrub apenas | 3904 | 2173 (55,7%) |
| + decoder completo (SSE, push/pop [mem]) + classe única | 3904 | 2176 |
| + KE inicia thread de kernel com IF=1 | 3904 | 2277 |
| + pilha pinada na mesma base | 3904 | 2955 |
| + topo de pilha igual | 3904 | 3028 |
| + entrada sem registrador sujo (`dc4214a`) | 3904 | 3041 |
| **+ mesmo kernel nos dois lados** | **3904** | **3284 (84,1%)** |

O pulo de 3041 para 3284 mostra que boa parte do resíduo era **kernel
diferente**: os runs do KE estavam usando `fs_x86_64/` (ntoskrnl `0dde8a85`)
quando o LWK roda `e42eb072`.  Endereços de globais do kernel apareciam com
RVAs distintos (`NonPagedPoolLock` em `0xD23888` vs `0xFCA5C8`).

### Taxonomia do primeiro write divergente (863 → 620 chunks)

| classe | chunks | causa medida |
|---|---:|---|
| escalar grande/médio | 564 | valor ofuscado pelo packer a partir de endereço |
| escalar pequeno | 43 | flags (PF/AF) e tamanhos derivados de endereço |
| `class_6_vs_2` | 6 | fila do `KPCR.LockArray`: LWK `KPCR+0x7F0`, KE aloca no pool (`0xFFFFF800019DA000`) |
| `module_payload` | 3 | ponteiro de dispatch (`.grfn1` vs `.riot1`) vindo do estado da VM |
| `class_7_vs_0`, `class_2_vs_4`, `class_8_vs_0` | 4 | valor ofuscado / objeto distinto |

### Chunk 2 (primeiro divergente): não é bug

RVA `0x3284E74`.  A primeira diferença é `0x1000` (LWK) vs `0x20000` (KE) em
`[rsp+0x190]`, produzida por:

```text
0x3285246  mov rdi,[rsp+0x1c8]   ; DriverObject
0x328524e  mov rdx,rdi
0x3285251  not rdx
0x3285254  mov rsi,[rsp+0x290]   ; RegistryPath
0x3285259  mov rcx,rsi
0x328525c  not rcx
0x3285262  mov r10,rsi
0x3285265  and r10,rdx           ; RegistryPath & ~DriverObject
0x3285268  mov [rsp+0x190],r10
```

É o packer misturando os **dois argumentos do DriverEntry**; como cada runtime
constrói esses objetos em endereços próprios (`0xFFFF9000…` vs
`0xFFFFF800019D…`), o E lógico sai diferente por construção.

### Bugs de harness encontrados por esta análise

1. `rep movs/stos` sem contabilização (a chamada não existia) — `d6b6447`.
2. Stores SSE e `push/pop [mem]` fora do log — `63a0c44` / `c541fea`.
3. `r10` sujo na entrada do guest (endereço de entrada e depois `rsp`) —
   `dc4214a`.
4. `KPCR.LockArray` do LWK apontando para um RVA obsoleto (`0xD23880`) em vez
   de `nt!NonPagedPoolLock` (`0xFCA5C8`) — default corrigido em
   `include/nt/guest_address_profile.h` (`LWK_NT_GS_FIELD_RVA` continua como
   override).

### O que falta para 100%

Só o **layout de objetos/pool**: enquanto o LWK alocar em `0xFFFF9000…`/`0x7000…`
e o KE em `0xFFFFF80001…`, todo valor que o packer deriva desses ponteiros
difere.  Não é corrigível por regra de classificação; exigiria mover as
alocações de um dos dois runtimes.

### A familia dominante: RSP de entrada diferente (corrigido por ambiente)

`FATO` — depois de alinhar kernel/TSC/base de pilha, o `rsp` nos boundaries
ainda diferia por **exatamente `0xE0` em todos os 3904 chunks** (medido nos
`regs` dos checkpoints: `LWK 0x6000007FD728` vs `KE 0x6000007FD648`, e assim
por diante até o fim).  A causa é a profundidade do frame inicial: o harness do
LWK escreve 5 qwords (`top-0x28`), o startup do KE empilha `0x9B8`.

Consequência: todo valor que o packer deriva de `rsp` (offsets, paridade das
flags PF/AF/SF, tamanhos) sai deslocado — era a família `scalar_small` (43
chunks) mais parte da `scalar_other`.

`REGRA` — alinhar o **RSP inicial**, não só a base:

```text
LWK: topo da pilha = 0x6000007FE000, entrada em top-0x28  (fixo no harness)
KE : KERNEMUL_STACK_BASE = <topo> - 0x9B8 + 0x28 - 0x...  -> 0x6000007EE0E0
     (a base pode ser desalinhada; o mapeamento arredonda a página)
```

Verificação: `rsp` nos 3904 boundaries com delta **0**.

`FATO` — **não** funciona forçar o RSP do lado do LWK
(`LWK_STACK_ENTRY_PAD`, tentativa revertida): o trampolim de clean-stack do
harness depende de `top-0x28` e o alvo passa a falhar em `0xC0000005` no
primeiro chunk.  O ajuste tem de ser na base do KE.

| configuração | `flow` | `writes_sym` | chunks divergentes |
|---|---:|---:|---:|
| mesmo kernel, mesma base de pilha | 3904 | 3284 (84,1%) | 620 |
| **+ mesmo RSP inicial (`0x6000007EE0E0`)** | **3904** | **3405 (87,2%)** | **499** |

Taxonomia depois do alinhamento de RSP:

```text
scalar_other    475   valor ofuscado a partir de ponteiro de objeto/pool
class_6_vs_2     11   fila do KPCR (LWK KPCR+0x7F0 vs KE no pool)
scalar_small      9   (era 43)
class_7_vs_0      3
class_2_vs_4      1
```

Ou seja: a família "flags/offsets derivados de RSP" foi eliminada; o que resta
é a família "valor derivado de ponteiro de **objeto**", que só fecha alinhando
o alocador de objetos (`0xFFFF9000…`/`0x7000…` do LWK vs `0xFFFFF800019D…` do
KE).

### Janela de 3M: o chunk 9281 deixou de divergir (2026-11-20)

Par completo em `out/deep3m2/` (LWK 2.998.370 passos; KE para no dump de 3M),
**11.710 chunks**, mesmo kernel/TSC/pilha/RSP e regras completas.

| métrica | valor |
|---|---:|
| `flow` | **11.710 / 11.710 (100%)** |
| `writes_sym` | 10.237 (87,4%) |
| divergência 0–3903 | 12,8% |
| divergência 3904–11709 | 12,5% |

`FATO` — o **chunk 9281** (seletor de modo do `memcpy`, `r12 = X mod 6`), que
era o primeiro divergente na captura antiga de 14M, agora casa em `flow` e
`writes` (`writes_block` 0/0 nos dois lados).  Ele era consequência do kernel
diferente, não do driver.

`FATO` — a taxa de divergência **não cresce** ao avançar (12,8% → 12,5%): não
aparece família nova mais fundo.  O primeiro divergente depois de 3904 é o
chunk 3913 (RVA `0x2DBEC87`), um valor ofuscado a partir de pilha
(`0x7FFE…` vs `0x7FFF…`, Δ `0x100000`).

`MEDIÇÃO` (custo por passo, mesmo ambiente):

| runtime | passos | parede | por passo |
|---|---:|---:|---:|
| Kernemul | 3.000.000 | 10,78 s | 3,6 µs |
| LWK | 200.000 | 4,10 s | 20,5 µs |

O LWK paga um trap por instrução (single-step); o KE roda Unicorn com hook.  O
par de 3M inteiro leva ~70 s.

### 2026-11-20: 99,1% — tempo, base do kernel e fila do lock

Depois do RSP, o resíduo (499 chunks em 1M) foi decomposto pelos **deltas** dos
valores divergentes, não por inspeção:

```text
delta = +3.600.000 (0x36EE80)  em 260 chunks   uptime do KUSER difere em 1 hora
delta = -0x10000000            em 152 chunks   base do kernel (LWK +0x10000000)
                              em valor mascarado/deslocado
```

Causa 1: `LWK_DETERMINISM=1` usa **1 hora** de uptime
(`tick_base_ms = 3600000`); o Kernemul começa com uptime 0.  Perfil
`tests/profiles/determinism-ke.json` (uptime 0, mesmo
`system_time_base_100ns`, mesmo incremento).

Causa 2: o kernel do LWK estava em `0xFFFFF80010000000` e o do KE em
`0xFFFFF80000000000`.  Valores derivados que **mascaram/deslocam** o ponteiro
(em vez de guardá-lo inteiro) carregam a base e viram escalares diferentes.  O
harness aceita `LWK_NT_GUEST_BASE`/`LWK_KPCR_GUEST_BASE`; alinhando kernel e
KPCR ao layout do KE, 152 chunks fecham.

Causa 3 (residual): a fila do `KPCR.LockArray` — LWK em `KPCR+0x7F0`, KE no
pool (`0xFFFFF800019DA000`).  `LWK_GS_LOCK_QUEUE_OFFSET=0x8E80` coloca a fila
no mesmo endereço.

| configuração | `flow` | `writes_sym` |
|---|---:|---:|
| kernel/base/RSP alinhados | 3904 | 3405 (87,2%) |
| + perfil de tempo (uptime 0) | 3904 | 3693 (94,6%) |
| + base de kernel/KPCR iguais | 3904 | 3853 (98,7%) |
| + fila do lock no mesmo endereço | **3904** | **3869 (99,1%)** |

Sobram **35 chunks**, todos de valor derivado dos objetos de argumento do
`DriverEntry` (chunk 2: `RegistryPath & ~DriverObject`), de 3 valores ofuscados
de pilha e de 1 identidade de objeto — nenhum de fluxo.

Receita final (todas as variáveis):

```text
kernel     mesmo ntoskrnl.exe (kernemul/run-lwkernel)
módulo     LWK_CHUNK_BASE = KERNEMUL_IMAGE_BASE = 0x140000000
kernel va  LWK_NT_GUEST_BASE = 0xFFFFF80000000000
KPCR       LWK_KPCR_GUEST_BASE = 0xFFFFF800019D1000
lock queue LWK_GS_LOCK_QUEUE_OFFSET = 0x8E80
pilha      LWK topo 0x6000007FE000  |  KERNEMUL_STACK_BASE = 0x6000007EE0E0
tempo      LWK_DETERMINISM_PROFILE=tests/profiles/determinism-ke.json
           LWK_RDTSC_PIN = KERNEMUL_RDTSC_VALUE = 0x186529B8A004E0
           LWK_DETERMINISM=1 / KERNEMUL_DETERMINISM=1
regras     classe 2 única para memória privada (pilha, pool, objetos, KPCR)
```

### 2026-11-20: janela de 12M com a receita final — 99,9%

Par `out/deep12m2/lwk.lchunk` (LWK, 11.992.482 passos, receita completa) contra
`out/deep12m/ke.kchunk` (mesmo kernel/base de pilha), **46.838 chunks**:

| métrica | valor |
|---|---:|
| `flow` | **46.838 / 46.838 (100%)** |
| `writes_sym` | **46.803 / 46.838 (99,9%)** |
| divergentes < 3904 | 35 |
| divergentes 3904–11709 | **0** |
| divergentes ≥ 11710 | **0** |

`FATO` — os 35 chunk divergentes estão todos entre o chunk 2 e o 2746; **do
chunk 2747 ao 46838 (44.092 chunks, ~11,3M instruções) os dois runtimes
escrevem exatamente os mesmos valores**.  A composição dos 35:

```text
scalar_other   24   valores derivados dos objetos de argumento (chunk 2 =
                    RegistryPath & ~DriverObject) e tamanhos/offsets
scalar_small    7   flags/tamanhos pequenos
class_7_vs_0    3   valor ofuscado de pilha
class_2_vs_4    1   identidade de objeto (arena do LWK vs global do kernel no KE)
```

IDs: 2, 3, 5, 7, 73, 2428, 2429, 2445, 2490, 2492, 2495, 2499, 2500, 2501,
2504, 2505, 2508, 2512, 2524, 2526, 2529, 2549, 2676, 2681, 2682, 2685, 2690,
2692, 2693, 2727, 2734, 2740, 2744, 2745, 2746.

`CONCLUSÃO` — com o ambiente alinhado (kernel, TSC, relógio, base de módulo,
base/topo/RSP de pilha, base de kernel/KPCR, fila do lock e uma classe privada
única), LWK e Kernemul são indistinguíveis por domínio de checkpoint em 12M de
passos, exceto por 35 chunks iniciais cujos valores vêm dos objetos de
argumento do `DriverEntry`, que cada harness constrói com tamanhos/layouts
próprios.

### 2026-11-21: janela de 24M — primeira divergência nova no chunk 59531

Par `out/deep24m/` (LWK 23.975.712 passos; KE para no dump de 24M),
**93.593 chunks**:

| métrica | valor |
|---|---:|
| `flow` | **93.593 / 93.593 (100%)** |
| `writes_sym` | 91.729 (98,01%) |
| < 3904 | 35 (0,90%) |
| 3904–11709 | **0** |
| 11710–46837 | **0** |
| ≥ 46838 | **1.829 (3,91%)** |

`FATO` — a primeira divergência de valor depois de 12M está no **chunk 59531**
(passo 15.239.996 no contador do emissor; 15.236.132 no `LWK_STACK_WATCH_EA`),
num slot de pilha (`0x60000007FD760`):

```text
LWK  0x346        KE  0x246        delta = 0x100
(chunk 59532: 0x302 vs 0x202, mesmo delta)
```

`FATO` — o escritor é código guest em RVA **`0x31845F0`**
(`[STACK_WATCH] step=15236132 ... prev_rip=0x1431845F0`), e o valor tem forma de
*tamanho* (838 vs 582 bytes).  Nada de fluxo muda.

`FATO` — dos 1.829 chunks novos, só 2 são esse tamanho; os outros 1.827 são
cascata e aparecem a partir do **chunk 86.474** (~22,1M), com densidade ~18% até
o fim da janela (valores ofuscados do estado da VM; `flow` continua igual).

`PRÓXIMO` — atribuir o `+0x100`: instrumentar as chamadas de stub com o passo
(`[GUEST_API_EXEC] step=...`) e comparar os retornos dos dois lados na janela
15,23M–15,24M; o valor tem cara de tamanho devolvido por API (arquivo/
registro/buffer) ou de constante de cabeçalho somada a ele.

### O que são as 1.829 divergências novas (detalhe)

`FATO` — não são 1.829 causas: a primeira diferença (a store mais cedo que
difere em cada chunk) cai em **140 slots** de pilha, com três dominantes:

```text
0x60000007FD6B0  572 chunks
0x60000007FD800  225
0x60000007FD628  203
0x60000007FD5C0   66
0x60000007FD410   65
```

`FATO` — por valor, 1.733 dos 1.829 deltas são "grandes" (estado ofuscado da
VM); os demais são 67× `11459`, 4× `8`, 3× `256`, e alguns poucos pequenos.

`FATO` — no tempo: 2 chunks em 59.531–59.532 (passo 15.239.996), nada até
86.474 (passo 22.137.344) e daí 1.827 chunks espalhados até 93.586
(passo 23.958.016), com início em RVAs de 0x2C9C699 a 0x32A27F4.

### A raiz: o bit TF do tracer chega ao guest

`FATO` (com `LWK_REGDUMP_RVA`, novo instrumento) — no store que origina a
divergência (RVA `0x31845F0`, passo 15.236.131):

```text
rflags (físico) = 0x346     rbx = 0x346     guest_flags (imagem do harness) = 0x246
```

`0x346 ^ 0x246 = 0x100` = **TF**.  Ou seja: o packer guardou na pilha uma
imagem de flags que é *exatamente* o RFLAGS físico — com o TF que o tracer usa
para single-step — enquanto a imagem guest-visible que o harness mantém está
correta (`0x246`, idêntica ao KE).  O guest obteve as flags por um caminho que
não passa pelo `pushfq` virtualizado (o mesmo tipo de vazamento de estado do
tracer já corrigido em §8.11 para os registradores de entrada).

`CONSEQUÊNCIA` — os dois chunks de 15,24M guardam `0x346` em vez de `0x246`; a
partir do passo 22,1M a VM passa a *usar* esse campo (hash/derivação do estado)
e o bit se espalha pelos slots derivados — daí 1.827 chunks depois, sempre em
valor, nunca em fluxo.

`PRÓXIMO` — instrumentar o `virtualize_pushfq`/`popfq` na janela
15,235.000–15,237.000 e qualquer cópia de flags para memória do guest; a
correção é mascarar TF em *toda* imagem de flags observável pelo guest, não só
na `pushfq` (o valor de referência é o `guest_flags`, que já está certo).

### O mecanismo do vazamento de TF (medido passo a passo)

Com `LWK_STEPDUMP_FROM/TO` (novo: dump por passo com opcode e 16 GPRs) na janela
15.236.000–15.236.140:

```text
step 15236085  rva=0x2D54E45  4C8B7C2478 6641813F4D5A   mov r15,[rsp+0x78]; cmp word [r15],0x5A4D
step 15236087  rva=0x2D54E50  9C 8F8424D0000000              pushfq; pop [rsp+0xD0]
step 15236106  rva=0x3184572  488B5C0C18                     mov rbx,[rsp+rcx+0x18]
step 15236131  rva=0x31845F0  4A895C0418                     mov [rsp+rax+0x18],rbx
```

Isto é a checagem anti-tamper do próprio PE (`MZ`), que **guarda as flags do
`cmp` no estado da VM**.  No passo 15.236.131:

```text
rflags físico = 0x346   rbx = 0x346   guest_flags (imagem do harness) = 0x246
```

`FATO` — o caminho real é o *thunk* de flags do próprio packer, não o `cmp`
acima.  Desmontando a seção (`.riot1`, plaintext nesse trecho):

```text
0x2D1C9C0  9C                     pushfq
0x2D1C9C1  8F 84 24 B8 01 00 00   pop qword [rsp+0x1B8]
0x2D1C9D4  FF 74 24 40            push qword [rsp+0x40]   ; flags salvas antes
0x2D1C9D8  9D                     popfq                   ; restaura
0x2D1C9E8  9C 8F 84 24 A0 01 00 00  pushfq; pop [rsp+0x1A0]
```

O audit do harness registra a promoção em `0x2D1C9D9`
(`reason=guest_restore old=0x246 new=0x346 physical=0x346 tracer_mask=0x100`),
e o slot `0x7FD760` não aparece em nenhum `[FLAGS_SLOT_ORIGIN]`: o valor
restaurado já estava na memória do packer, com TF.

`TENTATIVA` — `LWK_POPFQ_VIRTUALIZE=1` **não** é correção: pular a instrução muda
o fluxo do anti-trace (59.610 chunks alinhados por RVA, só 10,79% iguais, 267
com `flow` diferente).  `LWK_POPFQ_OWNERSHIP=1` (fallback) também não mudou o
valor.  O que ficou: a regra de propriedade de TF passou a ser **padrão**
(`LWK_POPFQ_OWNERSHIP=0` desativa) — 1M continua `flow` 100% e `writes`
3869/3904 (99,10%), sem regressão.

`HIPÓTESE` (a confirmar) — o caminho que deveria virtualizar todo `pushfq` é
`virtualize_resume_sensitive_instruction`, chamado no resume do single-step e no
retorno de #DB; alguma dessas transições (o `cmp word [r15],0x5A4D` logo antes
sugere uma leitura de página/`#PF` na janela) resume no `pushfq` sem passar por
ele.

`TENTATIVA` — mascarar TF em `lwk_debug_flags_guest_restore` (caminho do IRET)
não mudou o valor (`0x346` continua): não é por ali.  Revertida.

`PRÓXIMO` — instrumentar "pushfq visto e não virtualizado" (opcode `0x9C` no
RIP de resume sem `virtualize_flags_instruction` bem-sucedido) com passo/RIP; a
correção é garantir que todo `pushfq` passe pela virtualização, como acontece
nos outros 27.092 casos.

### Classificação SOP: o resíduo é fidelidade de emulação do TF (não do harness)

`FATO` (log do LWK, passo 637.578, `out/deep24m/lwk.log`):

```text
[TF_POPFQ_PRE] rip=0x142D57FD0 logical_before=0x246 rsp=0x7FD658
              stack_flags=0x346 guest_tf_before=0 stack_tf=1 physical_tf=1
[FLAGS_SLOT_ORIGIN] slot=0x7FD658 writer_rip=0x142D53459 writer_kind=PUSHFQ
                    logical_flags_at_writer=0x297 ...
[GUEST_TF_0_TO_1] n=1 reason=guest_restore rip=0x142D57FD1
                  old=0x246 new=0x346 physical=0x346 tracer_mask=0x100
[GUEST_FLAGS_RESTORE] source=POPFQ rsp=0x7FD658 flags=0x346
[GUEST_DEBUG_TRAP] count=1 rip=0x142D57FD9 ... dr6=0x4000
[GUEST_DB_ENTER] trap_rip=0x142D57FD9 dr6_bs=1
```

O `pushfq` salvou `0x297` (sem TF); o slot foi depois **modificado para `0x346`**
e restaurado por `popfq` → TF=1 → `#DB` com `DR6.BS`.  Isto é o **anti-trace do
próprio packer**: ele arma TF, espera o trap e inspeciona `DR6`.

`FATO` — o Kernemul remove TF por decisão de backend
(`src/emu/x86/whp.cpp:148`: *“RFLAGS.TF ... has to be kept out of every rflags
the host reads or writes”*), e o valor que ele grava em `0x31845F0` é `0x246`
(sem TF).  O LWK executa nativamente e honra TF.

`CLASSIFICAÇÃO` — não é `CODE_TARGET_DIVERGENCE` nem vazamento do harness: é
**fidelidade de emulação** (o guest arma TF e um dos runtimes o descarta).  A
regra de propriedade de TF que o harness aplica (agora padrão) continua correta
para o *tracer*, mas não muda este caso, porque aqui o TF é do guest.

`CONSEQUÊNCIA` — 2 chunks em 15,24M guardam `0x346` vs `0x246` e, quando a VM
passa a usar esse campo (22,1M), 1.827 chunks derivam em valor; `flow` segue
100% porque o `#DB` é entregue dos dois lados.

`PRÓXIMO` (lado KE, por SOP) — janela no passo equivalente (~638k) para achar
onde o Kernemul descarta o TF do guest (`popfq` do unicorn vs emulação própria)
e decidir: honrar TF (fidelidade) ou registrar a diferença como limitação
conhecida do backend.

### CORREÇÃO (2026-11-23): o `0x346` era nosso, não do guest

A classificação acima está **SUPERSEDIDA**.  A janela no passo do fault mostrou
o elo que faltava, e ele é um vazamento do harness:

`FATO` (RKTRACE `stackwatch-1m.rktrace`, registros 637.578–637.583):

```text
seq 637579 rva=0x2D14BDC  popfq; mov rax,[rsp+0x1E0]; cmp word [rax],0x5A4D; pushfq
seq 637580 rva=0x2D14BE5  cmp word [rax],0x5A4D   <- SEGV, si_addr=0xFFFFF80000000000
seq 637582 rva=0x2D14BEA  pushfq                  <- retomada do fault, raw=0x10346
seq 637583 rva=0x2D14BEB  pop qword [rsp+0xF8]    <- grava 0x346 no slot da VM
```

O `cmp` falha, `emulate_guest_memory_fault()` o emula e retoma em `0x2D14BEA`,
que é um `pushfq`.  O caminho de retomada do **SIGSEGV** não passava por
`virtualize_resume_sensitive_instruction()` (só o caminho do SIGTRAP passava),
então esse `pushfq` executava **nativo** e empilhava o RFLAGS físico com o TF do
tracer (`0x346`).  O `pop [rsp+0xF8]` seguinte guardava essa imagem no estado
spilled do packer; 22M depois a cascata a consumia.

`CORREÇÃO` (`tests/test_target_driver_entry_experimental.c`):

1. a retomada de fault emulado passa a chamar
   `virtualize_resume_sensitive_instruction(ctx)` antes de emitir o PRE, então
   um `pushfq`/`popfq` no RIP de retomada é virtualizado como no caminho de trap;
2. `virtualize_resume_sensitive_instruction()` observa primeiro os flags físicos
   (`observe_guest_debug_flags`) para que a imagem do `pushfq` venha do estado
   já atualizado pela instrução emulada (o `cmp`), e não um passo atrasado.

`MEDIDO`:

```text
645k, LWK_WRITE_RIP:  stores na pilha carregando TF = 0   (antes: 4)
                      pushfq em 0x2D14BEA materializa 0x246 (antes: nativo 0x346)
1M   (KE out/uni10):  flow 3904/3904 = 100%   writes 3874/3904 = 99,23%
                      (antes deste patch: 3869/3904 = 99,10%)
3M   (KE out/deep3m): flow 11710/11710 = 100% writes 11680/11710 = 99,74%
                      (receita antiga: 87,4%)
no-single-step 1M:    crashed=0
```

`RESÍDUO` — os 30 chunks restantes são a família já documentada em
`docs/lwk_ke_alignment.md §8.11` (ponteiro de pilha/entrada diferindo por 8,
`0xFFFFF80000FCA5D0` vs `0xFFFFF80000FCA5C8`); histograma de XOR dos valores
divergentes não tem nenhum caso com forma de TF (`0x100`).

### Rede de segurança (sempre ativa): `scrub_tracer_tf_from_native_pushfq`

Além de consertar o caminho, o harness agora **não depende** de nenhum caminho
estar correto: a cada trap, se a instrução que acabou de aposentar foi um
`pushfq` nativo e o TF físico é do tracer (o guest não o possui), o bit TF é
removido **no próprio slot da pilha** (`observe_guest_debug_flags` →
`scrub_tracer_tf_from_native_pushfq`).  O evento é contado e reportado como
`[PUSHFQ_TF_SCRUB]`; num run saudável a contagem é 0.

`MEDIDO` (A/B que isola a rede: desligar a virtualização de `pushfq` faz todo
`pushfq` executar nativo, então **só** a rede pode proteger):

```text
LWK_TRACE_HIDE_TF_PUSHFQ=0 + rede:   flow 100%, writes 3874/3904 = 99,23%
LWK_TRACE_HIDE_TF_PUSHFQ=0 sem rede: flow 100%, writes 3115/3904 = 79,79%
default (virtualização + rede):      flow 100%, writes 3874/3904 = 99,23%
                                     [PUSHFQ_TF_SCRUB] count = 0
```

Ou seja: o resultado correto não depende de acertar todos os caminhos de
retomada; se algum for esquecido, a rede remove o bit antes de ele virar estado
do guest.

### Resultado do 24M depois da correção (2026-11-23)

Run novo com a receita canônica: `out/tffix24m/lwk.lchunk` (93.670 chunks,
`steps_captured=23981668`, `driver_status=0xC000007A`, `crashed=0`), comparado
com `out/deep24m/ke.kchunk` (93.593 chunks — todo o horizonte do KE foi coberto).

```text
flow   93593/93593 = 100%
writes 91736/93593 = 98,016%   (1857 chunks divergentes)
```

`CORREÇÃO DE REGISTRO` — a atribuição anterior ("a cascata de 1.829 chunks a
partir de 86.474 é o TF") estava **errada**.  Comparando as listas antes/depois:

```text
sumiram: 2490 2492 2734 2745 2746 59531 59532
apareceram: (nenhum)
```

- `2490, 2492, 2734, 2745, 2746`: as 5 chunks que carregavam a imagem `0x346`
  no estado do packer;
- `59531, 59532`: os 2 chunks `0x346`/`0x302` vs `0x246`/`0x202` (xor = `0x100`).

Nenhuma divergência com xor `0x100` sobrou.  Os **1.827 chunks a partir de
86.474 continuam divergindo** e **não** são TF: o primeiro valor divergente é
`0x700000010040` (LWK, poço do kernel) vs `0xFFFFF800019E3000` (KE), o mesmo
objeto em bases de poço diferentes (a família de `§8.13/§8.14` de
`docs/lwk_ke_alignment.md`).  A cascata é o estado ofuscado da VM do packer
derivado desse ponteiro.

`DISTRIBUIÇÃO` dos 1.857 chunks (primeira store divergente, classe LWK→KE):

| LWK | KE | chunks |
|---|---|---:|
| pequeno/mascarado | kernel VA | 847 |
| outro | outro | 483 |
| poço (`0x7000…`) | kernel VA | 339 |
| pequeno | pequeno | 89 |
| pequeno | outro | 58 |
| outro | pequeno | 28 |
| kernel VA | kernel VA | 11 |
| GS alias (`0xFFFF9000…`) | kernel VA | 2 |

Todas abaixo de 2.747 (30 chunks) ou a partir de 86.474 (1.827); nada entre
2.747 e 86.473.

### SOP: a família de 86.474 é o endereço da alocação de pool (2026-11-23)

Ambiente pinado: mesmo kernel (`sha256 71be168d…`, LWK `[NT_KERNEL_PE]` e
`fs_x86_64/Windows/System32/ntoskrnl.exe` do KE), mesmo driver
(`md5 68735b29…`), mesmo TSC, mesma pilha, chunk `insn/256`, `9C,9D`.

`1. Janela do KE` (chunk 86.474, `first_seq=22.175.481`, 256 passos, `DUMP_REGS=1`;
`out/tffix24m/ke-dump-86474.err`, rerun `KERNEMUL_CHUNK_STOP_AFTER_DUMP=1`):

```text
seq=22175539 rva=0x2D4ACF6 op=FF542448…   call qword [rsp+0x48]      ; import stub
seq=22175540 rva=0x2D4ACFA rax=0xFFFFF800019E3000                    ; retorno
seq=22175543 rva=0x2D21D7D op=FFF0488D…   push rax                   ; EA 0x7FD8E0
seq=22175553 rva=0x2D0FB03 op=48898424D8000000  mov [rsp+0xD8],rax   ; EA 0x7FD798
```

O KE registra a origem: `ExAllocatePoolWithTag(flags=0x42, size=24832,
tag='Stub') -> 0xFFFFF800019E3000`.

`2. Lado LWK, mesma posição` (chunk 86.474, `first_rva=0x3219691` — igual ao KE;
flow do chunk idêntico):

```text
store #4 (igual)  ea=0x7FD8E8  0x142D4AD71        ; retorno do call 0x2D4ACF6
store #5 (DIFF)   ea=0x7FD8E0  0x0000700000010040 ; push rax (0x2D21D7D)
store #6 (DIFF)   ea=0x7FD798  0x0000700000010040 ; [rsp+0xD8] (0x2D0FB03)
store #7 (DIFF)   ea=0x7FD7A8  0x29 vs 0x200      ; flags derivadas
```

Origem do valor no LWK (`out/tffix24m/run.log`):

```text
guest_pointer producer=ExAllocatePoolWithTag guest=0x0000700000010000
guest_pointer producer=ExAllocatePoolWithTag guest=0x0000700000010040
guest_pointer producer=ExAllocatePoolWithTag guest=0x0000700000016140   (+0x6100)
```

`0x16140 - 0x10040 = 0x6100 = 24832`: o LWK atendeu **o mesmo pedido, do mesmo
call site, com o mesmo tamanho**; só o endereço devolvido difere.

`3. Classificação` (SOP §5):

| pergunta | resposta |
|---|---|
| sucessor muda por condição/alvo indireto? | não — `flow` do chunk (e dos 93.593) é idêntico |
| depende de flags? | não |
| flags de CPU ou sintetizadas? | nenhuma: o valor é retorno de stub |
| veio de `pushfq`/`popfq`? | não |
| distribuição de branch difere? | não há divergência de branch |

`CONDIÇÃO` — `ENVIRONMENT_TARGET` (layout/endereço de alocação), não
`CODE_TARGET_DIVERGENCE`.  O LWK devolve `0x700000010040` =
`pool_base 0x700000000000 + header 0x10000 + 0x40` da alocação anterior
(`src/nt/pool_stubs.c: kernel_pool_alloc` devolve `g_pool_next`); o KE devolve
`0xFFFFF800019E3000`, `0x582FC0` dentro da faixa de pool dele, porque o pool do
KE já consumiu `0x582FC0` em alocações anteriores (KPCR/objetos do próprio
runtime).  Todos os 1.827 chunks seguintes são o estado ofuscado da VM do packer
derivado desse ponteiro.

`PRÓXIMO (hipótese, não aplicada)` — alinhar o pool do LWK ao ponto de alocação
do KE com os knobs existentes: `LWK_POOL_GUEST_BASE=0xFFFFF80001460000` e
`LWK_POOL_HEADER_SIZE=0x582FC0` colocam a primeira alocação em
`0xFFFFF800019E2FC0` e a segunda (esta) em `0xFFFFF800019E3000`.  Exige rerun de
24M para validar e é calibração de ambiente por configuração (como pinar pilha
e TSC), não regra de comparação.

`INVÁLIDO (2026-11-25)` — este A/B foi refeito e o resultado abaixo **não se
sustenta**.  Naquele dia o cache de kernels ganhou uma entrada nova
(`182020eb…`, `current.json` atualizado às 14:05) e `LWK_NT_MODE=image` sem
`LWK_NTOSKRNL_PATH` passou a usar **outro ntoskrnl** que o do KE
(`71be168d…`).  Com o kernel pinado no arquivo do KE, o mesmo knob dá
**exatamente as 30 divergências do baseline** no 1M.  Ver a seção
"Kernel pin" abaixo.

### Kernel pin: `LWK_NT_MODE=image` não é reprodutível sozinho (2026-11-25)

`FATO` — `/root/.cache/lwk/windows/ntoskrnl/current.json` é um ponteiro móvel.
Em 2026-11-25 14:05 ele passou a apontar para
`182020eb…` (novo download); o KE e todos os artefatos de referência usam
`71be168d…`.  Sem `LWK_NTOSKRNL_PATH`, o LWK roda com outro kernel:

```text
1M  com 182020eb…: 445 chunks divergentes
1M  com 71be168d… (LWK_NTOSKRNL_PATH=fs_x86_64/.../ntoskrnl.exe do KE): 30
24M com 182020eb…: 25.367 divergentes (72,896%)
```

A primeira divergência é `[ntoskrnl+0x1B4]` (Size do diretório de export):
`0x1B9B4` no kernel novo vs `0x1B999` no de referência.  `REGRA` — toda
comparação LWK×KE deve exportar
`LWK_NTOSKRNL_PATH=/root/workplace/kernemul/run-lwkernel/fs_x86_64/Windows/System32/ntoskrnl.exe`
(e conferir o `sha256` contra o `fs_x86_64` do KE).  Sem isso, o resultado mede
a diferença entre kernels, não entre runtimes.

`MEDIDO` (1M, kernel pinado): baseline 30 diffs; knob de pool 30 diffs (idêntico);
`pc_value_delta=0` 30 diffs (idêntico) — o Δ=8 dos 24 chunks não vem do PcValue.

### Knob de pool com kernel pinado: +5 chunks, e o que sobra em 86.474 (2026-11-25)

`out/poolpin24m` (24M, `LWK_NTOSKRNL_PATH` pinado em `71be168d…`,
`LWK_POOL_GUEST_BASE=0xFFFFF80001460000`, `LWK_POOL_HEADER_SIZE=0x582FC0`):

```text
flow 93.593/93.593 = 100%   writes 91.741/93.593 = 98,021%
1852 chunks divergentes (baseline: 1857); sumiram 86480, 87323, 87349, 87374, 87385
1M: 30 diffs, idêntico ao baseline
```

`FATO` — com o knob, as duas stores do ponteiro no chunk 86.474 passam a bater
(`0x7FD8E0` e `0x7FD798` = `0xFFFFF800019E3000`, igual ao KE).  O que continua
divergindo no mesmo chunk é o estado do packer em volta da chamada:

```text
ea=0x7FD7A8  LWK=0x29            KE=0x200
ea=0x7FD7F0  LWK=0x142D4ACFA     KE=0x0000000000006100    ; retorno do call vs size
ea=0x7FD778  LWK=0x0             KE=0x0000000062757453    ; "Stub" (tag)
ea=0x7FD870  LWK=0xD             KE=0x78C0A42A6A945CCE
```

`LEITURA` — o KE guarda na VM o **size (0x6100)** e o **tag 'Stub'** da chamada;
o LWK guarda no mesmo slot o **endereço de retorno** (`0x142D4ACFA`, logo após o
`call [rsp+0x48]` em `0x2D4ACF6`).  O KE não escreve header de pool na memória
(`win_pool::allocate` é bookkeeping host-side), então a diferença é o **estado
de registradores/pilha em volta do stub de import**, não o alocador.

`PRÓXIMO` — a família de 86.474 é o contrato de chamada do stub de import
(argumentos e retorno preservados no estado da VM do packer), com o ponteiro de
pool já alinhado.  O knob fica fora da receita canônica (ganho de 5 chunks).

### Sonda pós-24M com ignore-pairs: não comparável (2026-11-25)

Para ver o fluxo depois dos 24M, LWK e KE foram rodados com os três pares
documentados (`0x142D4AFA9:0x142CCBBDA`, `0x142D40488:0x142D1A7DE`,
`0x142DBE18D:0x142CC3D75`) e `KERNEMUL_TRACE_PAIR_MAX=0`:

```text
LWK (out/post24m): 3.903 chunks, 998.974 passos, para no orçamento de
                   eventos ([TRACE_EVENT_LIMIT] events=1000000); o status
                   0xC000007A vem da continuação nativa, não do trace
KE  (out/post24m/ke2): 1.471.217 chunks (~376M instruções),
                   status=0xC0000022
compare: FLOW alinhado em 2.757 chunks, diverge no 2.757 (RVA 0x3058898)
```

`FATO` — o KE cortava o par frame-14 com o default `PAIR_MAX=8.388.608`
("did not reach its exit after 8388609 steps; resuming"); com `PAIR_MAX=0` ele
vai até o exit.  Mesmo assim o stream do KE tem ~376M instruções fora dos
pares, contra 999k do LWK.

`CAUSA` — nos trechos ignorados o LWK roda com TF off: sem trap não há pin de
RDTSC nem virtualização de `pushfq`, e o packer (que é anti-trace) muda o
caminho.  O stream deixa de ser o mesmo fluxo; a sonda "só pra ver" mostra que o
LWK chega ao retorno, mas não serve para comparar o terminal.

`CONSEQUÊNCIA` — comparar o fluxo de terminal exige TF ligado do começo ao fim:
~398M passos single-step (≈5h a 47s/1M).  Esse é o custo, não um bug.

### O custo real do terminal (2026-11-26)

`out/full/ke`: KE completo sem pares = **1.554.912 chunks / ~398M instruções**,
`status=0xC0000022`.  Os três pares de ignore documentados cobrem ~22M
instruções (os loops anti-trace); o resto (~376M) é o trabalho funcional do
packer e **não é loop**, então nenhum par `start:exit` o pula.

`FATO` — `LWK_TRACE_MAX_STEPS` conta *eventos* (todos os traps), não só os
passos guardados: `out/post24m` parou em `[TRACE_EVENT_LIMIT] events=1000000`
com 998.974 passos guardados; `out/ign3m` parou em `events=3000000` com
2.997.261.  O trace ainda estava dentro do packer (último RVA `0x2D9FBDD`).

`CONSEQUÊNCIA` — um par RIP não expressa "pular as primeiras N instruções":
o packer revisita os mesmos RVAs durante toda a execução, então não existe
`(start,exit)` que cubra um prefixo.  Para traçar o terminal com fidelidade
são ~376M passos single-step (~4,5h a 47s/1M).  A alternativa é a fase nativa
(que chega ao mesmo `0xC000007A`, `crashed=0`) e comparar o desfecho, não o
fluxo.
