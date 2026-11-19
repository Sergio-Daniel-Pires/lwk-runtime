# Chunk verifier domains: MEMORY, WRITES and CTRL_TARGETS

Status: **implemented** for LWK (`.lchunk`) and Kernemul (`.kchunk`).
Reference: `lwk-tools/chunk_domains.py`, `lwk-tools/chunk_checkpoint.py`,
`lwk-tools/chunk_verify.py`, `src/trace/lwk_chunk.c`,
`/tmp/opencode/kernemul/src/chunk_emitter.hpp` (patch in
`lwk-tools/patches/kernemul-cv0-cv3.patch`).

The comparator reports one independent status per domain. `UNKNOWN` is not
equality: a domain that carries no evidence is never counted as a match.

## 1. `H_MEMORY` — watched guest bytes at the chunk boundary

Both emitters can snapshot named guest regions at every chunk boundary. The
record carries `"watch": {"<name>": "<hex bytes>"}`; the header carries the
same spec as `"watch": ["<name>:<size>", ...]` (the *address* is runtime
specific, so it is not part of the profile, exactly like the CPU hash).

```text
LWK:      LWK_CHUNK_WATCH=code:0x140000000:16,stack:0x6000007FD728:32
Kernemul: KERNEMUL_CHUNK_WATCH=code:0x140000000:16,stack:0xFFFFF80004CD6648:32
```

The Kernemul form accepts a module RVA (`code:0:16`), a guest VA of its own
image, or the LWK-form absolute address (`0x140000000 + RVA`).

`chunk_checkpoint.py` hashes the snapshot with BLAKE2b-128 over sorted
`name\0bytes` pairs (`H_MEMORY`). Both file types go through the same
`KChunkReader` path, so a `.lchunk` and a `.kchunk` carrying the same bytes
produce the same digest (unit test:
`tests/test_chunk_domains.py::FileParityTests`).

On a mismatch the comparator reports **which watch name and which byte
offset** diverged:

```text
Memory (watch) divergence:
  region code offset 2 (0x2): LWK=0xD1 Kernemul=0xD0  sizes=3/3
```

### `--normalize-memory-rva`

The bytes are raw guest bytes by default. With `--normalize-memory-rva` the
snapshot is re-hashed after rebasing every **8-byte-aligned qword** whose value
lies in `[base, base + image_size)` to its RVA, using each side's own header
base. This is the same honesty rule as `chunk_normalize.py`: a match reached
this way is reported as `MATCH_NORMALIZED` (never `MATCH`) and is counted in
`aligned_normalized`, not in `aligned_checkpoints`.

An explicit image size is required (`--left-image-size` /
`--right-image-size` when the header has none); the tool refuses the flag
otherwise rather than guess a range. Scalars are never rewritten, and only
aligned qwords are considered so overlapping windows cannot make the result
order-dependent.

## 2. `H_WRITES` — ordered guest writes

This is the `H_WRITES` entry listed as "planned (CV4)" in
`docs/chunk_verifier_roadmap.md`.

```text
LWK:      LWK_CHUNK_WRITES=1        LWK_CHUNK_WRITE_LOG=64
Kernemul: KERNEMUL_CHUNK_WRITES=1   KERNEMUL_CHUNK_WRITE_LOG=64
```

Default: **off**; the emitter cost is zero when it is unset.

Each record then carries:

| Field | Meaning |
|---|---|
| `writes64` | FNV-1a 64 over the ordered writes, same style as `flow64` |
| `writes_skipped` | stores whose effective address could not be decoded |
| `wlog` | optional ordered log (`<insn_seq>:<ea>:<width>:<value>`) |
| `wlog_capped` | the chunk had more writes than the log cap allows |

The digest input per write is `(EA, width, value)` encoded as
`<Q B Q`:
`EA` is the module **RVA** when the effective address lands inside the image
and the raw guest EA otherwise. Like `H_FLOW`, which hashes `(RIP-RVA,
opcode)`, the digest is *defined* on the RVA form, so two runtimes that map the
image at different bases still produce the same `writes64` for the same image
writes.

`LWK_CHUNK_WRITE_LOG` / `KERNEMUL_CHUNK_WRITE_LOG` additionally keeps the
first N writes of every chunk (max 256) **for diagnosis only**. It is what lets
the comparator name the first divergent write:

```text
Writes (ordered) divergence:
  write #1 class=CODE_DIVERGENCE
  left  seq=0x1005 ea=0x0000000140000208 width=8 value=0x0000000000000002
  right seq=0x1005 ea=0xFFFFF80000001208 width=8 value=0x0000000000000003
```

`sequence_index` is the position in the compared log (0-based); the report
also prints the emitter's instruction sequence, the EA (raw and RVA when it is
an image address), the width and both values.

When the digest differs but the log prefix matches and the log is capped, the
status stays `MISMATCH` with an explicit "divergence is beyond the logged
prefix" reason — a capped log is never evidence of equality.

### Environment addresses

Image EAs are compared as RVAs. Stack and pool writes are compared raw: the two
runtimes place their stacks differently, so those writes are expected to
differ. When such a write is the first divergence the comparator reports

```text
Likely class: ENVIRONMENT_ADDRESS_DEPENDENT
```

instead of `TRANSIENT_WRITE` / `CODE_DIVERGENCE`, and says so in the report.
`--writes-ignore-region <guest_base>:<size>` (repeatable, plus the
`--left-writes-ignore-region` / `--right-writes-ignore-region` variants)
removes a range before the log comparison, so a stack window can be excluded
entirely. Ignore regions require the ordered log: the digest cannot subtract a
range after the fact.

### `--writes-only`

Analogous to `--flow-only`: every other domain is stripped from the
checkpoints and reported `UNKNOWN`, so the comparison stops on the first write
difference instead of on CPU state. `--flow-only` and `--writes-only` are
mutually exclusive.

## 3. Store forms the emitters decode

Deliberately a subset; every other instruction is *not* a write for this
domain:

| Opcode | Form | Width |
|---|---|---|
| `0x88 /r` | `mov r/m8, r8` | 1 |
| `0x89 /r` | `mov r/m, r` | 8 with REX.W, 2 with `0x66`, else 4 |
| `0xC7 /0` | `mov r/m, imm32` | as `0x89`; imm32 sign-extended to 64 |
| `0x50`-`0x57` | `push r64` | 8 (2 with `0x66`), EA = `RSP - width` |
| `0xE8 rel32` | `call` | 8, EA = `RSP - 8`, value = `RIP + insn_len` |

ModRM/SIB/disp8/disp32, RIP-relative operands and `0x67` address-size are
decoded; a register destination is not a store. Anything else (including
`0xC6`, `0x8F`/`pop`, `xchg`, string stores, SIMD stores, `0x66` `call rel16`)
is not hashed. A *handled* form whose EA cannot be decoded increments
`writes_skipped`, so a partial window is visible instead of silent.

The Python mirror (`chunk_domains.decode_store`) is the reference the unit
tests exercise; the C and C++ emitters implement the same table.

Observed parity (2026-11-16, `/tmp/opencode/dom/`):

- The LWK emitter and the Python mirror produce the **same** `writes64` and
  `writes_skipped` for all 5 chunks of a 20,000-step run (1,704 decoded
  writes). Replaying `.rktrace` through `chunk_domains.writes_from_steps` and
  comparing per-chunk digests found 0 mismatches.
- The C and C++ emitters agree on the first 256 write positions of chunk 0
  (`n_steps` and `flow64` equal): every `EA - RSP` offset and every width is
  identical. Values differ only where the guest register state already differs
  between the runtimes (the known `CPU_RAW` divergence).
- This parity check caught a real C/C++ bug: `(1ULL << 64) - 1` is undefined
  behaviour and produced a 0 mask for 64-bit `mov` stores; both emitters now
  special-case `width == 8`.

## 4. `H_CTRL` — ordered indirect control-transfer targets

`H_CTRL` records the targets of *indirect* control transfers.  `H_FLOW`
already hashes `(RIP-RVA, opcode)`, but it cannot distinguish "the same `jmp
rax` ran" from "the same `jmp rax` reached the same handler".  An
environment-derived value (a stack hash, a pool pointer) only becomes
*behavioural* when it is consumed by control flow; raw MEMORY/WRITES
divergence on that value is noise.  `H_CTRL` therefore reports the first
**behavioural** divergence instead of the first environment difference.

```text
LWK:      LWK_CHUNK_CTRL=1        LWK_CHUNK_CTRL_LOG=64
Kernemul: KERNEMUL_CHUNK_CTRL=1   KERNEMUL_CHUNK_CTRL_LOG=64
```

Default: **off**; the emitter cost is zero when it is unset.  `*_CTRL_LOG`
defaults to **16** (max 64) when CTRL is enabled, so the first-divergent
report works without a second knob.

| Field | Meaning |
|---|---|
| `ctargets64` | FNV-1a 64 over ordered `(ordinal, target_class, target)` |
| `ct_skipped` | undecodable indirect forms **and** unread (class 4) targets |
| `ctlog` | optional ordered log (`<ordinal>:<rip_rva>:<class>:<target>`) |
| `ctlog_capped` | the chunk had more transfers than the log cap allows |

The digest input per transfer is `(ordinal, target_class, target)` encoded as
`<QBQ`; `target` is the module **RVA** when it lies inside the image and the
raw guest value otherwise.  Like `H_FLOW`/`H_WRITES` the digest is *defined* on
the RVA form, so two runtimes that map the image at different bases produce the
same `ctargets64` for the same handler choice.

### Instruction forms the emitters decode

Deliberately a subset; every other instruction is not an indirect transfer for
this domain (`jcc rela`/`jmp rel`/`call rel` belong to `H_FLOW`):

| Opcode | Form | Target |
|---|---|---|
| `0xFF /4` | `jmp r/m64` | register value, or the qword at the ModRM/SIB/disp EA |
| `0xFF /2` | `call r/m64` | same |
| `0xC3` | `ret` | `[rsp]` |
| `0xC2 iw` | `ret imm16` | `[rsp]` |
| `0xFF /3`, `/5` | far `call`/`jmp m16:64` | **not modelled** -> `ct_skipped` |
| `0xCA`, `0xCB`, `0xCF` | `retf`/`iret` | **not modelled** -> `ct_skipped` |

ModRM/SIB/disp8/disp32, RIP-relative operands and `0x67` address-size are
decoded with the same helper the store decoder uses.  A transfer whose target
must be read from memory is recorded `class=4 (unread)` when the read fails;
it is never skipped silently and never guessed.

### Target classes

| Class | Name | Meaning |
|---|---|---|
| 0 | `image` | target is inside the module image (token = RVA) |
| 1 | `stack` | target is inside the configured stack range |
| 2 | `pool` | pool/heap/anything else (the default) |
| 3 | `thunk` | target is inside the configured thunk/other-module range |
| 4 | `unread` | the target lives in memory and could not be read |

Classes 1/3 are opt-in placement ranges, identical on both sides and checked in
the order image -> thunk -> stack -> pool:

```text
LWK_CHUNK_CTRL_STACK=<base>:<size>    KERNEMUL_CHUNK_CTRL_STACK=<base>:<size>
LWK_CHUNK_CTRL_THUNK=<base>:<size>    KERNEMUL_CHUNK_CTRL_THUNK=<base>:<size>
LWK_CHUNK_CTRL_POOL=<base>:<size>     KERNEMUL_CHUNK_CTRL_POOL=<base>:<size>
```

An unset range never matches, so without configuration every non-image target
is `pool/other` (class 2).

### First divergent transfer

```text
Ctrl (indirect targets) divergence:
  transfer #1 class=CODE_TARGET_DIVERGENCE
  left  ord=1 rip=0x0000000002CD1D52 class=0(image) target=0x0000000142D30ECC (rva 0x0000000002D30ECC)
  right ord=1 rip=0x0000000002CD1D52 class=0(image) target=0x0000000142D40A10 (rva 0x0000000002D40A10)
```

Classification of the first divergent transfer:

| Class | Meaning |
|---|---|
| `CODE_TARGET_DIVERGENCE` | both targets are module RVAs: the guest chose a different handler |
| `ENVIRONMENT_TARGET` | either side is a stack/pool/thunk placement (never rebased) |
| `UNREAD_TARGET` | a target was in guest memory and was not readable |

`likely_class` uses the same rule: an `ENVIRONMENT_TARGET` becomes
`ENVIRONMENT_ADDRESS_DEPENDENT`, anything else keeps the CTRL class name, and
a FLOW mismatch still wins because it is the coarser statement about the chunk.

### `--ctrl-only`

Analogous to `--flow-only`/`--writes-only` (mutually exclusive with them):
every other domain is stripped and reported `UNKNOWN`, so the comparison stops
on the first indirect-target difference.  This is the mode that turns "chunk 0
differs on raw stack bytes" into "chunk 165 transfers to a different handler".

### `--ctrl-ignore-region` and `--normalize-ctrl-rva`

`--ctrl-ignore-region <guest_base>:<size>` (repeatable, plus the
`--left-`/`--right-ctrl-ignore-region` variants) removes transfers whose raw
target falls in a range before the log comparison, renumbering the remaining
ordinals, so a stack/pool window can be excluded entirely.  **Image targets are
never filtered**: they are already compared as RVAs, so a raw range means a
different address on each side; only placement (non-image) targets are
eligible.  Because the emitter digest cannot subtract a range after the fact, a
filtered comparison always uses the ordered log and reports `MATCH_NORMALIZED`
(never `MATCH`), or `MISMATCH` when the log is missing/capped.

`--normalize-ctrl-rva` is the **default**: image targets are compared as RVAs
using each side's header base and image size.  `--no-normalize-ctrl-rva`
compares raw target values and therefore requires the log; a base-only
difference then surfaces as `CODE_TARGET_DIVERGENCE` by design.

## 5. Known limitations

- **Store coverage is a subset.** A chunk can match on `H_WRITES` while a
  `pop`, string store or SIMD store wrote different bytes. `H_MEMORY` (watch)
  is the persistent-state check; `H_WRITES` only covers the forms above.
- **The 15-byte opcode window is fixed**, like `flow64`. An instruction near
  the end of a mapped page can have unreadable trailing bytes; the decoder only
  consumes the bytes the form needs.
- **EA-RVA classification needs an image size.** With `LWK_CHUNK_IMAGE_SIZE` /
  `KERNEMUL_CHUNK_IMAGE_SIZE` unset, EAs stay raw, so cross-runtime image
  writes do not compare and the class is reported as `UNKNOWN`.
- **The ordered log is capped** (max 256 per chunk). The digest covers every
  write; the log covers the prefix and says when it was truncated.
- **Kernemul watch needs a live vcpu.** The `.kchunk` emitter reads guest
  bytes through the emulator; if the guest page is not readable the region is
  omitted from that record and the digest reports the remaining regions, so a
  missing region surfaces as a size/name difference on the LWK side.
- **Traces cannot rebuild any of the three domains.** `.rktrace`/`.htrace`/
  `.trace64` input has no watch snapshot, no ordered write log and no ctlog, so
  `chunk_checkpoint.py` leaves MEMORY, WRITES and CTRL `UNKNOWN`. Compare
  `.lchunk` / `.kchunk` files for these domains.
- **CTRL covers indirect transfers only.** `jcc`/`jmp rel`/`call rel` are
  `H_FLOW`'s job; `retf`/`iret`/far `call/jmp` are counted in `ct_skipped`
  instead of being guessed. A chunk can match on `H_CTRL` while a *direct*
  branch differs — that is the FLOW domain, not this one.
- **A `ret`/`jmp [mem]` target needs readable guest memory.** When the emitter
  cannot read it, the entry is recorded `class=4 (unread)` with target 0 and
  counted in `ct_skipped`; the comparator reports `UNREAD_TARGET` rather than
  comparing a guessed value. LWK reads through the guest address space (an
  unmapped page is unread, even if the host mapping exists); Kernemul reads
  through the vcpu.
- **Placement classes need configured ranges.** Without
  `*_CHUNK_CTRL_STACK/THUNK/POOL`, both emitters report every non-image target
  as `pool/other` (class 2). That is enough for `ENVIRONMENT_TARGET`
  classification, but stack and pool targets are then indistinguishable in the
  log.
- **`ctlog` is capped** (max 64 per chunk, default 16). The digest covers every
  transfer; a capped log whose prefix matches is never evidence of equality.

## 6. Ready-to-use commands

```bash
# LWK side (writes + watch + indirect targets, 64 entries of log per chunk)
GS_VARIANT=windows_minimal LWK_ADDRESS_MODE=hybrid LWK_NT_MODE=image \
LWK_TRACE_FROM_ENTRY=1 LWK_TRACE_MAX_STEPS=200000 \
LWK_CHUNK_OUT=/tmp/opencode/dom/lwk.lchunk LWK_CHUNK_KIND=insn \
LWK_CHUNK_EVERY=4096 LWK_CHUNK_IGNORE_OPCODES=9C,9D \
LWK_CHUNK_IMAGE_SIZE=0x32EE000 \
LWK_CHUNK_WATCH=code:0x140000000:16 \
LWK_CHUNK_WRITES=1 LWK_CHUNK_WRITE_LOG=64 \
LWK_CHUNK_CTRL=1 LWK_CHUNK_CTRL_LOG=64 \
LWK_CHUNK_CTRL_STACK=0x6000007F0000:0x20000 \
./build-opt/test_target_driver_entry_experimental

# Kernemul side
KERNEMUL_VCPUS=1 KERNEMUL_DETERMINISM=1 \
KERNEMUL_RDTSC_VALUE=0x186529B8A004E0 \
KERNEMUL_RIP_TRACE=1 \
KERNEMUL_CHUNK_OUT=/tmp/opencode/dom/km.kchunk KERNEMUL_CHUNK_KIND=insn \
KERNEMUL_CHUNK_EVERY=4096 KERNEMUL_CHUNK_IGNORE_OPCODES=9C,9D \
KERNEMUL_CHUNK_IMAGE_SIZE=0x32EE000 \
KERNEMUL_CHUNK_WATCH=code:0:16 \
KERNEMUL_CHUNK_WRITES=1 KERNEMUL_CHUNK_WRITE_LOG=64 \
KERNEMUL_CHUNK_CTRL=1 KERNEMUL_CHUNK_CTRL_LOG=64 \
KERNEMUL_CHUNK_CTRL_STACK=0xFFFFF80004C00000:0x200000 \
/tmp/opencode/kernemul/build-x64/kernemul target_driver.sys
```

```bash
# Compare all domains, including the three new ones.
python3.10 lwk-tools/chunk_verify.py \
  /tmp/opencode/dom/lwk.lchunk /tmp/opencode/dom/km.kchunk \
  --ignore-opcodes 9C,9D \
  --left-image-size 0x32EE000 --right-image-size 0x32EE000 \
  --writes-ignore-region 0x6000007F0000:0x20000 \
  --writes-ignore-region 0xFFFFF80004C00000:0x200000 \
  --ctrl-ignore-region 0x6000007F0000:0x20000 \
  --ctrl-ignore-region 0xFFFFF80004C00000:0x200000 \
  --save-dir out/chunk_verify/$(date +%Y-%m-%d)-domains

# Indirect targets only: the first behavioural divergence.
python3.10 lwk-tools/chunk_verify.py LEFT RIGHT --ctrl-only \
  --ctrl-ignore-region 0x6000007F0000:0x20000 \
  --ctrl-ignore-region 0xFFFFF80004C00000:0x200000

# Writes only, first divergent write:
python3.10 lwk-tools/chunk_verify.py LEFT RIGHT --writes-only

# Memory only, modulo image-base rebasing:
python3.10 lwk-tools/chunk_verify.py LEFT RIGHT \
  --normalize-memory-rva --left-image-size 0x32EE000 \
  --right-image-size 0x32EE000
```

Observed (2026-11-16, live LWK × Kernemul runs, artifacts under
`/tmp/opencode/dom/`):

- LWK 200,000-step run (`lwk-ctrl.lchunk`): 49 chunks, **220** logged indirect
  transfers, `ct_skipped=0`, every target class `image` — the packer's `jmp`
  /`call` through image tables is fully decoded by the live emitter.
- LWK 700,000 steps (`lwk-ctrl700.lchunk`) vs Kernemul (`km-ctrl.kchunk`,
  18,004 chunks):
  - the default comparison still stops at **chunk 0** on `CPU_RAW`
    (`rsp`/`rbx`/`rdi` placement) while `FLOW` and `CTRL` are `MATCH`;
  - `--ctrl-only` reports the first **behavioural** divergence at **chunk
    155**: a `jmp` at RVA `0x32C2EF0` whose pool/kernel target differs
    (`0xFFFFF800102F01F0` vs `0xFFFFF800002B44D0`), classified
    `ENVIRONMENT_TARGET`;
  - `--ctrl-only` plus per-side placement-region filters
    (`--left-ctrl-ignore-region 0xFFFFF80000000000:0x100000000 --left-ctrl-ignore-region 0xFFFF900000000000:0x10000000000 --right-ctrl-ignore-region 0xFFFFF80000000000:0x100000000`)
    aligns **171/171** compared chunks (`LEFT_EXHAUSTED`, 0 divergences).
- C<->Python parity over a synthetic chunk (digest, log strings, `ct_skipped`)
  is `lwk-tools/tests/test_chunk_ctrl.py::EmitterParityTests`.
- Real-data digest parity: replaying every `ctlog` through
  `chunk_domains.ctrl_digest` reproduces `ctargets64` for **all** 171 LWK
  chunks and **all** 17,938 uncapped Kernemul chunks (0 mismatches; 66
  Kernemul chunks were capped at 64 entries and are excluded from the check by
  construction).

## Normalization (`--normalize`)

`lwk-tools/chunk_verify.py --normalize` compares two executions modulo
**address placement**.  LWK and Kernemul put the same guest at different
addresses (LWK image `0x140000000`, stack `0x6000007FD...`; Kernemul image
`0xFFFFF80001A0B000` and up, stack/pool `0xFFFFF80004D...`), so the same
logical state holds different raw pointers.  Rebasing those pointers makes the
boundary state comparable; it does **not** make the two runs equivalent.

Explicit limitation: **normalized equality is NOT semantic equivalence.**
Code that inspects the high/low bits of a pointer (`sar rax, 47`,
`test rax, 0x800000000000`, comparisons against canonical-range constants,
32-bit truncation) behaves differently under the two placements, even when the
rebased token is identical.

## Usage

```text
python3.10 lwk-tools/chunk_verify.py lwk.rktrace kernemul.rktrace \
  --kind insn --chunk 4096 \
  --left-base 0x140000000  --right-base 0xFFFFF80001A0B000 \
  --left-image-size 0x100000 --right-image-size 0x100000 \
  --left-stack-base 0x6000007FD000 --left-stack-size 0x10000 \
  --right-stack-base 0xFFFFF80004D000 --right-stack-size 0x10000 \
  --normalize
```

Trace input, `.kchunk`/`.lchunk` and `.chunk` input all accept the flag; what
can be normalized differs (see "Capturing evidence").  For
`chunk_checkpoint.py` the same range flags are accepted plus `--normalize`,
which records the ranges in its JSON summary and captures in-memory evidence.

Observed example (two synthetic traces at the LWK/Kernemul placements, 5 steps,
`--chunk 2`):

```text
Status: EXACT_MATCH_NORMALIZED
Compared: 3  Aligned: 1  Realignments: 0
Normalization: rebased=6 chunks=2 uncovered=0 (equality is modulo normalization; chunks marked UNCOVERED are not proven equivalent)
Normalization manifest: sha256=6c9513a2b6d86ce458ce9bc972debb3c1f3522d7a3d6be78908c005c7cf53395 chunks=2
Aligned (normalized): 2
```

The same fixture with `sar rax, 47` / `sar rax, 63` in the two chunks:

```text
Status: NORMALIZED_NOT_COVERED
Compared: 3  Aligned: 1  Realignments: 0
Normalization: rebased=6 chunks=2 uncovered=2 (equality is modulo normalization; chunks marked UNCOVERED are not proven equivalent)
Aligned (normalized): 0

Normalized equality is NOT proven for this run: at least one chunk uses address bits of a rebased value.
  chunk 0 (NOT_COVERED_BY_NORMALIZATION) rva=0x100 reasons=address_shift
    address-class register is shifted by 47..63
```

## Statuses

| status | meaning |
|---|---|
| `MATCH` | the values/digests are equal without normalization |
| `MATCH_NORMALIZED` | equal only after rebasing an address-class value |
| `MISMATCH` | a component differs beyond normalization (or raw state is unavailable and the digests differ) |
| `UNKNOWN` | the component has no evidence on at least one side |

Component statuses are per chunk; a chunk whose equality depends on
normalization is counted in `aligned_normalized`, never in
`aligned_checkpoints`.  Top-level results:

| status | meaning |
|---|---|
| `EXACT_MATCH` | every chunk matched exactly (unchanged default behaviour) |
| `EXACT_MATCH_NORMALIZED` | every chunk matched, at least one only modulo normalization; all such chunks are `COVERED` |
| `NORMALIZED_NOT_COVERED` | a chunk matched only modulo normalization but its instructions (or the input format) do not prove address-bit independence |
| `ALIGNED_WITH_REALIGNMENTS` / `DIVERGED*` / `*_EXHAUSTED` / `MAX_CHUNKS` / `PROFILE_MISMATCH` / `DETERMINISM_MISMATCH` | unchanged |

Exit codes: `0` only for `EXACT_MATCH`; `EXACT_MATCH_NORMALIZED` returns `3`
(`1` with `--strict`), `NORMALIZED_NOT_COVERED` returns `1`.

## Tokens (`lwk-tools/chunk_normalize.py`)

`Normalizer.classify(value) -> (class, token)` is a pure function of one value
and one side's ranges:

| class | token | condition |
|---|---|---|
| `module` | `mod:<rva>` | `base <= value < base + image_size` |
| `stack` | `stack:<offset>` | inside the configured stack range |
| `pool` | `pool:<offset>` | inside the configured pool/heap range |
| `kernel` | `krnl:<rva>` | inside the configured kernel range |
| `scalar` | `scalar:<value>` | anything else (never rewritten) |

Ranges must be explicit: an unbounded range (`base` without `size`) or two
overlapping ranges are refused, because either would classify scalars as
addresses.  The ranges are per side (`--left-*`, `--right-*`), never part of
the checkpoint profile hash: different placements must still compare.

Which components can be normalized: `cpu_raw` and `cpu_symbolic`, and only
when both chunks carry raw boundary state.  `memory`, `writes`, `nt` and `mba`
are digests, so they keep plain `MATCH`/`MISMATCH`.  A component is re-examined
only when its digests differ; identical digests stay `MATCH`.  RFLAGS are
compared exactly and are never treated as an address.

## Manifest

`result["normalization"]` (JSON only, `--normalize`), plus the top-level
`"normalized": true|false` flag (whether any chunk's equality depended on
normalization):

```json
{
  "enabled": true,
  "rebased": 6,
  "chunks": 2,
  "uncovered": 2,
  "manifest_sha": "<sha256 of the sorted manifest>",
  "manifest": [
    {"chunk": 0, "count": 3, "coverage": "COVERED",
     "fields": [{"field": "rax", "class": "module", "token": "mod:0x200",
                 "left": "0x0000000140000200",
                 "right": "0xFFFFF80001A0B200"}]}
  ],
  "manifest_truncated": false,
  "uncovered_chunks": []
}
```

Fields are sorted by name, chunks by index, and the SHA-256 covers the sorted
manifest, so the same inputs produce the same `manifest_sha`.  The serialized
manifest is capped at 32 chunks; `rebased` and `chunks` count everything.  The
text report shows:

```text
Normalization: rebased=6 chunks=2 uncovered=2 (equality is modulo normalization; chunks marked UNCOVERED are not proven equivalent)
Normalization manifest: sha256=<sha> chunks=2
Aligned (normalized): 0
```

## Address-sensitivity detector

`detect_address_sensitivity(steps, normalizer, limit=4096)` streams one chunk's
own steps (never the whole trace) and flags an instruction only when its
operand is an address-class register of that step:

| reason | shape |
|---|---|
| `address_mask` | `test`/`and` with a mask `>= 1<<47`, immediate or from a preceding `mov reg, imm64` |
| `address_shift` | `sar`/`shr` with count 47..63 |
| `address_shift_by_cl` | `sar`/`shr` by `cl` (count unknown) |
| `address_canonical_compare` | `cmp` against a constant `>= 0xFFFF800000000000` or `<= 0x7FFFFFFFFFFF` |
| `address_truncate` | 8/16/32-bit `mov` of an address-class register |

Chunk verdicts:

| verdict | condition |
|---|---|
| `COVERED` | both sides scanned completely, no hit |
| `NOT_COVERED_BY_NORMALIZATION` | at least one side has such an instruction |
| `UNKNOWN_COVERAGE` | no per-instruction evidence (`.chunk`), or the scan was capped by `--sensitivity-steps` |

The decoder is intentionally small: an encoding it does not recognise yields no
hit, so a chunk is only `COVERED` for the shapes above.  A `mov reg, imm64`
constant is remembered across the chunk; a stale entry can only over-report
sensitivity, never hide it.  When detection is impossible (`UNKNOWN_COVERAGE`)
the run is never reported as an exact match if equality depended on
normalization.

## Capturing evidence

* Trace input (`.rktrace`, `.htrace`, `.trace64`): `--normalize` sets
  `VerifyConfig.capture_normalization`, which attaches the raw boundary state
  and the chunk's detection evidence in memory.  The written CVCP file is
  byte-identical with or without the flag (verified by
  `tests/test_normalization.py`).
* `.kchunk` / `.lchunk` input: the emitter's `final` boundary record already
  carries `rip`/`regs`, so `cpu_raw`/`cpu_symbolic` can be normalized; there
  are no per-step opcodes, so coverage is `UNKNOWN_COVERAGE`.
* `.chunk` input: neither raw state nor opcodes are stored, so nothing can be
  normalized: a chunk that would need rebasing stays `MISMATCH` (only chunks
  whose digests already agree are `MATCH`).

Unresolved: `chunk_checkpoint.py --normalize` validates the ranges, records
them in its JSON summary and captures in-memory evidence, but CVCP has no slot
for raw state.  A `.chunk` file therefore cannot carry normalization evidence
today; normalization-aware comparison of `.chunk` files would need a new
sidecar format.

## cpu_sym64: classificação por regras (dados, não código)

O `cpu_sym64` digere, por GPR, `(kind:u8, payload:u64)`.  Quem decide o `kind`
é uma **lista ordenada de regras**, igual nos dois emissores:

```text
<kind>:<base>:<size>:<mode>[;<kind>:<base>:<size>:<mode>...]
   kind  número pequeno combinado entre os dois lados (0 é reservado a SCALAR)
   mode  0 = hashear o offset dentro da região
         1 = hashear zero (o endereço não é estado do guest)
```

- LWK: `LWK_CHUNK_REGION_RULES`
- KE: `KERNEMUL_CHUNK_REGION_RULES`
- primeira regra que casa vence; valor fora de todas é `SCALAR` com payload = valor;
- o módulo do alvo (base + image_size) é sempre a primeira regra (kind 1, offset);
- `LWK_CHUNK_STACK` / `LWK_CHUNK_POOL` (e os equivalentes do KE) continuam
  valendo como açúcar: anexam regras `2` e `3` com payload zero.

Convenção usada até agora (não é obrigatória, é só o combinado entre os runs):

| kind | região |
|---:|---|
| 0 | escalar (implícito) |
| 1 | imagem do driver (implícito, payload = RVA) |
| 2 | stack |
| 3 | pool |
| 4 | imagem do kernel |
| 5 | objetos do guest |
| 6 | alias GS / KUSER |

### Por que assim

Cada edge case novo (uma região que ainda vira ruído) é **uma linha de env**,
não uma alteração de semântica nos dois emissores.  A ordem é o mecanismo de
precedência: regra específica antes da genérica.

### Teste de conformidade (sem captura)

Os dois binários aceitam uma lista de valores de prova:

```text
LWK_CHUNK_REGION_PROBE=0x140000000,0x6000007FD728,0xFFFFF8001016EEC2
KERNEMUL_CHUNK_REGION_PROBE=0x140000000,0x6000007FD728,0xFFFFF8001016EEC2
```

e imprimem `[CPU_CLASS] value=... kind=N payload=...` no stderr.  Rodando os
dois com as **mesmas** regras e os **mesmos** probes, `diff` das linhas tem de
sair vazio — é o que garante que os dois classificadores são o mesmo
classificador.  Custa segundos.

### Custo de iteração

- **2M passos** (~100 s LWK, ~5 s KE depois do boot): valida a classificação nos
  primeiros ~480 chunks.
- **40M passos** (~10 min LWK, ~1 min KE): cobre os primeiros ~9.700 chunks,
  inclusive o chunk 9281.
- **470M completos** (~2 h): só depois que a classificação estabilizar.

Nunca itere a classificação em cima da captura completa.

## Regra de controle: um domínio só vale se for reprodutível no mesmo lado

`FATO` (2026-11-19) — duas execuções do LWK com **a mesma configuração**
(`LWK_CHUNK_EVERY=256`, mesmas regras, mesmos ignores) produziram `writes64`
diferentes nos chunks 0, 1, 2, 7, 15, 19, 20, 22, 26, com `flow64` **idêntico**
em todos.  A causa é o conteúdo das escritas: o log do chunk 0 mostra valores
como `0x0000561367F76400` (endereço de host) e `0xFFFF900000003000` (objeto do
guest), que mudam de execução para execução.

Consequência: `writes64` **não** pode ser usado como sinal cross-environment
enquanto o valor não for normalizado — ele não passa nem no controle
LWK × LWK.  O mesmo teste deve ser aplicado a qualquer domínio novo:

```text
capture o MESMO lado duas vezes com os MESMOS parâmetros
→ todo domínio que você pretende comparar tem de ser idêntico nos dois runs
→ só depois compare LWK × KE
```

`cpu_raw64`/`cpu_sym64` passam nesse controle no que diz respeito a `flow` e a
`cpu_sym` (o `rsp` é classificado como STACK e o payload é descartado), mas
`cpu_raw64` reprova por construção (carrega endereços).

`FATO` (mesma data) — o KE é reprodutível: dois runs com a mesma configuração
deram `flow64` e `writes64` idênticos nos chunks 0–19.

`FATO` (2026-11-19) — o LWK também fica reprodutível, mas só com **dois**
flags: `LWK_DETERMINISM=1` (relógio/KUSER) e `LWK_RDTSC_PIN=<valor>`.  Com
eles, dois runs deram `flow64`/`cpu_sym64`/`writes_sym64` idênticos nos 400
chunks comparados; sem eles o primeiro desvio aparecia no chunk 40, num
`TickCount` lido de `KUSER_SHARED_DATA+0x320` (delta constante ≈ `0x4016`,
proporcional ao tempo entre os runs).  Antes disso, o run LWK também espalhava
endereços de host na pilha do guest (registradores de entrada — ver
`docs/lwk_ke_alignment.md §8.11`), o que quebrava a reprodutibilidade desde o
chunk 0.

### Cobertura do log de escrita

`FATO` (2026-11-19) — o log só era autoritativo para uma parte das stores.
Cobertura atual, igual nos dois emissores:

| forma | tratamento |
|---|---|
| `MOV r/m, r` (88/89), `MOV r/m, imm` (C7 /0) | valor real |
| `PUSH r64` (50-57, FF /6 com mod=11) | valor real |
| `CALL rel32` (E8) | endereço de retorno |
| `rep movs/stos` (A4/A5/AA/AB com F3) | bloco: `width=0`, valor = bytes |
| SSE store (`0F 11/13/17/29/7F/D6`, F3/F2) | **opaca**: EA e largura reais, valor 0 |
| `push [mem]` (FF /6 mod≠3), `pop [mem]` (8F /0) | opaca |

Fora do log: `xchg`, `cmpxchg`, `movnti`, stores AVX/EVEX, `fxsave`/descritores
de sistema.  Qualquer conclusão do tipo "nenhuma escrita com esse valor" vale
só dentro dessa cobertura — foi assim que a contagem de `rep movs` ficou
quebrada sem ninguém notar (a chamada não existia).

`OBSERVAÇÃO` — `cpu_sym64` é acumulado a cada instrução, não apenas no
boundary do chunk.  Isso o torna sensível a escalares derivados de `rsp`
(offset de pilha diferente entre runtimes), então ele **não** é um bom sinal
cross-environment; use `flow64` + `writes_sym64` para decidir e reserve
`cpu_sym64` para o controle do mesmo lado.

Próximo passo para `writes` ser útil: um `writes_sym64` que classifique o
**valor** com a mesma tabela de regras do `cpu_sym64` (ponteiro → classe,
payload zero) e a **EA** relativa à região (RVA quando na imagem), para que
escritas de ponteiros deixem de ser ruído.
