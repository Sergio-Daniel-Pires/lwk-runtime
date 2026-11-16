# Chunk normalization (`--normalize`)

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
