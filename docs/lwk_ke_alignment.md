# LWK x Kernemul alignment: method and measured map (2026-11-17)

How far do the LWK single-step capture and the Kernemul run execute the *same*
code, from the `__security_init_cookie` boundary to the status dispatch?

## 1. Method: subsequence alignment

The shipped LWK capture (`out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace`)
runs natively inside its ignore pairs, so its RVA stream is **partial but
ordered**: the heavy loops are absent, every other instruction is present.
Kernemul's stream (`km-full.rva.bin`, 376,882,424 entries) is complete.

A partial-but-ordered stream is a *subsequence* of a complete one, so the test is
a walk of a cursor over the full stream: each partial instruction must appear at
or after the cursor.

```text
found at the cursor ......... aligned
found N instructions later ... N Kernemul-only instructions = a native hole
not found in the window ...... the partial side took different code = divergence
```

Tool: `lwk-tools/subsequence_align.py` (`--resync` reports every rejoin,
`--skip-partial` tolerates instructions that exist only on the partial side).

Why this is sound: skipping instructions never reorders them, so a hole cannot
fake a match.  Caveat: the test only says that *what the LWK traced* appears in
order in Kernemul; it does not compare the interior of the skipped loops, only
that their exits line up.

Artifacts:
- LWK: `lwk-cookie-to-Z.txt`, 4,166,386 RVAs, cookie -> dispatch
  (extracted from the capture; `seq 633,686` = RVA `0x5A518`).
- Kernemul: `km-full.rva.bin`, `KERNEMUL_CHUNK_DUMP_BIN`, anchored so that
  `0x5A518` is at index 182,360,256 and the dispatch `0x18AD30` at 376,821,508.

## 2. Measured map

```text
allowed holes (Kernemul-only instructions) at LWK index:
    27 (+1)   6,671 (+4,297)   7,818 (+1)   15,039 (+1)   22,838 (+15,999)

split #1   LWK index 25,458    RVA 0x165933C   jmp rax
           LWK -> 0xD59863 (function entry) with nothing in between
           KE  -> 0x30046F (jmp 0x18695D2) and reaches 0xD59863 610,556
                  instructions later
rejoin Z   both execute 0xD59863 and stay identical for 3,813 instructions
split #2   RVA 0xD5A7F0   jmp rax
           LWK -> 0xAEB247 (function entry)
           KE  -> 0xCC63E5 (function entry)
           the LWK instruction 0xAEB247 never appears in the Kernemul stream's
           following 200,000,000 instructions
```

`FACT` (tail, same Kernemul stream): the last 8,000 LWK instructions before the
dispatch do **not** form a single aligned tail.  They match from KE index
376,717,592 for 496 entries and then diverge again at LWK RVA `0x176687`
(KE executes `0x28DFC6`, `0x28DFCE`, ...).  So with this Kernemul run the two
sides converge only intermittently after split #2, not into one aligned tail.

`OBSERVATION` (tail, different Kernemul run): the 40k-window comparison against
the earlier `KERNEMUL_CHUNK_DUMP_*` run (`km-window.err`) found a 7,486
instruction identical suffix ending at the dispatch.  The Kernemul path itself
varies between instrumentation configurations (the pre-cookie span differs by
~138k instructions), so a tail result is only valid for the run it was measured
on.

## 3. What is confirmed, and what is not

| item | status | evidence |
|---|---|---|
| X = `0x165933C` (`jmp rax`) is the first divergence after the cookie | confirmed | 25,458 identical instructions before it; targets differ there |
| X+Y = 610,556 | confirmed (count) | Kernemul reaches `0xD59863` 610,556 instructions after the split |
| Z = `0xD59863` is a real rejoin | confirmed | both run `0xD59863`, and the next 3,813 instructions match one for one |
| second split at `0xD5A7F0` | confirmed | `jmp rax`; LWK `0xAEB247` vs KE `0xCC63E5`; no rejoin at that instruction in 200M |
| cause of X (why the `jmp rax` target differs) | **open** | the target comes from a VM stack slot; prior work points at `[rsp+0x268]` (LWK `0x6000007FD388` vs KE `0xFFFFF80004CD62A8`) written inside the frame-4 callee, which the capture skips |

## 4. Reproduce

```text
lwk-tools/subsequence_align.py lwk-cookie-to-Z.txt km-full.rva.bin \
  --start 182360256 --end 376821508 --window 4000000 --resync
```

Expected output: the five holes, split #1, the `+610556` rejoin, then the
divergence at partial index 29,271 (`0xAEB247`).

The LWK side is regenerated from the capture with the RKTRACE reader (start at
the first `0x5A518`, stop at the first `0x18AD30`); the Kernemul side with
`KERNEMUL_CHUNK_DUMP_BIN=<path> KERNEMUL_CHUNK_DUMP_FROM=0
KERNEMUL_CHUNK_DUMP_STEPS=380000000 KERNEMUL_CHUNK_STOP_AFTER_DUMP=1` on the
pinned run (`KERNEMUL_RDTSC_VALUE=0x186529B8A004E0`).
