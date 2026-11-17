# `.grfn1` coverage — F4-skip run (2026-11-15)

Run: `f4skip20`, `build-opt` (`-O2`, `TRAP_AUDIT` off), 20M cap.

```text
LWK_TRACE_IGNORE_PAIRS=
  0x142D3A8FB:0x142D3A900,   # F4 callee (TF off)
  0x142D4AFA9:0x142CCBBDA,   # frame 14
  0x142D40488:0x142D1A7DE,   # frame 5
  0x142DBE18D:0x142CC3D7B    # .riot1 trampoline
LWK_CHUNK_EVERY=4096
LWK_CHUNK_IGNORE_OPCODES=9C,9D
```

Artifacts:

- `/tmp/opencode/cmp/f4skip-20m.lchunk`
- `/tmp/opencode/cmp/f4skip-20m.err`
- `out/chunk_verify/2026-11-15-f4skip-grfn1/coverage.json`
- `out/chunk_verify/2026-11-15-f4skip-grfn1/chunks.csv`

## Result

```text
steps_captured=7.826.745
chunks=1.861
driver_status=0xC0000365
crashed=0
final_signal=none
trace_done=0
```

The 20M cap was not reached: the run ended at ~7.83M with C365.

## Where the time went

| Section | Chunks | Steps | Share |
|---|---:|---:|---:|
| `.riot1` | 155 | 634.880 | 8.1% |
| `.text` | 2 | 8.192 | 0.1% |
| **`.grfn1`** | **1.704** | **6.978.084** | **89.1%** |
| total | 1.861 | 7.826.745 | 100% |

Transition:

```text
first .grfn1 chunk: #155
first_seq = 634.880
first_rva = 0x2361429
```

The documented frame 7 entry is `seq=633.707` (`docs/frame_topology.md:470`), so the
chunk transition matches the expected boundary within ~1.2k steps.

## Hot `.grfn1` regions (64 KiB buckets)

| Bucket | Chunks | Steps | Share of `.grfn1` | Observation |
|---|---:|---:|---:|---|
| `0x00069xxxx` | 422 | 1.728.512 | 24.8% | matches the MBA byte/word mixing family at `0x14069D119..0x14069E294` (`docs/c365_investigation.md §15`) |
| `0x00296xxxx` | 377 | 1.544.192 | 22.1% | matches the observed top RIPs `0x14296BD4E/0x14296BD51` (`docs/c365_investigation.md`) |
| `0x0024Cxxxx` | 193 | 790.528 | 11.3% | `or`/`and`/`movabs` MBA-style blocks |
| `0x00129xxxx` | 185 | 757.760 | 10.9% | FS-segment/memory operations |
| **top four** | **1.177** | **4.820.992** | **69.1%** | |

Other buckets: `0x75xxxx` (55/225.280), `0x214xxxx` (55/225.280),
`0x25Bxxxx` (48/196.608), `0x246xxxx` (36/147.456), `0x215xxxx`
(34/139.264), `0x22Axxxx` (13/53.248).

## Frame containment (weak metric)

`first_rva <= frame_entry <= last_rva` counts chunks whose executed span
contains the entry address. This is not proof that the entry instruction ran,
but it is enough to rank regions.

| Frame entry | RVA | Chunks |
|---|---|---:|
| f14 | `0x16593EC` | 578 |
| f23 | `0xC98F2A` | 432 |
| f11 | `0x2A4DEE` | 4 |
| f13 | `0x2A911E` | 4 |
| f16 | `0x221456` | 4 |
| f17 | `0x29F542` | 4 |
| f19 | `0x270933` | 4 |
| f7 | `0x190161` | 2 |
| f15 | `0x11C421` | 2 |
| f18 | `0x1E34D3` | 2 |
| f8 | `0x2B65ECC` | 1 |

The early dispatch frames (f7/f8/f11/f13/f15/f16/f17/f18/f19) are negligible in
this run. The run is dominated by **f14**, **f23**, and the four hot regions
above.

## The hot regions are two alternating pairs

The first chunk of each hot bucket reveals that they are not four independent
loops. They alternate in pairs:

| Pair | First chunk | seq | First RVAs |
|---|---:|---:|---|
| `0x24C` ↔ `0x129` | #498 | 2.039.808 | `0x24C9A95 -> 0x1296E32` |
| `0x24C` ↔ `0x129` | #499 | 2.043.904 | `0x1296E3A -> 0x24CC4CE` |
| `0x69` ↔ `0x296` | #909 | 3.723.264 | `0x69C4E6 -> 0x2969BBC` |
| `0x69` ↔ `0x296` | #910 | 3.727.360 | `0x2969BC4 -> 0x69D750` |

So the `.grfn1` work has two coupled phases:

1. **Phase A** starts around step **2.04M**: `0x24Cxxxx` and `0x129xxxx`
   alternate within the same chunks.
2. **Phase B** starts around step **3.72M**: `0x69xxxx` and `0x296xxxx`
   alternate within the same chunks.

That is a stronger statement than "four hot buckets": each pair is likely one
state machine that bounces between an MBA/byte-mixing block and a
dispatcher/formatter block.

## Loop structure from the per-step RKTRACE

A 4.2M-step F4-skip RKTRACE (`/tmp/opencode/cmp/f4skip-4m.rktrace`) gives the
loop bodies and back-edges:

| Region | Steps in window | Top RIPs (each) | Back-edge | Iterations |
|---|---:|---|---|---:|
| `0x24Cxxxx` | 791.552 | `0x24C9398..0x24C93A3` (256) | `0x24CA019` | **256** |
| `0x129xxxx` | 754.944 | `0x129552F..0x129553A` (256) | `0x1297FEA` | **256** |
| `0x69xxxx` | 246.050 | `0x69BE77..0x69BE82` (67) | paired with `0x296` | **67** |
| `0x296xxxx` | 231.887 | `0x2968D64..0x2968D6F` (67) | paired with `0x69` | **67** |

Total hot steps in the 4.2M window: **2.024.433 / 4.197.430 (48.2%)**.

The `0x69`/`0x296` pair is the documented post-F4 cycle:

```text
0x140300802 -> 0x142968D64 -> 0x14069BE77 -> 0x14069FBA8 -> 0x140300802
```

(`docs/frame_topology.md:142`, `docs/skipped_loops.md:846`). Our window sees 67
iterations; the docs saw 75 transitions per occurrence and ×456 for
`0x140300802 -> 0x142968D64` in a longer capture.

The `0x24C`/`0x129` pair is **new**: back-edges `0x24CA019` and `0x1297FEA`,
256 iterations each, with roughly 3k instructions per iteration. It accounts
for 1.546.496 steps (36.8%) of the 4.2M window on its own.

## No repeated chunk entry

```text
.grfn1 chunks        = 1.704
unique first_rva     = 1.704
```

Every `.grfn1` chunk starts at a different RVA. At 4096-instruction
granularity there is **no loop that restarts at the same chunk entry**; the hot
regions are traversed with changing entry points (state-machine / scan shape),
not a trivial repeat of one block.

Last chunks:

```text
#1858 0x174EA2B
#1859 0x1DC1FAA
#1860 0x1EC0922
```

## What this changes

- The F4-skip path really leaves `.riot1` and spends **~89%** of the run in
  `.grfn1`; the bootstrap is only 634.880 steps (8.1%).
- Within `.grfn1`, **69%** of the time is in four dense regions:
  `0x69xxxx`, `0x296xxxx`, `0x24Cxxxx`, `0x129xxxx`.
- The 0x69 and 0x296 regions correspond to already-documented MBA families in
  the C365 investigation; this run quantifies them as the dominant `.grfn1`
  cost for the F4-skip path.
- The run does not reach 20M; it terminates at ~7.83M with C365 and
  `trace_done=0`.

## First LWK × Kernemul step divergence

Refining chunk 1996 against an 8.2M default RKTRACE gives the first step-level
difference:

```text
RVA 0x2CC3D75   opcode 0F 85 85 02 3C 00   jne 0x3084000
LWK:       taken       -> 0x3084000   rflags=0x286 (ZF=0, IF=1)
Kernemul:  fall-through -> 0x2CC3D7B  rflags=0x86  (ZF=0, IF=0)
```

Both exposed flag values have **ZF=0**, so the JNE should be taken on both
sides. Kernemul takes the fall-through anyway. The immediately preceding
sequence is:

```text
0x2CC3D61  lea rdx,[rdx+1]
0x2CC3D65  mov [rsp+0x158],rdx
0x2CC3D6E  pop qword [rsp+0x100]   ; 8F 84 24 00 01 00 00
0x2CC3D75  jne 0x3084000
```

### What this block is

The site was already known:

- `docs/packer_verification.md:238` lists `0x2CC3D75` as a VMProtect candidate
  (with `0x2CB727F` and `0x2D4A024`), while concluding there is no mass VM
  evidence.
- `lwk-tools/analyze_flag_sinks.py:15` labels `0x2CC3D75` as
  `MODEL_GAP_POPFQ`.
- `docs/skipped_loops.md:93` and `AGENTS.md` identify it as the `.riot1`
  trampoline loop exit.

Static shape:

```text
0x2CC3D75: 0F 85 85 02 3C 00   jne 0x3084000
0x2CC3D7B: E9 BC 48 39 00      jmp 0x305863C
0x2CC3D80: FF B4 24 90 00 00 00 pushq 0x90(%rsp)
0x2CC3D87: 9D                  popfq
0x2CC3D88: 4C 8B 6C 24 30      mov 0x30(%rsp),%r13
0x2CC3D8D: 48 8B 8C 24 B8 00 00 00 mov 0xb8(%rsp),%rcx
```

So the fall-through restores flags through `push [rsp+0x90]; popfq` and then
restores `r13`/`rcx` before continuing. The taken target `0x3084000` is a
prologue (`push r14; push rsi; push rdi; push rbx; mov rax,[rsp+0x48]; ...`);
the fall-through jump target `0x305863C` is another prologue
(`push r15; push r14; push r13; push r12; ...`). Both are `.riot1`
continuations, not `.grfn1` business code.

This is the same `.riot1` loop-exit branch documented for LWK × HTRACE
(`0x2CC3D7B / 0x3084000`). The evidence now shows it is the **first
LWK × Kernemul** divergence as well. The branch outcome is inconsistent with
Kernemul's exposed ZF, which points at Kernemul's flag/branch evaluation around
the `PUSHFQ`/`POP [mem]` sequence (or at the LWK TF/PUSHFQ virtualization), not
at a guest-semantic difference.

The C365 dispatch slot difference (`0x2FFE25` vs `0x300BB8`) is later, so this
loop-exit decision is upstream of it.

### Mutation experiment

Kernemul now has a generic mutation list, like the LWK `LWK_MUT_*` family:

```text
KERNEMUL_MUTATIONS='spec;spec;...'

force_flag:RVA:MASK:VALUE[:chunk=N][:step=N]
force_reg:RVA:REG:VALUE[:chunk=N][:step=N]
```

Examples:

```text
# force the .riot1 loop-exit jne in chunk 1996 to be taken (clear ZF)
KERNEMUL_MUTATIONS='force_flag:0x2CC3D75:0x40:0:chunk=1996'

# force ZF=1 (fall-through) and set RCX at another RVA
KERNEMUL_MUTATIONS='force_flag:0x2CC3D75:0x40:0x40:chunk=1996;force_reg:0x1234:1:0x5678'
```

The old one-off `KERNEMUL_FORCE_JNE_2CC3D75*` flags were removed.

Result with the force-taken spec:

```text
chunks 1996, 1997, 1998 -> aligned
last equal anchor: chunk 1998, RVA 0x2DBF693
next mismatch: chunk 1999, RVA 0x2DBF224
```

So the `.riot1` loop-exit `jne` was a real divergence; the mutation advances the
LWK/Kernemul alignment by three chunks and exposes the next gap at
`0x2DBF224`. The mutation system needs no rebuild per new mutation; add a spec
to `KERNEMUL_MUTATIONS` and rerun.

### Second divergence: chunk 1999, same `.riot1` loop exit

Step-level comparison of chunk 1999 (LWK kept index 8187904 = raw RKTRACE seq
8191007; Kernemul `first_seq` 8194209) shows the first divergent step at:

```text
index 1183   RVA 0x2CC3D75   opcode 0F 85 85 02 3C 00   jne 0x3084000
LWK        rflags=0x2C6  (ZF=1) -> fall-through 0x2CC3D7B
Kernemul   rflags=0x86   (ZF=0) -> taken        0x3084000
```

Both sides now agree on the branch they take for the flags they report, so this
is a **flag-value** divergence, not the earlier branch-evaluation gap.

The flags at the `jne` come from the saved-flags slot, not from live
arithmetic:

```text
0x2CC3D51  FF B4 24 A0 00 00 00   pushq 0xA0(%rsp)
0x2CC3D58  9D                     popfq
```

That slot is written earlier in the same dispatcher pass by the VM flag
register `r9`:

```text
0x2DC0719  imul r9,[rsp+0x1F0]
0x2DC0722  49 F7 D0   not r8
0x2DC0725  49 F7 D1   not r9
0x2DC0728  4D 21 C1   and r9,r8
0x2DC072B  49 F7 D1   not r9          ; r9 = r9 | r8 (identity idiom)
0x2DC072E  48 8B 44 24 68   mov rax,[rsp+0x68]
0x2DC0733  4C 89 08        mov [rax],r9 ; slot = VM flags
```

Observed slot values:

| side | VM flags `r9` | effect at `jne` |
|---|---|---|
| LWK | `0x2C6` (IF=1, ZF=1) | fall-through `0x2CC3D7B` |
| Kernemul | `0x86` (IF=0, ZF=0) | taken `0x3084000` |

`POPFQ` itself is correct in Kernemul. Probe:

```text
KERNEMUL_MUTATIONS='force_flag:0x2CC3D51:0x40:0x40:chunk=172'
```

sets ZF=1 before the restore; `rflags` becomes `0xC6` at `0x2CC3D58` and is back
to `0x86` at `0x2CC3D59`. So `popfq` really loads the slot value; the slot value
is what differs.

Interpretation:

- `IF` (`0x200`) is a known environment difference: LWK models interrupts
  enabled, Kernemul reports `IF=0`.
- `ZF` (`0x40`) is data-dependent and is **produced from environment
  addresses**, not from a flag-model bug.  The VM flag value is the output of
  an obfuscated multiply/not/and chain whose inputs include the image base and
  the stack pointer.  LWK places the driver at `0x140000000` with a stack at
  `0x6000007FD...`; Kernemul places it at `0xFFFFF80001A0B000` with a stack at
  `0xFFFFF80004D0F...`.  Hashing different addresses produces different ZF.
- The same branch is not a fixed reference: the LWK x Windows export capture
  diverged at the same site the other way round (`LWK 0x2CC3D7B` /
  `HTRACE 0x3084000`), so the outcome depends on the run's state.

### Environment root cause: `.riot1` hashes the address space

The next mismatch after the chunk-1999 mutation was chunk 2011 (RVA
`0x2DBF580`).  Its first divergent step is again `0x2CC3D75`, and the chain from
address to branch is visible in one chunk:

```text
idx   76  0x2DBF71C  mov rax,[rsp+0x78]
idx   77  0x2DBF721  lea rax,[rsp+rax+0x440]
           LWK rax=0x6000007FD708   Kernemul rax=0xFFFFF80004D0F628   (stack)
idx   85  0x2DBF756  cmovne rax,rbp     -> stack pointer
idx   92  0x2DBF781  not rax             -> hash seed from the pointer
idx   95  0x2DBF78F  imul eax,r8d,0xa0aff4b6
idx   96  0x2DBF796  add rax,rdi
idx   97  0x2DBF799  and r11,rax
           LWK rax=0x142CB476A      Kernemul rax=0xFFFFF800046BF76A   (image)
idx  119  0x2DBF7F8  mov rbp,rax
           LWK rbp=0x8C9BF21978F3E4F4  Kernemul rbp=0x8F40977C36CC576D
idx  233  0x2DBF99F  and rcx,rbp
idx  244  0x2DBF9CD  mov [rsp+0x78],rcx
idx  338  0x2DBFB33  mov r9,[rsp+0x78]
idx 3173  0x2CC3D58  popfq               -> ZF from the hashed slot
idx 3174  0x2CC3D75  jne 0x3084000
           LWK rflags=0x2C2 (ZF=1) -> 0x2CC3D7B
           Kernemul rflags=0x86 (ZF=0) -> 0x3084000
```

So the flow difference is an **environmental address-space artifact**, not an
LWK logic defect and not a Kernemul flags/POPFQ defect.  Aligning the two
runtimes on flow requires either matching the image base and stack layout or
feeding the LWK branch decisions to Kernemul.

### Flag oracle: full 12M window aligns

`KERNEMUL_FLAG_ORACLE` takes a table generated from the LWK trace and forces
the selected flag bits at the n-th execution of an RVA:

```text
<rva> <occurrence> <mask> <value>
```

Generator:

```text
lwk-tools/rktrace_flag_oracle.py --trace lwk-12m.rktrace \
  --rva 0x2CC3D75 --out lwk-jne-oracle.txt
```

For the 12M LWK run this is:

```text
occurrences=3650  ZF=0 (taken) 3486  ZF=1 (fall-through) 164
```

Run:

```text
KERNEMUL_FLAG_ORACLE=/tmp/opencode/cmp/lwk-jne-oracle.txt
KERNEMUL_CHUNK_OUT=/tmp/opencode/cmp/km-oracle.kchunk
```

Result against `lwk-12m.lchunk`:

```text
Compared: 2929  Aligned: 2928  Realignments: 0
Status: LEFT_EXHAUSTED (LWK stream ended)
```

i.e. **the entire 12M-step LWK window aligns chunk-for-chunk** once the ZF at
`0x2CC3D75` follows LWK.  The only step-level flow difference observed in that
window is this one `.riot1` branch.

The same oracle run to completion:

```text
exit=0
target_driver.sys returned, status=0xC0000022
instrs=497.435.424   (~6m14s)
```

The oracle table only covers the first 3650 occurrences (the 12M LWK window);
beyond it Kernemul runs on its own flags.  The terminal stays `0xC0000022`
(baseline without oracle: 416,348,711 instructions), i.e. the forced branch
changes the path length but not the driver's terminal status.

Note: a chunk-wide `force_flag` cannot be used for chunk 2011 because the same
RVA executes twice in that chunk with opposite LWK outcomes (idx 1017 taken,
idx 3174 fall-through).  Use `step=` gating or the occurrence-keyed oracle.

### Kernemul upstream

`git fetch origin` shows `origin/main` at `4268ac3` with many commits ahead of
the local `lwk-rip-trace` branch (`cf3aedc..4268ac3`). The local tree also has
custom commits and uncommitted determinism/chunk-emitter changes. A blind pull
would conflict; update in a separate branch/worktree and reapply
`lwk-tools/patches/kernemul-cv0-cv3.patch` instead.

## Kernemul terminal on Linux: real DriverEntry status (2026-11-17)

Kernemul runs the driver to completion on Linux (`KERNEMUL_BACKEND=unicorn`,
g++-13, no Windows host and no WHP). The reported status is the one
`nt_thread_ops.cpp` reads when the driver's entry thread returns; it is not
`read_ret` after the run (that is a leftover register and prints values such as
`0x1` when the thread never returned).

### Reproduced runs

```text
KERNEMUL_DETERMINISM=1 KERNEMUL_VCPUS=1 \
KERNEMUL_RDTSC_VALUE=0x186529B8A004E0 \
./build-x64/kernemul target_driver.sys
```

| run | extra knob | terminal |
|---|---|---|
| A | none | `thread 168 returned, status=0xC0000022` |
| B | `KERNEMUL_RIP_TRACE=1` | `thread 168 returned, status=0xC0000022` |
| C | `KERNEMUL_FLAG_ORACLE=auto1/oracle.txt` | page fault at RVA `0x18F2A1`; no thread return |

`FACT`: A and B agree, so the per-instruction RIP hook does not change the path.
The RDTSC pin is what makes the run reproducible: the packer seeds its VM state
from `RDTSC`, and without the pin the same binary takes a different path
(observed while the pin was still nested inside the RIP-trace block, see below).

`FACT`: the driver logs its own failure status before it returns, and that
payload equals the status the entry thread returns on both sides:

```text
Kernemul  [-] [E0000050]: C0000022   -> thread 168 returned, status=0xC0000022
LWK       [-] [E0000050]: C0000365   -> driver_status=0xC0000365
```

LWK's `driver_status` is the return value of `g_driver_entry(...)`
(`tests/test_target_driver_entry_experimental.c:10382`), so this is a real
disagreement about the status the failing operation produced, not a difference
in how the harness reports it. LWK's value is also the `C0000365` payload
already documented in `docs/c365_investigation.md §1.2/§13.10`.

Artifacts: `/tmp/opencode/cmp/km-pin-nohook.out` (A), `/tmp/opencode/cmp/km-pin.out`
(B), `/tmp/opencode/cmp/km-oracle2.out` (C).

### The run-C fault is caused by the flag oracle, not by a missing stub

Run C differs from B only by `KERNEMUL_FLAG_ORACLE`. Both reach the same thunk
in `.grfn1`:

```text
0x18F297  mov rax,[rsp+0x30]
0x18F29C  mov r8,[rsp+0x68]      ; r8 = VM context pointer
0x18F2A1  xchg [r8+0x38],rax     ; atomic state store (rax=1)
0x18F2A5  mov [rsp+0x30],rax
0x18F2AA  jmp 0x354EE8
```

`FACT` (same RVA, same `rsp` in both runs, `rsp=0xFFFFF80004CD6020`):

| run | `r8` / `[rsp+0x68]` | outcome |
|---|---|---|
| B (pinned, no oracle) | `0xFFFFF80004CDE1F8` (pool block `0x4CDE100`, from `ExAllocatePoolWithTag(size=336, tag='Stub')`) | store succeeds, driver continues to a clean return |
| C (pinned + oracle) | `0x00000064000000A5` | AV writing `0x64000000DD`, machine stops |

The value `0x64000000A5` is not an image constant (searched `.text`/`.grfn1`
for the qword and for both dword orders) and never appears in any general
register of the LWK reference trace (`lwk-24m.rktrace`, 0 hits). It is a VM
state artifact, not a Windows value.

`OBSERVATION`: the LWK reference trace executes none of `0x18F1ED`, `0x18F297`
or `0x18F2A1`, so this teardown thunk has no LWK trace counterpart; it can only
be judged by contract (valid context pointer, no fault), not by step equality.

`CONCLUSION`: the oracle forces LWK control-flow values into a Kernemul run
whose VM state was built by Kernemul's own allocator/initialisation, so the
forced branch reaches teardown with a context pointer the VM never initialised.
That makes the oracle unsafe past the point where the two runtimes' *state*
diverges, even when the *flags* are made equal. The `FsRtlFreeAePushLock`
redirect in `src/kernel/win/modules/nt_fsrtl_ops.cpp` is still what turns the
earlier `unimplemented function` stop into this fault, but the redirect is not
the cause: on the clean pinned path the API is never called at all.

### Local instrumentation notes (Kernemul fork in `/tmp/opencode/kernemul`)

- `KERNEMUL_RDTSC_VALUE` and `KERNEMUL_MEM_WRITE_WATCH` used to be parsed and
  installed inside the `if (KERNEMUL_RIP_TRACE == 1)` block, together with the
  flag oracle and every other measurement knob. They are now installed
  unconditionally, after that block; the per-instruction RIP tracer stays inside
  it. Before the move, any run without `KERNEMUL_RIP_TRACE` silently ignored the
  TSC pin, which is why an early "clean" run returned `0xC0000022` with a
  different allocation order (lookaside blocks at `0xFFFFF80004CD8000` instead
  of the thread stack).
- `KERNEMUL_MEM_WATCH_MAX` raises the 128-entry `[MEM_WATCH_ACCESS]` print cap,
  and `[MEM_WATCH_SUMMARY]` now reports the last writer
  (`idx/rip/rsp/rax/rbx/rcx/rdx/r8/r9`) outside the RIP-trace-only print block.
- A memory watch armed on a stack slot that is not mapped yet at arm time does
  not fire (`KERNEMUL_MEM_WRITE_WATCH=0xFFFFF80004CD6088` reported `hits=0` even
  though the slot is written later). Arm the watch on an address that is already
  mapped, or extend the hook to install at mapping time.

### Where the `E0000050` payload comes from (Kernemul side, 2026-11-17)

`FACT`: no environment API returns `0xC0000022` on the clean pinned path.

- `[ACCESS_DENIED]` probes were added at every place the model returns
  `STATUS_ACCESS_DENIED` (`nt_task_ops.cpp` token impersonate, `nt_vm_ops.cpp`
  target/map-section/process-VM, `nt_token_ops.cpp` token rights,
  `nt_dbg_ops.cpp` `NtSystemDebugControl`, `token.cpp check_access`). The whole
  run logs **zero** of them.
- `[STUB_RET]` (new: value returned by every redirected call) reports 2639
  returns; the only failures are `ZwQuerySystemInformation -> 0xC0000004`
  (two-call length probe) and the `PsRemove*/PsSet* -> 0xC000007A` teardown
  notices. Nothing returns `0xC0000022`.
- `BCryptVerifySignature`/`BCryptImportKeyPair` are never called in this run,
  so signature verification is not the source.
- There is no errno/host-error mapping in Kernemul (`EACCES`, `errno`,
  `permission_denied` appear nowhere in the sync path) and the guest filesystem
  is an in-memory `std::map` during the run, so a Linux permission error cannot
  become `0xC0000022`.

`FACT`: the driver's own image contains `0xC0000022` as an immediate nine times
(seven in `.text` at RVA `0x5127C, 0x51FED, 0x5220B, 0x523B7, 0x52566, 0x542D4,
0x547F4`, two in `.stub0`), and the packer can also build it arithmetically.

`FACT`: the value reaches the logger through the same slot LWK documents.
`KERNEMUL_REGS_AT=0x18AD30` (the driver's `call [IAT]` log call, VA
`0xFFFFF80001B5CD30`) reports `r9=0x00000000C0000022`, `rsp=0xFFFFF80004CD5FF0`,
and `KERNEMUL_MEM_SNAPSHOT_RVA=0x18AD30 KERNEMUL_MEM_SNAPSHOT_VA=<rsp+0xc0>`
reads `qword=0x00000000C0000022` there - the mirror of LWK's
`rdx=0xE0000050, r9=[rsp+0xc0]=0xC0000365` in `docs/c365_investigation.md §13.10`.

`FACT`: the instruction that loads the status into `r9` is a packer thunk,
`RVA 0x20C798 = mov r9,[rsp+0x1c0]` (preceded by `mov r8,[rsp+0x198]`,
`mov rcx,[rsp+0x98]`, followed by the `mov rdx,[rsp+0x1f0]` argument setup).
The status therefore lives in the VM's own stack frame slot
`[rsp+0x1c0]` - it is *transported*, not returned.

`OBSERVATION`: watching a stack slot in Kernemul cannot close the last hop as
written. Unicorn reports the writes at the backing physical address
(`addr=0x10AD350B0` for VA `0xFFFFF80004CD60B0`), and the VA-to-PA mapping of
the stack page changes during the run, so a fixed-address watch stops seeing
later writes (last observed write `idx=174402443`, while the slot is
`0xC0000022` at `idx=376959368`). A value-filtered watch (only writes whose
store register holds `0xC0000022`, all 16 GPRs) fires zero times, so the store
into that slot does not carry the value in a GPR (SSE/XMM spill).

`OBSERVATION`: a raw-byte scan for `mov [rsp+0x1c0], reg` finds 5867 candidate
sites, and ranking them by last execution before the log call puts
`0x13A33ED` (misaligned: `imul r9,r8`) and `0x13A39EE`
(`mov rcx,[rsp+0x1b0]`) at the top - both false positives from the packed code.
Static pattern matching over `.grfn1` is not trustworthy; the last hop needs a
correctly decoded instruction stream (REA/`lwk-tools` decoder) or the VM-ISA
level that `docs/c365_investigation.md §13.10` already names as the wall.

`CONCLUSION`: `0xC0000022` is not a stub, access-check or host error. It is the
packer's verdict, materialised in its VM and carried through the same stack slot
that LWK uses for `0xC0000365`; the runtime difference between the two is which
VM path produced that verdict.

### How far the two runs are actually aligned (2026-11-17)

`FACT` (instruction sequences, not chunk indices). LWK side: the last 40,000
driver-module instructions of `out/2mi-artifacts/frame4-skip-10m/frame4-skip.rktrace`
ending at the dispatch call `0x18AD30` (`seq 4,800,071`). Kernemul side: the
per-instruction dump `KERNEMUL_CHUNK_DUMP_FROM=376920000
KERNEMUL_CHUNK_DUMP_STEPS=40000 KERNEMUL_CHUNK_DUMP_REGS=1`
(`[KCHUNK_STEP]` lines, driver-module only). Both reduced to RVA sequences and
cut at the dispatch call.

```text
common suffix ending at the dispatch:  7,486 instructions
first difference, going back:          different thunk instances
  LWK: 0x1B40FD 0x1B4102 0x1B410A 0x1B410F 0x1B4117 0x1B411C
  KE : 0x2AAD7E 0x2AAD83 0x2AAD8B 0x2AAD93 0x2AAD9B 0x2AADA3
  both then: 0x2489DD 0x2489E1 ... -> dispatch (identical)
```

`FACT`: the only single-instruction difference inside the aligned part is
`0x172667` (`pushfq`), which Kernemul records and the LWK harness virtualizes
(`[VIRTUALIZE] kind=PUSHFQ` in the LWK log). Dropping that one entry makes the
common suffix 7,486 instead of 7,477.

`CORRECTION`: an earlier note in this file said "the path is the same up to Z".
That is only true for this local window. The suffix is 7,486 instructions; the
step before that already executes a *different instance* of the same thunk
family (the packer duplicates those islands), and both rejoin at `0x2489DD`.
RVA-level comparison cannot follow further back, so the global alignment of the
two runs is still unproven.

`OBSERVATION`: LWK `seq` counts every traced instruction while the Kernemul dump
counts driver-module instructions only, so only the *order* of RVAs is
comparable between the two, never the indices.

Next: to go past the instance boundary, compare at block level
(`chunk_verify.py` FLOW hashes on `.lchunk`/`.kchunk`) or compare the input that
selects one instance over the other.

`FACT` (why the shipped capture is not a full stream). The capture ran with
`[TRACE_IGNORE_ARM_MODE] on_demand=1 pairs=4`, and
`[TRACE_IGNORE_ENTRY] rip=0x142D3A8FB to=0x142D3A900 source=TRAP_TRACE
tf_before=1 tf_after=0` shows TF switched off on entry to the frame-4 callee.
Host-bound stubs also run with TF off
(`[GUEST_API_TRACE_MODE] guest_va=... domain=HOST tf=OFF`). The trace contains
**none** of the eight pair endpoints (`0x2D4AFA9`, `0x2CCBBDA`, `0x2D40488`,
`0x2D1A7DE`, `0x2DBE18D`, `0x2CC3D7B`, `0x2D3A8FB`, `0x2D3A900`): the regions
are absent as a whole, not just their interiors. The last record of the capture
is `.stub0` (`seq 4,804,643`, RVA `0xE1000`, `call [rip+...]`), so the trace is
not cut at the end - the middle is missing.

`FACT` (size of the path, for matching caps). Kernemul's driver-instruction
counter is stable across every run of the current configuration and gives:

```text
entry                                  idx 0
__security_init_cookie (0x5A518)       idx 182,498,104
first log emitter (0x18AD30)           idx 376,959,368
thread returns (end of run)            idx ~377,007,738
```

so `entry -> first emitter` = **376,959,368** and `cookie -> first emitter` =
194,461,264. (The four independent runs `km-stores`, `km-x`, `km-cookie` and
`km-window` all report the same `376,959,368`.) A cap of 380,000,000 covers the
whole run; a 200,000,000 cap stops at ~53% of the path. Runs with different
knobs (flag oracle, extra probes) change the path and therefore the counter
(e.g. `instrs=376,044,521` with the oracle), which is why the number looks
different between non-equivalent runs.

### Trace modes and speed (2026-11-17)

`FACT`: the canonical `build/` directory is configured **without** `-O2`
(`CMAKE_C_FLAGS` empty) and is older than the current source (it still shows the
pre-fix entry register set: `flags=0x206`, host `rbx`/`rbp` instead of guest
values).  Tracing runs should use `build-opt` (`-O2`).

`FACT`: 200k-step measurements on this box, `LWK_TRACE_FROM_ENTRY=1`,
`LWK_RDTSC_PIN=0x186529B8A004E0`:

```text
build/      + LWK_RKTRACE          wall 5.94 / 5.23 s
build-opt   + LWK_RKTRACE          wall 3.54 / 3.11 s
build-opt   + LWK_RKTRACE_RAW_BIN  wall 2.70 / 2.97 s
```

`FACT`: new `LWK_RKTRACE_RAW_BIN=<path>` writes a bare `uint64` RVA stream (8
bytes per traced driver instruction, buffered in 131,072-entry blocks).  It
replaces the RKTRACE V2 record stream when set, so it is ~15% faster and ~5x
smaller, and it matches `KERNEMUL_CHUNK_DUMP_BIN`, which makes the LWK x Kernemul
comparison a direct `rva_diff.py` over two uint64 files (no semantic pass, no
extraction).  Verified at 20k: the raw stream and the RKTRACE-derived RVA
sequence are identical.

`FACT`: the harness changes behind this:
- `lwk_chunk_active()` lets `rktrace_emit_pre` skip the 15-byte opcode snapshot
  when chunk output is off;
- `lwk_address_space_lookup_guest/host` gained a region epoch plus an 8-entry
  direct cache (the 172-entry table was scanned linearly on every lookup);
- `record_guest_register_escapes()` uses a sorted-by-address index over the
  pointer events, so a register value only tests the ranges that can contain it
  (`LWK_ESCAPE_INDEX=0` restores the linear scan for A/B).  A/B at 20k, pinned:
  the RIP sequence is identical in all 20,001 records.

`FACT` (speed shape): the steady-state rate of the full single-stepped run is
~105,000 steps/s, i.e. ~1 h for the 377M steps of `entry -> first emitter`; the
first minutes are slower (loader + prologue).  Kernemul executes the same path
in minutes because it emulates (~0.4 us/instruction) while the harness pays a
signal, a sigreturn and the perf machinery per instruction (~9.5 us/step).

See `docs/determinism_notes.md` for why only RVA sequences can be compared.

### Subsequence map from the cookie to the dispatch (2026-11-17)

`METHOD`: the shipped capture runs natively inside its ignore pairs, so its RVA
stream is a *subsequence* of the full instruction stream.  Testing that - every
captured instruction must appear in the full stream, in order, with any number
of full-stream instructions in between - answers "how far do the runs agree"
without a full single-step LWK capture.  Tool:
`lwk-tools/subsequence_align.py --resync`.

`FACT`: LWK `lwk-cookie-to-Z.txt` (4,166,386 entries, cookie -> dispatch) against
Kernemul `km-full.rva.bin` (376,882,424 entries, entry -> return), anchored at
the cookie (`km index 182,360,256`):

```text
allowed holes (ignore pairs; Kernemul-only instructions) at LWK index:
    27 (+1)   6,671 (+4,297)   7,818 (+1)   15,039 (+1)   22,838 (+15,999)

split #1   LWK index 25,458   RVA 0x165933C   jmp rax
           LWK -> 0xD59863 (function entry) immediately
           KE  -> 0x30046F (jmp 0x18695D2) and reaches 0xD59863 610,556
                  instructions later
rejoin     both execute 0xD59863 and stay identical for 3,813 instructions
split #2    RVA 0xD5A7F0   jmp rax
           LWK -> 0xAEB247, KE -> 0xCC63E5, and the Kernemul stream never
                  executes 0xAEB247 again in the following 200,000,000
                  instructions
```

`CONCLUSION`: "aligned from the cookie to the dispatch" is **false**.  The runs
agree for the first 25,458 instructions after the cookie, the Kernemul side then
takes a 610,556-instruction detour and rejoins at `0xD59863` for 3,813
instructions, after which a second `jmp rax` (`0xD5A7F0`) sends them to different
functions and they never meet again.  The first divergence is the already known
chunk-165 `jmp rax` at `0x165933C`.

`OBSERVATION`: this makes a full single-step LWK capture unnecessary for the
alignment question.  The heavy loop regions can keep running natively (the
subsequence test tolerates the holes), which is why the 1h `build-opt` +
`LWK_RKTRACE_RAW_BIN` run was stopped after 60.8M steps.

### Next concrete question

Which input produces the `E0000050` payload (`0xC0000022` in Kernemul vs
`0xC0000365` in LWK)? The window before the log print contains
`KeRegisterBugCheckReasonCallback`, `NtQuerySystemInformation(SystemModuleInformationEx)`,
`KeSetTimer(180 s)`, `ExCreateCallback('\Callback\5428...')` and the anti-debug
`DbgPrompt('Hello, it Vanguard, who dis? ')`; `IoCreateFileEx` for
`C:\Windows\System32\drivers\Logs` and for `vgkbootstatus.dat` both succeed on
the Kernemul side. A separate, clearly wrong value sits next to it: the driver's
version print is `10 ; 0 ; 19045` in Kernemul but
`10 ; 105553116266496 ; 17469601961186708069` in LWK, i.e. LWK is formatting the
wrong arguments there (varargs/format modelling), which should be fixed before
using that print as an environment signal.

Given the facts above, the payload question is the VM-ISA question: the value
is materialised inside the packer and spilled to `[rsp+0x1c0]` before the
`0x20C798` thunk loads it into `r9`. Closing it needs a decoded `.grfn1`
instruction stream (REA or `lwk-tools`) instead of static byte patterns, or an
XMM-aware spill watch; neither exists in the current tooling.

## Documented LWK × Windows/Kernemul divergences

The first divergence points already recorded in the docs are all in `.riot1`,
not in `.grfn1`:

| Pair | First divergence | Meaning |
|---|---|---|
| LWK × real-800k | `0x2CCE9EF` (JZ) | `CMP [RAX+0x84],0` gives different ZF; RAX is a guest/module pointer |
| LWK × real-10m | `0x2D51FAD` / `0x2D51FA7` | PE `DataDirectory[0].VA=0x134000`; then host-vs-guest stack representation |
| LWK × real-10m (export capture) | `0x2CC3D7B` / `0x3084000` | `.riot1` loop exit decision (`jne 0x142CC3D75`) |
| LWK × Kernemul (C365) | slot `0x2FFE25` vs `0x300BB8` | dispatch at `0x1423C3113`; target `0x1423315F4` vs `0x1429E72D1` |
| LWK × Kernemul (chunk verifier) | `0x2DBFDA3` (chunk 1996) | `.riot1` loop body; first flow mismatch in the 10M comparison |

Important ordering:

```text
0x2CC3D7B / 0x2CCE9EF < 0x2D51FAD < 0x2DBFDA3 < 0x2FFE25 / 0x300BB8
```

The documented LWK × HTRACE divergences at `0x2CC3D7B`/`0x2D51FAD` are **not**
present in LWK × Kernemul: the chunk comparison aligns through them. The first
LWK × Kernemul flow mismatch is later, at `0x2DBFDA3` inside the `.riot1` loop
body. The C365 dispatch slot difference (`0x2FFE25` vs `0x300BB8`) is later
still, so it is downstream of the `0x2DBFDA3` divergence.

This makes `0x2DBFDA3` the next concrete root to refine: it is the earliest
LWK × Kernemul divergence, and it is in `.riot1`, before the C365 dispatch.

## Next concrete questions

1. Per-step RKTRACE around `0x69xxxx` (e.g., first chunk with that bucket) to
   recover the exact back-edge and loop body; compare with the documented
   `0x14069D119..0x14069E294` family.
2. Same for `0x296xxxx` (`0x14296BD4E/51`), `0x24Cxxxx`, `0x129xxxx`.
3. Map the four bucket entries to procedures with REA and check whether they
   are MBA helpers, VM dispatchers, or formatters.
4. Re-run the F4-skip path with a **20M allow-pair inside `.grfn1`** if the
   7.83M terminal is to be avoided; otherwise use the existing 7.83M capture.
