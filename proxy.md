# LWK Proxy Investigation

## NT Mock Post-Mock Run

Authoritative raw trace:

```text
out/windows_guest_findings/lwk_corrected_gs_v3_ntmock.rktrace
```

Capture:

```text
steps_captured = 800000
trace_done = 1
crashed = 0
driver_status = 0xD4494E49
environment_milestones = PASS
```

The run used `LWK_MOCK_NTOSKRNL=1`. The mock is a synthetic PE image created
by the harness, not the real Windows kernel. It supplies a guest-registered
`ntoskrnl.exe`, valid `MZ`/`PE` headers, and a base for
`RtlPcToFileHeader` to return.

Confirmed milestones:

```text
GS18              read=YES gate=YES branch=YES taken=YES
GS28              PASS
LOCKARRAY6        PASS
RtlPcToFileHeader calls=2 returned=YES
NT_PE             MZ=YES e_lfanew=0x80 PE=YES OptionalMagic=0x020B
NT_STATE_WRITES   PASS
D449              PASS
```

## E0/E1/E2 Causal Progression

```text
E0  GS:[0x28] incorrect
    -> fault at [RAX+0x68], with RAX=0

E1  GS:[0x28] corrected, no ntoskrnl backing
    -> reaches RtlPcToFileHeader
    -> cannot read ntoskrnl.exe PE
    -> aborts with STATUS_ACCESS_VIOLATION

E2  GS:[0x28] corrected + NT mock
    -> reaches LockArray[6]
    -> RtlPcToFileHeader returns 0xFFFFF80010000000
    -> reads MZ/e_lfanew/PE
    -> passes the post-mock dispatch region
    -> enters deep frames
    -> reaches D449
```

The mock does not remove D449. It removes the previous environmental blocker
and exposes the later path.

## Callstack Evidence

The post-mock callstack is in `./callstack/lwk_corrected_gs_v3_ntmock.*`:

```text
586774  0x142F1C2E0 -> 0x142D73ADD
590846  0x142D77F88
591264  0x142D7865A -> 0x142D443F1
591295  call 0x142CB563E
...
709439  0x142E81693 -> 0x142D5A47D
```

This proves that the run passed `RtlPcToFileHeader`, left the previous
repetitive region, entered deep frames, and reached D449.

## V18.1 Frame Interpretation

The reducer output is:

```text
lwk_corrected_gs_v3_ntmock/
```

The main body was numbered frame 2 in this callstack generation:

```text
frame = 2
observed = 591320
lowered = 37652
repeat_skipped = 213474
compact_statements = 798
```

`observed=591320` is a frame-local instruction count. It is not the total
trace length and does not mean execution stopped before the NT mock. The
callstack shows child frames beginning at `idx=591295`.

The V18.1 pseudo is semantic and frame-local. Absence of strings such as
`RtlPcToFileHeader`, `0xFFFFF80010100008`, or `D4494E49` from the pseudo is
not evidence that those events were absent. The harness log, RKTRACE, and
callstack are authoritative for those events.

## Deep Dive: GS18 and Post-NT Candidates

The current raw trace contains these relevant `JS` sites:

```text
0x142D4D2BF  -> 0x142F95638  taken
0x142CF7BB9  -> 0x1431D78B8 taken
0x142D0B9FB  -> 0x142FFCCD2 taken
0x142D57043  -> 0x143123F77 taken
```

The harness directly confirms the GS:[0x18] read and taken branch at
`0x142D4D2BF`. The two additional `JS` sites are candidates for the same
GS18/sign-bit family, but their flag producers still require direct semantic
confirmation. The current raw trace contains zero occurrences of:

```text
0x142CCED27
0x142CF3756
```

Thus five confirmed GS18 gates are not established for this trace. They may
belong to another trace or semantic generation. The safe invariant is:

```text
GS18_SIGN_GATE := signbit(GS:[0x18])
```

No individual GS gate should be patched until its producer, value, flags, and
branch outcome are logged.

## P0 Candidate Rejected: 0x142D41040

The proposed interpretation was:

```text
bit([RDX+0x08], 14) -> JB 0x142FD535D
[RDX+0x28] -> argument to a later call
```

The actual instruction sequence is:

```text
idx 606260  0x1431E3545: jmp rdx       RDX=0x142D41014
idx 606261  0x142D41014: push [rsp+0x220]
idx 606263  0x142D4101C: mov rax,[rsp+0xA0]
idx 606266  0x142D4102F: bt eax,0xE
idx 606270  0x142D41040: jb 0x142FD535D
```

At the `BT`, `EAX=0` and `RFLAGS=0x246`, so CF is zero and the `JB` is not
taken. `RDX=0x142D41014` is a code address, not an object pointer. There is
no `[RDX+0x08]` memory access in this sequence.

The later call is also unrelated to the proposed object:

```text
idx 606416  0x142D0B0D8: call 0x142D4A00F
RDX at call = 0x140000000
```

This differs from the RDX at `0x142D41040`, and the call does not load
`[RDX+0x28]`. The V18 expression
`flags_bittest(BASE_OFFSET_LOAD(rdx, 0x8), 0xE)` is therefore a provenance
association/modeling error or belongs to a different trace. It is not a
verified Windows object contract for this run.

## P1 Candidate Reclassified: 0x142D57043

The actual chain is:

```text
idx 652900  0x142D0B0DD: mov [rsp+0x1C0], rax
idx 652905  0x142D57031: mov rax,[rsp+0x160]
idx 652906  0x142D57039: test eax,eax
idx 652909  0x142D57043: js 0x143123F77
```

The stack adjustment makes the earlier `+0x1C0` store the later `+0x160`
load. The loaded value is `0xE0000135`, so `TEST EAX,EAX` sets SF and the
`JS` is taken. This is directly tied to the first NT state write in the
current run.

The existing V16 provenance closes the immediate gate input: `slot_p160` is a
single-def stack value from `0x1431AB7D5`, and the observed value is
`0xE0000135`, so `TEST EAX,EAX` sets `SF=1` and `JS` is taken.

It is not, however, the gate that causes D449. This branch is at `idx=652909`,
whereas the D449 materialization is already present at `idx=650449`. Its
provenance leaves include `frame_input_+0xc08` and frame-boundary addresses,
so it remains useful for later control analysis, but it is downstream of the
status production and cannot explain entry into that producer.

There are stores at `0x1431AB7D5` to a slot represented by V18 as
`slot_p160`, but the current evidence does not prove they feed the
`0x142D57043` occurrence. Those stores occur in other dynamic contexts and
must not be conflated with the NT state-write chain.

## Provenance

The currently available normalized/provenance artifacts are:

```text
out/windows_guest_findings/lwk_corrected_gs_v3_ntmock.events.jsonl
out/windows_guest_findings/provenance/lwk_corrected_gs_v3_ntmock.summary.txt
```

The first normalization was truncated at the tool default of approximately
250k records and was invalid for post-mock analysis. Full normalization has
now completed: `events.jsonl` contains 710206 expanded events and ends at the
`ret` with `RAX=0xD4494E49`. The tmux session is gone and its log is empty, so
the completion is established from the output and terminal event, not from a
summary log. Provenance and V18.1 still need to be rerun on this complete
input.

The concrete `slot_pF8_v20` chain is now closed for the observed loop. At
`0x142F0EE35`, `slot_pF8_v20` is written from `RDX=0`. Immediately upstream,
`[rsp+0xF0]` is loaded as `0x84900086085A5005` (and analogous values in later
iterations); `SHR 0x22`, `NOT`, and `AND 0x21` produce `R9=0`, while the other
factor is `1`. Thus `slot_pF8_v20=0`, and its consumers such as `v_39613`,
`v_40934`, and `v_41905` are zero by multiplication. This is an observed
trace fact, not yet proof that the value differs from native Windows.

A directed V5 provenance run over the complete normalized stream was executed
for the first `slot_pF8_v20` occurrence (`idx=28666`, `RIP=0x142F0EE35`):
`events_read=28667`, `nodes=42397`, `writes=26262`, `warnings=0`, and
`frontier=231`. It still reports `state_source=observed_trace_only` and
promotes the initial register/memory boundary instead of closing the stack
writer at `0x142F0E830`; it is therefore a validated capture, not yet the
final environmental causal frontier.

## D449 Seed Leaf Audit

The authoritative recursive provenance reaches the D449 mixer through:

```text
idx 648495  0x14304A7F1: r15 = [rsp+0x5e0] = 0xFFFFFFFFFFF6AF40
idx 648551  0x14304A8D1: r15 &= rdx       -> 0x140A4
idx 648559  0x14304A8E9: r15 &= rax       -> 0
idx 648563  0x14304A8F7: r15 = ~r15      -> 0xFFFFFFFFFFFFFFFF
idx 648564  0x14304A8FA: r15 *= rsi      -> 0x7E18C490A1AECA2B
```

The stack value `0xFFFFFFFFFFF6AF40` is therefore an observed external leaf,
but not a causal D449 input: `RAX=0` annihilates it before the multiply. The
`rsi` operand is produced from immediate constants and the constant mask
chain (`0x280648494CCB1BB2 -> 0x81E73B6F5E5135D5`), so the late D449 arithmetic
does not identify the missing environment value. The environmental question
is consequently control-flow reachability, not the value of this late stack
slot.

## Priorities

```text
P0  Find and provenance the first control decision before idx=650449 that
    selects the 0x14304... producer path. Do not use the 0x142D57043 branch
    as its cause.

P1  Preserve the completed provenance for 0xE0000135 at 0x142D57043 as a
    downstream control fact; compare its upstream frame inputs only if the
    earlier selector reaches this same state.

P2  Search for genuine guest memory loads using stable object pointers after
     the post-mock transition. Do not promote RDX+0x08/+0x28 without an actual
     memory access and a stable producer of RDX.

P3  Validate the first post-mock control divergence: LWK reaches the
     `OBJECT_B+0x08` consumer at `0x1430AB2FD`, while the available Windows
     capture ends before that consumer. Correlate this with the verified
    pre-`idx=650449` selector before changing LWK semantics.
```
