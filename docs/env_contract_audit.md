# Environment contract audit (LWK x Kernemul)

Status: schema v2 + prototype, 2026-11-17.

`lwk-tools/env_contract_audit.py` is a diagnostic over existing artifacts.  It
does not replace RKTRACE, Kernemul, provenance or the native executor, and it
never writes guest memory.  It answers two questions:

1. **diff** — does the object graph the LWK gives to `DriverEntry` have the same
   fields, content and relationships as the Kernemul/Windows one?
2. **scan** — which environment read precedes the first control decision, and
   which object/field is it?  The result is a *candidate* link, not a causal
   proof.

## 1. Why this exists

The N2 correction (`docs/c365_investigation.md` §17) was found by manually
walking `DriverObject -> DriverSection -> test/ cmovne -> jmp`.  The next
splits (N5) should not need another manual 600k-instruction walk, and the
auditor must not repeat the mistake of accepting a non-null pointer to an empty
object.

The principle is: compare **logical identity**, not raw VA.  An image pointer
`0x140000010` (LWK) and `0xFFFFF800019D2010` (KE) are the same `IMAGE+0x10`; a
driver object at `0xFFFF900000002000` (LWK) and `0xFFFFF80004CC4038` (KE) are
the same `OBJECT:DRIVER_OBJECT`.  A non-null pointer to a zero-filled region is
a **mismatch**, not a MATCH.

## 2. Schema v2

`lwk-tools/windows_env_schema.json` carries the modeled x64 offsets used by
`include/nt/ntdef.h` and `src/nt/kuser_shared_data.c`:

- `DRIVER_OBJECT` (0x150): `DriverSection` +0x28, `DriverExtension` +0x30,
  `DriverName` +0x38, `HardwareDatabase` +0x48, `DriverInit` +0x58,
  `DriverStartIo` +0x60, `DriverUnload` +0x68, `MajorFunction` +0x70
  (28 pointers).
- `DRIVER_EXTENSION` (0x28): `DriverObject` +0x0, `AddDevice` +0x8,
  `Count` +0x10, `ServiceKeyName` +0x18 (not `ServiceKeyName` at +0x10).
- `KLDR_DATA_TABLE_ENTRY`: the Windows 10 kernel layout used by
  `DriverSection`: `InLoadOrderLinks` +0x0, `ExceptionTable` +0x10,
  `ExceptionTableSize` +0x18, `GpValue` +0x20, `NonPagedDebugInfo` +0x28,
  `DllBase` +0x30, `EntryPoint` +0x38, `SizeOfImage` +0x40, names +0x48/+0x58.
  The user-mode `LDR_DATA_TABLE_ENTRY` remains declared separately; the two
  are not conflated.
- `KSYSTEM_TIME` (12 bytes) for `KUSER.SystemTime` (+0x14) and `TickCount`
  (+0x320), instead of a flat `u64`.
- `KPCR_MODEL` / `KPRCB_MODEL` for the `windows_minimal` profile; the `Irql`
  byte overlaps `CurrentPrcb` and declares that overlap explicitly.

`validate_schema()` rejects overlapping fields without an `overlaps`/`alias`
declaration, `ptr_array` without `count`/`element_size`, and required pointers
without a target type.  The v2 schema passes.

## 3. N2, reproduced automatically

### 3.1 Before the fix: required object missing

Fixture: `lwk-tools/tests/fixtures/env_n2_{lwk,ke}.json`.

```text
[ENV_CONTRACT_SUMMARY] fields=44 mismatches=6
[ENV_MISMATCH] DRIVER_OBJECT.DriverSection  REQUIRED_OBJECT_MISSING  LWK=NULL  KE=DriverSection+0x0
[ENV_MISMATCH] DRIVER_OBJECT.DriverExtension REQUIRED_OBJECT_MISSING LWK=NULL  KE=DRIVER_EXTENSION+0x0
[ENV_MISMATCH] DRIVER_OBJECT.DriverName      DIFFERENT               LWK=''   KE='\\Driver\\vgk'
[ENV_MISMATCH] DRIVER_OBJECT.DriverInit      MISMATCH_NULL            LWK=NULL KE=IMAGE+0x2CBE13C
[ENV_MISMATCH] DRIVER_EXTENSION.*            MISSING_OBJECT          LWK=object absent  KE=PRESENT
[ENV_MISMATCH] KLDR_DATA_TABLE_ENTRY.*       MISSING_OBJECT          LWK=object absent  KE=PRESENT
```

### 3.2 After the fix: non-null but zero-filled is a mismatch

Fixture: `lwk-tools/tests/fixtures/env_n2_lwk_zeroed_section.json` (the pointer
exists, the LDR object is a zeroed 0x100-byte block).

```text
[ENV_CONTRACT] DRIVER_OBJECT
  !! +0x28 DriverSection      ZEROED_REQUIRED_OBJECT  LWK=DriverSection+0x0 (zeroed)  KE=DriverSection+0x0
  !! +0x30 DriverExtension    ZEROED_REQUIRED_OBJECT  LWK=DRIVER_EXTENSION+0x0 (zeroed)  KE=DRIVER_EXTENSION+0x0
  !! +0x38 DriverName         DIFFERENT               LWK=''  KE='\\Driver\\vgk'
  !! +0x58 DriverInit         MISMATCH_NULL            LWK=NULL  KE=IMAGE+0x32CC13C
[ENV_CONTRACT] KLDR_DATA_TABLE_ENTRY
  !! +0x00 *                  ZEROED_REQUIRED_OBJECT  LWK=zero-filled  KE=content present
[ENV_CONTRACT_SUMMARY] fields=44 mismatches=6
```

This is the case the earlier prototype got wrong: `DriverSection` pointed to an
object with the right identity but no content, and the diff still said `MATCH`
with a note.  Now it is a mismatch, both at the pointer and at the object
level.  `MajorFunction` is compared as 28 elements; `UNICODE_STRING` values are
compared as text; `KSYSTEM_TIME` as LowPart/High1Time.

### 3.3 The control-read scan

```text
$ env_contract_audit.py scan --schema lwk-tools/windows_env_schema.json \
    --objects lwk-tools/tests/fixtures/env_n2_ke.json \
    --ke-dump /tmp/opencode/cmp/ke-dump2.out \
    --start-seq 182540900 --end-seq 182544000 --window 3000

[ENV_READ] seq=182541240 rva=0x16593E9 DRIVER_OBJECT.DriverSection value=0xFFFFF80004CC2000
  test  seq=182541243 rva=0x16593F7 test
  cond  seq=182541245 rva=0x16593FF cmove
  cond  seq=182541246 rva=0x1659408 sete
  cond  seq=182541264 rva=0x165945C cmovne
  ...
  sink  seq=182543860 rva=0x165933C jmp (indirect)
  causal=unproven (candidate)
[ENV_READ_SUMMARY] environment_reads=1 control_candidates=1
```

The read, the `test`, the selecting `cmovne` and the `jmp rax` are the N2
chain.  The tool labels it **candidate** because a forward window does not prove
that the `test` consumes the loaded value or that the flags reach the `jmp`
without being overwritten.

### 3.4 Real LWK snapshot (P3)

The harness now writes the object graph before the first driver instruction:

```text
LWK_ENV_SNAPSHOT=/tmp/opencode/lwk-env.json   ./build-opt/test_target_driver_entry_experimental
[ENV_SNAPSHOT] wrote /tmp/opencode/lwk-env.json
```

Diffing that snapshot against the KE fixture gives the real preflight:

```text
[ENV_CONTRACT_SUMMARY] fields=47 mismatches=4
[ENV_MISMATCH] DRIVER_OBJECT.DriverSection  ZEROED_REQUIRED_OBJECT  LWK=DriverSection+0x0 (zeroed)  KE=DriverSection+0x0
[ENV_MISMATCH] DRIVER_OBJECT.DriverName     DIFFERENT               LWK=''  KE='\\Driver\\vgk'
[ENV_MISMATCH] DRIVER_OBJECT.DriverInit     MISMATCH_NULL            LWK=NULL  KE=IMAGE+0x2CBE13C
[ENV_MISMATCH] KLDR_DATA_TABLE_ENTRY.*      ZEROED_REQUIRED_OBJECT   LWK=zero-filled  KE=content present
```

`DriverExtension->DriverObject` now matches by logical identity: the shared
builder links it and both the harness and `driver_runtime` call the link.

## 4. What else the Windows/Kernemul side has that the LWK harness does not

The canonical experimental harness uses a simpler path than the runtime's
`driver_runtime`/`kernel_execution_context`.

| object / field | Windows/Kernemul | LWK harness (canonical) | runtime path | status |
|---|---|---|---|---|
| `DRIVER_OBJECT.Type/Size` | 4 / 0x150 | set | set | match |
| `Flags` | 0x2 | 0 (`dispatch_initialize`) | 0x2 | gap |
| `DeviceObject` | NULL or real | 0 | 0 | unknown |
| `DriverStart`/`DriverSize` | image base/size | set | set | match |
| `DriverSection` | `KLDR_DATA_TABLE_ENTRY` | pointer set, **object zeroed** | pointer set, object zeroed | content missing |
| `DriverSection` fields | `DllBase`, `EntryPoint`, `SizeOfImage`, names, links | all zero | all zero | missing |
| `DriverExtension` | non-null, back-pointer | pointer set, **object zeroed** | object zeroed | missing |
| `DriverExtension->DriverObject` | back-pointer | set by `lwk_driver_entry_link_driver_object` | set | **match** |
| `DriverName` | `\Driver\vgk` | empty | empty | missing |
| `HardwareDatabase` | registry path | 0 | 0 | missing |
| `DriverInit` | entry VA | 0 (entry called directly) | 0 | missing |
| `DriverUnload` | optional | 0 | 0 | unknown |
| `MajorFunction[]` | real/zero | 0 | default dispatch | gap |
| `RegistryPath` | `...\Services\vgk` | `...\Services\TargetDriver` | `...\Services\vgk` | **mismatch** |
| `KPCR.Self/CurrentPrcb/Irql` | real | modeled minimal | processor control region | partial |
| `KPRCB.CurrentThread` | real KTHREAD | 0 | set | missing in harness |
| `KTHREAD/ETHREAD/EPROCESS` | real graph | absent (host TLS) | built | missing in harness |
| `KUSER.NtSystemRoot` | `C:\Windows` | modeled | modeled | match |
| `KUSER.SystemTime/TickCount` | real time (`KSYSTEM_TIME`) | modeled/pinned | modeled | value differs |
| `KUSER.KdDebuggerEnabled` | 0 | 0 | 0 | match |
| `PsLoadedModuleList` | linked list | registry only | registry only | missing |
| module base | kernel VA | `0x140000000` | `0x140000000` | profile question (§16.4) |

The highest-probability N5 inputs are the **content** of `DriverSection` (the
LDR entry fields), `DriverExtension->DriverObject`, and the **registry path
name**.  The pointer is no longer NULL, but the object behind it is still a
zeroed 0x100-byte allocation.

## 5. Limits

- `scan` is a **candidate forward slice**: it links a read to the first
  `test`/`cmp` on the destination register and then to the first
  `setcc`/`cmov`/`jcc` and the first indirect `jmp`/`call` in the window.  It
  does not track register versions, flag clobbers or the actual jump target.
  The output says `causal=unproven`.
- A read inside an LWK ignore pair is not in the RKTRACE.  For N2 the LWK
  capture jumps from `0x255392` to `0x16593EC`, so `scan --ke-dump` is the path
  that sees `0x16593E9`.
- GS/FS-relative operands use `--gs-base`/`--fs-base`; the value is not in the
  RKTRACE header, so the caller supplies the profile base.
- `mem_read()` uses the Capstone operand access attributes when available and
  falls back to the mnemonic heuristic; read-modify-write (`add [mem],reg`) is
  a read.  `load_value()` only attributes a value for direct loads
  (`mov`/`movzx`/`movsx`); `cmp`/`test` and RMW instructions report
  `<not_a_direct_load>`.
- The snapshots are an explicit interface.  The tool does not read guest memory
  by itself; a harness `--dump-env` and a Kernemul memory extractor are the
  next producers.

## 6. Next steps (P2/P3 status)

1. **P2 — builder content (partial).**  The extension back-pointer is linked
   (`DriverExtension->DriverObject`) by the shared builder and both paths.  The
   `KLDR_DATA_TABLE_ENTRY` content fill (DllBase, EntryPoint, SizeOfImage,
   self-links, FullDllName/BaseDllName) was attempted and **crashed** at
   `0x9F6D2` (SIGSEGV, wild source `0xFFFF9FAA36B98150`, `rsi/r12=0x142CBE13C`,
   `rcx=0x700000017320`).  The packer follows the loader entry and decodes a
   name/entry pointer that the current arena model does not map.  The fill was
   reverted; the pointer-only path is green (`0x30046F -> 0xD59863`, 1.5M,
   `crashed=0`).  Next: recover that decode (and the `0x700000...` arena)
   before re-enabling the content.
2. **P3 — snapshots (done for LWK).**  `LWK_ENV_SNAPSHOT` writes the driver
   object, extension and section before `DriverEntry`; `diff` consumes it.  The
   Kernemul memory-snapshot extractor remains.
3. **P4 — causality.**  Track register versions, flag producers/clobbers and
   the jump target to turn `CONTROL_CANDIDATE` into a proven dependency.
4. **P5 — N5.**  Run `scan` on `0xD5A7F0` with the post-P2 snapshot and correct
   the first remaining contract field.

Related: `docs/c365_investigation.md` §17, `docs/frame_topology_cookie_dispatch.md`
§N2.1, `docs/lwk_ke_alignment.md` §3.1.
