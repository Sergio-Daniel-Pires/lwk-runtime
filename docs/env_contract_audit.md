# Environment contract audit (LWK x Kernemul)

Status: prototype, 2026-11-17.

`lwk-tools/env_contract_audit.py` is a diagnostic over existing artifacts.  It
does not replace RKTRACE, Kernemul, provenance or the native executor, and it
never writes guest memory.  It answers two questions:

1. **diff** — does the object graph the LWK gives to `DriverEntry` have the same
   fields and relationships as the Kernemul/Windows one?
2. **scan** — which environment read feeds the first control decision, and
   which object/field is it?

## 1. Why this exists

The N2 correction (`docs/c365_investigation.md` §17) was found by manually
walking `DriverObject -> DriverSection -> test/ cmovne -> jmp`.  The same
information can be produced mechanically, and the next splits (N5) should not
need another manual 600k-instruction walk.

The principle is: compare **logical identity**, not raw VA.  An image pointer
`0x140000010` (LWK) and `0xFFFFF800019D2010` (KE) are the same `IMAGE+0x10`; a
driver object at `0xFFFF900000002000` (LWK) and `0xFFFFF80004CC4038` (KE) are
the same `OBJECT:DRIVER_OBJECT`.  A non-null pointer to a zero-filled region is
`ZEROED`, not `MATCH`.

## 2. Schema

`lwk-tools/windows_env_schema.json` carries the modeled x64 offsets used by
`include/nt/ntdef.h` and `src/nt/kuser_shared_data.c`:

- `DRIVER_OBJECT` (0x150): `DriverSection` +0x28, `DriverExtension` +0x30,
  `DriverName` +0x38, `HardwareDatabase` +0x48, `DriverInit` +0x58,
  `DriverStartIo` +0x60, `DriverUnload` +0x68, `MajorFunction` +0x70.
- `DRIVER_EXTENSION`: `DriverObject` back-pointer +0x0.
- `LDR_DATA_TABLE_ENTRY`: `DllBase` +0x30, `EntryPoint` +0x38,
  `SizeOfImage` +0x40, `FullDllName` +0x48, `BaseDllName` +0x58.
- `UNICODE_STRING`, `KUSER_SHARED_DATA`, and the `windows_minimal` KPCR/KPRCB
  profile (`Self`, `CurrentPrcb`, `Irql`, version, `StallScale`, and
  `KPRCB.CurrentThread` at +0x8).

Unknown offsets stay `UNKNOWN`; the tool never invents a field name.

## 3. N2, reproduced automatically

Fixture: `lwk-tools/tests/fixtures/env_n2_{lwk,ke}.json`.

```text
$ env_contract_audit.py diff --schema lwk-tools/windows_env_schema.json \
    --lwk lwk-tools/tests/fixtures/env_n2_lwk.json \
    --ke  lwk-tools/tests/fixtures/env_n2_ke.json

[ENV_CONTRACT] DRIVER_OBJECT
  !! +0x28 DriverSection  REQUIRED_OBJECT_MISSING  LWK=NULL  KE=DriverSection+0x0
[ENV_CONTRACT] LDR_DATA_TABLE_ENTRY
  !! +0x00 *              MISSING_OBJECT           LWK=object absent  KE=PRESENT
[ENV_CONTRACT_SUMMARY] fields=16 mismatches=2
```

`scan` on the Kernemul per-step dump finds the read and its control chain:

```text
$ env_contract_audit.py scan --schema lwk-tools/windows_env_schema.json \
    --objects lwk-tools/tests/fixtures/env_n2_ke.json \
    --ke-dump /tmp/opencode/cmp/ke-dump2.out \
    --start-seq 182540900 --end-seq 182544000 --window 3000

[ENV_READ] seq=182541240 rip=0xFFFFF8000302B3E9 \
           DRIVER_OBJECT.DriverSection value=0xfffff80004cc2000
  test  seq=182541243 rip=0xFFFFF8000302B3F7 test
  cond  seq=182541245 rip=0xFFFFF8000302B3FF cmove
  cond  seq=182541246 rip=0xFFFFF8000302B408 sete
  cond  seq=182541264 rip=0xFFFFF8000302B45C cmovne
  ...
  sink  seq=182543860 rip=0xFFFFF8000302B33C jmp (indirect)
```

That is the N2 report: `DRIVER_OBJECT`, `+0x28`, `DriverSection`,
`DRIVER_OBJECT -> DriverSection`, the `test` at `0x16593F7`, the selecting
`cmovne` at `0x165945C`, and the `jmp rax` at `0x165933C`.

## 4. What else the Windows/Kernemul side has that the LWK harness does not

This is the answer to "is there more of DriverObject/KPCR/KPRCB/KUSER that
Kernemul runs and we do not?".  The canonical experimental harness
(`tests/test_target_driver_entry_experimental.c`) uses a **simpler** path than
the runtime's `driver_runtime`/`kernel_execution_context`; both paths are
listed.

| object / field | Windows/Kernemul | LWK harness (canonical) | runtime path | status |
|---|---|---|---|---|
| `DRIVER_OBJECT.Type/Size` | 4 / 0x150 | set | set | match |
| `Flags` | 0x2 | 0 (`dispatch_initialize`) | 0x2 | gap |
| `DeviceObject` | NULL or real | 0 | 0 | unknown |
| `DriverStart`/`DriverSize` | image base/size | set | set | match |
| `DriverSection` | `LDR_DATA_TABLE_ENTRY` | was **NULL**; now non-null | set | fixed at the pointer |
| `DriverSection` content | `DllBase`, `EntryPoint`, `SizeOfImage`, names, links | **zero block** | **zero block** | missing |
| `DriverExtension` | non-null, back-pointer | was NULL; now zero block | zero block | missing back-pointer |
| `DriverExtension->DriverObject` | back-pointer | 0 | 0 | missing |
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
| `KUSER.SystemTime/TickCount` | real time | modeled/pinned | modeled | value differs |
| `KUSER.KdDebuggerEnabled` | 0 | 0 | 0 | match |
| `PsLoadedModuleList` | linked list | registry only | registry only | missing |
| module base | kernel VA | `0x140000000` | `0x140000000` | profile question (§16.4) |

The highest-probability N5 inputs are the **content** of `DriverSection` (the
LDR entry fields), `DriverExtension->DriverObject`, and the **registry path
name**.  The pointer is no longer NULL, but the object behind it is still a
zeroed 0x100-byte allocation.

## 5. Limits

- `scan` is a **heuristic forward slice**: it links a read to the first
  `test`/`cmp` on the destination register and then to the first `setcc`/
  `cmov`/`jcc` and the first indirect `jmp`/`call` in the window.  It does not
  follow the full flag/dataflow through intermediate registers; the `conds`
  list is a superset (it can include consumers of the same flags that are not
  the selector).
- A read inside an LWK ignore pair is not in the RKTRACE.  For N2 the LWK
  capture jumps from `0x255392` to `0x16593EC`, so the read at `0x16593E9` is
  only visible in the Kernemul per-step dump; `scan --ke-dump` covers that.
- The snapshots are an explicit interface.  A future `--dump-env` on the
  harness and a `KERNEMUL_MEM_SNAPSHOT` extractor can fill them automatically;
  the tool does not read guest memory by itself.
- A missing field is reported as `UNKNOWN`/`FIELD_UNAVAILABLE`, not as a
  mismatch.  Only `NULL` vs non-NULL, object identity, and scalar differences
  are contract failures.

## 6. Next steps

1. Emit the LWK snapshot from the harness (`DriverObject`, extension, section,
   `RegistryPath`, modules, KPCR/KUSER) and the KE snapshot from the pinned
   memory window; run `diff` before `DriverEntry`.
2. Populate `DriverSection` with a real `LDR_DATA_TABLE_ENTRY` (DllBase =
   image base, SizeOfImage, EntryPoint, names, links) and the extension
   back-pointer; rerun the 1.5M check and watch N5.
3. Align `RegistryPath` to `...\Services\vgk` (or prove the name is not read)
   and record the A/B.
4. Repeat `scan` on the N5 window (`0xD5A7F0`) with the post-N2 snapshot.

Related: `docs/c365_investigation.md` §17, `docs/frame_topology_cookie_dispatch.md`
§N2.1, `docs/lwk_ke_alignment.md` §3.1.
