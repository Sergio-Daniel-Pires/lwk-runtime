# Guest VA vs host VA (design note)

Status: decision note, 2026-11-16.  Prior art collected in
`/tmp/opencode/va_research.md` (QEMU linux-user, FEX/Box64, Wine/WoW64,
DynamoRIO/Valgrind/Pin/Rosetta, Speakeasy/Qiling/semu/gVisor/UMDF).

## Question

The runtime executes x86-64 Windows kernel-driver code **natively** in a Linux
user process (single-step via TF) and currently maps guest VAs 1:1 into the
host.  Can that be decoupled so the guest can use kernel-space addresses
(`0xFFFFF800_xxxxxxxx`), which a real driver sees?

## Answer

**Not while the code executes natively in user space.**  Every load/store the
CPU executes uses the computed effective address directly in the process page
tables, so a guest VA must be a valid host VA.  On Linux x86-64 (4-level,
`TASK_SIZE_MAX = 0x7ffffffff000`) the kernel half is not mappable:

```text
mmap(0xFFFFF80000000000)                -> ENOMEM
LWK_IMAGE_BASE=0xFFFFF800019D2000        -> unavailable (base=(nil))
LWK_STACK_BASE=0xFFFFF80004CD0000        -> GUEST_STACK_MAP_FAILED ... ENOMEM
load 0xFFFFF800_...                     -> SIGSEGV / SEGV_MAPERR (no PTE)
load non-canonical                      -> SIGSEGV / si_code 128 (SI_KERNEL, #GP)
```

LAM_U57 and 5-level paging do not change this: LAM only relaxes canonicality
for user pointers, and with LA57 the kernel half starts at
`0xff00000000000000`.

## What other projects do

| Project | Model | Kernel-half VAs? |
|---|---|---|
| QEMU linux-user | one linear `guest_base` bias (`g2h/h2g`), softmmu lookup per access; `reserved_va` reserves the guest space `PROT_NONE` and places guest `mmap`s inside it; identity tried first, otherwise the first free hole | **No** — a guest `mmap` above returns `ENOMEM`; a load faults for lack of a softmmu entry |
| FEX-Emu | no translation: guest VA == host VA; *reserves* the whole 48-bit window so the guest cannot allocate outside its architectural range | No (by construction) |
| Box64 | pass-through `mmap` + validation; re-maps into a 47-bit hole or returns `ENOMEM`; `BOX64_RESERVE_HIGH` guards the upper ranges | No (refuses) |
| Wine / WoW64 | *is* the kernel in user mode; reserves the upper half so accesses there are violations; 32-bit pointers kept 32-bit by code-segment/LDT | No — a binary dereferencing `0xFFFFF800...` cannot run |
| DynamoRIO / Pin | app keeps its VAs; only code moves to a code cache | No |
| Valgrind | identity + a shadow map of VAs; the tool JITs every access | No |
| Rosetta 2 | per-process translation; user-VA window only | No (kexts unsupported) |
| Speakeasy / Qiling (Unicorn) | no MMU; pages are an emulator map keyed by 64-bit integers, so `0xFFFFF800...` is just a number | Yes — but no native execution and every kernel semantic is faked |
| semu (RV32) | software MMU/TLB | Yes (full-system emulator) |
| gVisor | hardware page tables (KVM/EPT) or a separate process; never pointer arithmetic | Yes via EPT |
| UMDF | user-mode driver framework: drivers get user VAs only, buffers marshalled | No (by design) |

Two consistent lessons:

1. Every project that runs code **natively** keeps guest VA == host VA and
   *refuses* addresses it cannot represent (QEMU/Box64 return `ENOMEM`; FEX/Wine
   reserve the range so the access is a clean violation).
2. Every project that *does* present kernel VAs gives up native execution
   (software MMU/TLB) or owns the page tables (KVM/EPT).  Nothing fakes a real
   CPL3 dereference of a kernel address.

## Where LWK stands

Already decoupled:

- `src/runtime/address_space.c` keeps `guest_base` **and** `host_base` per
  region with `lwk_address_space_translate_{read,write,exec}` (20 call sites);
- `src/nt/pool_stubs.c` in `hybrid`/`strict` already maps the backing anywhere
  and registers `guest_base != host_base` (`[KERNEL_POOL] FALLBACK ...
  POOL_REDIR required`), so the pool *guest* VAs can be kernel-like;
- `src/nt/kuser_shared_data.c` maps `KUSER_SHARED_DATA` at `0x7FFE0000` (as
  Windows does);
- stubs already return synthetic system-space values
  (`system_stubs.c: return (void*)0xFFFFF80000001000ULL`);
- `RtlPcToFileHeader`/`[MODULE_IDENTITY]` resolve from the module registry, not
  from the address.

Still coupled (identity by necessity):

- image (`pe_loader.c` maps at the preferred base, `fixed_base=1`, no
  relocations) and stack (`guest_resources.c` maps at `requested_guest_base`,
  `guest_base == host_base`).

This is why the packer's `rsp`-derived state differs from Kernemul: LWK's stack
is user-space, a Windows kernel stack is not, and no environment knob can change
that.  See `docs/chunk_verifier_comparison.md` ("Results: the base does not
matter, the stack does").

## Decision

1. **Keep identity for anything the CPU executes**, and make it explicit and
   checked (QEMU's `probe_guest_base` discipline): probe with
   `MAP_FIXED_NOREPLACE`, fail loudly with the requested VA and the reason, never
   silently relocate.
2. **Never map the kernel half.**  Reserve the top of the user half (Wine's
   boundary) so guest allocations are stable and accesses there are clean
   faults.
3. **Classify faults instead of crashing blindly**: canonical kernel VA
   (`SEGV_MAPERR`) = a *modeled* access we can service or answer; non-canonical
   (`SI_KERNEL`, `si_code 128`) = a genuine guest bug.  Count and log both with
   RIP/RVA.
4. **Decouple every runtime-owned region** (pool, objects, IRP buffers, MDLs,
   handles): the guest may see kernel-like VAs; the backing stays in user space
   and translation happens at the boundary.  This is where the "gap" can
   actually be closed.
5. **Do not attempt a kernel-like `rsp`/image base natively.**  It requires
   either per-access translation (DBI, 10-100x, replaces the TF model) or a VMM
   (KVM + EPT: a VM exit per single step, plus a minimal device model).  Both
   are new execution substrates; only consider them if the driver turns out to
   dereference arbitrary kernel memory.
6. **`.grfn1` comparison stays semantic** until (5) exists: the packer is
   environment-polymorphic (stack-keyed), so byte-exact FLOW equality there is
   not attainable by matching the environment.

## Plan

| step | work | acceptance |
|---|---|---|
| M1 | fault classifier + counters (`[KERNEL_VA_FAULT]`, `si_code` split), final report line | a synthetic kernel-VA dereference is classified, not fatal; non-canonical still aborts |
| M2 | identity probe: explicit `MAP_FIXED_NOREPLACE` with a one-line diagnosis for image and stack; document the invariant | requesting a kernel VA fails at load with `[GUEST_LAYOUT] ... not representable in a user process` |
| M3 | finish decoupling runtime-owned regions (pool already; objects/IRP buffers/MDL) | guest-visible VA != host backing for those classes, translation counted, tests |
| M4 | evaluate KVM/EPT only if M1 shows real kernel-memory access from the driver | documented go/no-go with numbers |

M1 and M2 are bounded and preserve the ~47 s / 1M-step budget.
