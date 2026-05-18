# LWK Architectural Hardening Roadmap
## Inspired by QEMU/Wine maturity patterns

### PHASE 1: FOUNDATION (DONE)
- [x] Border formal guest↔host: ptr_classify, ASSERT_HOST_PTR, ASSERT_GUEST_TRANSLATED
- [x] CRT isolation: runtime_*_safe wrappers, wired into stubs
- [x] Fail-fast: ptr_die() signal-safe crash on violation
- [x] Calling convention firewall: ASSERT_ARG_TRANSLATED/GUEST
- [x] Object liveness: ASSERT_OBJECT_LIVE via handle table
- [x] All fprintf/printf gateados, vsprintf_s guest→host fix
- [x] Pointer provenance: IMAGE/POOL/STACK/KUSER/HOST/LIBC/LOW32/UNKNOWN

### PHASE 2: ABI & STACK INTEGRITY (NEXT)
- [ ] ABI integrity: snapshot nonvolatile regs before/after stub
- [ ] ASSERT_STACK_ALIGNED() — 16-byte boundary
- [ ] Shadow space validation (32 bytes below RSP)
- [ ] Redzone validation (128 bytes above RSP, SysV)
- [ ] Guest stack hardening: frame provenance, canaries
- [ ] Stack ownership tracking (guest frame vs host frame)

### PHASE 3: LIFETIME & FUZZING
- [ ] Object ownership enum: BORROWED/OWNED/PINNED/TEMP/COPIED
- [ ] Stub fuzzing framework (CRT, CNG, UNICODE_STRING, IRP paths)
- [ ] ASSERT_OWNED / ASSERT_BORROWED
- [ ] Double-free detection in pool allocator
- [ ] Fuzz inputs: LOW32 ptr, freed ptr, NULL, misaligned, unterminated strings

### PHASE 4: SIGNAL-SAFE DEBUGGER
- [ ] Full signal-safe crash handler (pure write(), no fprintf/malloc)
- [ ] safe_hex/safe_dec/safe_str formatters in crash path
- [ ] Guest stack classifier in crash dump
- [ ] ABI_CROSS tracing in trace_ring

### PHASE 5: ADVANCED (FUTURE)
- [ ] Separate guest stack from host stack
- [ ] Deterministic replay
- [ ] Full IRQL model
- [ ] APC/DPC support
- [ ] Scheduler/runtime parallelism

### NOT IN SCOPE (DEFERRED)
- [ ] Deterministic replay engine
- [ ] Full scheduler emulation
- [ ] Hypervisor-level isolation
- [ ] WOW64 compatibility layer

### COMPLETED (Phase 1)
- ✓ Pointer provenance: ptr_classify, ASSERT_HOST_PTR, ASSERT_GUEST_TRANSLATED
- ✓ CRT isolation: runtime_*_safe wrappers wired into ntcrt_stubs
- ✓ Calling convention firewall: ASSERT_ARG_TRANSLATED/GUEST
- ✓ Object liveness: ASSERT_OBJECT_LIVE
- ✓ All fprintf/printf gateados (DbgPrint, BCrypt, ntoskrnl_stubs, dispatch)
- ✓ vsprintf_s: guest→host translation before libc vsnprintf
- ✓ CRT stubs audit: all verified, only vsprintf_s had libc leak
- ✓ post-KeDereg single-step window with anti-analysis bypass
- ✓ trace_ring: central event stream, signal-safe dump
- ✓ Loader bounds: IAT, reloc, image-range checks
- ✓ Guest ptr API: guest_ptr_read/string/wstring/write

