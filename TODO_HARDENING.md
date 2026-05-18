# LWK Architectural Hardening Roadmap
## Inspired by QEMU/Wine maturity patterns

### HIGH PRIORITY

#### 1. Fail-fast asserts [DONE]
- `ASSERT_HOST_PTR(ptr, stub)`: crash if guest ptr reaches host boundary
- `ASSERT_GUEST_TRANSLATED(ptr, stub)`: crash if untranslated guest ptr used
- `ptr_classify()`: IMAGE/POOL/STACK/HOST/LOW32/LIBC/UNKNOWN
- `ptr_die()`: signal-safe diagnostic + abort

#### 2. CRT isolation layer
- [x] `runtime_memcpy_safe()`: validates src/dst, classifies pointers
- [x] `runtime_memmove_safe()`: same
- [x] `runtime_memset_safe()`: validates ptr
- [x] `runtime_strlen_safe()`: validates string ptr before libc call
- [x] `runtime_strcmp_safe()`: validates both ptrs
- [x] `runtime_strchr_safe()`: validates ptr
- [x] `runtime_vsnprintf_safe()`: validates guest fmt/buf before libc
- [ ] Replace all direct libc calls in stubs with runtime_* wrappers
- Rule: NO stub calls libc directly

#### 3. Signal-safe crash handler
- [ ] Remove all `fprintf`/`printf`/`backtrace_symbols` from signal paths
- [ ] Replace with `write()` + safe formatters (safe_hex, safe_dec, safe_str)
- [ ] `trace_ring_dump()` already signal-safe ✓
- [ ] Crash summary: pure write() only
- Rule: signal handler calls ONLY async-signal-safe functions

#### 4. Guest↔host boundary API
- [x] `guest_ptr_read(guest, len, out)` — already in guest_ptr.h
- [x] `guest_ptr_string(guest, out)` — already in guest_ptr.h
- [x] `guest_ptr_wstring(guest, out)` — already in guest_ptr.h
- [x] `guest_ptr_write(guest, src, len)` — already in guest_ptr.h
- [ ] Deprecate identity-mapped assumption

### MEDIUM PRIORITY

#### 5. Calling convention firewall
- [x] `ASSERT_ARG_TRANSLATED(arg, stub, name)` — fail-fast on untranslated ptrs
- [x] `ASSERT_ARG_GUEST(arg, stub, name)` — verify IMAGE/POOL/KUSER range
- [x] Shadow space constant (32 bytes)
- [ ] Full ms_abi/SysV boundary audit of all stubs

#### 6. Loader hardening
- [x] IAT bounds checking (import_audit.c:391-396)
- [x] Image-range validation before IAT write (import_audit.c:399-400)
- [ ] mprotect audit: no overlap with libc data/bss
- [ ] Section alignment validation
- [ ] Relocation bounds checking

#### 7. Object model
- [x] `ASSERT_OBJECT_LIVE(obj)` — fail-fast via handle table
- [ ] Reference counting for DEVICE_OBJECT, IRP, MDL
- [ ] Typed handles with validation
- [ ] Ownership tracking per object

#### 8. Memory ownership
- [ ] Ownership enum: BORROWED, OWNED, PINNED, TEMP, COPIED
- [ ] Track per pool allocation
- [ ] `ASSERT_OWNED(ptr)` / `ASSERT_BORROWED(ptr)`
- [ ] Double-free detection

### LOW PRIORITY

#### 9. Deterministic tracing
- [ ] Binary ring-buffer already exists (trace_ring) ✓
- [ ] Add structured events: GUEST_TO_HOST, HOST_TO_GUEST, ABI_CROSS, LIBC_CALL
- [ ] Zero-allocation event recording
- [ ] Lock-free producer

#### 10. VM-aware execution
- [ ] Detect obfuscated VM patterns (TEST reg,0 + JNO, etc.)
- [ ] Auto-classify invariant branches
- [ ] VM entry/exit tracking
- [ ] Anti-analysis counter-detection (POPFQ, TF clear)

### COMPLETED
- ✓ Pointer provenance: ptr_classify, ASSERT_HOST_PTR, ASSERT_GUEST_TRANSLATED
- ✓ DbgPrint: gateado atrás de log_dev_enabled()
- ✓ BCrypt*: 11 fprintfs gateados atrás de log_dev_enabled()
- ✓ ntoskrnl_stubs: 14 printf gateados atrás de log_dev_enabled()
- ✓ dispatch: 12 printf gateados atrás de LWK_DIAG
- ✓ vsprintf_s: guest→host translation before libc vsnprintf
- ✓ CRT stubs audit: all verified, only vsprintf_s had libc leak
- ✓ post-KeDereg single-step window with anti-analysis bypass
- ✓ trace_ring: central event stream, signal-safe dump
