# LWK Architectural Hardening Roadmap
## Inspired by QEMU/Wine maturity patterns

### HIGH PRIORITY

#### 1. Fail-fast asserts [DONE]
- `ASSERT_HOST_PTR(ptr, stub)`: crash if guest ptr reaches host boundary
- `ASSERT_GUEST_TRANSLATED(ptr, stub)`: crash if untranslated guest ptr used
- `ptr_classify()`: IMAGE/POOL/STACK/HOST/LOW32/LIBC/UNKNOWN
- `ptr_die()`: signal-safe diagnostic + abort

#### 2. CRT isolation layer
- [ ] `runtime_memcpy()`: validates src/dst, classifies pointers
- [ ] `runtime_memmove()`: same
- [ ] `runtime_strlen()`: validates string ptr before libc call
- [ ] `runtime_strcmp()`: validates both ptrs
- [ ] `runtime_strchr()`: validates ptr
- [ ] `runtime_vsnprintf()`: translates guest fmt/buf before libc
- [ ] Replace all direct libc calls in stubs with runtime_* wrappers
- Rule: NO stub calls libc directly

#### 3. Signal-safe crash handler
- [ ] Remove all `fprintf`/`printf`/`backtrace_symbols` from signal paths
- [ ] Replace with `write()` + safe formatters (safe_hex, safe_dec, safe_str)
- [ ] `trace_ring_dump()` already signal-safe ✓
- [ ] Crash summary: pure write() only
- Rule: signal handler calls ONLY async-signal-safe functions

#### 4. Guest↔host boundary API
- [ ] `runtime_guest_cstr(guest_ptr, maxlen, out_host_ptr)`
- [ ] `runtime_guest_wstr(guest_ptr, maxlen, out_host_ptr)`
- [ ] `runtime_guest_memread(guest_ptr, len, host_buf)`
- [ ] `runtime_guest_memwrite(host_ptr, len, guest_buf)`
- [ ] Deprecate identity-mapped assumption

### MEDIUM PRIORITY

#### 5. Calling convention firewall
- [ ] All ms_abi stubs must translate args before touching host
- [ ] `guest_to_host_args()` helper for RCX,RDX,R8,R9 → host equivalents
- [ ] Shadow space validation
- [ ] SysV/ms_abi boundary audit

#### 6. Loader hardening
- [ ] IAT bounds checking (no writes outside allocated IAT)
- [ ] mprotect audit: no overlap with libc data/bss
- [ ] Section alignment validation
- [ ] Relocation bounds checking

#### 7. Object model
- [ ] Reference counting for DEVICE_OBJECT, IRP, MDL
- [ ] Typed handles with validation
- [ ] `ASSERT_OBJECT_LIVE(obj)`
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
