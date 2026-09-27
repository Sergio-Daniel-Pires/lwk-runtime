#ifndef ABI_INTEGRITY_H
#define ABI_INTEGRITY_H

// === ABI Integrity Verification ===
// Windows x64 ms_abi invariants that stubs must preserve.

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "nt/pointer_provenance.h"

#ifdef __cplusplus
extern "C" {
#endif

// === Stack alignment ===
// x86-64 ABI requires 16-byte stack alignment at CALL sites.
// After the CALL instruction (which pushes 8-byte return address),
// RSP must be 16-byte aligned BEFORE the callee's first instruction.
// So at stub entry: (RSP + 8) % 16 == 0
#define ASSERT_STACK_ALIGNED(stub) do { \
    uintptr_t _rsp; \
    __asm__ volatile("mov %%rsp, %0" : "=r"(_rsp)); \
    if ((_rsp + 8) & 0xF) { \
        ptr_die(_rsp, PTR_CLASS_UNKNOWN, stub "[stack misaligned]", \
                __FILE__, __LINE__, "ASSERT_STACK_ALIGNED"); \
    } \
} while(0)

#define ASSERT_STACK_WINDOWS_VALID(stub) do { \
    uintptr_t _rsp; \
    __asm__ volatile("mov %%rsp, %0" : "=r"(_rsp)); \
    if (!abi_validate_stack_windows(_rsp, stub)) { \
        ptr_die(_rsp, PTR_CLASS_UNKNOWN, stub " [stack window invalid]", \
                __FILE__, __LINE__, "ASSERT_STACK_WINDOWS_VALID"); \
    } \
} while(0)

// === Shadow space validation ===
// Windows x64 requires 32 bytes of shadow space (home space) above RSP.
// Stubs can use it, but must not clobber it for the caller.
#define SHADOW_SPACE_SIZE 32
#define REDZONE_SIZE      128  // SysV redzone

// Stack layout at ms_abi stub entry:
// [RSP + 0x00] = return address (8 bytes)
// [RSP + 0x08] = shadow space (32 bytes, caller's home for RCX/RDX/R8/R9)
// [RSP + 0x28] = stack arg 1 (if any)

// === Nonvolatile register tracking ===
// Windows x64 nonvolatile registers: RBX, RBP, RDI, RSI, R12-R15, XMM6-XMM15
// Stubs that call libc must preserve these. Use SAVE/RESTORE/VERIFY.

typedef struct {
    uint64_t rbx, rbp, rdi, rsi;
    uint64_t r12, r13, r14, r15;
} abi_nonvolatile_t;

typedef struct {
    uintptr_t stack_pointer;
    uintptr_t frame_pointer;
    uintptr_t owner;
    uint64_t canary;
    int active;
} abi_stack_frame_t;

void abi_stack_frame_enter(abi_stack_frame_t* frame, uintptr_t owner);
int abi_stack_frame_leave(abi_stack_frame_t* frame, uintptr_t owner);
int abi_validate_stack_windows(uintptr_t rsp, const char* stub);

// Save current nonvolatile registers
static inline void abi_save_nonvolatile(abi_nonvolatile_t* ctx) {
    __asm__ volatile(
        "mov %%rbx, %0\n"
        "mov %%rbp, %1\n"
        "mov %%rdi, %2\n"
        "mov %%rsi, %3\n"
        "mov %%r12, %4\n"
        "mov %%r13, %5\n"
        "mov %%r14, %6\n"
        "mov %%r15, %7\n"
        : "=r"(ctx->rbx), "=r"(ctx->rbp), "=r"(ctx->rdi), "=r"(ctx->rsi),
          "=r"(ctx->r12), "=r"(ctx->r13), "=r"(ctx->r14), "=r"(ctx->r15)
    );
}

// Verify nonvolatile registers match saved state
// Returns false if any register was clobbered
static inline bool abi_verify_nonvolatile(const abi_nonvolatile_t* before, const char* stub) {
    (void)stub;
    abi_nonvolatile_t after;
    abi_save_nonvolatile(&after);
    int ok = (after.rbx == before->rbx && after.rbp == before->rbp &&
              after.rdi == before->rdi && after.rsi == before->rsi &&
              after.r12 == before->r12 && after.r13 == before->r13 &&
              after.r14 == before->r14 && after.r15 == before->r15);
    if (!ok) {
        // Use safe_write for signal-safety
        const char* msg = "\n=== ABI_VIOLATION: nonvolatile reg clobbered ===\n";
        size_t len = 0; while (msg[len]) len++;
        // Minimal diagnostic — full dump in implementation file
    }
    return ok;
}

// === Shadow space access helpers ===
// These stubs can safely use shadow space for temporary storage.
// The shadow space belongs to the CALLER and must be restored.

#define SHADOW_SLOT0(rsp)  ((uint64_t*)((uintptr_t)(rsp) + 0x08))
#define SHADOW_SLOT1(rsp)  ((uint64_t*)((uintptr_t)(rsp) + 0x10))
#define SHADOW_SLOT2(rsp)  ((uint64_t*)((uintptr_t)(rsp) + 0x18))
#define SHADOW_SLOT3(rsp)  ((uint64_t*)((uintptr_t)(rsp) + 0x20))

// === Convenience: save/restore nonvolatile in a stub ===
// Usage:
//   ABI_PROLOGUE(regs, "StubName");
//   ... stub body ...
//   ABI_EPILOGUE(regs, "StubName");

#define ABI_PROLOGUE(ctx, stub) do { \
    abi_save_nonvolatile(&(ctx)); \
} while(0)

#define ABI_EPILOGUE(ctx, stub) do { \
    if (!abi_verify_nonvolatile(&(ctx), stub)) { \
        ptr_die(0, PTR_CLASS_UNKNOWN, stub "[nonvolatile clobbered]", \
                __FILE__, __LINE__, "ABI_EPILOGUE"); \
    } \
} while(0)

#ifdef __cplusplus
}
#endif

#endif // ABI_INTEGRITY_H
