#ifndef LWK_AMD64_UNWIND_H
#define LWK_AMD64_UNWIND_H

#include "nt/ntdef.h"
#include <stdint.h>
#include <stddef.h>

typedef struct _LWK_AMD64_CONTEXT {
    uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rip;
    uint64_t rflags;
    uint64_t dr0, dr1, dr2, dr3, dr6, dr7;
    uint8_t xmm[16][16];
} LWK_AMD64_CONTEXT;

typedef struct _LWK_RUNTIME_FUNCTION {
    uint32_t begin_address;
    uint32_t end_address;
    uint32_t unwind_info_address;
    uint64_t module_base;
    uint8_t unwind_flags;
    uint64_t handler_guest_va;
    uint64_t handler_data_guest_va;
    uint64_t handler_field_guest_va;
    uint32_t handler_rva;
    uint64_t runtime_function_guest_va;
    uint8_t handler_slots;
    uint8_t epilog_unwound;
} LWK_RUNTIME_FUNCTION;

/* Code translation is deliberately separate from data translation. */
struct _LWK_MODULE;
int lwk_exec_translate(uint64_t guest_pc, void** host_pc,
                       struct _LWK_MODULE* module);

typedef struct _LWK_GUEST_CALL {
    uint64_t entry;
    uint64_t rcx, rdx, r8, r9;
    uint64_t rsp;
    uint64_t return_gate;
    uint64_t result_rax;
} LWK_GUEST_CALL;

/* Executes translated PE code on a host call stack, never a guest stack. */
int lwk_guest_call_msabi(LWK_GUEST_CALL* call);
/* Explicit native-only variant for synchronous host utility callbacks
 * (qsort/bsearch comparators) that would otherwise re-enter the Unicorn
 * guest-call bridge thousands of times per driver entry. */
int lwk_guest_call_msabi_native(LWK_GUEST_CALL* call);

/* Synthetic kernel-range return gate used when the host models a kernel-to-
 * guest call.  The guest-visible return address is an address inside the
 * registered ntoskrnl image; when the guest returns there the fault is
 * dispatched back to the host continuation without executing guest bytes. */
uint64_t lwk_kernel_return_gate_guest_va(void);
int lwk_guest_call_return_gate_fault(uint64_t guest_rip, uintptr_t* host_rip);

typedef enum _LWK_UNWIND_RESULT {
    LWK_UNWIND_OK = 0,
    LWK_UNWIND_NOT_FOUND = 1,
    LWK_UNWIND_BAD_IMAGE = 2,
    LWK_UNWIND_BAD_INFO = 3,
    LWK_UNWIND_STACK_READ = 4,
    LWK_UNWIND_UNSUPPORTED = 5,
    LWK_UNWIND_LOOP = 6
} LWK_UNWIND_RESULT;

typedef enum _LWK_UNWIND_FAILURE_REASON {
    LWK_UNWIND_FAILURE_NONE = 0,
    LWK_UNWIND_FAILURE_LOOKUP,
    LWK_UNWIND_FAILURE_VERSION,
    LWK_UNWIND_FAILURE_OPCODE_6,
    LWK_UNWIND_FAILURE_OPCODE_11,
    LWK_UNWIND_FAILURE_OPCODE,
    LWK_UNWIND_FAILURE_EPILOG_UNSUPPORTED,
    LWK_UNWIND_FAILURE_STACK,
    LWK_UNWIND_FAILURE_CALLER_RIP,
    LWK_UNWIND_FAILURE_CALLER_RSP,
    LWK_UNWIND_FAILURE_BAD_INFO
} LWK_UNWIND_FAILURE_REASON;

int lwk_unwind_diagnostic_enabled(void);
const char* lwk_unwind_failure_reason_string(LWK_UNWIND_FAILURE_REASON reason);
LWK_UNWIND_FAILURE_REASON lwk_unwind_failure_reason(LWK_UNWIND_RESULT result);

typedef enum _LWK_EPILOG_RESULT {
    LWK_EPILOG_NOT_EPILOG = 0,
    LWK_EPILOG_UNWOUND = 1,
    LWK_EPILOG_RECOGNIZED_UNSUPPORTED = 2
} LWK_EPILOG_RESULT;

LWK_EPILOG_RESULT lwk_try_unwind_epilog(uint64_t control_pc,
                                        const LWK_AMD64_CONTEXT* input,
                                        LWK_AMD64_CONTEXT* output);

LWK_UNWIND_RESULT lwk_amd64_lookup_function_entry(uint64_t pc,
                                                   LWK_RUNTIME_FUNCTION* out);
LWK_UNWIND_RESULT lwk_amd64_unwind(const LWK_RUNTIME_FUNCTION* function,
                                   uint64_t control_pc,
                                   const LWK_AMD64_CONTEXT* input,
                                   LWK_AMD64_CONTEXT* output,
                                   uint64_t* establisher_frame);
LWK_UNWIND_RESULT lwk_amd64_unwind_guest(uint64_t control_pc,
                                         const LWK_AMD64_CONTEXT* input,
                                         LWK_AMD64_CONTEXT* output,
                                         LWK_RUNTIME_FUNCTION* function,
                                          uint64_t* establisher_frame);

int lwk_guest_read(uint64_t guest_va, void* buffer, size_t size);
int lwk_guest_read_u16(uint64_t guest_va, uint16_t* value);
int lwk_guest_read_u32(uint64_t guest_va, uint32_t* value);
int lwk_guest_read_u64(uint64_t guest_va, uint64_t* value);

/* A zero-length or absent table is a valid leaf frame. */

#ifndef _WIN32
#include <ucontext.h>
int lwk_amd64_context_from_ucontext(const ucontext_t* host,
                                    LWK_AMD64_CONTEXT* guest);
int lwk_amd64_context_to_ucontext(const LWK_AMD64_CONTEXT* guest,
                                  ucontext_t* host);
#endif

#endif
