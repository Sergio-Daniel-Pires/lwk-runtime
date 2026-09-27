#ifndef LWK_NATIVE_STACK_H
#define LWK_NATIVE_STACK_H

#include <stdint.h>
#include "runtime/host_stacks.h"

typedef struct {
    uintptr_t host_rsp;
    uint64_t host_rbx;
    uint64_t host_rbp;
    uint64_t host_r12;
    uint64_t host_r13;
    uint64_t host_r14;
    uint64_t host_r15;
    uint64_t return_status;
    uint64_t magic;
    uint32_t version;
    uint32_t valid;
    uint64_t guest_rsp;
    uint64_t expected_return_gate;
    uint64_t nesting;
    uint64_t owner_id;
    uint64_t generation;
    uint8_t host_xmm6_15[10][16];
    uint32_t host_mxcsr;
    uint32_t reserved;
    uint64_t guest_rax;
    uint64_t guest_r8;
    uint64_t guest_r9;
    uint64_t guest_r11;
    uint64_t guest_rcx;
    uint64_t guest_rdx;
} LWK_NATIVE_CONTEXT;

#define LWK_NATIVE_CONTEXT_MAGIC UINT64_C(0x4C574B4354583031)
#define LWK_NATIVE_CONTEXT_VERSION 1u

typedef void (*LWK_NATIVE_ENTRY)(void);

typedef struct {
    uintptr_t caller_rsp;
    uint64_t caller_rbx;
    uint64_t caller_rbp;
    uint64_t caller_r12;
    uint64_t caller_r13;
    uint64_t caller_r14;
    uint64_t caller_r15;
    uintptr_t runtime_rsp;
    void (*function)(void*);
    void* argument;
    uint8_t caller_xmm6_15[10][16];
    uint32_t caller_mxcsr;
    uint32_t reserved;
} LWK_CLEAN_CALL_CONTEXT;

void lwk_enter_guest_native(LWK_NATIVE_CONTEXT* context,
                            LWK_NATIVE_ENTRY entry, uint64_t guest_rsp,
                            uint64_t arg1, uint64_t arg2);
void lwk_resume_guest_native(LWK_NATIVE_CONTEXT* context);
void lwk_driver_return_continuation(LWK_NATIVE_CONTEXT* context);
void lwk_stub_return_continuation(LWK_NATIVE_CONTEXT* context);
void lwk_callback_return_continuation(LWK_NATIVE_CONTEXT* context);
void lwk_exception_return_continuation(LWK_NATIVE_CONTEXT* context);
void lwk_call_on_runtime_stack(LWK_CLEAN_CALL_CONTEXT* context,
                               LWK_HOST_STACK* stack,
                               void (*function)(void*), void* argument);

extern uint64_t lwk_p0_observed_lea;
extern uint64_t lwk_p0_observed_call_return;
extern uint64_t lwk_p0_observed_child_rsp;
void lwk_p0_guest_entry(void);

#endif
