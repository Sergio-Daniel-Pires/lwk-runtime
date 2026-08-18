#include "nt/abi_integrity.h"
#include "nt/runtime_event_trace.h"

static _Thread_local abi_stack_frame_t g_abi_frame;

void abi_stack_frame_enter(abi_stack_frame_t* frame, uintptr_t owner) {
    if (!frame) return;
    uintptr_t rsp = 0;
    uintptr_t rbp = 0;
    __asm__ volatile("mov %%rsp, %0\nmov %%rbp, %1" : "=r"(rsp), "=r"(rbp));
    frame->stack_pointer = rsp;
    frame->frame_pointer = rbp;
    frame->owner = owner;
    frame->canary = (uint64_t)rsp ^ (uint64_t)owner ^ 0x4C574B535441434BULL;
    frame->active = 1;
    g_abi_frame = *frame;
}

int abi_stack_frame_leave(abi_stack_frame_t* frame, uintptr_t owner) {
    if (!frame || !frame->active || frame->owner != owner)
        return 0;

    uintptr_t rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    uint64_t expected = (uint64_t)frame->stack_pointer ^
                        (uint64_t)frame->owner ^ 0x4C574B535441434BULL;
    int valid = frame->canary == expected && rsp != 0;
    frame->active = 0;
    g_abi_frame.active = 0;
    runtime_trace_event("ABI_STACK_FRAME", frame->stack_pointer,
                        frame->frame_pointer, owner, (uintptr_t)valid,
                        rsp, valid ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL,
                        valid ? "leave" : "ownership/canary mismatch");
    return valid;
}

int abi_validate_stack_windows(uintptr_t rsp, const char* stub) {
    (void)stub;
    if (!rsp || (rsp & 0x7) != 0)
        return 0;
    /* Structural checks avoid dereferencing guest memory from the validator. */
    if (rsp > UINTPTR_MAX - 0x28 || rsp < 0x80)
        return 0;
    if (rsp > UINTPTR_MAX - 0x80)
        return 0;
    return 1;
}
