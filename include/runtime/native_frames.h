#ifndef LWK_NATIVE_FRAMES_H
#define LWK_NATIVE_FRAMES_H

#include <stddef.h>
#include <stdint.h>

#define LWK_NATIVE_MAX_NESTING 16u

typedef enum {
    LWK_RESUME_EXTERNAL_HOST = 0,
    LWK_RESUME_RUNTIME_STACK = 1,
} LWK_RESUME_STACK_KIND;

typedef enum {
    LWK_CONT_DRIVER_RETURN = 0,
    LWK_CONT_STUB_RETURN,
    LWK_CONT_CALLBACK_RETURN,
    LWK_CONT_EXCEPTION_RETURN,
    LWK_CONTINUATION_COUNT,
} LWK_CONTINUATION_ID;

typedef enum {
    LWK_FRAME_FREE = 0,
    LWK_FRAME_PREPARING,
    LWK_FRAME_ACTIVE,
    LWK_FRAME_GATE_SEEN,
    LWK_FRAME_RESUMING,
    LWK_FRAME_CLOSED,
} LWK_NATIVE_FRAME_STATE;

typedef enum {
    LWK_FRAME_OK = 0,
    LWK_FRAME_NOT_TOP,
    LWK_FRAME_OWNER_MISMATCH,
    LWK_FRAME_GENERATION_MISMATCH,
    LWK_FRAME_WRONG_DEPTH,
    LWK_FRAME_WRONG_GATE,
    LWK_FRAME_BAD_STATE,
    LWK_FRAME_BAD_CONTINUATION,
} LWK_FRAME_RESULT;

typedef struct {
    uint64_t frame_id;
    uint64_t owner_id;
    uint64_t generation;
    uint32_t depth;
    uint32_t reserved;
    LWK_RESUME_STACK_KIND resume_stack_kind;
    LWK_CONTINUATION_ID continuation_id;
    LWK_NATIVE_FRAME_STATE state;
    uint64_t guest_entry_rsp;
    uint64_t guest_saved_rsp;
    uintptr_t saved_host_rsp;
    uintptr_t continuation_address;
    uint64_t expected_gate_va;
    uint64_t observed_gate_rip;
    uint64_t observed_guest_rsp;
} LWK_NATIVE_FRAME;

typedef struct {
    uint64_t execution_id;
    uint64_t next_frame_id;
    uint32_t depth;
    uint32_t reserved;
    uint64_t boundary_attempt_count;
    uint64_t boundary_success_count;
    uint64_t boundary_failed_count;
    uint64_t runtime_stack_switch_attempt_count;
    uint64_t runtime_stack_switch_success_count;
    uint64_t return_gate_seen_count;
    uint64_t return_gate_accept_count;
    uint64_t return_gate_reject_count;
    uint64_t callback_push_count;
    uint64_t callback_pop_count;
    uint64_t callback_nesting_peak;
    uint64_t owner_mismatch_count;
    uint64_t generation_mismatch_count;
    LWK_NATIVE_FRAME frames[LWK_NATIVE_MAX_NESTING];
} LWK_NATIVE_FRAME_STACK;

uintptr_t lwk_native_continuation_address(LWK_CONTINUATION_ID id);

void lwk_native_frame_stack_init(LWK_NATIVE_FRAME_STACK* stack,
                                 uint64_t execution_id);
LWK_NATIVE_FRAME* lwk_native_frame_top(LWK_NATIVE_FRAME_STACK* stack);
const LWK_NATIVE_FRAME* lwk_native_frame_top_const(
    const LWK_NATIVE_FRAME_STACK* stack);
LWK_FRAME_RESULT lwk_native_frame_push(
    LWK_NATIVE_FRAME_STACK* stack, uint64_t generation,
    LWK_RESUME_STACK_KIND resume_stack_kind, LWK_CONTINUATION_ID continuation_id,
    uintptr_t continuation_address, uint64_t guest_entry_rsp,
    uintptr_t saved_host_rsp, uint64_t expected_gate_va,
    LWK_NATIVE_FRAME** frame_out);
LWK_FRAME_RESULT lwk_native_frame_mark_gate(
    LWK_NATIVE_FRAME_STACK* stack, uint64_t gate_va, uint64_t guest_rsp);
LWK_FRAME_RESULT lwk_native_frame_begin_resume(
    LWK_NATIVE_FRAME_STACK* stack, uint64_t owner_id, uint64_t generation,
    LWK_RESUME_STACK_KIND resume_stack_kind, LWK_CONTINUATION_ID continuation_id,
    uintptr_t continuation_address, uintptr_t saved_host_rsp);
LWK_FRAME_RESULT lwk_native_frame_pop(LWK_NATIVE_FRAME_STACK* stack,
                                      LWK_NATIVE_FRAME* expected);
const char* lwk_native_frame_result_name(LWK_FRAME_RESULT result);

#endif
