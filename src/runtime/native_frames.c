#include "runtime/native_frames.h"
#include "runtime/native_stack.h"

#include <string.h>

static LWK_RESUME_STACK_KIND continuation_kind(LWK_CONTINUATION_ID id) {
    switch (id) {
        case LWK_CONT_DRIVER_RETURN: return LWK_RESUME_EXTERNAL_HOST;
        case LWK_CONT_STUB_RETURN:
        case LWK_CONT_CALLBACK_RETURN:
        case LWK_CONT_EXCEPTION_RETURN: return LWK_RESUME_RUNTIME_STACK;
        default: return (LWK_RESUME_STACK_KIND)-1;
    }
}

static const uintptr_t g_continuation_addresses[LWK_CONTINUATION_COUNT] = {
    [LWK_CONT_DRIVER_RETURN] = (uintptr_t)lwk_driver_return_continuation,
    [LWK_CONT_STUB_RETURN] = (uintptr_t)lwk_stub_return_continuation,
    [LWK_CONT_CALLBACK_RETURN] = (uintptr_t)lwk_callback_return_continuation,
    [LWK_CONT_EXCEPTION_RETURN] = (uintptr_t)lwk_exception_return_continuation,
};

uintptr_t lwk_native_continuation_address(LWK_CONTINUATION_ID id) {
    return id < LWK_CONTINUATION_COUNT ? g_continuation_addresses[id] : 0;
}

void lwk_native_frame_stack_init(LWK_NATIVE_FRAME_STACK* stack,
                                 uint64_t execution_id) {
    if (!stack) return;
    memset(stack, 0, sizeof(*stack));
    stack->execution_id = execution_id;
}

LWK_NATIVE_FRAME* lwk_native_frame_top(LWK_NATIVE_FRAME_STACK* stack) {
    if (!stack || !stack->depth) return NULL;
    return &stack->frames[stack->depth - 1];
}

const LWK_NATIVE_FRAME* lwk_native_frame_top_const(
    const LWK_NATIVE_FRAME_STACK* stack) {
    if (!stack || !stack->depth) return NULL;
    return &stack->frames[stack->depth - 1];
}

LWK_FRAME_RESULT lwk_native_frame_push(
    LWK_NATIVE_FRAME_STACK* stack, uint64_t generation,
    LWK_RESUME_STACK_KIND resume_stack_kind, LWK_CONTINUATION_ID continuation_id,
    uintptr_t continuation_address, uint64_t guest_entry_rsp,
    uintptr_t saved_host_rsp, uint64_t expected_gate_va,
    LWK_NATIVE_FRAME** frame_out) {
    if (!stack || !frame_out || stack->depth >= LWK_NATIVE_MAX_NESTING)
        return LWK_FRAME_BAD_STATE;
    ++stack->boundary_attempt_count;
    if (resume_stack_kind == LWK_RESUME_RUNTIME_STACK)
        ++stack->runtime_stack_switch_attempt_count;
    if (continuation_kind(continuation_id) != resume_stack_kind ||
        continuation_address != lwk_native_continuation_address(continuation_id) ||
        !expected_gate_va) {
        ++stack->boundary_failed_count;
        return LWK_FRAME_BAD_CONTINUATION;
    }
    LWK_NATIVE_FRAME* frame = &stack->frames[stack->depth];
    memset(frame, 0, sizeof(*frame));
    frame->frame_id = ++stack->next_frame_id;
    frame->owner_id = stack->execution_id;
    frame->generation = generation;
    frame->depth = stack->depth;
    frame->resume_stack_kind = resume_stack_kind;
    frame->continuation_id = continuation_id;
    frame->state = LWK_FRAME_PREPARING;
    frame->guest_entry_rsp = guest_entry_rsp;
    frame->saved_host_rsp = saved_host_rsp;
    frame->continuation_address = continuation_address;
    frame->expected_gate_va = expected_gate_va;
    ++stack->depth;
    if (resume_stack_kind == LWK_RESUME_RUNTIME_STACK) {
        ++stack->runtime_stack_switch_success_count;
    }
    if (continuation_id == LWK_CONT_CALLBACK_RETURN) {
        ++stack->callback_push_count;
        if (stack->depth > stack->callback_nesting_peak)
            stack->callback_nesting_peak = stack->depth;
    }
    frame->state = LWK_FRAME_ACTIVE;
    *frame_out = frame;
    return LWK_FRAME_OK;
}

LWK_FRAME_RESULT lwk_native_frame_mark_gate(
    LWK_NATIVE_FRAME_STACK* stack, uint64_t gate_va, uint64_t guest_rsp) {
    LWK_NATIVE_FRAME* frame = lwk_native_frame_top(stack);
    if (!frame) { ++stack->return_gate_reject_count; return LWK_FRAME_NOT_TOP; }
    if (frame->state != LWK_FRAME_ACTIVE) {
        ++stack->return_gate_reject_count; return LWK_FRAME_BAD_STATE;
    }
    if (frame->expected_gate_va != gate_va) {
        ++stack->return_gate_reject_count; return LWK_FRAME_WRONG_GATE;
    }
    frame->observed_gate_rip = gate_va;
    frame->observed_guest_rsp = guest_rsp;
    frame->state = LWK_FRAME_GATE_SEEN;
    ++stack->return_gate_seen_count;
    return LWK_FRAME_OK;
}

LWK_FRAME_RESULT lwk_native_frame_begin_resume(
    LWK_NATIVE_FRAME_STACK* stack, uint64_t owner_id, uint64_t generation,
    LWK_RESUME_STACK_KIND resume_stack_kind, LWK_CONTINUATION_ID continuation_id,
    uintptr_t continuation_address, uintptr_t saved_host_rsp) {
    LWK_NATIVE_FRAME* frame = lwk_native_frame_top(stack);
    if (!frame) { ++stack->return_gate_reject_count; return LWK_FRAME_NOT_TOP; }
    if (frame->owner_id != owner_id) {
        ++stack->owner_mismatch_count; ++stack->return_gate_reject_count;
        return LWK_FRAME_OWNER_MISMATCH;
    }
    if (frame->generation != generation) {
        ++stack->generation_mismatch_count; ++stack->return_gate_reject_count;
        return LWK_FRAME_GENERATION_MISMATCH;
    }
    if (frame->depth + 1 != stack->depth) {
        ++stack->return_gate_reject_count; return LWK_FRAME_WRONG_DEPTH;
    }
    if (frame->state != LWK_FRAME_GATE_SEEN) {
        ++stack->return_gate_reject_count; return LWK_FRAME_BAD_STATE;
    }
    if (frame->resume_stack_kind != resume_stack_kind ||
        frame->continuation_id != continuation_id ||
        frame->continuation_address !=
            lwk_native_continuation_address(continuation_id) ||
        continuation_address != frame->continuation_address ||
        frame->saved_host_rsp != saved_host_rsp) {
        ++stack->return_gate_reject_count;
        return LWK_FRAME_BAD_CONTINUATION;
    }
    frame->state = LWK_FRAME_RESUMING;
    ++stack->return_gate_accept_count;
    return LWK_FRAME_OK;
}

LWK_FRAME_RESULT lwk_native_frame_pop(LWK_NATIVE_FRAME_STACK* stack,
                                      LWK_NATIVE_FRAME* expected) {
    LWK_NATIVE_FRAME* frame = lwk_native_frame_top(stack);
    if (!frame || frame != expected) {
        ++stack->boundary_failed_count; return LWK_FRAME_NOT_TOP;
    }
    if (frame->state != LWK_FRAME_RESUMING) {
        ++stack->boundary_failed_count; return LWK_FRAME_BAD_STATE;
    }
    frame->state = LWK_FRAME_CLOSED;
    --stack->depth;
    ++stack->boundary_success_count;
    if (frame->continuation_id == LWK_CONT_CALLBACK_RETURN)
        ++stack->callback_pop_count;
    return LWK_FRAME_OK;
}

const char* lwk_native_frame_result_name(LWK_FRAME_RESULT result) {
    switch (result) {
        case LWK_FRAME_OK: return "OK";
        case LWK_FRAME_NOT_TOP: return "FRAME_NOT_TOP";
        case LWK_FRAME_OWNER_MISMATCH: return "OWNER_MISMATCH";
        case LWK_FRAME_GENERATION_MISMATCH: return "GENERATION_MISMATCH";
        case LWK_FRAME_WRONG_DEPTH: return "WRONG_DEPTH";
        case LWK_FRAME_WRONG_GATE: return "WRONG_GATE";
        case LWK_FRAME_BAD_STATE: return "BAD_FRAME_STATE";
        case LWK_FRAME_BAD_CONTINUATION: return "BAD_CONTINUATION";
        default: return "UNKNOWN";
    }
}
