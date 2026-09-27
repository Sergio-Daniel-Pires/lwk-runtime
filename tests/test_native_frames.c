#include "runtime/native_frames.h"
#include "runtime/native_stack.h"

#include <stdio.h>

static int fail(const char* message) {
    fprintf(stderr, "native-frames: %s\n", message);
    return 1;
}

int main(void) {
    LWK_NATIVE_FRAME_STACK stack;
    LWK_NATIVE_FRAME *parent = NULL, *child = NULL;
    lwk_native_frame_stack_init(&stack, 41);

    if (lwk_native_frame_push(&stack, 7, LWK_RESUME_EXTERNAL_HOST,
                              LWK_CONT_DRIVER_RETURN,
                              lwk_native_continuation_address(LWK_CONT_DRIVER_RETURN),
                              0x6000,
                              0x7000, 0x670000000000, &parent) != LWK_FRAME_OK)
        return fail("parent push");
    if (parent->depth != 0 || parent->owner_id != 41)
        return fail("parent metadata");
    if (lwk_native_frame_push(&stack, 7, LWK_RESUME_RUNTIME_STACK,
                              LWK_CONT_CALLBACK_RETURN,
                              lwk_native_continuation_address(LWK_CONT_CALLBACK_RETURN),
                              0x6100,
                              0x7100, 0x670000000010, &child) != LWK_FRAME_OK)
        return fail("child push");
    if (child->depth != 1 || stack.depth != 2)
        return fail("child depth");
    if (lwk_native_frame_pop(&stack, parent) != LWK_FRAME_NOT_TOP)
        return fail("non-top pop accepted");
    if (lwk_native_frame_mark_gate(&stack, 0x670000000010, 0x6100) != LWK_FRAME_OK)
        return fail("child gate");
    if (lwk_native_frame_begin_resume(&stack, 42, 7,
                                      LWK_RESUME_RUNTIME_STACK,
                                      LWK_CONT_CALLBACK_RETURN,
                                      lwk_native_continuation_address(LWK_CONT_CALLBACK_RETURN),
                                      0x7100) != LWK_FRAME_OWNER_MISMATCH)
        return fail("owner mismatch not rejected");
    if (lwk_native_frame_begin_resume(&stack, 41, 8,
                                      LWK_RESUME_RUNTIME_STACK,
                                      LWK_CONT_CALLBACK_RETURN,
                                      lwk_native_continuation_address(LWK_CONT_CALLBACK_RETURN),
                                      0x7100) != LWK_FRAME_GENERATION_MISMATCH)
        return fail("generation mismatch not rejected");
    if (lwk_native_frame_begin_resume(&stack, 41, 7,
                                      LWK_RESUME_RUNTIME_STACK,
                                      LWK_CONT_CALLBACK_RETURN,
                                      lwk_native_continuation_address(LWK_CONT_CALLBACK_RETURN),
                                      0x7100) != LWK_FRAME_OK)
        return fail("child resume");
    if (lwk_native_frame_pop(&stack, child) != LWK_FRAME_OK || stack.depth != 1)
        return fail("child pop");
    if (lwk_native_frame_mark_gate(&stack, 0x670000000000, 0x6000) != LWK_FRAME_OK)
        return fail("parent gate");
    if (lwk_native_frame_begin_resume(&stack, 41, 7,
                                      LWK_RESUME_EXTERNAL_HOST,
                                      LWK_CONT_DRIVER_RETURN,
                                      lwk_native_continuation_address(LWK_CONT_DRIVER_RETURN),
                                      0x7000) != LWK_FRAME_OK)
        return fail("parent resume");
    if (lwk_native_frame_pop(&stack, parent) != LWK_FRAME_OK || stack.depth != 0)
        return fail("parent pop");
    if (stack.callback_push_count != 1 || stack.callback_pop_count != 1 ||
        stack.callback_nesting_peak != 2 || stack.owner_mismatch_count != 1 ||
        stack.generation_mismatch_count != 1 ||
        stack.return_gate_accept_count != 2 ||
        stack.return_gate_reject_count != 2 ||
        stack.boundary_success_count != 2)
        return fail("frame metrics");
    return 0;
}
