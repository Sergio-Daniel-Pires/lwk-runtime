#include "runtime/guest_resources.h"
#include "runtime/host_stacks.h"
#include "runtime/native_frames.h"
#include "runtime/native_stack.h"

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

static LWK_NATIVE_CONTEXT g_callback_context;
static LWK_GUEST_RETURN_GATE* g_gate;
static LWK_NATIVE_FRAME_STACK* g_frames;
static LWK_NATIVE_FRAME* g_frame;
static LWK_NATIVE_ENTRY g_callback_entry;
static volatile sig_atomic_t g_gate_error;

static void gate_handler(int signal_number, siginfo_t* info, void* opaque) {
    (void)info;
    if (signal_number != SIGILL || !opaque || !g_gate || !g_frames || !g_frame) {
        g_gate_error = 1;
        return;
    }
    ucontext_t* uc = (ucontext_t*)opaque;
    greg_t* regs = uc->uc_mcontext.gregs;
    uint64_t rip = (uint64_t)regs[REG_RIP];
    if (lwk_native_frame_mark_gate(g_frames, rip,
                                   (uint64_t)regs[REG_RSP]) != LWK_FRAME_OK) {
        g_gate_error = 1;
        return;
    }
    g_callback_context.return_status = (uint64_t)regs[REG_RAX];
    regs[REG_RIP] = (greg_t)g_frame->continuation_address;
    regs[REG_RSP] = (greg_t)g_callback_context.host_rsp;
    regs[REG_RDI] = (greg_t)(uintptr_t)&g_callback_context;
}

static int fail(const char* message) {
    fprintf(stderr, "native-nested: %s\n", message);
    return 1;
}

static void callback_helper(void* argument) {
    LWK_GUEST_STACK* stack = (LWK_GUEST_STACK*)argument;
    uint64_t rsp = 0;
    if (lwk_guest_stack_prepare_initial(stack,
                                        lwk_guest_return_gate_slot(g_gate, 1),
                                        &rsp) != 0) {
        g_gate_error = 1;
        return;
    }
    memset(&g_callback_context, 0, sizeof(g_callback_context));
    g_callback_context.expected_return_gate =
        lwk_guest_return_gate_slot(g_gate, 1);
    g_callback_context.guest_rsp = rsp;
    g_callback_context.owner_id = stack->owner_id;
    g_callback_context.generation = stack->generation;
    if (lwk_native_frame_push(
            g_frames, stack->generation, LWK_RESUME_RUNTIME_STACK,
            LWK_CONT_CALLBACK_RETURN,
            lwk_native_continuation_address(LWK_CONT_CALLBACK_RETURN), rsp, 0,
            g_callback_context.expected_return_gate, &g_frame) != LWK_FRAME_OK) {
        g_gate_error = 1;
        return;
    }
    lwk_enter_guest_native(&g_callback_context,
                           g_callback_entry,
                           rsp, 0, 0);
    g_frame->saved_host_rsp = g_callback_context.host_rsp;
    if (lwk_native_frame_begin_resume(
            g_frames, stack->owner_id, stack->generation,
            LWK_RESUME_RUNTIME_STACK, LWK_CONT_CALLBACK_RETURN,
            lwk_native_continuation_address(LWK_CONT_CALLBACK_RETURN),
            g_callback_context.host_rsp) != LWK_FRAME_OK ||
        lwk_native_frame_pop(g_frames, g_frame) != LWK_FRAME_OK)
        g_gate_error = 1;
}

int main(void) {
#if !defined(__x86_64__)
    return fail("requires x86_64");
#else
    const size_t page = 4096;
    void* code = mmap((void*)(uintptr_t)0x660000000000, page,
                      PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                      -1, 0);
    if (code == MAP_FAILED) return fail("code map");
    ((uint8_t*)code)[0] = 0xC3; /* callback RET -> synthetic guest gate */
    if (mprotect(code, page, PROT_READ | PROT_EXEC) != 0)
        return fail("code protect");
    union { void* object; LWK_NATIVE_ENTRY function; } entry = { .object = code };
    g_callback_entry = entry.function;

    LWK_GUEST_STACK parent_stack = {0}, callback_stack = {0};
    if (lwk_guest_stack_create_owned(&parent_stack, 77,
                                     UINT64_C(0x640000000000), 0x4000) != 0 ||
        lwk_guest_stack_create_owned(&callback_stack, 77,
                                     UINT64_C(0x641000000000), 0x4000) != 0)
        return fail("stack create");
    LWK_GUEST_RETURN_GATE gate = {0};
    if (lwk_guest_return_gate_create(&gate, UINT64_C(0x650000000000)) != 0)
        return fail("gate create");
    LWK_HOST_STACK runtime_stack = {0};
    if (lwk_host_stack_create(&runtime_stack, 0x4000) != 0)
        return fail("runtime stack create");
    LWK_HOST_SIGNAL_STACK signal_stack = {0};
    if (lwk_host_signal_stack_install(&signal_stack) != 0)
        return fail("signal stack install");

    struct sigaction action = {0};
    sigemptyset(&action.sa_mask);
    action.sa_sigaction = gate_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGILL, &action, NULL) != 0)
        return fail("sigill setup");

    LWK_NATIVE_FRAME_STACK frames;
    lwk_native_frame_stack_init(&frames, 77);
    if (lwk_native_frame_push(
            &frames, parent_stack.generation, LWK_RESUME_EXTERNAL_HOST,
            LWK_CONT_DRIVER_RETURN,
            lwk_native_continuation_address(LWK_CONT_DRIVER_RETURN),
            parent_stack.guest_end - 8, 0, lwk_guest_return_gate_slot(&gate, 0),
            &g_frame) != LWK_FRAME_OK)
        return fail("parent push");
    g_gate = &gate;
    g_frames = &frames;
    LWK_CLEAN_CALL_CONTEXT clean = {0};
    lwk_call_on_runtime_stack(&clean, &runtime_stack,
                              callback_helper, &callback_stack);
    if (g_gate_error || frames.depth != 1)
        return fail("nested callback did not return to parent frame");
    if (lwk_native_frame_mark_gate(&frames, lwk_guest_return_gate_slot(&gate, 0),
                                   parent_stack.guest_end - 8) != LWK_FRAME_OK)
        return fail("parent gate");
    g_frame = lwk_native_frame_top(&frames);
    g_frame->saved_host_rsp = clean.caller_rsp;
    if (lwk_native_frame_begin_resume(
            &frames, 77, parent_stack.generation, LWK_RESUME_EXTERNAL_HOST,
            LWK_CONT_DRIVER_RETURN,
            lwk_native_continuation_address(LWK_CONT_DRIVER_RETURN),
            clean.caller_rsp) != LWK_FRAME_OK ||
        lwk_native_frame_pop(&frames, g_frame) != LWK_FRAME_OK || frames.depth)
        return fail("parent close");
    fprintf(stderr, "[NATIVE_NESTED_PROOF] depth=1->2->1->0 status=passed\n");
    lwk_host_signal_stack_uninstall(&signal_stack);
    lwk_host_stack_destroy(&runtime_stack);
    lwk_guest_return_gate_destroy(&gate);
    lwk_guest_stack_destroy(&callback_stack);
    lwk_guest_stack_destroy(&parent_stack);
    munmap(code, page);
    return 0;
#endif
}
