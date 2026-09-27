#include "runtime/guest_resources.h"
#include "runtime/native_stack.h"
#include "runtime/host_stacks.h"

#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include <sys/mman.h>
#include <unistd.h>
#include <sys/wait.h>

static LWK_NATIVE_CONTEXT g_context;
static LWK_GUEST_RETURN_GATE g_gate;
static uint64_t g_expected_rsp;
static volatile sig_atomic_t g_gate_hits;
static volatile sig_atomic_t g_bad_signal;
static uintptr_t g_signal_stack_base;
static uintptr_t g_signal_stack_end;
static uintptr_t g_clean_callback_rsp;
static const uint8_t g_xmm_pattern[10][16] = {
    {0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f},
    {0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f},
    {0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f},
    {0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f},
    {0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f},
    {0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f},
    {0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f},
    {0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f},
    {0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f},
    {0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf},
};
static uint8_t g_xmm_after[10][16];

static void set_abi_state(void) {
    asm volatile("movdqu %0, %%xmm6\n\tmovdqu %1, %%xmm7\n\tmovdqu %2, %%xmm8\n\tmovdqu %3, %%xmm9\n\tmovdqu %4, %%xmm10\n\tmovdqu %5, %%xmm11\n\tmovdqu %6, %%xmm12\n\tmovdqu %7, %%xmm13\n\tmovdqu %8, %%xmm14\n\tmovdqu %9, %%xmm15"
                  :: "m"(g_xmm_pattern[0]), "m"(g_xmm_pattern[1]),
                     "m"(g_xmm_pattern[2]), "m"(g_xmm_pattern[3]),
                     "m"(g_xmm_pattern[4]), "m"(g_xmm_pattern[5]),
                     "m"(g_xmm_pattern[6]), "m"(g_xmm_pattern[7]),
                     "m"(g_xmm_pattern[8]), "m"(g_xmm_pattern[9])
                  : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
                    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    const uint32_t mxcsr = 0x1f80;
    asm volatile("ldmxcsr %0" :: "m"(mxcsr));
}

static void capture_abi_state(uint32_t* mxcsr) {
    asm volatile("movdqu %%xmm6, %0\n\tmovdqu %%xmm7, %1\n\tmovdqu %%xmm8, %2\n\tmovdqu %%xmm9, %3\n\tmovdqu %%xmm10, %4\n\tmovdqu %%xmm11, %5\n\tmovdqu %%xmm12, %6\n\tmovdqu %%xmm13, %7\n\tmovdqu %%xmm14, %8\n\tmovdqu %%xmm15, %9"
                  : "=m"(g_xmm_after[0]), "=m"(g_xmm_after[1]),
                    "=m"(g_xmm_after[2]), "=m"(g_xmm_after[3]),
                    "=m"(g_xmm_after[4]), "=m"(g_xmm_after[5]),
                    "=m"(g_xmm_after[6]), "=m"(g_xmm_after[7]),
                    "=m"(g_xmm_after[8]), "=m"(g_xmm_after[9])
                  :: "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
                    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    asm volatile("stmxcsr %0" : "=m"(*mxcsr));
}

static void clean_stack_callback(void* argument) {
    (void)argument;
    __asm__ volatile("mov %%rsp, %0" : "=r"(g_clean_callback_rsp));
    const uint32_t clobbered_mxcsr = 0x9fc0;
    asm volatile("pxor %%xmm6, %%xmm6\n\tpxor %%xmm7, %%xmm7\n\tpxor %%xmm8, %%xmm8\n\tpxor %%xmm9, %%xmm9\n\tpxor %%xmm10, %%xmm10\n\tpxor %%xmm11, %%xmm11\n\tpxor %%xmm12, %%xmm12\n\tpxor %%xmm13, %%xmm13\n\tpxor %%xmm14, %%xmm14\n\tpxor %%xmm15, %%xmm15\n\tldmxcsr %0"
                  :: "m"(clobbered_mxcsr)
                  : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
                    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
}

static void* map_identity_guest_code(uint64_t guest_base) {
    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    void* code = mmap((void*)(uintptr_t)guest_base, page,
                      PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                      -1, 0);
    if (code == MAP_FAILED || code != (void*)(uintptr_t)guest_base)
        return NULL;

    /* lea/mutate RAX, PUSH/POP, CALL/RET and a guest return gate. */
    static const uint8_t program[] = {
        0x48, 0x8D, 0x44, 0x24, 0x40,             /* lea rax,[rsp+40h] */
        0x48, 0x89, 0x05, 0x74, 0x00, 0x00, 0x00, /* [rip+74h] = rax */
        0x48, 0xF7, 0xD0,                         /* not rax */
        0x48, 0xC1, 0xE0, 0x06,                   /* shl rax,6 */
        0x50,                                       /* push rax */
        0x5B,                                       /* pop rbx */
        0xE8, 0x0E, 0x00, 0x00, 0x00,             /* call +0Eh */
        0xC3,                                       /* ret */
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x8B, 0x04, 0x24,                   /* mov rax,[rsp] */
        0x48, 0x89, 0x05, 0x55, 0x00, 0x00, 0x00, /* [rip+55h] = rax */
        0xC3                                        /* ret */
    };
    memcpy(code, program, sizeof(program));
    /* P0.0 proof keeps a writable witness in the same identity-mapped page;
     * production guest images must use RX code plus a separate RW region. */
    if (mprotect(code, page, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        munmap(code, page);
        return NULL;
    }
    return code;
}

static int fail(const char* message) {
    fprintf(stderr, "native-guest-stack: %s\n", message);
    return 1;
}

static void sigill_handler(int signal_number, siginfo_t* info, void* opaque) {
    (void)info;
    if (signal_number != SIGILL || !opaque) {
        g_bad_signal = 1;
        return;
    }
    ucontext_t* context = (ucontext_t*)opaque;
#if defined(__x86_64__)
    uintptr_t live_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(live_rsp));
    uint64_t interrupted_rsp = (uint64_t)context->uc_mcontext.gregs[REG_RSP];
    if ((uint64_t)context->uc_mcontext.gregs[REG_RIP] != g_gate.guest_base ||
        g_context.host_rsp == 0 || interrupted_rsp < g_expected_rsp - 0x1000 ||
        interrupted_rsp > g_expected_rsp + 0x1000 ||
        live_rsp < g_signal_stack_base || live_rsp >= g_signal_stack_end) {
        g_bad_signal = 1;
        return;
    }
    ++g_gate_hits;
    context->uc_mcontext.gregs[REG_RIP] =
        (greg_t)(uintptr_t)lwk_resume_guest_native;
    context->uc_mcontext.gregs[REG_RSP] = (greg_t)g_context.host_rsp;
    context->uc_mcontext.gregs[REG_RDI] = (greg_t)(uintptr_t)&g_context;
#else
    g_bad_signal = 1;
#endif
}

int main(void) {
#if !defined(__x86_64__)
    return fail("native proof requires x86_64");
#else
    LWK_GUEST_STACK stack = {0};
    LWK_HOST_STACK runtime_stack = {0};
    if (lwk_host_stack_create(&runtime_stack, 0x4000) != 0 ||
        !runtime_stack.live || !runtime_stack.base)
        return fail("runtime stack create failed");
    LWK_CLEAN_CALL_CONTEXT clean_context = {0};
    set_abi_state();
    lwk_call_on_runtime_stack(&clean_context, &runtime_stack,
                              clean_stack_callback, NULL);
    uint32_t restored_mxcsr = 0;
    capture_abi_state(&restored_mxcsr);
    if (g_clean_callback_rsp < (uintptr_t)runtime_stack.base ||
        g_clean_callback_rsp >= (uintptr_t)runtime_stack.base + runtime_stack.size)
        return fail("runtime callback did not use clean stack");
    if (restored_mxcsr != 0x1f80 ||
        memcmp(g_xmm_after, g_xmm_pattern, sizeof(g_xmm_pattern)) != 0)
        return fail("clean call did not restore Windows nonvolatile state");
    const uint64_t code_base = UINT64_C(0x660000000000);
    void* identity_code = map_identity_guest_code(code_base);
    if (!identity_code) return fail("identity guest code map failed");
    if (lwk_guest_stack_create(&stack, UINT64_C(0x640000001000), 0x4000) != 0)
        return fail("guest stack create failed");
    if (lwk_guest_return_gate_create(&g_gate, UINT64_C(0x650000000000)) != 0)
        return fail("return gate create failed");
    if (lwk_guest_stack_prepare_initial(&stack, g_gate.guest_base,
                                        &g_expected_rsp) != 0)
        return fail("initial frame preparation failed");

    stack_t alt = {0};
    alt.ss_size = 64 * 1024;
    alt.ss_sp = calloc(1, alt.ss_size);
    if (!alt.ss_sp || sigaltstack(&alt, NULL) != 0)
        return fail("signal stack setup failed");
    g_signal_stack_base = (uintptr_t)alt.ss_sp;
    g_signal_stack_end = g_signal_stack_base + alt.ss_size;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_sigaction = sigill_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGILL, &action, NULL) != 0)
        return fail("SIGILL setup failed");

    memset(&g_context, 0, sizeof(g_context));
    union {
        void* object;
        LWK_NATIVE_ENTRY function;
    } entry = { .object = identity_code };
    lwk_enter_guest_native(&g_context, entry.function, g_expected_rsp, 0, 0);

    for (int side = 0; side < 2; ++side) {
        pid_t child = fork();
        if (child < 0) return fail("guard fork failed");
        if (child == 0) {
            volatile uint8_t* fault = side == 0
                ? (uint8_t*)(uintptr_t)(stack.guest_base - 1)
                : (uint8_t*)(uintptr_t)stack.guest_end;
            *fault = 0xA5;
            _exit(0);
        }
        int status = 0;
        if (waitpid(child, &status, 0) != child ||
            !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV)
            return fail("physical guard did not fault");
    }

    uint64_t expected_lea = g_expected_rsp + 0x40;
    uint64_t expected_value = ~expected_lea;
    expected_value <<= 6;
    if (g_bad_signal || g_gate_hits != 1 ||
        g_context.magic != LWK_NATIVE_CONTEXT_MAGIC ||
        g_context.version != LWK_NATIVE_CONTEXT_VERSION || !g_context.valid ||
        g_context.guest_rsp != g_expected_rsp ||
        *(uint64_t*)((uint8_t*)identity_code + 0x80) != expected_lea ||
        *(uint64_t*)((uint8_t*)identity_code + 0x88) != code_base + 26) {
        fprintf(stderr, "native-guest-stack: proof failed bad=%d gates=%d"
                        " lea=0x%016" PRIX64 " expected=0x%016" PRIX64
                        " call=0x%016" PRIX64 " expected_call=0x%016" PRIX64 "\n",
                g_bad_signal, g_gate_hits,
                *(uint64_t*)((uint8_t*)identity_code + 0x80), expected_lea,
                *(uint64_t*)((uint8_t*)identity_code + 0x88), code_base + 26);
        return 1;
    }

    fprintf(stderr, "[NATIVE_GUEST_STACK_PROOF] rsp=0x%016" PRIX64
                    " lea=0x%016" PRIX64 " transformed=0x%016" PRIX64
                    " call_return=0x%016" PRIX64 " status=passed\n",
            g_expected_rsp, expected_lea, expected_value,
            *(uint64_t*)((uint8_t*)identity_code + 0x88));
    sigaltstack(&(stack_t){.ss_flags = SS_DISABLE}, NULL);
    free(alt.ss_sp);
    lwk_guest_return_gate_destroy(&g_gate);
    lwk_guest_stack_destroy(&stack);
    lwk_host_stack_destroy(&runtime_stack);
    munmap(identity_code, (size_t)sysconf(_SC_PAGESIZE));
    return 0;
#endif
}
