#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>

static volatile sig_atomic_t g_probe_traps;
static volatile uint64_t g_pushed_flags;
static volatile uint64_t g_popped_flags;

extern char rktrace_tf_probe_start[];
extern char rktrace_tf_probe_after_push[];
extern char rktrace_tf_probe_after_pop[];
extern char rktrace_tf_probe_end[];

__asm__(
    ".text\n"
    ".globl rktrace_tf_probe_start\n"
    ".globl rktrace_tf_probe_after_push\n"
    ".globl rktrace_tf_probe_after_pop\n"
    ".globl rktrace_tf_probe_end\n"
    "rktrace_tf_probe_start:\n"
    "pushfq\n"
    "rktrace_tf_probe_after_push:\n"
    "pop %rax\n"
    "rktrace_tf_probe_after_pop:\n"
    "ret\n"
    "rktrace_tf_probe_end:\n");

static void probe(void) {
    __asm__ volatile("call rktrace_tf_probe_start" ::: "rax", "memory", "cc");
}

static void trap_handler(int signal_number, siginfo_t* info, void* context) {
    (void)signal_number;
    (void)info;
    ucontext_t* ctx = (ucontext_t*)context;
    uintptr_t rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
    if (rip >= (uintptr_t)rktrace_tf_probe_start &&
        rip < (uintptr_t)rktrace_tf_probe_end) {
        ++g_probe_traps;
        const char* hide_tf = getenv("LWK_TRACE_HIDE_TF_PUSHFQ");
        if (rip == (uintptr_t)rktrace_tf_probe_start &&
            (!hide_tf || strcmp(hide_tf, "0") != 0)) {
            uint64_t flags = (uint64_t)ctx->uc_mcontext.gregs[REG_EFL] & ~UINT64_C(0x100);
            uintptr_t rsp = (uintptr_t)ctx->uc_mcontext.gregs[REG_RSP] - 8;
            memcpy((void*)rsp, &flags, sizeof(flags));
            g_pushed_flags = flags;
            ctx->uc_mcontext.gregs[REG_RSP] = (greg_t)rsp;
            ctx->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)rktrace_tf_probe_after_push;
            return;
        }
        if (rip == (uintptr_t)rktrace_tf_probe_after_push)
            g_pushed_flags = *(uint64_t*)(uintptr_t)ctx->uc_mcontext.gregs[REG_RSP];
        if (rip == (uintptr_t)rktrace_tf_probe_after_pop) {
            g_popped_flags = (uint64_t)ctx->uc_mcontext.gregs[REG_RAX];
            ctx->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
        }
    }
}

int main(void) {
    struct sigaction action = {0};
    action.sa_sigaction = trap_handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_SIGINFO;
    if (sigaction(SIGTRAP, &action, NULL) != 0) return 2;

    __asm__ volatile("pushfq\n\t"
                     "orq $0x100, (%%rsp)\n\t"
                     "popfq\n\t"
                     ::: "memory", "cc");
    probe();

    printf("probe_traps=%d pushed_flags=0x%016" PRIX64
           " popped_flags=0x%016" PRIX64 " pushed_tf=%d popped_tf=%d\n",
           (int)g_probe_traps, g_pushed_flags, g_popped_flags,
           (int)((g_pushed_flags & 0x100) != 0),
           (int)((g_popped_flags & 0x100) != 0));
    const char* hide_tf = getenv("LWK_TRACE_HIDE_TF_PUSHFQ");
    int hidden = !hide_tf || strcmp(hide_tf, "0") != 0;
    int expected_tf = hidden ? 0 : 1;
    return (g_probe_traps >= 2 &&
            ((g_pushed_flags & 0x100) != 0) == expected_tf &&
            ((g_popped_flags & 0x100) != 0) == expected_tf) ? 0 : 1;
}
