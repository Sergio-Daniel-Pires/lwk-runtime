#include "runtime/tsc_control.h"
#include "runtime/scheduler.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(__linux__) && defined(__x86_64__)
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <asm/prctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static volatile sig_atomic_t g_rdtscp_traps;
static const uint64_t g_pinned_tsc = UINT64_C(0x123456789ABCDEF0);
static ucontext_t g_context_scheduler;
static ucontext_t g_context_guest[2];
static unsigned char g_context_stacks[2][64 * 1024]
    __attribute__((aligned(16)));

static void tsc_fault_handler(int signal_number, siginfo_t* info, void* opaque) {
    (void)info;
    if (signal_number != SIGSEGV || !opaque) {
        _exit(100);
    }

    ucontext_t* context = (ucontext_t*)opaque;
    greg_t* regs = context->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    const uint8_t* code = (const uint8_t*)rip;
    if (regs[REG_TRAPNO] != 13 || code[0] != 0x0F ||
        code[1] != 0x01 || code[2] != 0xF9) {
        _exit(101);
    }

    regs[REG_RAX] = (greg_t)(uint32_t)g_pinned_tsc;
    regs[REG_RDX] = (greg_t)(uint32_t)(g_pinned_tsc >> 32);
    regs[REG_RCX] = 0;
    regs[REG_RIP] += 3;
    ++g_rdtscp_traps;
}

static void read_tsc_aux(uint32_t* low, uint32_t* high, uint32_t* aux) {
    uint32_t eax, edx, ecx;
    __asm__ volatile(".byte 0x0f, 0x01, 0xf9"
                     : "=a"(eax), "=d"(edx), "=c"(ecx)
                     :
                     : "memory");
    *low = eax;
    *high = edx;
    *aux = ecx;
}

static void context_guest_body(unsigned index) {
    LWK_TSC_SCOPE guest_scope = {0};
    LWK_TSC_SCOPE host_scope = {0};
    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_GUEST, &guest_scope) != 1)
        _exit(30 + (int)index);

    uint32_t low, high, aux;
    read_tsc_aux(&low, &high, &aux);
    if ((((uint64_t)high << 32) | low) != g_pinned_tsc || aux != 0)
        _exit(32 + (int)index);

    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST, &host_scope) != 1)
        _exit(34 + (int)index);
    struct timespec now;
    read_tsc_aux(&low, &high, &aux);
    int traps_before_host_clock = g_rdtscp_traps;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        g_rdtscp_traps != traps_before_host_clock)
        _exit(36 + (int)index);

    /* Leave this host scope open while another guest context runs. */
    if (swapcontext(&g_context_guest[index], &g_context_scheduler) != 0)
        _exit(38 + (int)index);

    if (lwk_tsc_scope_leave(&host_scope) != 0) _exit(40 + (int)index);
    read_tsc_aux(&low, &high, &aux);
    if ((((uint64_t)high << 32) | low) != g_pinned_tsc || aux != 0)
        _exit(42 + (int)index);
    if (lwk_tsc_scope_leave(&guest_scope) != 0) _exit(44 + (int)index);
}

static int run_context_switch_test(void) {
    LWK_TSC_SCOPE scheduler_scope = {0};
    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST, &scheduler_scope) != 1)
        return 50;

    for (unsigned i = 0; i < 2; ++i) {
        if (getcontext(&g_context_guest[i]) != 0) return 51;
        g_context_guest[i].uc_stack.ss_sp = g_context_stacks[i];
        g_context_guest[i].uc_stack.ss_size = sizeof(g_context_stacks[i]);
        g_context_guest[i].uc_stack.ss_flags = 0;
        g_context_guest[i].uc_link = &g_context_scheduler;
        makecontext(&g_context_guest[i],
                    (void (*)(void))context_guest_body, 1, i);
    }

    /* Each guest yields from a host scope; then each is resumed in turn. */
    if (swapcontext(&g_context_scheduler, &g_context_guest[0]) != 0 ||
        g_rdtscp_traps != 3)
        return 52;
    if (swapcontext(&g_context_scheduler, &g_context_guest[1]) != 0 ||
        g_rdtscp_traps != 4)
        return 53;
    if (swapcontext(&g_context_scheduler, &g_context_guest[0]) != 0 ||
        g_rdtscp_traps != 5)
        return 54;
    if (swapcontext(&g_context_scheduler, &g_context_guest[1]) != 0 ||
        g_rdtscp_traps != 6)
        return 55;
    if (lwk_tsc_scope_leave(&scheduler_scope) != 0) return 56;
    return 0;
}

static int child_test(void) {
    int original_tsc_mode = PR_TSC_ENABLE;
    if (prctl(PR_GET_TSC, &original_tsc_mode, 0, 0, 0) != 0) return 24;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_sigaction = tsc_fault_handler;
    action.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSEGV, &action, NULL) != 0) return 10;

    if (lwk_tsc_pin_arm() != 0) return 11;

    /* Host scopes must permit VDSO clock_gettime (which may execute RDTSCP). */
    LWK_TSC_SCOPE host_scope = {0};
    LWK_TSC_SCOPE guest_scope = {0};
    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST, &host_scope) != 1)
        return 12;
    uint64_t guest_gs[8] = {0};
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, guest_gs) != 0) return 21;
    struct timespec now;
    uint32_t low, high, aux;
    read_tsc_aux(&low, &high, &aux);
    if (g_rdtscp_traps != 0) return 23;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        g_rdtscp_traps != 0)
        return 13;

    /* Nested guest scope restores pinning, and then returns to host mode. */
    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_GUEST, &guest_scope) != 1)
        return 14;
    read_tsc_aux(&low, &high, &aux);
    if ((((uint64_t)high << 32) | low) != g_pinned_tsc || aux != 0 ||
        g_rdtscp_traps != 1)
        return 15;
    if (lwk_tsc_scope_leave(&guest_scope) != 0) return 16;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        g_rdtscp_traps != 1)
        return 17;

    if (lwk_tsc_scope_leave(&host_scope) != 0) return 18;
    read_tsc_aux(&low, &high, &aux);
    if ((((uint64_t)high << 32) | low) != g_pinned_tsc ||
        g_rdtscp_traps != 2)
        return 19;

    int context_test = run_context_switch_test();
    if (context_test != 0) return context_test;
    lwk_scheduler_reset();
    int traps_before_scheduler = g_rdtscp_traps;
    (void)lwk_scheduler_run(); /* clock_gettime must run in HOST domain */
    if (g_rdtscp_traps != traps_before_scheduler) return 26;
    read_tsc_aux(&low, &high, &aux);
    if ((((uint64_t)high << 32) | low) != g_pinned_tsc ||
        g_rdtscp_traps != traps_before_scheduler + 1)
        return 27;
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, 0) != 0) return 22;
    if (lwk_tsc_pin_disarm() != 0) return 20;
    int restored_tsc_mode = -1;
    if (prctl(PR_GET_TSC, &restored_tsc_mode, 0, 0, 0) != 0 ||
        restored_tsc_mode != original_tsc_mode)
        return 25;
    return 0;
}
#endif

int main(void) {
#if defined(__linux__) && defined(__x86_64__)
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }
    if (child == 0) _exit(child_test());

    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        perror("waitpid");
        return 1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: TSC host/guest scope child status=0x%x\n", status);
        return 1;
    }
    puts("PASS");
    return 0;
#else
    puts("SKIP: TSC pin control requires Linux x86_64");
    return 0;
#endif
}
