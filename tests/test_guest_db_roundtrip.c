
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>

static volatile sig_atomic_t g_db_count;
static volatile uintptr_t g_db_rip;

static void trap_handler(int signal_number, siginfo_t* info, void* context) {
    (void)signal_number;
    (void)info;
    ucontext_t* ctx = (ucontext_t*)context;
    g_db_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
    ++g_db_count;
    ctx->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
}

int main(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = trap_handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_SIGINFO;
    if (sigaction(SIGTRAP, &action, NULL) != 0) return 2;

    uint64_t rax = 0;
    uint64_t rbx = 0;
    __asm__ volatile(
        "pushfq\n\t"
        "orq $0x100, (%%rsp)\n\t"
        "popfq\n\t"
        "inc %%rax\n\t"
        "mov $0x11223344, %%ebx\n\t"
        : "+a"(rax), "+b"(rbx)
        :
        : "memory", "cc");

    uint64_t flags;
    __asm__ volatile("pushfq\n\tpop %0" : "=r"(flags) :: "memory");
    printf("guest_db_count=%d rip=0x%016" PRIXPTR
           " rax=%" PRIu64 " rbx=0x%016" PRIX64
           " tf=%d\n", (int)g_db_count, g_db_rip, rax, rbx,
           (int)((flags & 0x100) != 0));
    return g_db_count == 1 && rax == 1 && rbx == UINT64_C(0x11223344) &&
           (flags & 0x100) == 0 ? 0 : 1;
}
