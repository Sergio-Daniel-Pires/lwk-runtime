#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <ucontext.h>
#include <unistd.h>

#define PERF_ATTR_SIGTRAP (1u << 5) /* UAPI flags bit 37. */

static __attribute__((noinline)) void bp_target(void) {
    __asm__ volatile("nop" ::: "memory");
}

static volatile unsigned long a3_end_executed;
static volatile sig_atomic_t a3_entry_hits;
static volatile sig_atomic_t a3_exit_hits;
static volatile sig_atomic_t a3_resume_hits;
static volatile sig_atomic_t a3_unexpected_signals;
static volatile sig_atomic_t a3_traps_inside;
static volatile sig_atomic_t a3_exit_pre_mismatches;
static volatile sig_atomic_t a3_active;
static int a3_exit_fd = -1;
static uintptr_t a3_exit_rip;

extern char a3_start_label[];
extern char a3_exit_label[];
extern char a3_after_label[];
extern char a3_done_label[];

__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl a3_target\n"
    ".type a3_target,@function\n"
    "a3_target:\n"
    "nop\n"
    "a3_start_label:\n"
    "dec %rdi\n"
    "a3_exit_label:\n"
    "incq a3_end_executed(%rip)\n"
    "a3_after_label:\n"
    "test %rdi,%rdi\n"
    "jnz a3_start_label\n"
    "a3_done_label:\n"
    "nop\n"
    "ret\n"
    ".size a3_target,.-a3_target\n"
);

static void a3_set_tf(ucontext_t *context, int enabled) {
#if defined(__x86_64__) && defined(REG_EFL)
    greg_t *flags = &context->uc_mcontext.gregs[REG_EFL];
    if (enabled)
        *flags |= (1UL << 8);
    else
        *flags &= ~(1UL << 8);
#else
    (void)context;
    (void)enabled;
#endif
}

static void a3_sigtrap_handler(int signal_number, siginfo_t *info, void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    uintptr_t rip = 0;
    (void)signal_number;
    (void)info;
#if defined(__x86_64__) && defined(REG_RIP)
    if (uc)
        rip = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
#endif
    if (a3_active) {
        ++a3_traps_inside;
        a3_set_tf(uc, 0);
    } else if (rip == (uintptr_t)a3_start_label) {
        a3_active = 1;
        ++a3_entry_hits;
        a3_set_tf(uc, 0);
    } else if (rip == (uintptr_t)a3_after_label) {
        ++a3_resume_hits;
    } else if (rip == (uintptr_t)a3_done_label) {
        a3_set_tf(uc, 0);
    }
}

static void a3_async_handler(int signal_number, siginfo_t *info, void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    uintptr_t rip = 0;
    (void)signal_number;
#if defined(__x86_64__) && defined(REG_RIP)
    if (uc)
        rip = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
#endif
    if (!a3_active || !info || info->si_fd != a3_exit_fd ||
        rip != a3_exit_rip) {
        ++a3_unexpected_signals;
        return;
    }
    if (a3_end_executed != (unsigned long)a3_exit_hits)
        ++a3_exit_pre_mismatches;
    ++a3_exit_hits;
    a3_active = 0;
#if defined(__x86_64__) && defined(REG_EFL)
    uc->uc_mcontext.gregs[REG_EFL] |= (1UL << 16) | (1UL << 8);
#endif
}

static int a3_open_exit_hwbp(void) {
    struct perf_event_attr attr;
    struct f_owner_ex owner;
    int signal_number = SIGRTMIN + 6;
    int flags;
    int fd;

    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = (uintptr_t)a3_exit_label;
    attr.bp_len = sizeof(long);
    attr.disabled = 1;
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    fd = (int)syscall(SYS_perf_event_open, &attr, gettid(), -1, -1,
                       PERF_FLAG_FD_CLOEXEC);
    if (fd < 0)
        return -1;
    owner.type = F_OWNER_TID;
    owner.pid = (pid_t)syscall(SYS_gettid);
    flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, signal_number) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int a3_run(unsigned rounds) {
    struct sigaction trap_action;
    struct sigaction async_action;
    sigset_t old_mask;
    sigset_t block_mask;
    int signal_number = SIGRTMIN + 6;
    int fd;

    memset(&trap_action, 0, sizeof(trap_action));
    trap_action.sa_sigaction = a3_sigtrap_handler;
    trap_action.sa_flags = SA_SIGINFO;
    sigemptyset(&trap_action.sa_mask);
    memset(&async_action, 0, sizeof(async_action));
    async_action.sa_sigaction = a3_async_handler;
    async_action.sa_flags = SA_SIGINFO;
    sigemptyset(&async_action.sa_mask);
    if (sigaction(SIGTRAP, &trap_action, NULL) != 0 ||
        sigaction(signal_number, &async_action, NULL) != 0)
        return 1;

    fd = a3_open_exit_hwbp();
    if (fd < 0) {
        printf("[A3_SETUP] rounds=%u FAIL errno=%d\n", rounds, errno);
        return 1;
    }
    a3_exit_fd = fd;
    a3_exit_rip = (uintptr_t)a3_exit_label;
    a3_end_executed = 0;
    a3_entry_hits = 0;
    a3_exit_hits = 0;
    a3_resume_hits = 0;
    a3_unexpected_signals = 0;
    a3_traps_inside = 0;
    a3_exit_pre_mismatches = 0;
    a3_active = 0;

    /* Keep the realtime signal available for immediate delivery. */
    sigemptyset(&block_mask);
    sigaddset(&block_mask, signal_number);
    sigprocmask(SIG_UNBLOCK, &block_mask, &old_mask);

    __asm__ volatile("pushfq\n\torq $0x100,(%%rsp)\n\tpopfq\n\t"
                     "mov %[rounds],%%rdi\n\tcall a3_target\n\t"
                     : : [rounds] "r" ((uintptr_t)rounds)
                     : "rdi", "memory");

    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    close(fd);
    a3_exit_fd = -1;
    sigprocmask(SIG_SETMASK, &old_mask, NULL);
    printf("[A3_RESULT] rounds=%u entry_hits=%d exit_hits=%d resume_hits=%d "
           "traps_inside=%d unexpected_signals=%d exit_pre_mismatches=%d "
           "end_executed=%lu %s\n",
           rounds, a3_entry_hits, a3_exit_hits, a3_resume_hits,
           a3_traps_inside, a3_unexpected_signals, a3_exit_pre_mismatches,
           a3_end_executed,
           a3_entry_hits == (sig_atomic_t)rounds &&
                   a3_exit_hits == (sig_atomic_t)rounds &&
                   a3_resume_hits == (sig_atomic_t)rounds &&
                   a3_traps_inside == 0 && a3_unexpected_signals == 0 &&
                   a3_exit_pre_mismatches == 0 &&
                   a3_end_executed == rounds && !a3_active
               ? "PASS" : "FAIL");
    return a3_entry_hits == (sig_atomic_t)rounds &&
                   a3_exit_hits == (sig_atomic_t)rounds &&
                   a3_resume_hits == (sig_atomic_t)rounds &&
                   a3_traps_inside == 0 && a3_unexpected_signals == 0 &&
                   a3_exit_pre_mismatches == 0 &&
                   a3_end_executed == rounds && !a3_active
               ? 0 : 1;
}

static volatile sig_atomic_t async_hits;
static volatile uintptr_t async_rip;
static volatile int async_code;

static void async_handler(int signal_number, siginfo_t *info, void *context) {
    (void)signal_number;
    async_code = info ? info->si_code : 0;
#if defined(__x86_64__) && defined(REG_RIP)
    if (context)
        async_rip = (uintptr_t)((ucontext_t *)context)->uc_mcontext.gregs[REG_RIP];
#else
    (void)context;
#endif
    ++async_hits;
}

static int run_async_case(uintptr_t address) {
    struct perf_event_attr attr;
    struct sigaction action;
    struct f_owner_ex owner;
    int signal_number = SIGRTMIN + 5;
    int saved_errno;
    int fd;

    memset(&action, 0, sizeof(action));
    action.sa_sigaction = async_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(signal_number, &action, NULL) != 0) {
        printf("[A1_ASYNC_DELIVERY] FAIL sigaction errno=%d\n", errno);
        return 1;
    }

    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.disabled = 1;
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;

    fd = (int)syscall(SYS_perf_event_open, &attr, gettid(), -1, -1,
                       PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        printf("[A0_ASYNC_OPEN] FAIL errno=%d\n", errno);
        return 1;
    }

    owner.type = F_OWNER_TID;
    owner.pid = (pid_t)syscall(SYS_gettid);
    if (fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, signal_number) != 0 ||
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_ASYNC) != 0) {
        saved_errno = errno;
        close(fd);
        printf("[A1_ASYNC_DELIVERY] FAIL fcntl errno=%d\n", saved_errno);
        return 1;
    }

    if (ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        saved_errno = errno;
        close(fd);
        printf("[A1_ASYNC_DELIVERY] FAIL ioctl errno=%d\n", saved_errno);
        return 1;
    }

    bp_target();
    for (volatile unsigned i = 0; i < 1000000 && !async_hits; ++i)
        __asm__ volatile("pause" ::: "memory");

    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    close(fd);
    printf("[A1_ASYNC_DELIVERY] %s hits=%d si_code=%d\n",
           async_hits ? "PASS" : "FAIL", async_hits, async_code);
    printf("[A2_ASYNC_RIP] %s rip=0x%016" PRIXPTR " target=0x%016" PRIXPTR "\n",
           async_hits && async_rip >= address && async_rip < address + 32
               ? "PASS" : "OBSERVED",
           async_rip, address);
    return async_hits ? 0 : 1;
}

static int open_case(unsigned case_id, uintptr_t address) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    if (case_id >= 1) attr.disabled = 1;
    if (case_id >= 2) attr.sample_period = 1;
    if (case_id >= 3) attr.sample_type = PERF_SAMPLE_IP;
    if (case_id >= 4) attr.exclude_kernel = 1;
    if (case_id >= 5) attr.exclude_hv = 1;
    if (case_id == 7 || case_id == 8 || case_id == 9 || case_id == 10)
        attr.__reserved_1 |= PERF_ATTR_SIGTRAP;
    unsigned long flags = case_id >= 6 ? PERF_FLAG_FD_CLOEXEC : 0;
    int fd = (int)syscall(SYS_perf_event_open, &attr, gettid(), -1, -1, flags);
    if (fd >= 0) close(fd);
    return fd;
}

int main(void) {
    uintptr_t address = (uintptr_t)&bp_target;
    printf("[HWBP_ABI] sizeof_attr=%zu target=0x%016" PRIXPTR "\n",
           sizeof(struct perf_event_attr), address);
    for (unsigned i = 0; i <= 10; ++i) {
        int fd = open_case(i, address);
        printf("[%s] O%u errno=%d\n", fd >= 0 ? "PASS" : "FAIL", i,
               fd >= 0 ? 0 : errno);
    }
    if (run_async_case(address) != 0)
        return 1;
    const unsigned levels[] = {1, 2, 10, 202};
    for (size_t i = 0; i < sizeof(levels) / sizeof(levels[0]); ++i) {
        if (a3_run(levels[i]) != 0)
            return 1;
    }
    return 0;
}
