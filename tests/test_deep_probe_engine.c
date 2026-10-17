/*
 * M0 "probe engine" validation for the Deep Frame Search design.
 *
 * This test proves the corrected mechanism from docs/deep_frame_search.md
 * section 2 before any Deep Search logic touches the target driver:
 *
 *   - loop_head is a COUNTING-ONLY hardware breakpoint:
 *       sample_period = 0, no O_ASYNC, no signal.  Hardware counts silently.
 *   - loop_exit is the single WAKE-UP breakpoint:
 *       sample_period = 1, O_ASYNC, one realtime signal.
 *   - the async handler is deliberately dumb: it validates si_fd, captures
 *       rip/rsp/tid, reads the HEAD counter fd (not its own fd), and pushes the
 *     event into a fixed ring.  No malloc/fprintf/JSON.
 *   - iteration identity is `execution of loop_head`; the total is
 *       stepped_head_hits + hardware_head_hits.
 *   - return identity uses exact RSP, which is what distinguishes recursion
 *       through the same callsite.
 *
 * Success criteria: rounds = 1, 2, 10, 202, 1000000 produce
 * head_count == rounds, exit_signal_count == 1, unexpected_signals == 0,
 * traps_inside == 0, and the final state is correct.
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#if !defined(__x86_64__) || !defined(REG_RIP)
int main(void) {
    printf("[DEEP_PROBE] SKIP arch_unsupported\n");
    return 0;
}
#else

#define DEEP_LOOP_SIGNAL (SIGRTMIN + 6)
#define DEEP_RECURSE_SIGNAL (SIGRTMIN + 5)
#define DEEP_EVENT_RING 4096

/* ---- loop target: head executes `rounds` times, exit executes once ---- */
static volatile unsigned long g_loop_body_executed;
extern char deep_loop_head_label[];
extern char deep_loop_exit_label[];
extern void deep_loop_target(unsigned long rounds);

__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl deep_loop_target\n"
    ".type deep_loop_target,@function\n"
    "deep_loop_target:\n"
    "    test %rdi,%rdi\n"
    "    jz deep_loop_done\n"
    "deep_loop_head_label:\n"
    "    incq g_loop_body_executed(%rip)\n"
    "    dec %rdi\n"
    "    jnz deep_loop_head_label\n"
    "deep_loop_exit_label:\n"
    "    nop\n"
    "deep_loop_done:\n"
    "    ret\n"
    ".size deep_loop_target,.-deep_loop_target\n");

/* ---- recursion target: same callsite/return_rip at every level ---- */
static volatile unsigned long g_recurse_returns;
extern char deep_recurse_return_label[];
extern void deep_recurse_target(long n);

__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl deep_recurse_target\n"
    ".type deep_recurse_target,@function\n"
    "deep_recurse_target:\n"
    "    test %rdi,%rdi\n"
    "    jle deep_recurse_base\n"
    "    push %rbx\n"
    "    mov %rdi,%rbx\n"
    "    dec %rdi\n"
    "    call deep_recurse_target\n"
    "deep_recurse_return_label:\n"
    "    incq g_recurse_returns(%rip)\n"
    "    pop %rbx\n"
    "deep_recurse_base:\n"
    "    ret\n"
    ".size deep_recurse_target,.-deep_recurse_target\n");

typedef struct {
    int fd;
    int role; /* 0 = exit wake, 1 = return landing */
    uint64_t rip;
    uint64_t rsp;
    int tid;
    uint64_t counter;
    int unexpected;
    int valid;
} DEEP_PROBE_EVENT;

static volatile sig_atomic_t g_event_head;
static volatile sig_atomic_t g_event_tail;
static DEEP_PROBE_EVENT g_events[DEEP_EVENT_RING];

static volatile sig_atomic_t g_exit_signals;
static volatile sig_atomic_t g_unexpected_signals;
static volatile sig_atomic_t g_traps_inside;
static volatile sig_atomic_t g_return_hits;
static volatile int g_exit_fd = -1;
static volatile int g_return_fd = -1;
static volatile uint64_t g_exit_rip;
static volatile uint64_t g_return_rip;
/* Head counter fd is owned separately from the exit wake-up fd. */
static volatile int g_head_counter_fd = -1;
static volatile int g_loop_active;
static volatile uint64_t g_loop_head_count;

static void probe_push(const DEEP_PROBE_EVENT* event) {
    int head = g_event_head;
    int next = (head + 1) % DEEP_EVENT_RING;
    if (next == g_event_tail) return; /* ring full: drop, never block */
    g_events[head] = *event;
    g_event_head = next;
}

static uint64_t perf_read_count(int fd) {
    uint64_t value = 0;
    if (fd < 0) return 0;
    ssize_t got = read(fd, &value, sizeof(value));
    return got == (ssize_t)sizeof(value) ? value : 0;
}

static void loop_wake_handler(int signal_number, siginfo_t* info, void* ctx) {
    (void)signal_number;
    DEEP_PROBE_EVENT event;
    memset(&event, 0, sizeof(event));
    ucontext_t* uc = (ucontext_t*)ctx;
    if (uc) {
        event.rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
        event.rsp = (uint64_t)uc->uc_mcontext.gregs[REG_RSP];
    }
    event.tid = (int)syscall(SYS_gettid);
    event.fd = info ? info->si_fd : -1;
    event.role = 0;

    if (!g_loop_active || !info || info->si_fd != g_exit_fd ||
        event.rip != g_exit_rip) {
        event.unexpected = 1;
        probe_push(&event);
        ++g_unexpected_signals;
        return;
    }
    /* Read the HEAD counter fd, never info->si_fd (the exit fd). */
    (void)ioctl(g_head_counter_fd, PERF_EVENT_IOC_DISABLE, 0);
    event.counter = perf_read_count(g_head_counter_fd);
    event.valid = 1;
    probe_push(&event);
    g_loop_head_count = event.counter;
    ++g_exit_signals;
}

static void recurse_wake_handler(int signal_number, siginfo_t* info, void* ctx) {
    (void)signal_number;
    DEEP_PROBE_EVENT event;
    memset(&event, 0, sizeof(event));
    ucontext_t* uc = (ucontext_t*)ctx;
    if (uc) {
        event.rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
        event.rsp = (uint64_t)uc->uc_mcontext.gregs[REG_RSP];
    }
    event.tid = (int)syscall(SYS_gettid);
    event.fd = info ? info->si_fd : -1;
    event.role = 1;
    if (!info || info->si_fd != g_return_fd || event.rip != g_return_rip) {
        event.unexpected = 1;
        probe_push(&event);
        ++g_unexpected_signals;
        return;
    }
    event.valid = 1;
    probe_push(&event);
    ++g_return_hits;
}

/* Opens an execute HWBP.  counting_only=1 arms a silent hardware counter with
 * sample_period=0 and no O_ASYNC; counting_only=0 arms a signal wake-up. */
static int open_exec_hwbp(uintptr_t address, int counting_only) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    if (counting_only) {
        attr.sample_period = 0; /* counting event: hardware increments, no irq */
    } else {
        attr.sample_period = 1;
        attr.wakeup_events = 1;
        attr.sample_type = PERF_SAMPLE_IP;
    }
    int fd = (int)syscall(SYS_perf_event_open, &attr, gettid(), -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    if (!counting_only) {
        struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
        int flags = fcntl(fd, F_GETFL);
        int signal_number = (address == (uintptr_t)deep_loop_exit_label)
                                ? DEEP_LOOP_SIGNAL : DEEP_RECURSE_SIGNAL;
        if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
            fcntl(fd, F_SETSIG, signal_number) != 0 ||
            fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0) {
            close(fd);
            return -1;
        }
    }
    if (ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int install_handler(int signal_number,
                           void (*handler)(int, siginfo_t*, void*)) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    return sigaction(signal_number, &sa, NULL);
}

static void drain_events(int (*visit)(const DEEP_PROBE_EVENT*, void*), void* arg) {
    while (g_event_tail != g_event_head) {
        DEEP_PROBE_EVENT event = g_events[g_event_tail];
        g_event_tail = (g_event_tail + 1) % DEEP_EVENT_RING;
        if (visit) visit(&event, arg);
    }
}

static int loop_event_visit(const DEEP_PROBE_EVENT* event, void* arg) {
    (void)arg;
    if (event->role == 0 && !event->unexpected)
        printf("[DEEP_PROBE_LOOP_EVENT] rip=0x%016" PRIX64
               " rsp=0x%016" PRIX64 " tid=%d counter=%" PRIu64
               " fd=%d valid=%d\n",
               event->rip, event->rsp, event->tid, event->counter,
               event->fd, event->valid);
    if (event->role == 0 && event->unexpected)
        printf("[DEEP_PROBE_LOOP_UNEXPECTED] rip=0x%016" PRIX64
               " fd=%d\n", event->rip, event->fd);
    return 0;
}

static int run_loop_case(unsigned long rounds) {
    g_event_head = 0;
    g_event_tail = 0;
    g_exit_signals = 0;
    g_unexpected_signals = 0;
    g_traps_inside = 0;
    g_loop_head_count = 0;
    g_loop_body_executed = 0;
    g_exit_rip = (uint64_t)(uintptr_t)deep_loop_exit_label;
    g_exit_fd = open_exec_hwbp((uintptr_t)deep_loop_exit_label, 0);
    g_head_counter_fd = open_exec_hwbp((uintptr_t)deep_loop_head_label, 1);
    if (g_exit_fd < 0 || g_head_counter_fd < 0) {
        printf("[DEEP_PROBE] SETUP_FAIL rounds=%lu exit_errno=%d head_errno=%d\n",
               rounds, errno, errno);
        if (g_exit_fd >= 0) close(g_exit_fd);
        if (g_head_counter_fd >= 0) close(g_head_counter_fd);
        g_exit_fd = g_head_counter_fd = -1;
        return 1;
    }
    g_loop_active = 1;

    deep_loop_target(rounds);

    g_loop_active = 0;
    /* Safety read in case the exit signal was coalesced away. */
    uint64_t head_count = g_loop_head_count;
    if (g_exit_signals == 0) {
        (void)ioctl(g_head_counter_fd, PERF_EVENT_IOC_DISABLE, 0);
        head_count = perf_read_count(g_head_counter_fd);
    }
    ioctl(g_exit_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_exit_fd);
    close(g_head_counter_fd);
    g_exit_fd = g_head_counter_fd = -1;

    int ok = g_loop_body_executed == rounds &&
             head_count == rounds &&
             g_exit_signals == 1 &&
             g_unexpected_signals == 0 &&
             g_traps_inside == 0;
    printf("[DEEP_PROBE_LOOP] rounds=%lu body=%lu head_count=%" PRIu64
           " exit_signals=%d unexpected=%d %s\n",
           rounds, g_loop_body_executed, head_count, (int)g_exit_signals,
           (int)g_unexpected_signals, ok ? "PASS" : "FAIL");
    drain_events(loop_event_visit, NULL);
    return ok ? 0 : 1;
}

static int run_recurse_case(long depth) {
    g_event_head = 0;
    g_event_tail = 0;
    g_unexpected_signals = 0;
    g_return_hits = 0;
    g_recurse_returns = 0;
    g_return_rip = (uint64_t)(uintptr_t)deep_recurse_return_label;
    g_return_fd = open_exec_hwbp((uintptr_t)deep_recurse_return_label, 0);
    if (g_return_fd < 0) {
        printf("[DEEP_PROBE_RECURSE] SETUP_FAIL errno=%d\n", errno);
        return 1;
    }

    deep_recurse_target(depth);

    ioctl(g_return_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_return_fd);
    g_return_fd = -1;

    /* Collect distinct RSPs seen at the same return_rip. */
    uint64_t rsp_seen[64];
    unsigned unique = 0;
    int mismatch = 0;
    while (g_event_tail != g_event_head) {
        DEEP_PROBE_EVENT event = g_events[g_event_tail];
        g_event_tail = (g_event_tail + 1) % DEEP_EVENT_RING;
        if (!event.valid) continue;
        if (event.rip != g_return_rip) mismatch = 1;
        unsigned i = 0;
        for (; i < unique; ++i)
            if (rsp_seen[i] == event.rsp) break;
        if (i == unique && unique < 64) rsp_seen[unique++] = event.rsp;
    }
    int ok = g_recurse_returns == (unsigned long)depth &&
             g_return_hits == (sig_atomic_t)depth &&
             g_unexpected_signals == 0 && !mismatch &&
             unique == (unsigned)depth;
    printf("[DEEP_PROBE_RECURSE] depth=%ld returns=%lu return_hits=%d"
           " unique_rsp=%u expected_rsp=%ld %s\n",
           depth, g_recurse_returns, (int)g_return_hits, unique, depth,
           ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

int main(void) {
    int failures = 0;
    printf("[DEEP_PROBE] sizeof_attr=%zu loop_head=0x%016" PRIXPTR
           " loop_exit=0x%016" PRIXPTR " recurse_return=0x%016" PRIXPTR "\n",
           sizeof(struct perf_event_attr),
           (uintptr_t)deep_loop_head_label, (uintptr_t)deep_loop_exit_label,
           (uintptr_t)deep_recurse_return_label);

    if (install_handler(DEEP_LOOP_SIGNAL, loop_wake_handler) != 0 ||
        install_handler(DEEP_RECURSE_SIGNAL, recurse_wake_handler) != 0) {
        printf("[DEEP_PROBE] FAIL sigaction errno=%d\n", errno);
        return 1;
    }

    const unsigned long rounds[] = {1, 2, 10, 202, 1000000};
    for (size_t i = 0; i < sizeof(rounds) / sizeof(rounds[0]); ++i)
        failures += run_loop_case(rounds[i]);

    failures += run_recurse_case(8);

    printf("[DEEP_PROBE_SUMMARY] failures=%d %s\n",
           failures, failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}

#endif
