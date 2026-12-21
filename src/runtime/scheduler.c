#include "runtime/scheduler.h"
#include "runtime/tsc_control.h"
#include "runtime/guest_resources.h"
#include "nt/process_registry.h"
#include "nt/amd64_unwind.h"
#include "nt/timer_stubs.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>
#include <time.h>
#ifndef _WIN32
#include <ucontext.h>
#endif

#ifdef _WIN32
#include <windows.h>
#endif

typedef enum {
    LWK_COOP_READY = 0,
    LWK_COOP_RUNNING,
    LWK_COOP_WAITING,
    LWK_COOP_TERMINATED
} LWK_COOP_STATE;

typedef struct _LWK_COOP_THREAD {
    uint64_t entry;
    uint64_t context;
    uint64_t guest_ethread;
    LWK_GUEST_STACK stack;
    int stack_valid;
    LWK_COOP_STATE state;
    LWK_SCHEDULER_WAIT_READY ready;
    void* ready_context;
    uint64_t wait_deadline_ns;
    int ran_this_round;
#ifndef _WIN32
    ucontext_t ctx;
#endif
} LWK_COOP_THREAD;

#define LWK_MAX_COOP_THREADS 64
static LWK_COOP_THREAD g_threads[LWK_MAX_COOP_THREADS];
static size_t g_thread_count;
static LWK_COOP_THREAD* g_current_thread;
#ifndef _WIN32
static ucontext_t* g_sched_context;
#else
static void* g_sched_context;
#endif
static void (*g_stack_hook)(const void* stack);
static int g_current_terminated;
static NTSTATUS g_current_status;
static unsigned g_run_round;
static uint64_t g_next_thread_stack_base = UINT64_C(0x600000800000);

/* Host-side queued work (work items etc.). */
typedef struct _LWK_SCHED_ITEM {
    LWK_SCHEDULER_ROUTINE routine;
    void* context;
    struct _LWK_SCHED_ITEM* next;
} LWK_SCHED_ITEM;
static LWK_SCHED_ITEM* g_head;
static LWK_SCHED_ITEM* g_tail;

static void notify_stack(const void* stack) {
    if (g_stack_hook) g_stack_hook(stack);
}

static uint64_t scheduler_now_ns(void) {
#ifndef _WIN32
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
#else
    return (uint64_t)GetTickCount64() * UINT64_C(1000000);
#endif
}

static void scheduler_sleep_until_ns(uint64_t deadline_ns) {
    for (;;) {
        uint64_t now = scheduler_now_ns();
        if (now >= deadline_ns) return;
        uint64_t remaining = deadline_ns - now;
#ifndef _WIN32
        struct timespec req;
        req.tv_sec = (time_t)(remaining / UINT64_C(1000000000));
        req.tv_nsec = (long)(remaining % UINT64_C(1000000000));
        if (nanosleep(&req, NULL) != 0) return;
#else
        DWORD ms = (DWORD)((remaining + UINT64_C(999999)) / UINT64_C(1000000));
        if (!ms) ms = 1;
        Sleep(ms);
#endif
    }
}

#ifndef _WIN32
static void coop_thread_trampoline(unsigned index);
#endif

static uint64_t stack_base_hint(void) {
    const char* env = getenv("LWK_STACK_BASE");
    uint64_t base = env && *env ? strtoull(env, NULL, 0) : UINT64_C(0x600000000000);
    /* Main stack is DRIVER_STACK_SIZE (8MB) less the top 0x2000 reserved,
     * plus its guard pages.  Keep system-thread stacks above that range. */
    uint64_t candidate = base + UINT64_C(0x800000);
    if (g_next_thread_stack_base > candidate) candidate = g_next_thread_stack_base;
    if ((candidate & 0xFFF) != 0) candidate = (candidate + 0xFFF) & ~UINT64_C(0xFFF);
    return candidate;
}

void lwk_scheduler_set_stack_hook(void (*hook)(const void* stack)) {
    g_stack_hook = hook;
}

void lwk_scheduler_set_wait_ready_hook(void* unused) { (void)unused; }

void lwk_scheduler_reset(void) {
    for (size_t i = 0; i < g_thread_count; ++i) {
        if (g_threads[i].stack_valid) {
            (void)lwk_guest_stack_destroy(&g_threads[i].stack);
            g_threads[i].stack_valid = 0;
        }
    }
    while (g_head) {
        LWK_SCHED_ITEM* item = g_head;
        g_head = item->next;
        free(item);
    }
    g_tail = NULL;
    memset(g_threads, 0, sizeof(g_threads));
    g_thread_count = 0;
    g_current_thread = NULL;
    g_sched_context = NULL;
    g_current_terminated = 0;
    g_current_status = STATUS_SUCCESS;
    g_next_thread_stack_base = stack_base_hint();
}

NTSTATUS lwk_scheduler_enqueue(LWK_SCHEDULER_ROUTINE routine, void* context) {
    if (!routine) return STATUS_INVALID_PARAMETER;
    LWK_SCHED_ITEM* item = calloc(1, sizeof(*item));
    if (!item) return STATUS_INSUFFICIENT_RESOURCES;
    item->routine = routine;
    item->context = context;
    if (g_tail) g_tail->next = item; else g_head = item;
    g_tail = item;
    return STATUS_SUCCESS;
}

#ifndef _WIN32
static void coop_thread_trampoline(unsigned index) {
    if (index >= LWK_MAX_COOP_THREADS) abort();
    LWK_COOP_THREAD* t = &g_threads[index];
    g_current_thread = t;
    if (t->guest_ethread)
        (void)lwk_process_registry_set_thread_state(t->guest_ethread,
                                                    LWK_THREAD_RUNNING);
    LWK_GUEST_CALL call;
    memset(&call, 0, sizeof(call));
    call.entry = t->entry;
    call.rcx = t->context;
    if (getenv("LWK_SCHEDULER_TRACE"))
        fprintf(stderr, "[COOP_THREAD_START] index=%u entry=0x%016" PRIx64
                        " context=0x%016" PRIx64 " ethread=0x%016" PRIx64 "\n",
                index, t->entry, t->context, t->guest_ethread);
    int call_rc = lwk_guest_call_msabi(&call);
    if (getenv("LWK_SCHEDULER_TRACE"))
        fprintf(stderr, "[COOP_THREAD_RETURN] index=%u entry=0x%016" PRIx64
                        " rc=%d rax=0x%016" PRIx64 "\n",
                index, t->entry, call_rc, call.result_rax);
    t->state = LWK_COOP_TERMINATED;
    t->ready = NULL;
    if (t->guest_ethread)
        (void)lwk_process_registry_set_thread_state(t->guest_ethread,
                                                    LWK_THREAD_TERMINATED);
    if (g_sched_context) {
        ucontext_t* target = g_sched_context;
        g_current_thread = NULL;
        (void)swapcontext(&t->ctx, target);
    }
    abort();
}
#endif

NTSTATUS lwk_scheduler_enqueue_guest(uint64_t entry, uint64_t context,
                                     uint64_t guest_ethread) {
    if (!entry) return STATUS_INVALID_PARAMETER;
    if (g_thread_count >= LWK_MAX_COOP_THREADS)
        return STATUS_INSUFFICIENT_RESOURCES;
#ifndef _WIN32
    LWK_COOP_THREAD* t = &g_threads[g_thread_count];
    memset(t, 0, sizeof(*t));
    t->entry = entry;
    t->context = context;
    t->guest_ethread = guest_ethread;
    t->state = LWK_COOP_READY;
    uint64_t base = stack_base_hint();
    if (lwk_guest_stack_create_owned(&t->stack, 0x200 + g_thread_count,
                                     base, 0x200000) != 0) {
        /* Try a little higher if a fixed mapping was occupied. */
        if (lwk_guest_stack_create_owned(&t->stack, 0x200 + g_thread_count,
                                         base + 0x400000, 0x200000) != 0)
            return STATUS_INSUFFICIENT_RESOURCES;
        base += 0x400000;
    }
    t->stack_valid = 1;
    g_next_thread_stack_base = t->stack.guest_base + t->stack.size +
                               (t->stack.guard_low_size + t->stack.guard_high_size);
    if ((g_next_thread_stack_base & 0xFFF) != 0)
        g_next_thread_stack_base = (g_next_thread_stack_base + 0xFFF) & ~UINT64_C(0xFFF);
    if (g_next_thread_stack_base < base + 0x400000)
        g_next_thread_stack_base = base + 0x400000;
    if (getcontext(&t->ctx) != 0) {
        (void)lwk_guest_stack_destroy(&t->stack);
        t->stack_valid = 0;
        return STATUS_UNSUCCESSFUL;
    }
    t->ctx.uc_stack.ss_sp = (void*)(uintptr_t)t->stack.guest_base;
    t->ctx.uc_stack.ss_size = t->stack.size;
    t->ctx.uc_stack.ss_flags = 0;
    t->ctx.uc_link = NULL;
    makecontext(&t->ctx, (void (*)(void))coop_thread_trampoline, 1,
                (unsigned)g_thread_count);
    ++g_thread_count;
    return STATUS_SUCCESS;
#else
    (void)guest_ethread;
    (void)context;
    return lwk_scheduler_enqueue((LWK_SCHEDULER_ROUTINE)(uintptr_t)entry, NULL);
#endif
}

static void run_host_items(void) {
    while (g_head) {
        LWK_SCHED_ITEM* item = g_head;
        g_head = item->next;
        if (!g_head) g_tail = NULL;
        g_current_terminated = 0;
        g_current_status = STATUS_SUCCESS;
        item->routine(item->context);
        free(item);
    }
}

size_t lwk_scheduler_run(void) {
    /* Scheduler bookkeeping, timers and sleeps are host work even when this
     * entry is reached from a guest-facing binding.  Guest routine execution
     * below switches back to GUEST in lwk_guest_call_msabi(). */
    LWK_TSC_SCOPE host_scope = {0};
    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST, &host_scope) < 0)
        return 0;
    if (g_current_thread) {
        /* A guest thread asking to be preempted/scheduled yields its slice to
         * the outer scheduler loop. */
        lwk_scheduler_yield_current();
        if (lwk_tsc_scope_leave(&host_scope) != 0) return 0;
        return 0;
    }
    size_t ran = 0;
    run_host_items();
#ifndef _WIN32
    if (!g_sched_context) {
        ucontext_t sched;
        g_sched_context = &sched;
        ++g_run_round;
        for (size_t i = 0; i < g_thread_count; ++i)
            g_threads[i].ran_this_round = 0;
        for (;;) {
            lwk_timer_poll_due();
            int any_ready = 0;
            int have_live_thread = 0;
            int have_deadline = 0;
            uint64_t earliest = 0;
            uint64_t now = scheduler_now_ns();
            for (size_t i = 0; i < g_thread_count; ++i) {
                LWK_COOP_THREAD* t = &g_threads[i];
                if (t->state == LWK_COOP_TERMINATED) continue;
                have_live_thread = 1;
                if (t->state == LWK_COOP_WAITING) {
                    if (t->ready && t->ready(t->ready_context)) {
                        t->state = LWK_COOP_READY;
                        t->wait_deadline_ns = 0;
                    } else if (t->wait_deadline_ns &&
                               now >= t->wait_deadline_ns) {
                        t->state = LWK_COOP_READY;
                        t->wait_deadline_ns = 0;
                    }
                }
                if (t->state == LWK_COOP_READY && !t->ran_this_round)
                    any_ready = 1;
                if (t->state == LWK_COOP_WAITING && t->wait_deadline_ns &&
                    (!have_deadline || t->wait_deadline_ns < earliest)) {
                    earliest = t->wait_deadline_ns;
                    have_deadline = 1;
                }
            }
            /* A pending timer must not hold the scheduler asleep once every
             * guest thread has terminated and no host work remains (for
             * example DriverUnload's final delay after stopping its threads). */
            if (!have_live_thread && !g_head) break;
            uint64_t timer_deadline = lwk_timer_next_deadline_ns();
            if (timer_deadline &&
                (!have_deadline || timer_deadline < earliest)) {
                earliest = timer_deadline;
                have_deadline = 1;
            }
            if (any_ready || !have_deadline) break;
            scheduler_sleep_until_ns(earliest);
        }
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t i = 0; i < g_thread_count; ++i) {
                LWK_COOP_THREAD* t = &g_threads[i];
                if (t->state == LWK_COOP_TERMINATED) continue;
                if (t->state == LWK_COOP_WAITING) {
                    if (t->ready && t->ready(t->ready_context)) {
                        t->state = LWK_COOP_READY;
                        t->wait_deadline_ns = 0;
                    } else if (t->wait_deadline_ns &&
                               scheduler_now_ns() >= t->wait_deadline_ns) {
                        t->state = LWK_COOP_READY;
                        t->wait_deadline_ns = 0;
                    } else {
                        continue;
                    }
                }
                if (t->state != LWK_COOP_READY || t->ran_this_round) continue;
                t->ran_this_round = 1;
                t->state = LWK_COOP_RUNNING;
                g_current_thread = t;
                g_current_terminated = 0;
                g_current_status = STATUS_SUCCESS;
                notify_stack(&t->stack);
                (void)swapcontext(&sched, &t->ctx);
                notify_stack(NULL);
                g_current_thread = NULL;
                ++ran;
            }
            /* Wake predicates can become true due to work just executed;
             * give newly ready threads one slice in the same scheduler call
             * only if that pass made progress. */
            if (pass == 0) {
                int any_ready = 0;
                for (size_t i = 0; i < g_thread_count; ++i) {
                    LWK_COOP_THREAD* t = &g_threads[i];
                    if (t->state == LWK_COOP_TERMINATED) continue;
                    if (t->state == LWK_COOP_WAITING &&
                        ((t->ready && t->ready(t->ready_context)) ||
                         (t->wait_deadline_ns &&
                          scheduler_now_ns() >= t->wait_deadline_ns))) {
                        t->state = LWK_COOP_READY;
                        t->wait_deadline_ns = 0;
                    }
                    if (t->state == LWK_COOP_READY && !t->ran_this_round)
                        any_ready = 1;
                }
                if (!any_ready) break;
            }
        }
        g_sched_context = NULL;
    }
#endif
    if (lwk_tsc_scope_leave(&host_scope) != 0) return 0;
    return ran;
}

size_t lwk_scheduler_pending(void) {
    size_t count = 0;
    for (size_t i = 0; i < g_thread_count; ++i)
        if (g_threads[i].state != LWK_COOP_TERMINATED) ++count;
    for (LWK_SCHED_ITEM* item = g_head; item; item = item->next) ++count;
    return count;
}

void lwk_scheduler_tick(void) {
    const char* mode = getenv("LWK_SCHEDULE_SYSTEM_THREAD");
    if (!mode || strcmp(mode, "2") != 0) return;
    if (g_current_thread || g_thread_count == 0) return;
    (void)lwk_scheduler_run();
}

int lwk_scheduler_in_guest_thread(void) { return g_current_thread != NULL; }

void lwk_scheduler_yield_current(void) {
#ifndef _WIN32
    if (!g_current_thread || !g_sched_context) return;
    LWK_COOP_THREAD* t = g_current_thread;
    t->state = LWK_COOP_READY;
    t->ready = NULL;
    t->ready_context = NULL;
    t->wait_deadline_ns = 0;
    (void)swapcontext(&t->ctx, g_sched_context);
#endif
}

int lwk_scheduler_block_current_deadline(LWK_SCHEDULER_WAIT_READY ready,
                                         void* context, uint64_t deadline_ns) {
#ifndef _WIN32
    if (!g_current_thread || !g_sched_context) return 0;
    LWK_COOP_THREAD* t = g_current_thread;
    t->state = LWK_COOP_WAITING;
    t->ready = ready;
    t->ready_context = context;
    t->wait_deadline_ns = deadline_ns;
    (void)swapcontext(&t->ctx, g_sched_context);
    t->ready = NULL;
    t->ready_context = NULL;
    t->wait_deadline_ns = 0;
    return 1;
#else
    (void)ready; (void)context; (void)deadline_ns;
    return 0;
#endif
}

int lwk_scheduler_block_current(LWK_SCHEDULER_WAIT_READY ready, void* context) {
    return lwk_scheduler_block_current_deadline(ready, context, 0);
}

void lwk_scheduler_wake_all(void) {
    for (size_t i = 0; i < g_thread_count; ++i)
        g_threads[i].ran_this_round = 0;
}

void lwk_scheduler_terminate_current(NTSTATUS status) {
    g_current_terminated = 1;
    g_current_status = status;
#ifndef _WIN32
    if (!g_current_thread || !g_sched_context) return;
    LWK_COOP_THREAD* t = g_current_thread;
    t->state = LWK_COOP_TERMINATED;
    t->ready = NULL;
    t->ready_context = NULL;
    t->wait_deadline_ns = 0;
    if (t->guest_ethread)
        (void)lwk_process_registry_set_thread_state(t->guest_ethread,
                                                    LWK_THREAD_TERMINATED);
    ucontext_t* target = g_sched_context;
    g_current_thread = NULL;
    (void)swapcontext(&t->ctx, target);
    abort();
#endif
}

int lwk_scheduler_current_terminated(void) { return g_current_terminated; }
