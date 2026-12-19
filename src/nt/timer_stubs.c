#include "nt/timer_stubs.h"
#include "nt/ntdef.h"
#include "nt/guest_ptr.h"
#include "nt/amd64_unwind.h"
#include "runtime/guest_resources.h"
#include "runtime/scheduler.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <inttypes.h>

#define LWK_MAX_TIMERS 64
#define LWK_NS_PER_100NS UINT64_C(100)
#define LWK_NT_EPOCH_OFFSET_SECONDS 11644473600LL

typedef struct _LWK_TIMER_SLOT {
    void* timer;
    uint64_t deadline_ns;
    uint64_t period_ns;
    int active;
} LWK_TIMER_SLOT;

static LWK_TIMER_SLOT g_timers[LWK_MAX_TIMERS];

static uint64_t timer_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int64_t timer_system_time_100ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ((int64_t)ts.tv_sec + LWK_NT_EPOCH_OFFSET_SECONDS) *
               (int64_t)10000000LL +
           (int64_t)(ts.tv_nsec / 100);
}

static uint64_t timer_deadline_ns(int64_t due_time) {
    uint64_t now = timer_now_ns();
    uint64_t delta_100ns = 0;
    if (due_time < 0) {
        delta_100ns = (uint64_t)(-(due_time + 1)) + 1ULL;
    } else {
        int64_t system_now = timer_system_time_100ns();
        if (due_time <= system_now) return now;
        delta_100ns = (uint64_t)(due_time - system_now);
    }
    uint64_t delta_ns = delta_100ns > UINT64_MAX / LWK_NS_PER_100NS
                            ? UINT64_MAX
                            : delta_100ns * LWK_NS_PER_100NS;
    return delta_ns > UINT64_MAX - now ? UINT64_MAX : now + delta_ns;
}

static LWK_TIMER_SLOT* timer_slot(void* Timer) {
    for (size_t i = 0; i < LWK_MAX_TIMERS; ++i)
        if (g_timers[i].active && g_timers[i].timer == Timer)
            return &g_timers[i];
    return NULL;
}

static void timer_remove(void* Timer) {
    for (size_t i = 0; i < LWK_MAX_TIMERS; ++i)
        if (g_timers[i].active && g_timers[i].timer == Timer) {
            g_timers[i].active = 0;
            g_timers[i].timer = NULL;
            return;
        }
}

static int timer_add(void* Timer, uint64_t deadline_ns, uint64_t period_ns) {
    LWK_TIMER_SLOT* slot = timer_slot(Timer);
    if (!slot) {
        for (size_t i = 0; i < LWK_MAX_TIMERS; ++i)
            if (!g_timers[i].active) { slot = &g_timers[i]; break; }
    }
    if (!slot) return 0;
    slot->timer = Timer;
    slot->deadline_ns = deadline_ns;
    slot->period_ns = period_ns;
    slot->active = 1;
    return 1;
}

void lwk_timer_poll_due(void) {
    uint64_t now = timer_now_ns();
    for (size_t i = 0; i < LWK_MAX_TIMERS; ++i) {
        LWK_TIMER_SLOT* slot = &g_timers[i];
        if (!slot->active || now < slot->deadline_ns) continue;
        int32_t state = 1;
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)slot->timer + 4, sizeof(state),
            GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= sizeof(state))
            memcpy(tr.host_ptr, &state, sizeof(state));
        if (slot->period_ns) {
            do {
                if (slot->deadline_ns > UINT64_MAX - slot->period_ns) {
                    slot->deadline_ns = UINT64_MAX;
                    break;
                }
                slot->deadline_ns += slot->period_ns;
            } while (slot->deadline_ns <= now);
        } else {
            slot->active = 0;
            slot->timer = NULL;
        }
    }
}

uint64_t lwk_timer_next_deadline_ns(void) {
    uint64_t next = 0;
    for (size_t i = 0; i < LWK_MAX_TIMERS; ++i) {
        if (!g_timers[i].active) continue;
        if (!next || g_timers[i].deadline_ns < next)
            next = g_timers[i].deadline_ns;
    }
    return next;
}

static int timer_host(void* Timer, size_t size, guest_access_t access, void** out) {
    if (!Timer || !out) return 0;
    guest_ptr_result_t translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Timer, size, access);
    if (!translation.host_ptr) return 0;
    *out = translation.host_ptr;
    return 1;
}

static void timer_init(void* Timer, uint32_t timer_type) {
    if (!Timer) return;
    timer_remove(Timer);
    uint8_t body[0x40];
    memset(body, 0, sizeof(body));
    body[0] = (uint8_t)timer_type;          /* _DISPATCHER_HEADER.Type */
    body[1] = 0;                            /* Signalling */
    body[2] = (uint8_t)(sizeof(body) / 4);  /* Size in ULONGs */
    body[3] = 0;
    uint64_t self = (uint64_t)(uintptr_t)Timer + 8;
    memcpy(body + 8, &self, sizeof(self));   /* WaitListHead.Flink */
    memcpy(body + 16, &self, sizeof(self));  /* WaitListHead.Blink */
    void* host = NULL;
    if (timer_host(Timer, sizeof(body), GUEST_ACCESS_WRITE, &host))
        memcpy(host, body, sizeof(body));
}

static int queue_diag_enabled(void) {
    const char* v = getenv("LWK_QUEUE_DIAG");
    return v && *v && strcmp(v, "0") != 0;
}

/* Execute a queued routine from a scheduler host item.  Guest module code
 * runs through lwk_guest_call_msabi on a dedicated guest stack; host test
 * callbacks (not in any guest module) are invoked directly with ms_abi. */
static int queue_invoke4(void* routine, uint64_t a1, uint64_t a2,
                         uint64_t a3, uint64_t a4, uint64_t* rax_out) {
    if (!routine) return -1;
    if (rax_out) *rax_out = 0;
    void* host_pc = NULL;
    if (lwk_exec_translate((uint64_t)(uintptr_t)routine, &host_pc, NULL) == 0) {
        LWK_GUEST_STACK stack;
        memset(&stack, 0, sizeof(stack));
        if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x44504331), 0,
                                         0x100000) != 0)
            return -1;
        LWK_GUEST_CALL call;
        memset(&call, 0, sizeof(call));
        call.entry = (uint64_t)(uintptr_t)routine;
        call.rcx = a1;
        call.rdx = a2;
        call.r8 = a3;
        call.r9 = a4;
        call.rsp = (stack.guest_base + stack.size - 0x200) & ~UINT64_C(0xF);
        int rc = lwk_guest_call_msabi(&call);
        lwk_guest_stack_destroy(&stack);
        if (rax_out) *rax_out = call.result_rax;
        return rc;
    }
    typedef void (__attribute__((ms_abi)) *LWK_HOST_CB4)(
        void*, void*, void*, void*);
    LWK_HOST_CB4 fn;
    memcpy(&fn, &routine, sizeof(fn));
    fn((void*)(uintptr_t)a1, (void*)(uintptr_t)a2, (void*)(uintptr_t)a3,
       (void*)(uintptr_t)a4);
    return 0;
}

#define LWK_MAX_DPCS 64
typedef struct _LWK_DPC_SLOT {
    void* key;
    void* routine;
    void* context;
    int initialized;
    int queued;
} LWK_DPC_SLOT;
static LWK_DPC_SLOT g_dpc_slots[LWK_MAX_DPCS];

static LWK_DPC_SLOT* dpc_slot(void* Dpc, int create) {
    LWK_DPC_SLOT* free_slot = NULL;
    for (size_t i = 0; i < LWK_MAX_DPCS; ++i) {
        if (g_dpc_slots[i].initialized && g_dpc_slots[i].key == Dpc)
            return &g_dpc_slots[i];
        if (!g_dpc_slots[i].initialized && !free_slot)
            free_slot = &g_dpc_slots[i];
    }
    if (!create || !free_slot) return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->key = Dpc;
    free_slot->initialized = 1;
    return free_slot;
}

typedef struct _LWK_DPC_QUEUED {
    void* dpc;
    void* routine;
    void* context;
    uint64_t arg1;
    uint64_t arg2;
} LWK_DPC_QUEUED;

static void run_dpc_item(void* opaque) {
    LWK_DPC_QUEUED* item = (LWK_DPC_QUEUED*)opaque;
    if (!item) return;
    LWK_DPC_SLOT* slot = dpc_slot(item->dpc, 0);
    if (slot) slot->queued = 0;
    if (queue_diag_enabled())
        fprintf(stderr,
                "[DPC_EXECUTE] dpc=0x%016" PRIX64 " routine=0x%016" PRIX64
                " context=0x%016" PRIX64 " arg1=0x%016" PRIX64
                " arg2=0x%016" PRIX64 "\n",
                (uint64_t)(uintptr_t)item->dpc,
                (uint64_t)(uintptr_t)item->routine,
                (uint64_t)(uintptr_t)item->context, item->arg1, item->arg2);
    uint64_t rax = 0;
    int rc = queue_invoke4(item->routine, (uint64_t)(uintptr_t)item->dpc,
                           (uint64_t)(uintptr_t)item->context,
                           item->arg1, item->arg2, &rax);
    if (queue_diag_enabled())
        fprintf(stderr,
                "[DPC_RETURN] dpc=0x%016" PRIX64 " rc=%d rax=0x%016" PRIX64
                "\n", (uint64_t)(uintptr_t)item->dpc, rc, rax);
    free(item);
}

__attribute__((ms_abi))
void KeInitializeDpc(void* Dpc, void* DeferredRoutine, void* DeferredContext) {
    if (!Dpc) return;
    LWK_DPC_SLOT* slot = dpc_slot(Dpc, 1);
    if (!slot) return;
    slot->routine = DeferredRoutine;
    slot->context = DeferredContext;
    slot->queued = 0;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Dpc, 0x38, GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= 0x38) {
        uint8_t* body = (uint8_t*)tr.host_ptr;
        memset(body, 0, 0x38);
        uint64_t routine = (uint64_t)(uintptr_t)DeferredRoutine;
        uint64_t context = (uint64_t)(uintptr_t)DeferredContext;
        memcpy(body + 0x18, &routine, sizeof(routine));
        memcpy(body + 0x20, &context, sizeof(context));
    }
    if (queue_diag_enabled())
        fprintf(stderr,
                "[DPC_INITIALIZE] dpc=0x%016" PRIX64 " routine=0x%016" PRIX64
                " context=0x%016" PRIX64 "\n",
                (uint64_t)(uintptr_t)Dpc,
                (uint64_t)(uintptr_t)DeferredRoutine,
                (uint64_t)(uintptr_t)DeferredContext);
}

__attribute__((ms_abi))
int KeInsertQueueDpc(void* Dpc, void* SystemArgument1, void* SystemArgument2) {
    if (!Dpc) return 0;
    LWK_DPC_SLOT* slot = dpc_slot(Dpc, 0);
    if (!slot || !slot->routine || slot->queued) return 0;
    LWK_DPC_QUEUED* item = (LWK_DPC_QUEUED*)calloc(1, sizeof(*item));
    if (!item) return 0;
    item->dpc = Dpc;
    item->routine = slot->routine;
    item->context = slot->context;
    item->arg1 = (uint64_t)(uintptr_t)SystemArgument1;
    item->arg2 = (uint64_t)(uintptr_t)SystemArgument2;
    slot->queued = 1;
    if (lwk_scheduler_enqueue(run_dpc_item, item) != STATUS_SUCCESS) {
        slot->queued = 0;
        free(item);
        return 0;
    }
    if (queue_diag_enabled())
        fprintf(stderr,
                "[DPC_QUEUE] dpc=0x%016" PRIX64 " routine=0x%016" PRIX64
                " arg1=0x%016" PRIX64 " arg2=0x%016" PRIX64 " queued=YES\n",
                (uint64_t)(uintptr_t)Dpc,
                (uint64_t)(uintptr_t)slot->routine,
                item->arg1, item->arg2);
    return 1;
}

__attribute__((ms_abi))
void KeInitializeTimer(void* Timer) {
    /* timer_notification_object = 8 (see kernemul dispatcher.hpp). */
    timer_init(Timer, 8);
}

__attribute__((ms_abi))
void KeInitializeTimerEx(void* Timer, uint32_t Type) {
    timer_init(Timer, Type == 1 ? 9 : 8);
}

static int timer_set(void* Timer, int64_t DueTime, int32_t Period, void* Dpc) {
    if (!Timer) return 0;
    void* host = NULL;
    if (!timer_host(Timer, 0x40, GUEST_ACCESS_WRITE, &host)) return 0;
    uint8_t* body = (uint8_t*)host;
    int was_set = timer_slot(Timer) != NULL;
    timer_remove(Timer);
    uint64_t due = (uint64_t)DueTime;
    memcpy(body + 0x18, &due, sizeof(due));
    int32_t signal_state = 0;
    memcpy(body + 4, &signal_state, sizeof(signal_state));
    uint64_t dpc = (uint64_t)(uintptr_t)Dpc;
    memcpy(body + 0x30, &dpc, sizeof(dpc));
    uint32_t period = (uint32_t)Period;
    memcpy(body + 0x3c, &period, sizeof(period));
    uint64_t period_ns = Period > 0 ? (uint64_t)Period * UINT64_C(1000000) : 0;
    (void)timer_add(Timer, timer_deadline_ns(DueTime), period_ns);
    lwk_timer_poll_due();
    return was_set;
}

__attribute__((ms_abi))
int KeSetTimer(void* Timer, int64_t DueTime, void* Dpc) {
    return timer_set(Timer, DueTime, 0, Dpc);
}

__attribute__((ms_abi))
int KeSetTimerEx(void* Timer, int64_t DueTime, int32_t Period, void* Dpc) {
    return timer_set(Timer, DueTime, Period, Dpc);
}

__attribute__((ms_abi))
int KeCancelTimer(void* Timer) {
    if (!Timer) return 0;
    int was_set = timer_slot(Timer) != NULL;
    timer_remove(Timer);
    void* host = NULL;
    if (!timer_host(Timer, 0x40, GUEST_ACCESS_WRITE, &host)) return 0;
    uint8_t* body = (uint8_t*)host;
    memset(body + 0x18, 0, 8); /* DueTime */
    memset(body + 0x30, 0, 8); /* Dpc */
    return was_set;
}

__attribute__((ms_abi))
int KeReadStateTimer(void* Timer) {
    if (!Timer) return 0;
    lwk_timer_poll_due();
    /* Shared ntoskrnl implementation (KeReadStateEvent/Timer/etc):
     *   mov eax, dword ptr [rcx + 4]; ret
     * Return the raw 32-bit signal state instead of coercing it to bool. */
    guest_ptr_result_t state_ptr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Timer + 4, sizeof(int32_t), GUEST_ACCESS_READ);
    if (!state_ptr.host_ptr || state_ptr.available_bytes < sizeof(int32_t)) return 0;
    int32_t state = 0;
    memcpy(&state, state_ptr.host_ptr, sizeof(state));
    return state;
}
