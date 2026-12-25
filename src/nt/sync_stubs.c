#include "nt/sync_stubs.h"
#include "nt/data_exports.h"
#include "nt/thread_environment.h"
#include "nt/guest_ptr.h"
#include "nt/amd64_unwind.h"
#include "nt/object_manager.h"
#include "nt/process_registry.h"
#include "nt/runtime_trace.h"
#include "runtime/guest_resources.h"
#include "runtime/scheduler.h"
#include "driver/log.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "runtime/host_binding.h"

static __thread KIRQL* runtime_guest_irql_field;
static __thread uint8_t* runtime_guest_kprcb_legacy_number_field;
static __thread uint32_t* runtime_guest_kprcb_number_field;

static int loop_trace_enabled(void) {
    const char* v = getenv("LWK_POST_DRIVER_TRACE_LOOPS");
    return v && *v && strcmp(v, "0") != 0;
}

void runtime_update_irql(KIRQL Irql) {
    lwk_set_current_irql(Irql);
    if (runtime_guest_irql_field)
        *runtime_guest_irql_field = Irql;
}

void runtime_register_irql_guest_field(KIRQL* field) {
    runtime_guest_irql_field = field;
    if (field) *field = lwk_get_current_irql();
}

void runtime_unregister_irql_guest_field(void) {
    runtime_guest_irql_field = NULL;
}

void runtime_register_kprcb_number_guest_fields(uint8_t* legacy_number,
                                                uint32_t* number) {
    runtime_guest_kprcb_legacy_number_field = legacy_number;
    runtime_guest_kprcb_number_field = number;
    if (legacy_number) *legacy_number = (uint8_t)LwkCurrentProcessorNumber;
    if (number) *number = LwkCurrentProcessorNumber;
}

void runtime_set_current_processor_number(uint32_t number) {
    LwkCurrentProcessorNumber = number;
    if (runtime_guest_kprcb_legacy_number_field)
        *runtime_guest_kprcb_legacy_number_field = (uint8_t)number;
    if (runtime_guest_kprcb_number_field)
        *runtime_guest_kprcb_number_field = number;
}

__attribute__((ms_abi))
void KeInitializeSpinLock(PKSPIN_LOCK SpinLock) {
    if (SpinLock) {
        *SpinLock = 0;
    }
}

__attribute__((ms_abi))
KIRQL KfRaiseIrql(KIRQL NewIrql) {
    KIRQL oldIrql = lwk_get_current_irql();

    if (NewIrql < oldIrql) {
        LOG_WARN("KfRaiseIrql: NewIrql(%u) < current(%u)", NewIrql, oldIrql);
    }

    runtime_update_irql(NewIrql);
    return oldIrql;
}

__attribute__((ms_abi))
void KeLowerIrql(KIRQL NewIrql) {
    if (NewIrql > lwk_get_current_irql()) {
        LOG_WARN("KeLowerIrql: NewIrql(%u) > current(%u)", NewIrql, lwk_get_current_irql());
    }

    runtime_update_irql(NewIrql);
}

__attribute__((ms_abi))
KIRQL KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock) {
    KIRQL oldIrql = lwk_get_current_irql();

    runtime_update_irql(DISPATCH_LEVEL);

    if (SpinLock) {
        *SpinLock = 1;
    }

    return oldIrql;
}

__attribute__((ms_abi))
void KeReleaseSpinLock(PKSPIN_LOCK SpinLock, KIRQL OldIrql) {
    if (SpinLock) {
        *SpinLock = 0;
    }

    runtime_update_irql(OldIrql);
}

__attribute__((ms_abi))
void KeAcquireSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock) {
    if (lwk_get_current_irql() < DISPATCH_LEVEL) {
        LOG_WARN("KeAcquireSpinLockAtDpcLevel: IRQL(%u) < DISPATCH_LEVEL", lwk_get_current_irql());
    }

    if (SpinLock) {
        *SpinLock = 1;
    }
}

__attribute__((ms_abi))
void KeReleaseSpinLockFromDpcLevel(PKSPIN_LOCK SpinLock) {
    if (lwk_get_current_irql() < DISPATCH_LEVEL) {
        LOG_WARN("KeReleaseSpinLockFromDpcLevel: IRQL(%u) < DISPATCH_LEVEL", lwk_get_current_irql());
    }

    if (SpinLock) {
        *SpinLock = 0;
    }
}

__attribute__((ms_abi))
int KeAreAllApcsDisabled(void) {
    return lwk_get_current_irql() >= APC_LEVEL;
}

__attribute__((ms_abi))
KIRQL ExAcquireSpinLockShared(PKSPIN_LOCK SpinLock) {
    if (loop_trace_enabled() && lwk_scheduler_in_guest_thread())
        fprintf(stderr,
                "[LOOP_TRACE] api=ExAcquireSpinLockShared spinlock=0x%016"
                PRIX64 " guest_thread=1\n",
                (uint64_t)(uintptr_t)SpinLock);
    (void)SpinLock;
    lwk_scheduler_tick();
    KIRQL old = lwk_get_current_irql();
    runtime_update_irql(DISPATCH_LEVEL);
    return old;
}

__attribute__((ms_abi))
KIRQL ExAcquireSpinLockExclusive(PKSPIN_LOCK SpinLock) {
    (void)SpinLock;
    lwk_scheduler_tick();
    KIRQL old = lwk_get_current_irql();
    runtime_update_irql(DISPATCH_LEVEL);
    return old;
}

__attribute__((ms_abi))
void ExReleaseSpinLockShared(PKSPIN_LOCK SpinLock, KIRQL OldIrql) {
    if (loop_trace_enabled() && lwk_scheduler_in_guest_thread())
        fprintf(stderr,
                "[LOOP_TRACE] api=ExReleaseSpinLockShared spinlock=0x%016"
                PRIX64 " old_irql=%u guest_thread=1\n",
                (uint64_t)(uintptr_t)SpinLock, (unsigned)OldIrql);
    (void)SpinLock;
    lwk_scheduler_tick();
    runtime_update_irql(OldIrql);
}

__attribute__((ms_abi))
void ExReleaseSpinLockExclusive(PKSPIN_LOCK SpinLock, KIRQL OldIrql) {
    (void)SpinLock;
    lwk_scheduler_tick();
    runtime_update_irql(OldIrql);
}

__attribute__((ms_abi))
void ExInitializePushLock(void* PushLock) {
    if (!PushLock) return;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)PushLock, sizeof(uint64_t), GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(uint64_t)) {
        uint64_t zero = 0;
        memcpy(tr.host_ptr, &zero, sizeof(zero));
    }
}

__attribute__((ms_abi))
void ExAcquirePushLockExclusiveEx(void* PushLock, ULONG Flags) {
    runtime_trace_stub_call("ExAcquirePushLockExclusiveEx");
    (void)PushLock;
    (void)Flags;
}

__attribute__((ms_abi))
void ExReleasePushLockExclusiveEx(void* PushLock, ULONG Flags) {
    (void)PushLock;
    (void)Flags;
}

__attribute__((ms_abi))
void ExAcquirePushLockSharedEx(void* PushLock, ULONG Flags) {
    runtime_trace_stub_call("ExAcquirePushLockSharedEx");
    (void)PushLock;
    (void)Flags;
}

__attribute__((ms_abi))
void ExReleasePushLockSharedEx(void* PushLock, ULONG Flags) {
    (void)PushLock;
    (void)Flags;
}

__attribute__((ms_abi))
void KeEnterCriticalRegion(void) {
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    if (thread) thread->apcs_disabled++;
}

__attribute__((ms_abi))
void KeLeaveCriticalRegion(void) {
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    if (thread && thread->apcs_disabled > 0) thread->apcs_disabled--;
}

KIRQL runtime_get_current_irql(void) {
    return lwk_get_current_irql();
}

void runtime_set_current_irql(KIRQL Irql) {
    runtime_update_irql(Irql);
}

void runtime_reset_irql(void) {
    runtime_update_irql(PASSIVE_LEVEL);
}

__attribute__((ms_abi))
void KeInitializeMutex(void* Mutex, ULONG Level) {
    (void)Level;
    if (!Mutex) return;
    guest_ptr_result_t translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Mutex, 0x18, GUEST_ACCESS_WRITE);
    if (!translation.host_ptr || translation.available_bytes < 0x18) return;
    uint8_t* header = (uint8_t*)translation.host_ptr;
    memset(header, 0, 0x18);
    header[0] = 2; /* MutantObject */
    header[2] = (uint8_t)(0x18 / sizeof(uint32_t));
    int32_t signal_state = 1; /* initially unowned/signaled */
    memcpy(header + 4, &signal_state, sizeof(signal_state));
    uint64_t self = (uint64_t)(uintptr_t)Mutex + 8;
    memcpy(header + 8, &self, sizeof(self));
    memcpy(header + 16, &self, sizeof(self));
}

__attribute__((ms_abi))
void KeInitializeEvent(void* Event, uint32_t Type, uint8_t State) {
    if (!Event) return;
    guest_ptr_result_t translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Event, 0x18, GUEST_ACCESS_WRITE);
    if (!translation.host_ptr) {
        LOG_WARN("[KeInitializeEvent] untranslatable event=%p region=%s\n",
                 Event, translation.region_name ? translation.region_name : "UNKNOWN");
        return;
    }
    uint8_t* header = (uint8_t*)translation.host_ptr;
    memset(header, 0, 0x18);
    /* _DISPATCHER_HEADER: Type at +0 (0 notification, 1 synchronization),
     * Signalling at +1, Size (in ULONGs) at +2, SignalState at +4,
     * WaitListHead at +8 pointing at itself. */
    header[0] = Type == 0 ? 0 : 1;
    header[1] = 0;
    header[2] = (uint8_t)(0x18 / sizeof(uint32_t));
    header[3] = 0;
    int32_t signal_state = State ? 1 : 0;
    memcpy(header + 4, &signal_state, sizeof(signal_state));
    uint64_t self = (uint64_t)(uintptr_t)Event + 8;
    memcpy(header + 8, &self, sizeof(self));
    memcpy(header + 16, &self, sizeof(self));
}

static int event_read_state(void* Event, int32_t* state, uint8_t* type) {
    if (!Event || !state) return 0;
    guest_ptr_result_t translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Event, 0x18, GUEST_ACCESS_READ);
    if (!translation.host_ptr) return 0;
    memcpy(state, (const uint8_t*)translation.host_ptr + 4, sizeof(*state));
    if (type) *type = ((const uint8_t*)translation.host_ptr)[0];
    return 1;
}

static int event_write_state(void* Event, int32_t state) {
    if (!Event) return 0;
    guest_ptr_result_t translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Event + 4, sizeof(state), GUEST_ACCESS_WRITE);
    if (!translation.host_ptr) return 0;
    memcpy(translation.host_ptr, &state, sizeof(state));
    return 1;
}

__attribute__((ms_abi))
int32_t KeSetEvent(void* Event, int32_t Increment, uint8_t Wait) {
    int32_t previous = 0;
    if (!event_read_state(Event, &previous, NULL)) return 0;
    uint64_t event_va = (uint64_t)(uintptr_t)Event;
    int monitor_event = -1;
    static const uint64_t monitor_events[6] = {
        UINT64_C(0x1400B4058), UINT64_C(0x1400B4080),
        UINT64_C(0x1400B40A8), UINT64_C(0x1400B40D0),
        UINT64_C(0x1400B40F8), UINT64_C(0x1400B4120),
    };
    for (int i = 0; i < 6; ++i) {
        if (event_va == monitor_events[i]) {
            monitor_event = i;
            break;
        }
    }
    /* Opt-in diagnostic: record natural KeSetEvent traffic with the guest
     * call site.  The guest return address lives on the guest stack; the
     * host binding frame (harness/trampoline) preserves its post-call RSP.
     * The weak symbol is absent in standalone unit-test binaries. */
    const char* signal_trace = getenv("LWK_EVENT_SIGNAL_TRACE");
    if (signal_trace && *signal_trace) {
        static unsigned trace_logged;
        if (trace_logged < 4096) {
            ++trace_logged;
            uint64_t guest_caller_rip = 0;
            uint64_t guest_caller_rsp = 0;
            extern HOST_BINDING_FRAME* g_host_binding_top __attribute__((weak));
            if (&g_host_binding_top != NULL && g_host_binding_top) {
                uint64_t guest_rsp_post = 0;
                memcpy(&guest_rsp_post, g_host_binding_top,
                       sizeof(guest_rsp_post));
                if (guest_rsp_post >= sizeof(uint64_t)) {
                    guest_caller_rsp = guest_rsp_post - sizeof(uint64_t);
                    guest_ptr_result_t ret = runtime_guest_to_host(
                        guest_caller_rsp, sizeof(uint64_t), GUEST_ACCESS_READ);
                    if (ret.host_ptr && ret.available_bytes >= sizeof(uint64_t))
                        memcpy(&guest_caller_rip, ret.host_ptr,
                               sizeof(guest_caller_rip));
                }
            }
            fprintf(stderr,
                    "[EVENT_SIGNAL_TRACE] event=0x%016" PRIX64
                    " monitor_event=%d increment=%d wait=%u"
                    " previous_state=%d guest_caller_rip=0x%016" PRIX64
                    " guest_caller_rsp=0x%016" PRIX64
                    " host_caller_rip=0x%016" PRIX64 " api=KeSetEvent\n",
                    event_va, monitor_event, Increment, (unsigned)Wait,
                    previous, guest_caller_rip, guest_caller_rsp,
                    (uint64_t)(uintptr_t)__builtin_return_address(0));
        } else if (trace_logged == 4096) {
            ++trace_logged;
            fprintf(stderr,
                    "[EVENT_SIGNAL_TRACE] limit reached (4096 KeSetEvent calls)\n");
        }
    }
    (void)event_write_state(Event, 1);
    return previous;
}

__attribute__((ms_abi))
int32_t KeResetEvent(void* Event) {
    int32_t previous = 0;
    if (!event_read_state(Event, &previous, NULL)) return 0;
    (void)event_write_state(Event, 0);
    return previous;
}

__attribute__((ms_abi))
int32_t KeClearEvent(void* Event) {
    int32_t previous = 0;
    if (!event_read_state(Event, &previous, NULL)) return 0;
    (void)event_write_state(Event, 0);
    return previous;
}

__attribute__((ms_abi))
int32_t KeReadStateEvent(void* Event) {
    int32_t state = 0;
    if (!event_read_state(Event, &state, NULL)) return 0;
    return state;
}

typedef struct {
    uint32_t count;
    uint32_t wait_type;
    uint64_t objects[64];
} LWK_WAIT_SET;

static int wait_object_ready(uint64_t object_va, int* is_thread)
{
    if (is_thread) *is_thread = 0;
    if (!object_va) return 0;
    LWK_THREAD_RECORD thread;
    if (lwk_process_registry_find_thread_by_guest(object_va, 0, &thread) == 0) {
        if (is_thread) *is_thread = 1;
        return thread.state == LWK_THREAD_TERMINATED;
    }
    int32_t state = 0;
    uint8_t type = 0;
    if (!event_read_state((void*)(uintptr_t)object_va, &state, &type))
        return 0;
    return state > 0;
}

static int wait_multiple_ready(void* opaque)
{
    LWK_WAIT_SET* set = (LWK_WAIT_SET*)opaque;
    if (!set || !set->count) return 0;
    int all = set->wait_type == 0; /* WaitAll = 0; WaitAny = 1; WaitNotification = 2 */
    for (uint32_t i = 0; i < set->count; ++i) {
        int ok = wait_object_ready(set->objects[i], NULL);
        if (ok && !all) return 1;
        if (!ok && all) return 0;
    }
    return all;
}

#define LWK_STATUS_TIMEOUT_VALUE NTSTATUS_VALUE(0x00000102)
#define LWK_NT_EPOCH_OFFSET_SECONDS 11644473600LL
#define LWK_NS_PER_100NS UINT64_C(100)

static uint64_t wait_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int read_timeout_ticks(void* Timeout, int64_t* out_ticks) {
    if (!Timeout || !out_ticks) return 0;
    guest_ptr_result_t t = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Timeout, 8, GUEST_ACCESS_READ);
    if (!t.host_ptr || t.available_bytes < 8) return 0;
    memcpy(out_ticks, t.host_ptr, sizeof(*out_ticks));
    return 1;
}

static int64_t wait_system_time_100ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ((int64_t)ts.tv_sec + LWK_NT_EPOCH_OFFSET_SECONDS) *
               (int64_t)10000000LL +
           (int64_t)(ts.tv_nsec / 100);
}

/* Returns 1 when a timeout pointer with a readable LARGE_INTEGER was given.
 * Negative values are relative 100 ns units; positive values are absolute
 * NT system time; zero expires immediately. */
static int timeout_deadline(void* Timeout, uint64_t* deadline_ns,
                            int* expired) {
    if (deadline_ns) *deadline_ns = 0;
    if (expired) *expired = 0;
    int64_t ticks = 0;
    if (!read_timeout_ticks(Timeout, &ticks)) return 0;
    if (ticks == 0) {
        if (expired) *expired = 1;
        return 1;
    }
    uint64_t delta_100ns = 0;
    if (ticks < 0) {
        delta_100ns = (uint64_t)(-(ticks + 1)) + 1ULL;
    } else {
        int64_t now_100ns = wait_system_time_100ns();
        if (ticks <= now_100ns) {
            if (expired) *expired = 1;
            return 1;
        }
        delta_100ns = (uint64_t)(ticks - now_100ns);
    }
    uint64_t now = wait_now_ns();
    uint64_t delta_ns = delta_100ns > UINT64_MAX / LWK_NS_PER_100NS
                            ? UINT64_MAX
                            : delta_100ns * LWK_NS_PER_100NS;
    if (deadline_ns) {
        if (delta_ns > UINT64_MAX - now)
            *deadline_ns = UINT64_MAX;
        else
            *deadline_ns = now + delta_ns;
    }
    return 1;
}

static int delay_ready(void* opaque) {
    (void)opaque;
    return 0;
}

static int wait_set_signaled_take(LWK_WAIT_SET* set, uint32_t* index_out)
{
    int all = set->wait_type == 0;
    for (uint32_t i = 0; i < set->count; ++i) {
        if (!wait_object_ready(set->objects[i], NULL)) {
            if (all) return 0;
            continue;
        }
        if (!all) {
            if (index_out) *index_out = i;
            /* WaitNotification does not consume; everything else consumes
             * synchronization events. */
            if (set->wait_type != 2) {
                int32_t state = 0;
                uint8_t type = 0;
                if (event_read_state((void*)(uintptr_t)set->objects[i],
                                     &state, &type)) {
                    if (type == 1)
                        (void)event_write_state(
                            (void*)(uintptr_t)set->objects[i], 0);
                    else if (type == 2 && state > 0)
                        (void)event_write_state(
                            (void*)(uintptr_t)set->objects[i], state - 1);
                }
            }
            return 1;
        }
    }
    if (!all) return 0;
    if (index_out) *index_out = 0;
    if (set->wait_type != 2) {
        for (uint32_t i = 0; i < set->count; ++i) {
            int32_t state = 0;
            uint8_t type = 0;
            if (event_read_state((void*)(uintptr_t)set->objects[i],
                                 &state, &type) && state > 0 && type == 1)
                (void)event_write_state((void*)(uintptr_t)set->objects[i], 0);
        }
    }
    return 1;
}

static int wait_set_ready(LWK_WAIT_SET* set)
{
    if (!set || !set->count) return 0;
    int all = set->wait_type == 0;
    for (uint32_t i = 0; i < set->count; ++i) {
        int ok = wait_object_ready(set->objects[i], NULL);
        if (ok && !all) return 1;
        if (!ok && all) return 0;
    }
    return all;
}

__attribute__((ms_abi))
NTSTATUS KeWaitForSingleObject(void* Object, uint32_t WaitReason,
                              uint8_t WaitMode, uint8_t Alertable,
                              void* Timeout) {
    (void)WaitReason;
    (void)WaitMode;
    (void)Alertable;
    if (!Object) return STATUS_INVALID_PARAMETER;
    LWK_WAIT_SET set;
    memset(&set, 0, sizeof(set));
    set.count = 1;
    set.wait_type = 0; /* WaitAny */
    set.objects[0] = (uint64_t)(uintptr_t)Object;
    if (wait_set_ready(&set)) {
        uint32_t index = 0;
        (void)wait_set_signaled_take(&set, &index);
        return STATUS_SUCCESS;
    }
    uint64_t deadline_ns = 0;
    int expired = 0;
    int timed = timeout_deadline(Timeout, &deadline_ns, &expired);
    if (timed && expired) return LWK_STATUS_TIMEOUT_VALUE;
    for (;;) {
        if (wait_set_ready(&set)) {
            uint32_t index = 0;
            (void)wait_set_signaled_take(&set, &index);
            return STATUS_SUCCESS;
        }
        if (timed && wait_now_ns() >= deadline_ns)
            return LWK_STATUS_TIMEOUT_VALUE;
        if (lwk_scheduler_in_guest_thread()) {
            if (!lwk_scheduler_block_current_deadline(
                    wait_multiple_ready, &set, timed ? deadline_ns : 0))
                return LWK_STATUS_TIMEOUT_VALUE;
            continue;
        }
        size_t ran = lwk_scheduler_run();
        if (wait_set_ready(&set)) continue;
        if (timed && wait_now_ns() >= deadline_ns)
            return LWK_STATUS_TIMEOUT_VALUE;
        if (ran == 0) {
            LOG_INFO("[WAIT_SINGLE] no runnable guest thread -> TIMEOUT object=%p\n",
                     Object);
            return LWK_STATUS_TIMEOUT_VALUE;
        }
    }
}

__attribute__((ms_abi))
NTSTATUS KeWaitForMultipleObjects(uint32_t Count, void** ObjectArray,
                                  uint32_t WaitType, uint32_t WaitReason,
                                  uint8_t WaitMode, uint8_t Alertable,
                                  void* Timeout, void* WaitBlockArray) {
    (void)WaitMode;
    (void)Alertable;
    (void)WaitBlockArray;
    (void)WaitReason;
    if (!Count || !ObjectArray || Count > 64) return STATUS_INVALID_PARAMETER;
    LWK_WAIT_SET set;
    memset(&set, 0, sizeof(set));
    set.count = Count;
    set.wait_type = WaitType;
    uint64_t array_va = (uint64_t)(uintptr_t)ObjectArray;
    for (uint32_t i = 0; i < Count; ++i) {
        guest_ptr_result_t slot = runtime_guest_to_host(
            array_va + (uint64_t)i * sizeof(uint64_t), sizeof(uint64_t),
            GUEST_ACCESS_READ);
        if (!slot.host_ptr || slot.available_bytes < sizeof(uint64_t))
            return STATUS_ACCESS_VIOLATION;
        uint64_t object_va = 0;
        memcpy(&object_va, slot.host_ptr, sizeof(object_va));
        if (!object_va) return STATUS_INVALID_PARAMETER;
        set.objects[i] = object_va;
    }
    if (wait_set_ready(&set)) {
        uint32_t index = 0;
        (void)wait_set_signaled_take(&set, &index);
        LOG_INFO("[WAIT_MULTIPLE] count=%u type=%u immediate -> %u\n",
                 Count, WaitType, index);
        return WaitType == 0 ? STATUS_SUCCESS : (NTSTATUS)index;
    }
    uint64_t deadline_ns = 0;
    int expired = 0;
    int timed = timeout_deadline(Timeout, &deadline_ns, &expired);
    if (timed && expired) return LWK_STATUS_TIMEOUT_VALUE;
    LOG_INFO("[WAIT_MULTIPLE] blocking count=%u type=%u guest_thread=%d\n",
             Count, WaitType, lwk_scheduler_in_guest_thread());
    for (;;) {
        if (wait_set_ready(&set)) {
            uint32_t index = 0;
            (void)wait_set_signaled_take(&set, &index);
            return WaitType == 0 ? STATUS_SUCCESS : (NTSTATUS)index;
        }
        if (timed && wait_now_ns() >= deadline_ns)
            return LWK_STATUS_TIMEOUT_VALUE;
        if (lwk_scheduler_in_guest_thread()) {
            if (!lwk_scheduler_block_current_deadline(
                    wait_multiple_ready, &set, timed ? deadline_ns : 0))
                return LWK_STATUS_TIMEOUT_VALUE;
            continue;
        }
        size_t ran = lwk_scheduler_run();
        if (wait_set_ready(&set)) continue;
        if (timed && wait_now_ns() >= deadline_ns)
            return LWK_STATUS_TIMEOUT_VALUE;
        if (ran == 0) {
            LOG_INFO("[WAIT_MULTIPLE] no runnable guest thread -> TIMEOUT\n");
            return LWK_STATUS_TIMEOUT_VALUE;
        }
    }
}

__attribute__((ms_abi))
NTSTATUS ZwWaitForSingleObject(void* Handle, uint8_t Alertable, void* Timeout) {
    (void)Alertable;
    (void)Timeout;
    if (!Handle) return STATUS_INVALID_HANDLE;
    void* object = NULL;
    uint32_t object_type = 0;
    NTSTATUS status = lwk_object_table_reference_by_handle_any(
        (uint64_t)(uintptr_t)Handle, &object, &object_type);
    if (getenv("LWK_ZW_WAIT_TRACE"))
        fprintf(stderr, "[ZW_WAIT] handle=0x%llX object=%p type=%u status=0x%08X\n",
                (unsigned long long)(uintptr_t)Handle, object, object_type,
                (unsigned)status);
    if (!NT_SUCCESS(status)) return status;
    /* The deterministic scheduler has already observed the object state.
     * Thread handles complete when the worker's exit has been recorded. */
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS KeDelayExecutionThread(uint8_t WaitMode, uint8_t Alertable,
                                void* Interval) {
    (void)WaitMode;
    (void)Alertable;
    if (!Interval) return STATUS_INVALID_PARAMETER;
    if (loop_trace_enabled() && lwk_scheduler_in_guest_thread()) {
        int64_t ticks = 0;
        int have_ticks = read_timeout_ticks(Interval, &ticks);
        fprintf(stderr,
                "[LOOP_TRACE] api=KeDelayExecutionThread interval=0x%016"
                PRIX64 " ticks=%" PRId64 " have_ticks=%d guest_thread=1\n",
                (uint64_t)(uintptr_t)Interval, ticks, have_ticks);
    }
    uint64_t deadline_ns = 0;
    int expired = 0;
    int timed = timeout_deadline(Interval, &deadline_ns, &expired);
    if (timed && (expired || !deadline_ns)) return STATUS_SUCCESS;
    if (timed && lwk_scheduler_in_guest_thread()) {
        (void)lwk_scheduler_block_current_deadline(delay_ready, NULL,
                                                   deadline_ns);
        return STATUS_SUCCESS;
    }
    (void)lwk_scheduler_run();
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
ULONG KeReleaseMutex(void* Mutex, int Wait) {
    (void)Wait;
    int32_t previous = 0;
    if (!event_read_state(Mutex, &previous, NULL)) return 0;
    (void)event_write_state(Mutex, 1);
    return (ULONG)previous;
}

__attribute__((ms_abi))
void KeInitializeMutant(void* Mutant, int InitialOwner) {
    (void)Mutant;
    (void)InitialOwner;
}

static int sync_queue_diag_enabled(void) {
    const char* v = getenv("LWK_QUEUE_DIAG");
    return v && *v && strcmp(v, "0") != 0;
}

static int sync_queue_invoke4(void* routine, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t* rax_out) {
    if (!routine) return -1;
    if (rax_out) *rax_out = 0;
    void* host_pc = NULL;
    if (lwk_exec_translate((uint64_t)(uintptr_t)routine, &host_pc, NULL) == 0) {
        LWK_GUEST_STACK stack;
        memset(&stack, 0, sizeof(stack));
        if (lwk_guest_stack_create_owned(&stack, UINT64_C(0x41504331), 0,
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

#define LWK_MAX_APCS 64
typedef struct _LWK_APC_SLOT {
    void* key;
    void* thread;
    void* kernel_routine;
    void* normal_routine;
    void* normal_context;
    int initialized;
    int queued;
} LWK_APC_SLOT;
static LWK_APC_SLOT g_apc_slots[LWK_MAX_APCS];

static LWK_APC_SLOT* apc_slot(void* Apc, int create) {
    LWK_APC_SLOT* free_slot = NULL;
    for (size_t i = 0; i < LWK_MAX_APCS; ++i) {
        if (g_apc_slots[i].initialized && g_apc_slots[i].key == Apc)
            return &g_apc_slots[i];
        if (!g_apc_slots[i].initialized && !free_slot)
            free_slot = &g_apc_slots[i];
    }
    if (!create || !free_slot) return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->key = Apc;
    free_slot->initialized = 1;
    return free_slot;
}

typedef struct _LWK_APC_QUEUED {
    void* apc;
    void* routine;
    void* context;
    uint64_t arg1;
    uint64_t arg2;
} LWK_APC_QUEUED;

static void run_apc_item(void* opaque) {
    LWK_APC_QUEUED* item = (LWK_APC_QUEUED*)opaque;
    if (!item) return;
    LWK_APC_SLOT* slot = apc_slot(item->apc, 0);
    if (slot) slot->queued = 0;
    if (sync_queue_diag_enabled())
        fprintf(stderr,
                "[APC_EXECUTE] apc=0x%016" PRIX64 " routine=0x%016" PRIX64
                " context=0x%016" PRIX64 " arg1=0x%016" PRIX64
                " arg2=0x%016" PRIX64 "\n",
                (uint64_t)(uintptr_t)item->apc,
                (uint64_t)(uintptr_t)item->routine,
                (uint64_t)(uintptr_t)item->context, item->arg1, item->arg2);
    uint64_t rax = 0;
    int rc = sync_queue_invoke4(item->routine,
                                (uint64_t)(uintptr_t)item->context,
                                item->arg1, item->arg2, 0, &rax);
    if (sync_queue_diag_enabled())
        fprintf(stderr,
                "[APC_RETURN] apc=0x%016" PRIX64 " rc=%d rax=0x%016" PRIX64
                "\n", (uint64_t)(uintptr_t)item->apc, rc, rax);
    free(item);
}

__attribute__((ms_abi))
void KeInitializeApc(void* Apc, void* Thread,
                     unsigned char Environment, void* KernelRoutine,
                     void* RundownRoutine, void* NormalRoutine,
                     unsigned char ApcMode, void* NormalContext) {
    (void)Environment;
    (void)RundownRoutine;
    (void)ApcMode;
    if (!Apc) return;
    LWK_APC_SLOT* slot = apc_slot(Apc, 1);
    if (!slot) return;
    slot->thread = Thread;
    slot->kernel_routine = KernelRoutine;
    slot->normal_routine = NormalRoutine;
    slot->normal_context = NormalContext;
    slot->queued = 0;
    if (sync_queue_diag_enabled())
        fprintf(stderr,
                "[APC_INITIALIZE] apc=0x%016" PRIX64 " normal_routine=0x%016"
                PRIX64 " normal_context=0x%016" PRIX64 " kernel_routine=0x%016"
                PRIX64 "\n",
                (uint64_t)(uintptr_t)Apc,
                (uint64_t)(uintptr_t)NormalRoutine,
                (uint64_t)(uintptr_t)NormalContext,
                (uint64_t)(uintptr_t)KernelRoutine);
}

__attribute__((ms_abi))
int KeInsertQueueApc(void* Apc, void* SystemArgument1,
                     void* SystemArgument2, unsigned char PriorityBoost) {
    (void)PriorityBoost;
    if (!Apc) return 0;
    LWK_APC_SLOT* slot = apc_slot(Apc, 0);
    if (!slot || !slot->normal_routine || slot->queued) {
        if (sync_queue_diag_enabled())
            fprintf(stderr,
                    "[APC_QUEUE] apc=0x%016" PRIX64 " queued=NO"
                    " reason=%s\n", (uint64_t)(uintptr_t)Apc,
                    !slot ? "uninitialized" :
                    (!slot->normal_routine ? "no_normal_routine" :
                     "already_queued"));
        return 0;
    }
    LWK_APC_QUEUED* item = (LWK_APC_QUEUED*)calloc(1, sizeof(*item));
    if (!item) return 0;
    item->apc = Apc;
    item->routine = slot->normal_routine;
    item->context = slot->normal_context;
    item->arg1 = (uint64_t)(uintptr_t)SystemArgument1;
    item->arg2 = (uint64_t)(uintptr_t)SystemArgument2;
    slot->queued = 1;
    if (lwk_scheduler_enqueue(run_apc_item, item) != STATUS_SUCCESS) {
        slot->queued = 0;
        free(item);
        return 0;
    }
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    LOG_INFO("[APC_QUEUE] caller_rip=0x%016lx apc=0x%016lx arg1=0x%016lx "
             "arg2=0x%016lx priority_boost=%u queued=YES",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)Apc,
             (unsigned long)(uintptr_t)SystemArgument1,
             (unsigned long)(uintptr_t)SystemArgument2,
             (unsigned)PriorityBoost);
    if (sync_queue_diag_enabled())
        fprintf(stderr,
                "[APC_QUEUE] apc=0x%016" PRIX64 " normal_routine=0x%016"
                PRIX64 " normal_context=0x%016" PRIX64 " arg1=0x%016" PRIX64
                " arg2=0x%016" PRIX64 " queued=YES\n",
                (uint64_t)(uintptr_t)Apc,
                (uint64_t)(uintptr_t)slot->normal_routine,
                (uint64_t)(uintptr_t)slot->normal_context,
                item->arg1, item->arg2);
    return 1;
}
