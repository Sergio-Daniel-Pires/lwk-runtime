#include "nt/sync_stubs.h"
#include "nt/thread_environment.h"
#include "nt/guest_ptr.h"
#include "nt/object_manager.h"
#include "nt/process_registry.h"
#include "runtime/scheduler.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static __thread KIRQL* runtime_guest_irql_field;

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
    (void)Mutex;
    (void)Level;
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
    (void)Increment;
    (void)Wait;
    int32_t previous = 0;
    if (!event_read_state(Event, &previous, NULL)) return 0;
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
                                     &state, &type) && type == 1)
                    (void)event_write_state((void*)(uintptr_t)set->objects[i], 0);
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
    (void)Mutex;
    (void)Wait;
    return 0;
}

__attribute__((ms_abi))
void KeInitializeMutant(void* Mutant, int InitialOwner) {
    (void)Mutant;
    (void)InitialOwner;
}

__attribute__((ms_abi))
void KeInitializeApc(void* Apc, void* Thread,
                     unsigned char Environment, void* KernelRoutine,
                     void* RundownRoutine, void* NormalRoutine,
                     unsigned char ApcMode, void* NormalContext) {
    (void)Apc;
    (void)Thread;
    (void)Environment;
    (void)KernelRoutine;
    (void)RundownRoutine;
    (void)NormalRoutine;
    (void)ApcMode;
    (void)NormalContext;
}

__attribute__((ms_abi))
int KeInsertQueueApc(void* Apc, void* SystemArgument1,
                     void* SystemArgument2, unsigned char PriorityBoost) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    (void)Apc;
    (void)SystemArgument1;
    (void)SystemArgument2;
    (void)PriorityBoost;
    LOG_INFO("[APC_QUEUE] caller_rip=0x%016lx apc=0x%016lx arg1=0x%016lx "
             "arg2=0x%016lx priority_boost=%u queued=NO",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)Apc,
             (unsigned long)(uintptr_t)SystemArgument1,
             (unsigned long)(uintptr_t)SystemArgument2,
             (unsigned)PriorityBoost);
    return 0;
}
