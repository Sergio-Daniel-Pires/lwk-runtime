#include "nt/sync_stubs.h"
#include "nt/thread_environment.h"
#include "driver/log.h"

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
void KeInitializeMutex(void* Mutex, unsigned long Level) {
    (void)Mutex;
    (void)Level;
}

__attribute__((ms_abi))
unsigned long KeReleaseMutex(void* Mutex, int Wait) {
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
