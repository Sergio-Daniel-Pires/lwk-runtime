#ifndef SYNC_STUBS_H
#define SYNC_STUBS_H

#include <stdint.h>
#include <stdbool.h>
#include "nt/ntdef.h"

#ifndef PASSIVE_LEVEL
#define PASSIVE_LEVEL  0
#endif

#ifndef APC_LEVEL
#define APC_LEVEL      1
#endif

#ifndef DISPATCH_LEVEL
#define DISPATCH_LEVEL 2
#endif

typedef unsigned char KIRQL;
typedef uintptr_t KSPIN_LOCK;
typedef KSPIN_LOCK* PKSPIN_LOCK;

__attribute__((ms_abi)) void KeInitializeSpinLock(PKSPIN_LOCK SpinLock);
__attribute__((ms_abi)) KIRQL KeGetCurrentIrql(void);
__attribute__((ms_abi)) KIRQL KfRaiseIrql(KIRQL NewIrql);
__attribute__((ms_abi)) void KeLowerIrql(KIRQL NewIrql);
__attribute__((ms_abi)) KIRQL KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock);
__attribute__((ms_abi)) void KeReleaseSpinLock(PKSPIN_LOCK SpinLock, KIRQL OldIrql);
__attribute__((ms_abi)) void KeAcquireSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock);
__attribute__((ms_abi)) void KeReleaseSpinLockFromDpcLevel(PKSPIN_LOCK SpinLock);
__attribute__((ms_abi)) int KeAreAllApcsDisabled(void);

KIRQL runtime_get_current_irql(void);
void runtime_update_irql(KIRQL Irql);
void runtime_register_irql_guest_field(KIRQL* field);
void runtime_unregister_irql_guest_field(void);
void runtime_set_current_irql(KIRQL Irql);
void runtime_reset_irql(void);

__attribute__((ms_abi)) void KeInitializeMutex(void* Mutex, ULONG Level);
__attribute__((ms_abi)) ULONG KeReleaseMutex(void* Mutex, int Wait);
__attribute__((ms_abi)) void KeInitializeMutant(void* Mutant, int InitialOwner);

__attribute__((ms_abi)) void KeInitializeApc(void* Apc, void* Thread,
    unsigned char Environment, void* KernelRoutine, void* RundownRoutine,
    void* NormalRoutine, unsigned char ApcMode, void* NormalContext);
__attribute__((ms_abi)) int KeInsertQueueApc(void* Apc, void* SystemArgument1,
    void* SystemArgument2, unsigned char PriorityBoost);

#endif
