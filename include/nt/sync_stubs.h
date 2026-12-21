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

/* IPI broadcast callbacks (KeIpiGenericCall) execute at IPI_LEVEL. */
#ifndef IPI_LEVEL
#define IPI_LEVEL      14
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
__attribute__((ms_abi)) KIRQL ExAcquireSpinLockShared(PKSPIN_LOCK SpinLock);
__attribute__((ms_abi)) KIRQL ExAcquireSpinLockExclusive(PKSPIN_LOCK SpinLock);
__attribute__((ms_abi)) void ExReleaseSpinLockShared(PKSPIN_LOCK SpinLock, KIRQL OldIrql);
__attribute__((ms_abi)) void ExReleaseSpinLockExclusive(PKSPIN_LOCK SpinLock, KIRQL OldIrql);
__attribute__((ms_abi)) void ExInitializePushLock(void* PushLock);
__attribute__((ms_abi)) void ExAcquirePushLockExclusiveEx(void* PushLock, ULONG Flags);
__attribute__((ms_abi)) void ExReleasePushLockExclusiveEx(void* PushLock, ULONG Flags);
__attribute__((ms_abi)) void ExAcquirePushLockSharedEx(void* PushLock, ULONG Flags);
__attribute__((ms_abi)) void ExReleasePushLockSharedEx(void* PushLock, ULONG Flags);
__attribute__((ms_abi)) void KeEnterCriticalRegion(void);
__attribute__((ms_abi)) void KeLeaveCriticalRegion(void);

KIRQL runtime_get_current_irql(void);
void runtime_update_irql(KIRQL Irql);
void runtime_register_irql_guest_field(KIRQL* field);
void runtime_unregister_irql_guest_field(void);
void runtime_register_kprcb_number_guest_fields(uint8_t* legacy_number,
                                                uint32_t* number);
void runtime_set_current_processor_number(uint32_t number);
void runtime_set_current_irql(KIRQL Irql);
void runtime_reset_irql(void);

__attribute__((ms_abi)) void KeInitializeMutex(void* Mutex, ULONG Level);
__attribute__((ms_abi)) void KeInitializeEvent(void* Event, uint32_t Type, uint8_t State);
__attribute__((ms_abi)) int32_t KeSetEvent(void* Event, int32_t Increment, uint8_t Wait);
__attribute__((ms_abi)) int32_t KeResetEvent(void* Event);
__attribute__((ms_abi)) int32_t KeClearEvent(void* Event);
__attribute__((ms_abi)) int32_t KeReadStateEvent(void* Event);
__attribute__((ms_abi)) NTSTATUS KeWaitForSingleObject(
    void* Object, uint32_t WaitReason, uint8_t WaitMode,
    uint8_t Alertable, void* Timeout);
__attribute__((ms_abi)) NTSTATUS KeWaitForMultipleObjects(
    uint32_t Count, void** ObjectArray, uint32_t WaitType,
    uint32_t WaitReason, uint8_t WaitMode, uint8_t Alertable,
    void* Timeout, void* WaitBlockArray);
__attribute__((ms_abi)) NTSTATUS ZwWaitForSingleObject(
    void* Handle, uint8_t Alertable, void* Timeout);
__attribute__((ms_abi)) NTSTATUS KeDelayExecutionThread(
    uint8_t WaitMode, uint8_t Alertable, void* Interval);
__attribute__((ms_abi)) ULONG KeReleaseMutex(void* Mutex, int Wait);
__attribute__((ms_abi)) void KeInitializeMutant(void* Mutant, int InitialOwner);

__attribute__((ms_abi)) void KeInitializeApc(void* Apc, void* Thread,
    unsigned char Environment, void* KernelRoutine, void* RundownRoutine,
    void* NormalRoutine, unsigned char ApcMode, void* NormalContext);
__attribute__((ms_abi)) int KeInsertQueueApc(void* Apc, void* SystemArgument1,
    void* SystemArgument2, unsigned char PriorityBoost);

#endif
