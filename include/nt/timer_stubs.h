#ifndef TIMER_STUBS_H
#define TIMER_STUBS_H

#include <stdint.h>
#include <stdbool.h>

__attribute__((ms_abi)) void KeInitializeDpc(void* Dpc, void* DeferredRoutine, void* DeferredContext);
__attribute__((ms_abi)) int KeInsertQueueDpc(void* Dpc, void* SystemArgument1, void* SystemArgument2);
__attribute__((ms_abi)) void KeInitializeTimer(void* Timer);
__attribute__((ms_abi)) int KeSetTimer(void* Timer, void* DueTime, void* Dpc);

#endif
