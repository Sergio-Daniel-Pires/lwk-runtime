#ifndef TIMER_STUBS_H
#define TIMER_STUBS_H

#include <stdint.h>
#include <stdbool.h>

__attribute__((ms_abi)) void KeInitializeDpc(void* Dpc, void* DeferredRoutine, void* DeferredContext);
__attribute__((ms_abi)) int KeInsertQueueDpc(void* Dpc, void* SystemArgument1, void* SystemArgument2);
__attribute__((ms_abi)) void KeInitializeTimer(void* Timer);
__attribute__((ms_abi)) void KeInitializeTimerEx(void* Timer, uint32_t Type);
__attribute__((ms_abi)) int KeSetTimer(void* Timer, int64_t DueTime, void* Dpc);
__attribute__((ms_abi)) int KeSetTimerEx(void* Timer, int64_t DueTime, int32_t Period, void* Dpc);
__attribute__((ms_abi)) int KeCancelTimer(void* Timer);
__attribute__((ms_abi)) int KeReadStateTimer(void* Timer);

/* Timer deadline service used by the cooperative scheduler and read paths. */
void lwk_timer_poll_due(void);
uint64_t lwk_timer_next_deadline_ns(void);

#endif
