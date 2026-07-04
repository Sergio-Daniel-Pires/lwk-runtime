#include "nt/timer_stubs.h"

__attribute__((ms_abi))
void KeInitializeDpc(void* Dpc, void* DeferredRoutine, void* DeferredContext) {
    (void)Dpc;
    (void)DeferredRoutine;
    (void)DeferredContext;
}

__attribute__((ms_abi))
int KeInsertQueueDpc(void* Dpc, void* SystemArgument1, void* SystemArgument2) {
    (void)Dpc;
    (void)SystemArgument1;
    (void)SystemArgument2;
    return 0;
}

__attribute__((ms_abi))
void KeInitializeTimer(void* Timer) {
    (void)Timer;
}

__attribute__((ms_abi))
int KeSetTimer(void* Timer, void* DueTime, void* Dpc) {
    (void)Timer;
    (void)DueTime;
    (void)Dpc;
    return 0;
}
