#include "nt/pool_stubs.h"
#include "nt/runtime_event_trace.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

__attribute__((ms_abi))
void* ExAllocatePoolWithTag(int PoolType, size_t NumberOfBytes, unsigned long Tag) {
    (void)PoolType;

    if (NumberOfBytes == 0) return NULL;

    void* p = calloc(1, NumberOfBytes);
    char txt[96];
    snprintf(txt, sizeof(txt), "ptr=%p low32=0x%08x size=%zu tag=0x%08lX",
             p, (uint32_t)(uintptr_t)p, NumberOfBytes, (unsigned long)Tag);
    runtime_trace_event("POOL_ALLOC",
        (uintptr_t)NumberOfBytes, (uintptr_t)Tag, 0, 0,
        (uintptr_t)p, 0, txt);
    return p;
}

__attribute__((ms_abi))
void* ExAllocatePool(int PoolType, size_t NumberOfBytes) {
    return ExAllocatePoolWithTag(PoolType, NumberOfBytes, 0);
}

__attribute__((ms_abi))
void ExFreePoolWithTag(void* P, unsigned long Tag) {
    (void)Tag;

    if (!P) {
        return;
    }

    free(P);
}

__attribute__((ms_abi))
void ExFreePool(void* P) {
    if (!P) {
        return;
    }

    free(P);
}
