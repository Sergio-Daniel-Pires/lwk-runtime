#include "nt/pool_stubs.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>

__attribute__((ms_abi))
void* ExAllocatePoolWithTag(int PoolType, size_t NumberOfBytes, unsigned long Tag) {
    (void)PoolType;
    (void)Tag;

    if (NumberOfBytes == 0) {
        return NULL;
    }

    return calloc(1, NumberOfBytes);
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
