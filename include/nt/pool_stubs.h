#ifndef POOL_STUBS_H
#define POOL_STUBS_H

#include <stddef.h>
#include <stdint.h>

__attribute__((ms_abi)) void* ExAllocatePoolWithTag(int PoolType, size_t NumberOfBytes, unsigned long Tag);
__attribute__((ms_abi)) void* ExAllocatePool(int PoolType, size_t NumberOfBytes);
__attribute__((ms_abi)) void ExFreePoolWithTag(void* P, unsigned long Tag);
__attribute__((ms_abi)) void ExFreePool(void* P);

#endif
