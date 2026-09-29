#ifndef POOL_STUBS_H
#define POOL_STUBS_H

#include <stddef.h>
#include <stdint.h>
#include "nt/ntdef.h"

__attribute__((ms_abi)) void* ExAllocatePoolWithTag(int PoolType, SIZE_T NumberOfBytes, ULONG Tag);
__attribute__((ms_abi)) void* ExAllocatePool(int PoolType, SIZE_T NumberOfBytes);
__attribute__((ms_abi)) void ExFreePoolWithTag(void* P, ULONG Tag);
__attribute__((ms_abi)) void ExFreePool(void* P);

#endif
