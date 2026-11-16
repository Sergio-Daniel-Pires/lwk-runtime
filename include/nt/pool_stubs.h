#ifndef POOL_STUBS_H
#define POOL_STUBS_H

#include <stddef.h>
#include <stdint.h>
#include "nt/ntdef.h"

__attribute__((ms_abi)) void* ExAllocatePoolWithTag(int PoolType, SIZE_T NumberOfBytes, ULONG Tag);
__attribute__((ms_abi)) void* ExAllocatePool(int PoolType, SIZE_T NumberOfBytes);
__attribute__((ms_abi)) void ExFreePoolWithTag(void* P, ULONG Tag);
__attribute__((ms_abi)) void ExFreePool(void* P);

/* Diagnostic (LWK_TRACE_FREE_RAX=1): the return register a void stub leaves for
 * the caller.  Reading it is what makes the contract testable; restoring it
 * keeps the probe observation-only. */
uint64_t lwk_free_rax_last(void);
uint64_t lwk_free_rax_probe_count(void);

#endif
