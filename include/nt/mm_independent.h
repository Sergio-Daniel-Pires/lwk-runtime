#ifndef LWK_MM_INDEPENDENT_H
#define LWK_MM_INDEPENDENT_H

#include <stddef.h>
#include <stdint.h>

/* Undocumented ntoskrnl page-allocation helpers used by protected drivers.
 * They allocate page-aligned, individually protectable nonpaged pages. */
__attribute__((ms_abi)) void* MmAllocateIndependentPages(size_t NumberOfBytes, uint32_t Node);
__attribute__((ms_abi)) void* MmAllocateIndependentPagesEx(size_t NumberOfBytes, uint32_t Node,
                                   uint32_t Flags, uint32_t Reserved);
__attribute__((ms_abi)) int MmSetPageProtection(void* VirtualAddress, size_t NumberOfBytes,
                        uint32_t NewProtect);
__attribute__((ms_abi)) void MmFreeIndependentPages(void* BaseAddress, size_t NumberOfBytes);

#endif
