#ifndef DRIVER_MDL_H
#define DRIVER_MDL_H

#include "nt/ntdef.h"

#define RUNTIME_MDL_SIZE 512

/* MDL flag bits used by the runtime model (wdm.h values). */
#define MDL_MAPPED_TO_SYSTEM_VA 0x0001
#define MDL_PAGES_LOCKED        0x0002

typedef struct _RUNTIME_MDL_VIEW {
    void* Next;           // +0x00
    short Size;           // +0x08
    short MdlFlags;       // +0x0A
    void* Process;        // +0x10
    void* MappedSystemVa; // +0x18
    void* StartVa;        // +0x20
    ULONG ByteCount;      // +0x28
    ULONG ByteOffset;     // +0x2C
} RUNTIME_MDL_VIEW;

void mdl_runtime_init(void* Mdl, void* Buffer, ULONG ByteCount);
void* mdl_runtime_alloc(void* Buffer, ULONG ByteCount);
void* mdl_runtime_alloc_pages(uint64_t TotalBytes);
void mdl_runtime_free_pages(void* Mdl);
void mdl_runtime_free(void* Mdl);
int mdl_runtime_owns_pages(void* Mdl);
void mdl_runtime_build_pfns(void* Mdl);
int mdl_runtime_map_locked_pages(void* Mdl, void** out_va);
void mdl_runtime_unmap_locked_pages(void* Mdl);
void* mdl_runtime_get_mapped_system_va(void* Mdl);
ULONG mdl_runtime_get_byte_count(void* Mdl);
void mdl_runtime_set_pages_locked(void* Mdl);
void mdl_runtime_clear_pages_locked(void* Mdl);

/* NT MDL API entries implemented by the modeled kernel (ms_abi). */
__attribute__((ms_abi)) void* IoAllocateMdl(void* VirtualAddress,
    unsigned long Length, int SecondaryBuffer, int ChargeQuota, void* Irp);
__attribute__((ms_abi)) void IoFreeMdl(void* Mdl);
__attribute__((ms_abi)) int MmProbeAndLockPages(void* Mdl, int AccessMode,
    int Operation);
__attribute__((ms_abi)) void MmUnlockPages(void* Mdl);
__attribute__((ms_abi)) void* MmMapLockedPagesSpecifyCache(void* Mdl,
    int AccessMode, int CacheType, void* RequestedAddress,
    ULONG BugCheckOnFailure, ULONG Priority);
__attribute__((ms_abi)) void MmUnmapLockedPages(void* BaseAddress, void* Mdl);
__attribute__((ms_abi)) uint64_t MmAllocatePagesForMdl(int64_t LowAddress,
    int64_t HighAddress, int64_t SkipBytes, uint64_t TotalBytes);
__attribute__((ms_abi)) void MmFreePagesFromMdl(void* MemoryDescriptorList);
__attribute__((ms_abi)) void MmBuildMdlForNonPagedPool(
    void* MemoryDescriptorList);

#endif
