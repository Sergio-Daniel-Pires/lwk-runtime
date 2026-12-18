#ifndef LWK_KERNEL_RUNTIME_H
#define LWK_KERNEL_RUNTIME_H

#include "nt/kernel_boot_state.h"
#include "pe/pe_loader.h"

typedef struct {
    uint64_t mm_physical_memory_block_rva;
    int mm_physical_memory_block_valid;
} LWK_KERNEL_SYMBOL_TABLE;

#define LWK_KERNEL_OBJECT_TYPE_MAX 5u

typedef struct {
    PE_IMAGE image;
    LWK_KERNEL_PROFILE profile;
    LWK_KERNEL_BOOT_STATE boot_state;
    LWK_KERNEL_SYMBOL_TABLE symbols;
    LWK_GUEST_OBJECT object_types[LWK_KERNEL_OBJECT_TYPE_MAX];
    size_t object_type_count;
    int bootstrapped;
} LWK_KERNEL_RUNTIME;

NTSTATUS lwk_kernel_runtime_bootstrap(LWK_KERNEL_RUNTIME* runtime,
                                       const char* nt_path,
                                       uint64_t guest_base,
                                       const LWK_KERNEL_PROFILE* profile,
                                       const LWK_KERNEL_SYMBOL_TABLE* symbols);
NTSTATUS lwk_kernel_runtime_validate(const LWK_KERNEL_RUNTIME* runtime);
void lwk_kernel_runtime_destroy(LWK_KERNEL_RUNTIME* runtime);

#endif
