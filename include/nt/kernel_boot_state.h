#ifndef LWK_KERNEL_BOOT_STATE_H
#define LWK_KERNEL_BOOT_STATE_H

#include "driver/driver_entry_env.h"
#include "nt/kernel_profile.h"
#include "nt/physical_memory_wire.h"

typedef struct {
    LWK_PHYSICAL_MEMORY physical_memory;
    LWK_GUEST_OBJECT physical_memory_descriptor_object;
    uint64_t physical_memory_descriptor_guest;
    uint64_t mm_physical_memory_block_rva;
    uint64_t mm_physical_memory_block_symbol_guest;
    int mm_baseline_materialized;
} LWK_KERNEL_BOOT_STATE;

int lwk_kernel_boot_state_build(const LWK_KERNEL_PROFILE* profile,
                                LWK_KERNEL_BOOT_STATE* state);
NTSTATUS lwk_kernel_boot_state_materialize(LWK_KERNEL_BOOT_STATE* state,
                                            uint64_t nt_image_guest_base);
NTSTATUS lwk_kernel_boot_state_validate(const LWK_KERNEL_BOOT_STATE* state);
void lwk_kernel_boot_state_destroy(LWK_KERNEL_BOOT_STATE* state);

#endif
