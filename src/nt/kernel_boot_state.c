#include "nt/kernel_boot_state.h"
#include "runtime/address_space.h"
#include <string.h>

int lwk_kernel_boot_state_build(const LWK_KERNEL_PROFILE* profile,
                                LWK_KERNEL_BOOT_STATE* state) {
    if (!profile || !state || !profile->physical_memory_valid ||
        !profile->physical_run_count ||
        !profile->mm_physical_memory_block_rva_valid)
        return -1;
    memset(state, 0, sizeof(*state));
    for (uint32_t i = 0; i < profile->physical_run_count; ++i) {
        if (lwk_physical_memory_add_run(&state->physical_memory,
                                        profile->physical_runs[i].base_pfn,
                                        profile->physical_runs[i].page_count,
                                        profile->physical_runs[i].node,
                                        profile->physical_runs[i].flags) != 0)
            return -1;
    }
    state->mm_physical_memory_block_rva =
        profile->mm_physical_memory_block_rva;
    return lwk_physical_memory_validate(&state->physical_memory);
}

NTSTATUS lwk_kernel_boot_state_materialize(LWK_KERNEL_BOOT_STATE* state,
                                            uint64_t nt_image_guest_base) {
    if (!state || !nt_image_guest_base || state->mm_physical_memory_block_symbol_guest)
        return STATUS_INVALID_PARAMETER;
    size_t size = lwk_physical_descriptor_size(&state->physical_memory);
    if (!size || lwk_guest_kernel_alloc_paged(
            size, LWK_PAGE_BYTES, "Boot.MM.PhysicalMemoryDescriptor",
            &state->physical_memory_descriptor_object) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (lwk_physical_descriptor_build(&state->physical_memory,
                                      state->physical_memory_descriptor_object.host_ptr,
                                      size) != 0)
        return STATUS_UNSUCCESSFUL;
    state->physical_memory_descriptor_guest =
        state->physical_memory_descriptor_object.guest_va;
    state->mm_physical_memory_block_symbol_guest =
        nt_image_guest_base + state->mm_physical_memory_block_rva;
    void* slot = lwk_address_space_translate_write(
        state->mm_physical_memory_block_symbol_guest, sizeof(uint64_t));
    if (!slot) return STATUS_ACCESS_VIOLATION;
    memcpy(slot, &state->physical_memory_descriptor_guest, sizeof(uint64_t));
    state->mm_baseline_materialized = 1;
    return lwk_kernel_boot_state_validate(state);
}

NTSTATUS lwk_kernel_boot_state_validate(const LWK_KERNEL_BOOT_STATE* state) {
    if (!state || !state->mm_baseline_materialized ||
        !state->physical_memory_descriptor_guest ||
        lwk_physical_memory_validate(&state->physical_memory) != 0)
        return STATUS_UNSUCCESSFUL;
    const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE* descriptor =
        (const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE*)
            lwk_address_space_translate_read(
                state->physical_memory_descriptor_guest,
                lwk_physical_descriptor_size(&state->physical_memory));
    if (!descriptor || descriptor->NumberOfRuns != state->physical_memory.run_count ||
        descriptor->NumberOfPages != state->physical_memory.total_pages)
        return STATUS_UNSUCCESSFUL;
    for (uint32_t i = 0; i < descriptor->NumberOfRuns; ++i) {
        if (descriptor->Run[i].BasePage != state->physical_memory.runs[i].base_pfn ||
            descriptor->Run[i].PageCount != state->physical_memory.runs[i].page_count)
            return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

void lwk_kernel_boot_state_destroy(LWK_KERNEL_BOOT_STATE* state) {
    if (!state) return;
    lwk_driver_entry_free_object(&state->physical_memory_descriptor_object);
    memset(state, 0, sizeof(*state));
}
