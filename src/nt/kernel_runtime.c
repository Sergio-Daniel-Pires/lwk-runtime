#include "nt/kernel_runtime.h"
#include "nt/guest_module_registry.h"
#include "runtime/address_space.h"
#include "driver/log.h"
#include <string.h>

NTSTATUS lwk_kernel_runtime_bootstrap(LWK_KERNEL_RUNTIME* runtime,
                                       const char* nt_path,
                                       uint64_t guest_base,
                                       const LWK_KERNEL_PROFILE* profile,
                                       const LWK_KERNEL_SYMBOL_TABLE* symbols) {
    if (!runtime || !nt_path || !guest_base || !profile || !symbols ||
        !symbols->mm_physical_memory_block_valid ||
        !symbols->mm_physical_memory_block_rva)
        return STATUS_INVALID_PARAMETER;
    memset(runtime, 0, sizeof(*runtime));
    runtime->profile = *profile;
    runtime->symbols = *symbols;
    if (lwk_kernel_profile_set(profile) != 0 ||
        lwk_kernel_profile_set_mm_physical_memory_block_rva(
            symbols->mm_physical_memory_block_rva) != 0)
        return STATUS_INVALID_PARAMETER;
    runtime->image = pe_load_at_guest_base(nt_path, guest_base);
    if (!runtime->image.base_address) return STATUS_UNSUCCESSFUL;
    if (!runtime->image.fixed_base && pe_apply_relocations(&runtime->image) != 0)
        return STATUS_UNSUCCESSFUL;
    if (lwk_guest_module_register_image("ntoskrnl.exe", &runtime->image) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    lwk_kernel_profile_get(&runtime->profile);
    if (lwk_kernel_boot_state_build(&runtime->profile,
                                    &runtime->boot_state) != 0 ||
        !NT_SUCCESS(lwk_kernel_boot_state_materialize(
            &runtime->boot_state, runtime->image.guest_base)))
        return STATUS_UNSUCCESSFUL;
    runtime->bootstrapped = 1;
    LOG_INFO("[KERNEL_BOOT_PHYSICAL_MEMORY] kernel_base=0x%016llx "
             "symbol_rva=0x%llx symbol_va=0x%016llx descriptor_va=0x%016llx "
             "runs=%u pages=%llu validated=YES",
             (unsigned long long)runtime->image.guest_base,
             (unsigned long long)runtime->symbols.mm_physical_memory_block_rva,
             (unsigned long long)runtime->boot_state.mm_physical_memory_block_symbol_guest,
             (unsigned long long)runtime->boot_state.physical_memory_descriptor_guest,
             runtime->boot_state.physical_memory.run_count,
             (unsigned long long)runtime->boot_state.physical_memory.total_pages);
    return lwk_kernel_runtime_validate(runtime);
}

NTSTATUS lwk_kernel_runtime_validate(const LWK_KERNEL_RUNTIME* runtime) {
    if (!runtime || !runtime->bootstrapped ||
        !runtime->image.guest_base ||
        !NT_SUCCESS(lwk_kernel_boot_state_validate(&runtime->boot_state)))
        return STATUS_UNSUCCESSFUL;
    uint64_t pointer = 0;
    void* slot = lwk_address_space_translate_read(
        runtime->boot_state.mm_physical_memory_block_symbol_guest,
        sizeof(pointer));
    if (!slot) return STATUS_ACCESS_VIOLATION;
    memcpy(&pointer, slot, sizeof(pointer));
    if (pointer != runtime->boot_state.physical_memory_descriptor_guest)
        return STATUS_UNSUCCESSFUL;
    return STATUS_SUCCESS;
}

void lwk_kernel_runtime_destroy(LWK_KERNEL_RUNTIME* runtime) {
    if (!runtime) return;
    lwk_kernel_boot_state_destroy(&runtime->boot_state);
    memset(runtime, 0, sizeof(*runtime));
}
