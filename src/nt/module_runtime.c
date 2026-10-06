#include "nt/module_runtime.h"

#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "runtime/address_space.h"
#include <string.h>

static NTSTATUS module_runtime_from_profile(LWK_MODULE_RUNTIME* out,
                                            LWK_MODULE_RUNTIME_BINDING* binding) {
    LWK_KERNEL_PROFILE profile;
    LWK_MODULE module;
    lwk_kernel_profile_get(&profile);
    *binding = profile.module_runtime;
    if (!binding->valid) return STATUS_NOT_SUPPORTED;
    if (lwk_guest_module_find(binding->module_name, &module) != 0 ||
        binding->field_rva >= module.guest_size ||
        binding->writable_size > module.guest_size - binding->field_rva ||
        binding->pc_value_delta > module.guest_size - binding->field_rva)
        return STATUS_OBJECT_NAME_NOT_FOUND;
    out->module_base = module.guest_base;
    out->field_guest_va = module.guest_base + binding->field_rva;
    out->pc_value = out->field_guest_va + binding->pc_value_delta;
    out->writable_size = binding->writable_size;
    if (out->pc_value < out->field_guest_va ||
        lwk_guest_module_find_base(out->pc_value) != out->module_base)
        return STATUS_UNSUCCESSFUL;
    return STATUS_SUCCESS;
}

NTSTATUS lwk_module_runtime_validate(const LWK_MODULE_RUNTIME* runtime) {
    LWK_PAGE_INFO page;
    void* translated;
    if (!runtime || !runtime->module_base || !runtime->field_guest_va ||
        !runtime->writable_size || runtime->pc_value < runtime->field_guest_va ||
        lwk_guest_module_find_base(runtime->field_guest_va) != runtime->module_base ||
        lwk_guest_module_find_base(runtime->pc_value) != runtime->module_base)
        return STATUS_INVALID_PARAMETER;
    for (uint64_t guest = runtime->field_guest_va & ~(uint64_t)(LWK_PAGE_SIZE - 1);
         guest < runtime->field_guest_va + runtime->writable_size;
         guest += LWK_PAGE_SIZE) {
        if (lwk_page_provider_lookup(guest, &page) != 0 ||
            page.source != LWK_PAGE_MODULE_RUNTIME ||
            !(page.permissions & LWK_PAGE_WRITE))
            return STATUS_UNSUCCESSFUL;
    }
    translated = lwk_address_space_translate_read(runtime->field_guest_va, 1);
    if (!translated || lwk_page_provider_lookup(runtime->field_guest_va, &page) != 0 ||
        translated != (uint8_t*)page.host_page +
            (runtime->field_guest_va & (LWK_PAGE_SIZE - 1)))
        return STATUS_UNSUCCESSFUL;
    return STATUS_SUCCESS;
}

NTSTATUS lwk_module_runtime_bind_profile(LWK_MODULE_RUNTIME* out) {
    LWK_MODULE_RUNTIME runtime;
    LWK_MODULE_RUNTIME_BINDING binding;
    NTSTATUS status = module_runtime_from_profile(&runtime, &binding);
    if (!NT_SUCCESS(status)) return status;
    uint64_t end = runtime.field_guest_va + runtime.writable_size;
    if (end < runtime.field_guest_va) return STATUS_INVALID_PARAMETER;
    for (uint64_t guest = runtime.field_guest_va & ~(uint64_t)(LWK_PAGE_SIZE - 1);
         guest < end; guest += LWK_PAGE_SIZE) {
        if (lwk_page_provider_promote(guest, LWK_PAGE_WRITE,
                                      LWK_PAGE_MODULE_RUNTIME) != 0)
            return STATUS_UNSUCCESSFUL;
    }
    if (lwk_address_space_promote_image_write(runtime.field_guest_va,
                                              runtime.writable_size) != 0)
        return STATUS_ACCESS_VIOLATION;
    void* field = lwk_address_space_translate_write(runtime.field_guest_va,
                                                     runtime.writable_size);
    if (!field) return STATUS_ACCESS_VIOLATION;
    if (binding.initial_source == LWK_MODULE_RUNTIME_INITIAL_ZERO)
        memset(field, 0, runtime.writable_size);
    else if (binding.initial_source == LWK_MODULE_RUNTIME_INITIAL_PROFILE_BYTES)
        memcpy(field, binding.initial_bytes, binding.initial_size);
    status = lwk_module_runtime_validate(&runtime);
    if (NT_SUCCESS(status) && out) *out = runtime;
    return status;
}
