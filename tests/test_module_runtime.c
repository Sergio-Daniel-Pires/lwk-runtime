#include "nt/guest_module_registry.h"
#include "nt/kernel_profile.h"
#include "nt/module_runtime.h"
#include "nt/page_provider.h"
#include "runtime/address_space.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const uint64_t base = UINT64_C(0xFFFF800010000000);
    uint8_t image[2 * LWK_PAGE_SIZE];
    LWK_KERNEL_PROFILE profile;
    LWK_MODULE_RUNTIME_BINDING binding = {0};
    LWK_MODULE_RUNTIME runtime;
    LWK_PAGE_INFO page;

    memset(image, 0xA5, sizeof(image));
    lwk_address_space_reset();
    lwk_page_provider_reset();
    lwk_guest_module_registry_reset();
    lwk_kernel_profile_reset();
    assert(lwk_address_space_register(base, image, sizeof(image),
        LWK_REGION_PERM_READ,
        LWK_REGION_IMAGE_DATA, 0, NULL) == 0);
    for (size_t offset = 0; offset < sizeof(image); offset += LWK_PAGE_SIZE)
        assert(lwk_page_provider_register(&(LWK_PAGE_INFO){
            base + offset, base + offset, LWK_PAGE_PRESENT,
            LWK_PAGE_IMAGE, image + offset}) == 0);
    assert(lwk_guest_module_register("ntoskrnl.exe", base, sizeof(image)) == 0);

    binding.valid = 1;
    strcpy(binding.module_name, "ntoskrnl.exe");
    binding.field_rva = 0x1180;
    binding.pc_value_delta = 8;
    binding.writable_size = 0x20;
    binding.initial_source = LWK_MODULE_RUNTIME_INITIAL_PROFILE_BYTES;
    binding.initial_size = 4;
    binding.initial_bytes[0] = 1;
    binding.initial_bytes[1] = 2;
    binding.initial_bytes[2] = 3;
    binding.initial_bytes[3] = 4;
    assert(lwk_kernel_profile_set_module_runtime(&binding) == 0);
    assert(lwk_module_runtime_bind_profile(&runtime) == STATUS_SUCCESS);
    assert(runtime.field_guest_va == base + binding.field_rva);
    assert(runtime.pc_value == base + binding.field_rva + binding.pc_value_delta);
    assert(lwk_guest_module_find_base(runtime.pc_value) == base);
    assert(lwk_page_provider_lookup(runtime.field_guest_va, &page) == 0);
    assert(page.source == LWK_PAGE_MODULE_RUNTIME);
    assert(page.permissions & LWK_PAGE_WRITE);
    assert(memcmp(image + binding.field_rva, binding.initial_bytes,
                  binding.initial_size) == 0);
    assert(lwk_address_space_register(base + LWK_PAGE_SIZE, image + LWK_PAGE_SIZE,
        LWK_PAGE_SIZE, LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_OBJECT, 0, NULL) != 0);
    assert(lwk_module_runtime_validate(&runtime) == STATUS_SUCCESS);

    lwk_kernel_profile_get(&profile);
    profile.module_runtime.field_rva = sizeof(image);
    assert(lwk_kernel_profile_set(&profile) == 0);
    assert(lwk_module_runtime_bind_profile(&runtime) == STATUS_OBJECT_NAME_NOT_FOUND);
    puts("PASS");
    return 0;
}
