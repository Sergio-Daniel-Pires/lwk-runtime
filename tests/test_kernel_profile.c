#include "nt/kernel_profile.h"
#include "nt/page_provider.h"
#include "nt/guest_module_registry.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

int main(void) {
    LWK_KERNEL_PROFILE profile;
    LWK_KERNEL_OBJECT_GRAPH graph = {
        UINT64_C(0xFFFF900000001000), UINT64_C(0xFFFF900000002000),
        UINT64_C(0xFFFF900000003000), UINT64_C(0xFFFF900000004000),
        UINT64_C(0xFFFF900000005000), 0, 0
    };
    uint64_t value = 0;
    uint8_t page[LWK_PAGE_SIZE];
    uint8_t data[4] = {1, 2, 3, 4};
    LWK_MODULE module;

    lwk_kernel_profile_reset();
    assert(lwk_kernel_profile_set_load_context(LWK_LOAD_MODE_NTLOADDRIVER,
                                               LWK_ORACLE_NTLOADDRIVER,
                                               "ntloaddriver") == 0);
    assert(lwk_kernel_profile_set_msr(0x1D9, 7) == 0);
    assert(lwk_kernel_profile_read_msr(0x1D9, &value) == STATUS_SUCCESS && value == 7);
    assert(lwk_kernel_profile_read_msr(0x999, &value) == STATUS_NOT_SUPPORTED);
    assert(lwk_kernel_profile_set_object_graph(&graph) == 0);
    lwk_kernel_profile_get(&profile);
    assert(profile.version == LWK_KERNEL_PROFILE_VERSION);
    assert(profile.objects.current_thread == graph.kthread);
    assert(profile.objects.current_process == graph.eprocess);
    assert(profile.load_mode == LWK_LOAD_MODE_NTLOADDRIVER);
    assert(profile.default_oracle == LWK_ORACLE_NTLOADDRIVER);
    assert(strcmp(profile.profile_name, "ntloaddriver") == 0);
    assert(lwk_kernel_profile_set_image_contract(0x1000, 0x5000) == 0);
    assert(lwk_kernel_profile_set_driver_flags(2, LWK_ORACLE_NTLOADDRIVER) == 0);
    assert(lwk_kernel_profile_set_entry_tf(0, LWK_ORACLE_NTLOADDRIVER) == 0);
    lwk_kernel_profile_get(&profile);
    assert(profile.image_entry_rva == 0x1000 && profile.image_size == 0x5000);
    assert(profile.driver_object_flags_valid && profile.driver_object_flags == 2);
    assert(profile.driver_object_flags_source == LWK_ORACLE_NTLOADDRIVER);
    assert(profile.entry_tf_valid && profile.entry_tf == 0);
    LWK_PHYSICAL_RUN run = {0x100, 0x1000, 0, 0};
    assert(lwk_kernel_profile_set_physical_memory(&run, 1) == 0);
    assert(lwk_kernel_profile_set_mm_physical_memory_block_rva(0x1234) == 0);
    lwk_kernel_profile_get(&profile);
    assert(profile.physical_memory_valid && profile.physical_run_count == 1);
    assert(profile.mm_physical_memory_block_rva_valid &&
           profile.mm_physical_memory_block_rva == 0x1234);

    memset(page, 0, sizeof(page));
    lwk_page_provider_reset();
    assert(lwk_page_provider_register(&(LWK_PAGE_INFO){
        UINT64_C(0xFFFF900000010000), UINT64_C(0x2000),
        LWK_PAGE_PRESENT | LWK_PAGE_WRITE, LWK_PAGE_MODELED, page}) == 0);
    assert(lwk_page_provider_write(UINT64_C(0xFFFF900000010010), data, sizeof(data)) == STATUS_SUCCESS);
    assert(memcmp(page + 0x10, data, sizeof(data)) == 0);
    assert(lwk_page_provider_read(UINT64_C(0xFFFF900000010010), page + 0x20, sizeof(data)) == STATUS_SUCCESS);
    assert(memcmp(page + 0x20, data, sizeof(data)) == 0);
    lwk_guest_module_registry_reset();
    assert(lwk_guest_module_register("ntoskrnl.exe", UINT64_C(0xFFFF800000000000),
                                     UINT64_C(0x2000000)) == 0);
    assert(lwk_guest_module_count() == 1);
    assert(lwk_guest_module_find("ntoskrnl.exe", &module) == 0);
    assert(module.guest_base == UINT64_C(0xFFFF800000000000));
    puts("PASS");
    return 0;
}
