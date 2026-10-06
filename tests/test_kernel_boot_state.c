#include "nt/kernel_boot_state.h"
#include "runtime/address_space.h"
#include "nt/page_provider.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

int main(void) {
    LWK_KERNEL_PROFILE profile = {0};
    profile.version = LWK_KERNEL_PROFILE_VERSION;
    profile.physical_memory_valid = 1;
    profile.physical_run_count = 1;
    profile.physical_runs[0] = (LWK_PHYSICAL_RUN){0x100, 0x20, 0, 0};
    profile.mm_physical_memory_block_rva_valid = 1;
    profile.mm_physical_memory_block_rva = 0x2000;
    LWK_KERNEL_BOOT_STATE state;
    lwk_address_space_reset();
    lwk_page_provider_reset();
    assert(lwk_kernel_boot_state_build(&profile, &state) == 0);
    uint8_t image[0x4000] = {0};
    assert(lwk_address_space_register(0xFFFF800000000000, image, sizeof(image),
                                      LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                      LWK_REGION_IMAGE_DATA, 0, NULL) == 0);
    assert(lwk_kernel_boot_state_materialize(&state, 0xFFFF800000000000) ==
           STATUS_SUCCESS);
    assert(lwk_kernel_boot_state_validate(&state) == STATUS_SUCCESS);
    lwk_kernel_boot_state_destroy(&state);
    puts("PASS");
    return 0;
}
