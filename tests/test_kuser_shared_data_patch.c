#define _GNU_SOURCE

#include "nt/kuser_shared_data.h"
#include "driver/log.h"

#include <stdint.h>
#include <string.h>

int main(void) {
    log_set_level(LOG_LEVEL_INFO);

    uint8_t image[128];
    memset(image, 0, sizeof(image));

    uint64_t* ref1 = (uint64_t*)(image + 16);
    uint64_t* ref2 = (uint64_t*)(image + 40);
    uint64_t* unrelated = (uint64_t*)(image + 72);
    uint64_t* ref_not_encoded = (uint64_t*)(image + 96);

    *ref1 = KUSER_SHARED_DATA_ADDRESS;
    *ref2 = KUSER_SHARED_DATA_ADDRESS + 0x14;
    *unrelated = 0x123456789abcdef0ULL;
    *ref_not_encoded = ~(KUSER_SHARED_DATA_ADDRESS + 0x14);

    int rc = runtime_map_kuser_shared_data_low();
    if (rc < 0) {
        LOG_ERROR("failed to map low KUSER_SHARED_DATA");
        return 1;
    }

    void* model = runtime_kuser_shared_data_address();

    int patched = runtime_patch_kuser_shared_data_references(image, sizeof(image));
    if (patched != 3) {
        LOG_ERROR("expected 3 patched references, got %d", patched);
        runtime_unmap_kuser_shared_data();
        return 1;
    }

    if (*ref1 != (uint64_t)(uintptr_t)model) {
        LOG_ERROR("ref1 was not patched correctly");
        runtime_unmap_kuser_shared_data();
        return 1;
    }

    if (*ref2 != (uint64_t)(uintptr_t)model + 0x14) {
        LOG_ERROR("ref2 was not patched correctly");
        runtime_unmap_kuser_shared_data();
        return 1;
    }

    if (*unrelated != 0x123456789abcdef0ULL) {
        LOG_ERROR("unrelated value was modified");
        runtime_unmap_kuser_shared_data();
        return 1;
    }

    {
        uint64_t expected_not_encoded =
            ~((uint64_t)(uintptr_t)model + 0x14);

        if (*ref_not_encoded != expected_not_encoded) {
            LOG_ERROR("NOT-encoded reference was not patched correctly");
            runtime_unmap_kuser_shared_data();
            return 1;
        }
    }

    runtime_unmap_kuser_shared_data();

    LOG_INFO("KUSER_SHARED_DATA reference patch test passed");

    return 0;
}
