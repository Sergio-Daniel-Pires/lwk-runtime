#define _GNU_SOURCE

#include "nt/kuser_shared_data.h"
#include "driver/log.h"

#include <stdint.h>

int main(void) {
    log_set_level(LOG_LEVEL_INFO);

    int rc = runtime_map_kuser_shared_data();

    if (rc == KUSER_SHARED_DATA_MAP_UNSUPPORTED) {
        LOG_WARN("KUSER_SHARED_DATA fixed-address mapping unsupported on this host; skipping");
        return 0;
    }

    if (rc != KUSER_SHARED_DATA_MAP_OK &&
        rc != KUSER_SHARED_DATA_MAP_ALREADY_MAPPED) {
        LOG_ERROR("runtime_map_kuser_shared_data failed: %d", rc);
        return 1;
    }

    volatile uint32_t* observed =
        (volatile uint32_t*)(uintptr_t)(KUSER_SHARED_DATA_ADDRESS + 0x14);

    volatile uint32_t value = *observed;
    (void)value;

    LOG_INFO("Read from KUSER_SHARED_DATA+0x14 succeeded");

    runtime_unmap_kuser_shared_data();

    return 0;
}
