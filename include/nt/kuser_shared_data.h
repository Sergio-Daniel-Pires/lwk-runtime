#ifndef KUSER_SHARED_DATA_H
#define KUSER_SHARED_DATA_H

#include <stdint.h>
#include <stddef.h>

#define KUSER_SHARED_DATA_ADDRESS 0xFFFFF78000000000ULL
#define KUSER_SHARED_DATA_SIZE    0x1000UL

typedef enum _KUSER_SHARED_DATA_MAP_RESULT {
    KUSER_SHARED_DATA_MAP_OK = 0,
    KUSER_SHARED_DATA_MAP_ALREADY_MAPPED = 1,
    KUSER_SHARED_DATA_MAP_UNSUPPORTED = 2,
    KUSER_SHARED_DATA_MAP_FAILED = -1
} KUSER_SHARED_DATA_MAP_RESULT;

int runtime_map_kuser_shared_data(void);
int runtime_map_kuser_shared_data_low(void);

void runtime_unmap_kuser_shared_data(void);

int runtime_kuser_shared_data_is_mapped(void);
void* runtime_kuser_shared_data_address(void);

int runtime_patch_kuser_shared_data_references(void* image_base, size_t image_size);

#endif
