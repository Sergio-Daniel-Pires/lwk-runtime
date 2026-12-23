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

typedef struct _KUSER_STEP_POINT {
    uintptr_t offset;
    const char* name;
    unsigned hits;
    uint64_t last_ea;
    uint64_t last_rax;
    uint64_t last_r10;
    uint64_t last_r14;
} KUSER_STEP_POINT;

int runtime_map_kuser_shared_data(void);
int runtime_map_kuser_shared_data_low(void);

// Windows-friendly init: try fixed mapping at 0xFFFFF78000000000 first,
// otherwise fall back to a shadow page (low mapping).
int lwk_kuser_shared_data_init(void);

void runtime_unmap_kuser_shared_data(void);

int runtime_kuser_shared_data_is_mapped(void);
void* runtime_kuser_shared_data_address(void);
void runtime_refresh_kuser_shared_data(void);
void* runtime_kuser_translate(uint64_t guest_address, size_t size);

int runtime_patch_kuser_shared_data_references(void* image_base, size_t image_size);


/* Runtime module API shared with the rest of the harness. */
struct _GPR_SNAPSHOT;
void capture_kuser_step(const struct _GPR_SNAPSHOT* regs);
void apply_kuser_mutations(void);
extern KUSER_STEP_POINT g_kuser_step_points[2];

#endif
