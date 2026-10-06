#ifndef LWK_PHYSICAL_MEMORY_H
#define LWK_PHYSICAL_MEMORY_H

#include <stdint.h>

#define LWK_PHYS_MAX_RUNS 16u
#define LWK_PAGE_SHIFT 12u
#define LWK_PAGE_BYTES (UINT64_C(1) << LWK_PAGE_SHIFT)

typedef struct {
    uint64_t base_pfn;
    uint64_t page_count;
    uint32_t node;
    uint32_t flags;
} LWK_PHYSICAL_RUN;

typedef struct {
    LWK_PHYSICAL_RUN runs[LWK_PHYS_MAX_RUNS];
    uint32_t run_count;
    uint64_t total_pages;
} LWK_PHYSICAL_MEMORY;

void lwk_physical_memory_reset(LWK_PHYSICAL_MEMORY* memory);
int lwk_physical_memory_add_run(LWK_PHYSICAL_MEMORY* memory,
                                 uint64_t base_pfn,
                                 uint64_t page_count,
                                 uint32_t node,
                                 uint32_t flags);
int lwk_physical_memory_validate(const LWK_PHYSICAL_MEMORY* memory);

#endif
