#include "runtime/physical_memory.h"
#include <string.h>

void lwk_physical_memory_reset(LWK_PHYSICAL_MEMORY* memory) {
    if (memory) memset(memory, 0, sizeof(*memory));
}

int lwk_physical_memory_add_run(LWK_PHYSICAL_MEMORY* memory,
                                 uint64_t base_pfn,
                                 uint64_t page_count,
                                 uint32_t node,
                                 uint32_t flags) {
    if (!memory || !page_count || memory->run_count >= LWK_PHYS_MAX_RUNS ||
        base_pfn > UINT64_MAX - page_count)
        return -1;
    if (memory->run_count) {
        const LWK_PHYSICAL_RUN* previous =
            &memory->runs[memory->run_count - 1];
        if (base_pfn < previous->base_pfn + previous->page_count)
            return -1;
    }
    if (memory->total_pages > UINT64_MAX - page_count) return -1;
    memory->runs[memory->run_count++] =
        (LWK_PHYSICAL_RUN){base_pfn, page_count, node, flags};
    memory->total_pages += page_count;
    return 0;
}

int lwk_physical_memory_validate(const LWK_PHYSICAL_MEMORY* memory) {
    if (!memory || !memory->run_count || memory->run_count > LWK_PHYS_MAX_RUNS)
        return -1;
    uint64_t total = 0;
    for (uint32_t i = 0; i < memory->run_count; ++i) {
        const LWK_PHYSICAL_RUN* run = &memory->runs[i];
        if (!run->page_count || run->base_pfn > UINT64_MAX - run->page_count)
            return -1;
        if (i && run->base_pfn < memory->runs[i - 1].base_pfn +
                                      memory->runs[i - 1].page_count)
            return -1;
        if (total > UINT64_MAX - run->page_count) return -1;
        total += run->page_count;
    }
    return total == memory->total_pages ? 0 : -1;
}
