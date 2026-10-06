#include "nt/physical_memory_wire.h"
#include <string.h>

size_t lwk_physical_descriptor_size(const LWK_PHYSICAL_MEMORY* memory) {
    if (!memory || memory->run_count > LWK_PHYS_MAX_RUNS) return 0;
    return offsetof(LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE, Run) +
           (size_t)memory->run_count * sizeof(LWK_PHYSICAL_MEMORY_RUN_WIRE);
}

int lwk_physical_descriptor_build(const LWK_PHYSICAL_MEMORY* memory,
                                  void* buffer,
                                  size_t buffer_size) {
    size_t size;
    if (lwk_physical_memory_validate(memory) != 0 || !buffer ||
        (size = lwk_physical_descriptor_size(memory)) > buffer_size)
        return -1;
    memset(buffer, 0, size);
    LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE* descriptor = buffer;
    descriptor->NumberOfRuns = memory->run_count;
    descriptor->NumberOfPages = memory->total_pages;
    for (uint32_t i = 0; i < memory->run_count; ++i) {
        descriptor->Run[i].BasePage = memory->runs[i].base_pfn;
        descriptor->Run[i].PageCount = memory->runs[i].page_count;
    }
    return 0;
}
