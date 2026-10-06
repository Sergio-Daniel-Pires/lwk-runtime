#ifndef LWK_PHYSICAL_MEMORY_WIRE_H
#define LWK_PHYSICAL_MEMORY_WIRE_H

#include "runtime/physical_memory.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t BasePage;
    uint64_t PageCount;
} LWK_PHYSICAL_MEMORY_RUN_WIRE;

typedef struct {
    uint32_t NumberOfRuns;
    uint32_t ReservedAlignment;
    uint64_t NumberOfPages;
    LWK_PHYSICAL_MEMORY_RUN_WIRE Run[];
} LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE;

_Static_assert(offsetof(LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE, NumberOfRuns) == 0x0,
               "NumberOfRuns ABI");
_Static_assert(offsetof(LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE, NumberOfPages) == 0x8,
               "NumberOfPages ABI");
_Static_assert(offsetof(LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE, Run) == 0x10,
               "Run ABI");

size_t lwk_physical_descriptor_size(const LWK_PHYSICAL_MEMORY* memory);
int lwk_physical_descriptor_build(const LWK_PHYSICAL_MEMORY* memory,
                                  void* buffer,
                                  size_t buffer_size);

#endif
