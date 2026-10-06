#include "runtime/physical_memory.h"
#include "nt/physical_memory_wire.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    LWK_PHYSICAL_MEMORY memory;
    lwk_physical_memory_reset(&memory);
    assert(lwk_physical_memory_add_run(&memory, 0x100, 0x20, 0, 0) == 0);
    assert(lwk_physical_memory_add_run(&memory, 0x200, 0x10, 1, 0) == 0);
    assert(lwk_physical_memory_validate(&memory) == 0);
    assert(lwk_physical_descriptor_size(&memory) == 0x30);
    uint8_t buffer[0x30];
    assert(lwk_physical_descriptor_build(&memory, buffer, sizeof(buffer)) == 0);
    LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE* wire =
        (LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE*)buffer;
    assert(wire->NumberOfRuns == 2 && wire->NumberOfPages == 0x30);
    assert(wire->Run[0].BasePage == 0x100 && wire->Run[0].PageCount == 0x20);
    assert(wire->Run[1].BasePage == 0x200 && wire->Run[1].PageCount == 0x10);
    assert(lwk_physical_memory_add_run(&memory, 0x110, 1, 0, 0) != 0);
    puts("PASS");
    return 0;
}
