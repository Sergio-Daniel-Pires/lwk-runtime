#include "driver/mdl.h"
#include <string.h>

void mdl_runtime_init(void* Mdl, void* Buffer, ULONG ByteCount) {
    if (!Mdl) return;

    memset(Mdl, 0, RUNTIME_MDL_SIZE);

    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)Mdl;

    uintptr_t address = (uintptr_t)Buffer;
    ULONG byte_offset = (ULONG)(address & 0xFFFu);
    uint64_t span = (uint64_t)byte_offset + ByteCount;
    ULONG page_count = span ? (ULONG)((span + 0xFFFu) / 0x1000u) : 0;

    mdl->Size = (short)(0x30 + page_count * sizeof(uint64_t));
    mdl->MdlFlags = 0;
    mdl->MappedSystemVa = Buffer;
    mdl->StartVa = (void*)(address & ~((uintptr_t)0xFFFu));
    mdl->ByteCount = ByteCount;
    mdl->ByteOffset = byte_offset;
    if (0x30u + page_count * sizeof(uint64_t) <= RUNTIME_MDL_SIZE) {
        *(ULONG*)((unsigned char*)Mdl + 0x30) = page_count;
    }
}

void* mdl_runtime_get_mapped_system_va(void* Mdl) {
    if (!Mdl) return NULL;
    return ((RUNTIME_MDL_VIEW*)Mdl)->MappedSystemVa;
}

ULONG mdl_runtime_get_byte_count(void* Mdl) {
    if (!Mdl) return 0;
    return ((RUNTIME_MDL_VIEW*)Mdl)->ByteCount;
}

void mdl_runtime_set_pages_locked(void* Mdl) {
    if (!Mdl) return;
    ((RUNTIME_MDL_VIEW*)Mdl)->MdlFlags |= 0x02;
}

void mdl_runtime_clear_pages_locked(void* Mdl) {
    if (!Mdl) return;
    ((RUNTIME_MDL_VIEW*)Mdl)->MdlFlags &= (short)~0x02;
}
