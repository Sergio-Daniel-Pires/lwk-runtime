#include "driver/mdl.h"
#include <string.h>

void mdl_runtime_init(void* Mdl, void* Buffer, ULONG ByteCount) {
    if (!Mdl) return;

    memset(Mdl, 0, RUNTIME_MDL_SIZE);

    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)Mdl;

    mdl->Size = 56;
    mdl->MdlFlags = 0;
    mdl->MappedSystemVa = Buffer;
    mdl->StartVa = Buffer;
    mdl->ByteCount = ByteCount;
    mdl->ByteOffset = 0;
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
    ((RUNTIME_MDL_VIEW*)Mdl)->MdlFlags |= 0x01;
}

void mdl_runtime_clear_pages_locked(void* Mdl) {
    if (!Mdl) return;
    ((RUNTIME_MDL_VIEW*)Mdl)->MdlFlags &= ~0x01;
}
