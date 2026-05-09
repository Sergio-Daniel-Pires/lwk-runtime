#ifndef DRIVER_MDL_H
#define DRIVER_MDL_H

#include "nt/ntdef.h"

#define RUNTIME_MDL_SIZE 512

typedef struct _RUNTIME_MDL_VIEW {
    void* Next;           // +0x00
    short Size;           // +0x08
    short MdlFlags;       // +0x0A
    void* Process;        // +0x10
    void* MappedSystemVa; // +0x18
    void* StartVa;        // +0x20
    ULONG ByteCount;      // +0x28
    ULONG ByteOffset;     // +0x2C
} RUNTIME_MDL_VIEW;

void mdl_runtime_init(void* Mdl, void* Buffer, ULONG ByteCount);
void* mdl_runtime_get_mapped_system_va(void* Mdl);
ULONG mdl_runtime_get_byte_count(void* Mdl);
void mdl_runtime_set_pages_locked(void* Mdl);
void mdl_runtime_clear_pages_locked(void* Mdl);

#endif
