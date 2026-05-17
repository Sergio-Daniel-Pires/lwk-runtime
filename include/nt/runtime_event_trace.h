#ifndef RUNTIME_EVENT_TRACE_H
#define RUNTIME_EVENT_TRACE_H

#include "nt/ntdef.h"

#define RUNTIME_TRACE_MAX 2048

typedef struct _RUNTIME_EVENT {
    uint64_t Index;
    uint64_t Timestamp;
    char Type[32];
    uintptr_t A1;
    uintptr_t A2;
    uintptr_t A3;
    uintptr_t A4;
    uintptr_t Result;
    uint32_t Status;
    char Text[96];
} RUNTIME_EVENT;

void runtime_trace_init(void);
void runtime_trace_event(
    const char* type,
    uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4,
    uintptr_t result, uint32_t status, const char* text);
void runtime_trace_dump_recent(size_t count);
const char* runtime_trace_describe_pointer(const void* ptr);

extern uintptr_t g_bp_image_base;
extern uintptr_t g_bp_image_end;
extern uintptr_t g_bp_return_addr;
extern uint8_t  g_bp_original_byte;
extern int      g_bp_installed;
void runtime_bp_install_at_return(void);
void runtime_bp_install_at_image_offset(uintptr_t rva);

#endif
