#include "nt/pool_stubs.h"
#include "nt/runtime_event_trace.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

__attribute__((ms_abi))
void* ExAllocatePoolWithTag(int PoolType, size_t NumberOfBytes, unsigned long Tag) {
    (void)PoolType;

    if (NumberOfBytes == 0) return NULL;

    void* p = calloc(1, NumberOfBytes);
    char txt[96];
    snprintf(txt, sizeof(txt), "ptr=%p low32=0x%08x size=%zu tag=0x%08lX",
             p, (uint32_t)(uintptr_t)p, NumberOfBytes, (unsigned long)Tag);
    runtime_trace_event("POOL_ALLOC",
        (uintptr_t)NumberOfBytes, (uintptr_t)Tag, 0, 0,
        (uintptr_t)p, 0, txt);

    static int pool_bp_done = 0;
    if (!pool_bp_done) {
        void* ret = __builtin_return_address(0);
        uintptr_t addr = (uintptr_t)ret;
        if (!g_bp_installed && ret && g_bp_image_base && addr >= g_bp_image_base && addr < g_bp_image_end) {
            g_bp_return_addr = addr;
            g_bp_original_byte = *(uint8_t*)addr;
            *(uint8_t*)addr = 0xCC;
            g_bp_installed = 1;
            LOG_INFO("[BP] POOL_ALLOC BP at image+0x%lx (orig=0x%02x size=%zu tag=0x%lx)",
                     (unsigned long)(addr - g_bp_image_base), g_bp_original_byte,
                     NumberOfBytes, (unsigned long)Tag);
        }
        pool_bp_done = 1;
    }

    return p;
}

__attribute__((ms_abi))
void* ExAllocatePool(int PoolType, size_t NumberOfBytes) {
    return ExAllocatePoolWithTag(PoolType, NumberOfBytes, 0);
}

__attribute__((ms_abi))
void ExFreePoolWithTag(void* P, unsigned long Tag) {
    (void)Tag;

    if (!P) {
        return;
    }

    free(P);
}

__attribute__((ms_abi))
void ExFreePool(void* P) {
    if (!P) {
        return;
    }

    free(P);
}
