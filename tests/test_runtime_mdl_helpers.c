#include "driver/mdl.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    void* mdl = malloc(RUNTIME_MDL_SIZE);
    if (!mdl) {
        printf("FAIL: malloc failed\n");
        return 1;
    }

    char buffer[64] = "test";
    ULONG byte_count = 42;

    mdl_runtime_init(mdl, buffer, byte_count);

    RUNTIME_MDL_VIEW* view = (RUNTIME_MDL_VIEW*)mdl;

    if (view->MappedSystemVa != buffer) {
        printf("FAIL: MappedSystemVa mismatch\n");
        free(mdl);
        return 1;
    }

    if (view->StartVa != buffer) {
        printf("FAIL: StartVa mismatch\n");
        free(mdl);
        return 1;
    }

    if (view->ByteCount != byte_count) {
        printf("FAIL: ByteCount=%lu expected %lu\n",
               (unsigned long)view->ByteCount, (unsigned long)byte_count);
        free(mdl);
        return 1;
    }

    if (view->MdlFlags != 0) {
        printf("FAIL: MdlFlags=%d expected 0 after init\n", view->MdlFlags);
        free(mdl);
        return 1;
    }

    mdl_runtime_set_pages_locked(mdl);
    if (!(view->MdlFlags & 0x01)) {
        printf("FAIL: MdlFlags bit 0 not set after set_pages_locked\n");
        free(mdl);
        return 1;
    }

    mdl_runtime_clear_pages_locked(mdl);
    if (view->MdlFlags & 0x01) {
        printf("FAIL: MdlFlags bit 0 still set after clear_pages_locked\n");
        free(mdl);
        return 1;
    }

    void* va = mdl_runtime_get_mapped_system_va(mdl);
    if (va != buffer) {
        printf("FAIL: get_mapped_system_va returned %p, expected %p\n", va, buffer);
        free(mdl);
        return 1;
    }

    ULONG bc = mdl_runtime_get_byte_count(mdl);
    if (bc != byte_count) {
        printf("FAIL: get_byte_count returned %lu, expected %lu\n",
               (unsigned long)bc, (unsigned long)byte_count);
        free(mdl);
        return 1;
    }

    free(mdl);
    printf("PASS\n");
    return 0;
}
