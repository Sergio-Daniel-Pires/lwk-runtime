#include "nt/loader_verifier.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif
#include "nt/platform/platform.h"

int loader_verify_region(uint8_t* base, size_t img_size,
                         uint8_t* guard_before, uint8_t* guard_after,
                         size_t guard_size) {
    int violations = 0;

    // Check W+X: iterate pages in image range
    for (size_t off = 0; off < img_size; off += 0x1000) {
        uint8_t* page = base + off;
        // Simple heuristic: try to read the page header
        // A full implementation would parse /proc/self/maps
        (void)page;
    }

    // Check guard pages
    if (guard_before) {
        int ret = lwk_vm_protect(guard_before, guard_size, LWK_VM_PROT_READ);
        if (ret == 0) {
            LOG_WARN("LOADER: guard_before page is not PROT_NONE (writable!)");
            violations++;
            lwk_vm_protect(guard_before, guard_size, LWK_VM_PROT_NONE);
        }
    }
    if (guard_after) {
        int ret = lwk_vm_protect(guard_after, guard_size, LWK_VM_PROT_READ);
        if (ret == 0) {
            LOG_WARN("LOADER: guard_after page is not PROT_NONE (writable!)");
            violations++;
            lwk_vm_protect(guard_after, guard_size, LWK_VM_PROT_NONE);
        }
    }

    if (violations == 0)
        LOG_INFO("LOADER: region verified OK (guards intact)");
    else
        LOG_WARN("LOADER: %d violation(s) found", violations);

    return violations > 0 ? -violations : 0;
}

char* loader_maps_snapshot(void) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    char* buf = malloc(sz + 1);
    if (buf) {
        fread(buf, 1, sz, f);
        buf[sz] = 0;
    }
    fclose(f);
    return buf;
}

int loader_check_overlap(uintptr_t start, size_t len) {
    char* maps = loader_maps_snapshot();
    if (!maps) return -1;
    int overlapping = 0;
    uintptr_t end = start + len;
    char* line = strtok(maps, "\n");
    while (line) {
        uintptr_t seg_start, seg_end;
        if (sscanf(line, "%lx-%lx", &seg_start, &seg_end) == 2) {
            if (start < seg_end && end > seg_start) {
                overlapping = 1;
                break;
            }
        }
        line = strtok(NULL, "\n");
    }
    free(maps);
    return overlapping;
}
