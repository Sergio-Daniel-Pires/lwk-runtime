#include "runtime/guest_leak_audit.h"

#include "runtime/address_space.h"
#include "runtime/engine_files.h"
#include "runtime/guest_resources.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* A qword in guest memory that lands inside one of this process's own mappings
 * but resolves to no guest region is a host pointer: the guest cannot
 * dereference it, and its value changes with ASLR.  The entry register state
 * used to leak exactly this way (see docs/lwk_ke_alignment.md §8.11), so the
 * stack the guest ran on is audited too, not only the modeled GS pages. */
unsigned lwk_guest_stack_audit_host_leaks(const LWK_GUEST_STACK* stack) {
    if (!stack || !stack->registered || !stack->host_base ||
        !stack->size)
        return 0;
    struct host_range { uint64_t begin, end; };
    struct host_range ranges[64];
    unsigned nranges = 0;
    FILE* maps = fopen("/proc/self/maps", "r");
    if (!maps) return 0;
    char line[256];
    while (nranges < sizeof(ranges) / sizeof(ranges[0]) &&
           fgets(line, sizeof(line), maps)) {
        unsigned long long begin = 0, end = 0;
        if (sscanf(line, "%llx-%llx", &begin, &end) == 2 && end > begin) {
            ranges[nranges].begin = begin;
            ranges[nranges].end = end;
            ++nranges;
        }
    }
    fclose(maps);

    const char* leak_details_env = getenv("LWK_HOST_LEAK_AUDIT_DETAILS");
    int leak_details = lwk_diagnostic_trace_enabled() ||
        (leak_details_env && *leak_details_env &&
         strcmp(leak_details_env, "0") != 0);
    unsigned leaks = 0, printed = 0;
    const uint8_t* base = (const uint8_t*)stack->host_base;
    for (size_t offset = 0; offset + sizeof(uint64_t) <= stack->size;
         offset += sizeof(uint64_t)) {
        uint64_t value = 0;
        memcpy(&value, base + offset, sizeof(value));
        if (value < UINT64_C(0x10000) || value >= UINT64_C(0x0000800000000000))
            continue;                       /* not a user-space host address */
        if (lwk_address_space_lookup_guest(value)) continue;
        unsigned inside = 0;
        for (unsigned i = 0; i < nranges; ++i) {
            if (value >= ranges[i].begin && value < ranges[i].end) {
                inside = 1;
                break;
            }
        }
        if (!inside) continue;
        if (printed < 8 && leak_details) {
            fprintf(stderr, "[HOST_LEAK] region=GUEST_STACK offset=0x%zX"
                            " value=0x%016" PRIX64 " backing=HOST_MAP\n",
                    offset, value);
            ++printed;
        }
        ++leaks;
    }
    /* These are stale host frames left by stub code that ran on the guest
     * stack (upcalls).  They are deterministic, so a change in the count is
     * what matters; the detail lines need LWK_VERBOSE_DIAGNOSTICS=1. */
    fprintf(stderr, "[HOST_LEAK_AUDIT_STACK] bytes=0x%zX leaks=%u"
                    " source=stub_frames\n",
            stack->size, leaks);
    return leaks;
}

