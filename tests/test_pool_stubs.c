#include "nt/pool_stubs.h"
#include "nt/pointer_provenance.h"
#include "runtime/address_space.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    {
        extern size_t kernel_pool_total_size(void);
        size_t pool_bytes = kernel_pool_total_size();
        const size_t need = (size_t)0x08001438u + (size_t)0x08001400u;
        if (pool_bytes < need) {
            printf("FAIL: default kernel pool too small: %zu < %zu\n",
                   pool_bytes, need);
            return 1;
        }
    }

    /* The stub-return probe is strictly opt-in (no asm on the default path), so
     * the regression test enables it explicitly. */
    setenv("LWK_TRACE_FREE_RAX", "1", 1);

    /* Initialize pointer provenance so pool addresses are classified correctly */
    ptr_classify_init(0, 0, 0x700000000000ULL, 0x708000000000ULL, 0, 0);

    /* NULL frees should be silent no-ops */
    ExFreePoolWithTag(NULL, 0x12345678);
    ExFreePoolWithTag(NULL, 0);

    /* Allocate from kernel pool and free */
    const uint32_t pool_tag = UINT32_C(0x506F6F54);
    void* p = ExAllocatePoolWithTag(0, 64, pool_tag);
    if (!p) { printf("FAIL: ExAllocatePoolWithTag\n"); return 1; }
    if (!lwk_address_space_lookup_guest((uint64_t)(uintptr_t)p)) {
        printf("FAIL: pool allocation not registered\n"); return 1;
    }
    ExFreePoolWithTag(p, pool_tag);
    if (lwk_address_space_lookup_guest((uint64_t)(uintptr_t)p)) {
        printf("FAIL: freed pool allocation still registered\n"); return 1;
    }
    ExFreePoolWithTag(NULL, pool_tag);

    /* Diagnostic contract probe: a valid free must record the register state the
     * void stub leaves for the caller, and the probe must be observation-only
     * (the counter advances exactly once per non-NULL free). */
    uint64_t probes_before = lwk_free_rax_probe_count();
    void* q = ExAllocatePoolWithTag(0, 64, pool_tag);
    if (!q) { printf("FAIL: second allocation\n"); return 1; }
    ExFreePoolWithTag(q, pool_tag);
    uint64_t probes_after = lwk_free_rax_probe_count();
    if (probes_after != probes_before + 1) {
        printf("FAIL: probe not recorded on valid free (%llu -> %llu)\n",
               (unsigned long long)probes_before,
               (unsigned long long)probes_after);
        return 1;
    }
    if (lwk_free_rax_last() == 0) {
        printf("FAIL: void-stub return register not observable\n");
        return 1;
    }
    /* NULL free is a silent no-op and must not be probed */
    uint64_t probes_null = lwk_free_rax_probe_count();
    ExFreePoolWithTag(NULL, 0);
    if (lwk_free_rax_probe_count() != probes_null) {
        printf("FAIL: NULL free must not record a stub return\n");
        return 1;
    }

    /* Allocate and free multiple */
    void* a = ExAllocatePoolWithTag(0, 32, 0xAAAAAAAA);
    void* b = ExAllocatePoolWithTag(0, 32, 0xBBBBBBBB);
    if (!a || !b) { printf("FAIL: ExAllocatePoolWithTag multi\n"); return 1; }
    ExFreePoolWithTag(a, 0xAAAAAAAA);
    ExFreePoolWithTag(b, 0xBBBBBBBB);

    /* More than 512 simultaneously live allocations used to exhaust the
     * metadata table and fail ExAllocatePoolWithTag with STATUS_NO_MEMORY. */
    enum { POOL_STRESS_COUNT = 600 };
    void* live[POOL_STRESS_COUNT];
    for (size_t i = 0; i < POOL_STRESS_COUNT; ++i) {
        live[i] = ExAllocatePoolWithTag(0, 64, 0x53545253);
        if (!live[i]) {
            printf("FAIL: live pool allocation %zu/600\n", i);
            return 1;
        }
    }
    for (size_t i = 0; i < POOL_STRESS_COUNT; ++i)
        ExFreePoolWithTag(live[i], 0x53545253);
    /* Freed metadata slots must be reusable for a second live batch. */
    for (size_t i = 0; i < POOL_STRESS_COUNT; ++i) {
        live[i] = ExAllocatePoolWithTag(0, 64, 0x52455553);
        if (!live[i]) {
            printf("FAIL: reused pool allocation %zu/600\n", i);
            return 1;
        }
    }
    for (size_t i = 0; i < POOL_STRESS_COUNT; ++i)
        ExFreePoolWithTag(live[i], 0x52455553);

    printf("PASS\n");
    return 0;
}
