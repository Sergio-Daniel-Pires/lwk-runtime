#include "nt/pool_stubs.h"
#include "nt/pointer_provenance.h"
#include "driver/log.h"
#include <stdio.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    /* Initialize pointer provenance so pool addresses are classified correctly */
    ptr_classify_init(0, 0, 0x700000000000ULL, 0x708000000000ULL, 0, 0);

    /* NULL frees should be silent no-ops */
    ExFreePoolWithTag(NULL, 0x12345678);
    ExFreePoolWithTag(NULL, 0);

    /* Allocate from kernel pool and free */
    void* p = ExAllocatePoolWithTag(0, 64, 'PooT');
    if (!p) { printf("FAIL: ExAllocatePoolWithTag\n"); return 1; }
    ExFreePoolWithTag(p, 'PooT');
    ExFreePoolWithTag(NULL, 'PooT');

    /* Allocate and free multiple */
    void* a = ExAllocatePoolWithTag(0, 32, 0xAAAAAAAA);
    void* b = ExAllocatePoolWithTag(0, 32, 0xBBBBBBBB);
    if (!a || !b) { printf("FAIL: ExAllocatePoolWithTag multi\n"); return 1; }
    ExFreePoolWithTag(a, 0xAAAAAAAA);
    ExFreePoolWithTag(b, 0xBBBBBBBB);

    printf("PASS\n");
    return 0;
}
