#include "nt/pool_stubs.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    ExFreePoolWithTag(NULL, 0x12345678);
    ExFreePoolWithTag(NULL, 0);

    void* p = malloc(64);
    if (!p) { printf("FAIL: malloc\n"); return 1; }
    ExFreePoolWithTag(p, 'PooT');
    ExFreePoolWithTag(NULL, 'PooT');

    void* a = malloc(32);
    void* b = malloc(32);
    ExFreePoolWithTag(a, 0xAAAAAAAA);
    ExFreePoolWithTag(b, 0xBBBBBBBB);

    printf("PASS\n");
    return 0;
}
