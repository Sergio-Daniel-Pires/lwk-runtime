#include "nt/pool_stubs.h"
#include "driver/log.h"
#include <stdlib.h>

__attribute__((ms_abi))
void ExFreePoolWithTag(void* P, unsigned long Tag) {
    LOG_DEBUG("ExFreePoolWithTag(P=%p, Tag=0x%08lX)", P, (unsigned long)Tag);

    if (P) {
        free(P);
    }
}
