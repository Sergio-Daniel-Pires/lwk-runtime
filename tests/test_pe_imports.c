#include "pe/pe_loader.h"
#include <stdio.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

int main() {
    printf("=== test_pe_imports ===\n");

    PE_IMAGE img = pe_load(DRIVER_PATH);

    if (!img.base_address) {
        printf("[FAIL] Could not load PE file\n");
        return 1;
    }

    int result = pe_resolve_imports(&img);

    if (result != 0) {
        printf("[FAIL] pe_resolve_imports failed\n");
        return 1;
    }

    printf("=== test_pe_imports DONE ===\n\n");
    return 0;
}