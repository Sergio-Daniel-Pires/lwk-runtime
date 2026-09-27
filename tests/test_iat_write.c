#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <signal.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

void segfault_handler(int sig) {
    printf("\n=== SEGFAULT CAUGHT ===\n");
    printf("Signal: %d\n", sig);
    fflush(stdout);
    _exit(1);
}

int main() {
    // Install segfault handler
    signal(SIGSEGV, segfault_handler);
    
    printf("=== Testing IAT write ===\n");
    fflush(stdout);
    
    PE_IMAGE img = pe_load(DRIVER_PATH);
    if (!img.base_address) {
        printf("Failed to load PE image\n");
        return 1;
    }
    
    uint8_t* base = (uint8_t*)img.base_address;
    
    printf("Image base: %p\n", base);
    printf("Image size: 0x%lx\n", img.image_size);
    fflush(stdout);
    
    // Apply relocations
    if (pe_apply_relocations(&img) != 0) {
        printf("Failed to apply relocations\n");
        return 1;
    }
    
    printf("Relocations applied\n");
    fflush(stdout);
    
    // Manually test writing to IAT
    // IAT is at RVA 0x2000 (from debug output)
    uint64_t* iat = (uint64_t*)(base + 0x2000);
    
    printf("IAT address: %p\n", (void*)iat);
    printf("First IAT entry before: 0x%lx\n", iat[0]);
    fflush(stdout);
    
    // Try to write to IAT
    uint64_t test_value = 0xDEADBEEFCAFEBABE;
    printf("Writing test value 0x%lx to IAT[0]\n", test_value);
    fflush(stdout);
    
    iat[0] = test_value;
    
    printf("First IAT entry after: 0x%lx\n", iat[0]);
    fflush(stdout);
    
    // Verify write
    if (iat[0] != test_value) {
        printf("ERROR: Write failed! Expected 0x%lx, got 0x%lx\n", test_value, iat[0]);
        return 1;
    }
    
    printf("IAT write test PASSED\n");
    
    // Now test pe_resolve_imports
    printf("\n=== Testing pe_resolve_imports ===\n");
    fflush(stdout);
    
    // Reset IAT to original value for test
    iat[0] = 0x0000000000006308; // Original RVA from debug output
    
    printf("Reset IAT[0] to original: 0x%lx\n", iat[0]);
    fflush(stdout);
    
    if (pe_resolve_imports(&img) != 0) {
        printf("pe_resolve_imports failed\n");
        return 1;
    }
    
    printf("pe_resolve_imports completed\n");
    printf("First IAT entry after resolution: 0x%lx\n", iat[0]);
    fflush(stdout);
    
    // Check if IAT was written
    if (iat[0] == 0x0000000000006308) {
        printf("ERROR: IAT not updated! Still has RVA 0x%lx\n", iat[0]);
        return 1;
    }
    
    if (iat[0] == 0) {
        printf("ERROR: IAT entry is NULL\n");
        return 1;
    }
    
    printf("IAT resolution test PASSED (entry: 0x%lx)\n", iat[0]);
    
    return 0;
}
