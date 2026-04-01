#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include <assert.h>
#include <stdio.h>
#include <stdint.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

int main() {
    printf("=== test_pe_loader ===\n");

    PE_IMAGE img = pe_load(DRIVER_PATH);

    // --- Basic checks ---
    assert(img.base_address != NULL);
    assert(img.image_size > 0);
    assert(img.entry_point != NULL);

    printf("Base: %p\n", img.base_address);
    printf("Size: 0x%lx\n", img.image_size);
    printf("Entry: %p\n", img.entry_point);

    // --- Entry point sanity ---
    uint8_t* base = (uint8_t*)img.base_address;
    uint8_t* entry = (uint8_t*)img.entry_point;

    assert(entry >= base);
    assert(entry < base + img.image_size);

    printf("[OK] Entry point is inside mapped image\n");

    // --- DOS header ---
    DOS_HEADER* dos = (DOS_HEADER*)base;
    assert(dos->e_magic == IMAGE_DOS_SIGNATURE);

    printf("[OK] DOS header valid (MZ)\n");

    // --- NT header ---
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    assert(nt->Signature == IMAGE_NT_SIGNATURE);

    printf("[OK] NT header valid (PE)\n");

    // --- Basic size sanity ---
    assert(nt->OptionalHeader.SizeOfImage == img.image_size);

    printf("[OK] SizeOfImage matches\n");

    printf("=== test_pe_loader PASSED ===\n\n");
    return 0;
}