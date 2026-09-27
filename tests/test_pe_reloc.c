#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include <assert.h>
#include <stdio.h>
#include <stdint.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

int main() {
    printf("=== test_reloc ===\n");

    PE_IMAGE img = pe_load(DRIVER_PATH);
    assert(img.base_address != NULL);

    uint8_t* base = (uint8_t*)img.base_address;

    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);

    uint64_t preferred_base = nt->OptionalHeader.ImageBase;
    uint64_t actual_base = (uint64_t)base;
    uint64_t delta = actual_base - preferred_base;

    printf("Preferred base: 0x%lx\n", preferred_base);
    printf("Actual base   : 0x%lx\n", actual_base);
    printf("Delta         : 0x%lx\n", delta);

    // --- sanity ---
    if (delta == 0) {
        printf("[WARN] delta == 0 (reloc won't do anything)\n");
    }

    // --- locate reloc dir ---
    IMAGE_DATA_DIRECTORY reloc_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

    assert(reloc_dir.VirtualAddress != 0);
    assert(reloc_dir.Size != 0);

    printf("[OK] Relocation table found (RVA: 0x%x, Size: 0x%x)\n",
           reloc_dir.VirtualAddress, reloc_dir.Size);

    // --- pick first reloc block ---
    uint8_t* reloc_base = base + reloc_dir.VirtualAddress;

    IMAGE_BASE_RELOCATION* block = (IMAGE_BASE_RELOCATION*)reloc_base;

    assert(block->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION));

    uint16_t* entries =
        (uint16_t*)(reloc_base + sizeof(IMAGE_BASE_RELOCATION));

    uint32_t count =
        (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);

    assert(count > 0);

    printf("[OK] First reloc block has %u entries\n", count);

    // --- find a DIR64 entry ---
    uint64_t* target_addr = NULL;

    for (uint32_t i = 0; i < count; i++) {
        uint16_t entry = entries[i];

        uint16_t type   = entry >> 12;
        uint16_t offset = entry & 0xFFF;

        if (type == IMAGE_REL_BASED_DIR64) {
            target_addr = (uint64_t*)(base + block->VirtualAddress + offset);
            break;
        }
    }

    assert(target_addr != NULL);

    printf("[OK] Found DIR64 relocation entry at %p\n", (void*)target_addr);

    uint64_t before = *target_addr;

    printf("Before reloc: 0x%lx\n", before);

    // --- APPLY RELOC ---
    pe_apply_relocations(&img);

    uint64_t after = *target_addr;

    printf("After reloc : 0x%lx\n", after);

    if (delta != 0) {
        assert(after == before + delta);
        printf("[OK] Relocation applied correctly (+delta)\n");
    } else {
        printf("[WARN] delta == 0, skipping strict check\n");
    }

    printf("=== test_reloc PASSED ===\n\n");
    return 0;
}
