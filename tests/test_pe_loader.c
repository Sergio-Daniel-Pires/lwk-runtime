#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#define GUEST_IMAGE_BASE UINT64_C(0xFFFFF80020000000)
#define TARGET_COOKIE_RVA UINT32_C(0xAF238)
#define TARGET_DEFAULT_COOKIE UINT64_C(0x2B992DDFA232)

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

    PE_IMAGE guest_img = pe_load_at_guest_base(DRIVER_PATH, GUEST_IMAGE_BASE);
    assert(guest_img.base_address != NULL);
    assert(guest_img.host_backing != (void*)(uintptr_t)GUEST_IMAGE_BASE);
    assert(guest_img.guest_base == GUEST_IMAGE_BASE);
    assert(guest_img.executable == 0);
    assert(pe_apply_relocations(&guest_img) == 0);
    assert(*(uint16_t*)guest_img.host_backing == IMAGE_DOS_SIGNATURE);
    printf("[OK] Guest-backed image keeps host/guest identity separate\n");

    PE_IMAGE fixed_img = pe_load_fixed(DRIVER_PATH, GUEST_IMAGE_BASE);
    assert(fixed_img.base_address != NULL);
    assert(fixed_img.guest_base == GUEST_IMAGE_BASE);
    printf("[OK] pe_load_fixed honors target guest base\n");

    PE_IMAGE target_img = pe_load(TARGET_DRIVER_PATH);
    assert(target_img.base_address != NULL);
    uint64_t target_cookie = *(uint64_t*)
        ((uint8_t*)target_img.host_backing + TARGET_COOKIE_RVA);
    assert(target_cookie == TARGET_DEFAULT_COOKIE);
    uint64_t target_complement = *(uint64_t*)
        ((uint8_t*)target_img.host_backing + TARGET_COOKIE_RVA + sizeof(uint64_t));
    assert(target_complement == ~TARGET_DEFAULT_COOKIE);
    printf("[OK] Load Config SecurityCookie is resolved without mutation\n");

    /* The real target has 500 DIR64 fixups. Relocation must be validated,
     * applied once, and be idempotent for the same guest base. */
    PE_IMAGE target_rebased = pe_load_at_guest_base(
        TARGET_DRIVER_PATH, UINT64_C(0xFFFFF80020000000));
    assert(target_rebased.base_address != NULL);
    assert(pe_apply_relocations(&target_rebased) == 0);
    assert(target_rebased.relocations_applied == 1);
    assert(target_rebased.relocation_delta ==
           UINT64_C(0xFFFFF80020000000) - target_rebased.preferred_base);
    assert(pe_apply_relocations(&target_rebased) == 0);
    printf("[OK] target relocation table validates and applies once\n");

    printf("=== test_pe_loader PASSED ===\n\n");
    return 0;
}
