#include "nt/guest_ptr.h"
#include "driver/driver_entry_env.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RW_BASE UINT64_C(0xFFFF900000300000)
#define RO_BASE UINT64_C(0xFFFF900000301000)

static int expect_status(uint64_t address, size_t size, guest_access_t access,
                         lwk_translate_status_t expected) {
    guest_ptr_result_t r = runtime_guest_to_host(address, size, access);
    if (r.status != expected) {
        fprintf(stderr,
                "status mismatch addr=0x%016" PRIX64 " size=%zu access=%d: "
                "got %s expected %s\n",
                address, size, (int)access,
                lwk_translate_status_name(r.status),
                lwk_translate_status_name(expected));
        return 1;
    }
    return 0;
}

int main(void) {
    uint8_t backing[16] = {0};
    uint8_t ro_backing[16] = {0};
    uint64_t gen1 = 0, gen2 = 0;

    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    if (lwk_address_space_register(RW_BASE, backing, sizeof(backing),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 1, &gen1) != 0 ||
        lwk_address_space_register(RO_BASE, ro_backing, sizeof(ro_backing),
                                   LWK_REGION_PERM_READ,
                                   LWK_REGION_OBJECT, 2, NULL) != 0) {
        fprintf(stderr, "region registration failed\n");
        return 1;
    }

    /* Patch 1: typed translation status. */
    guest_ptr_result_t r = runtime_guest_to_host(RW_BASE, 1, GUEST_ACCESS_READ);
    if (r.status != LWK_TRANSLATE_OK || r.host_ptr != backing || !r.exact ||
        r.region != GUEST_REGION_OBJECT) {
        fprintf(stderr, "first-byte translation failed\n");
        return 1;
    }
    if (expect_status(RW_BASE + 15, 1, GUEST_ACCESS_READ, LWK_TRANSLATE_OK) ||
        expect_status(RW_BASE + 15, 2, GUEST_ACCESS_READ,
                      LWK_TRANSLATE_OUT_OF_BOUNDS) ||
        expect_status(RW_BASE + 16, 1, GUEST_ACCESS_READ,
                      LWK_TRANSLATE_UNMAPPED) ||
        expect_status(RO_BASE, 8, GUEST_ACCESS_WRITE,
                      LWK_TRANSLATE_PERMISSION_DENIED) ||
        expect_status(UINT64_MAX - 1, 4, GUEST_ACCESS_READ,
                      LWK_TRANSLATE_OVERFLOW) ||
        expect_status(0, 1, GUEST_ACCESS_READ, LWK_TRANSLATE_UNMAPPED)) {
        return 1;
    }
    uint64_t guest = 0;
    if (!runtime_host_to_guest(backing + 4, &guest) || guest != RW_BASE + 4) {
        fprintf(stderr, "host->guest roundtrip failed\n");
        return 1;
    }

    /* Patch 2: guest UNICODE_STRING descriptor/buffer. */
    {
        uint16_t hello[] = {'H', 'i'};
        LWK_GUEST_OBJECT storage = {0};
        LWK_GUEST_UNICODE_STRING64 us = {0};
        const uint16_t* units = NULL;
        size_t count = 0;
        if (lwk_guest_unicode_string_build(&us, &storage, hello, 2, 1) != 0 ||
            us.Length != 4 || us.MaximumLength != 6 || us.Buffer == 0 ||
            lwk_guest_unicode_string_validate(&us, &units, &count) !=
                LWK_STRING_VALID ||
            count != 2 || units[0] != 'H' || units[1] != 'i') {
            fprintf(stderr, "UNICODE_STRING build/validate failed\n");
            return 1;
        }
        us.Length = 3;
        if (lwk_guest_unicode_string_validate(&us, NULL, NULL) !=
            LWK_STRING_INVALID_LENGTH) {
            fprintf(stderr, "odd Length accepted\n");
            return 1;
        }
        us.Length = 6;
        us.MaximumLength = 4;
        if (lwk_guest_unicode_string_validate(&us, NULL, NULL) !=
            LWK_STRING_INVALID_LENGTH) {
            fprintf(stderr, "Length > MaximumLength accepted\n");
            return 1;
        }
        us.Length = 2;
        us.MaximumLength = 2;
        us.Buffer = 0;
        if (lwk_guest_unicode_string_validate(&us, NULL, NULL) !=
            LWK_STRING_UNMAPPED_BUFFER) {
            fprintf(stderr, "NULL Buffer with Length accepted\n");
            return 1;
        }
        lwk_driver_entry_free_object(&storage);

        LWK_GUEST_OBJECT empty = {0};
        LWK_GUEST_UNICODE_STRING64 empty_us = {0};
        if (lwk_guest_unicode_string_build(&empty_us, &empty, NULL, 0, 0) != 0 ||
            empty_us.Buffer != 0 ||
            lwk_guest_unicode_string_validate(&empty_us, NULL, NULL) !=
                LWK_STRING_VALID) {
            fprintf(stderr, "empty NULL-buffer string failed\n");
            return 1;
        }
        if (lwk_guest_unicode_string_build(&empty_us, &empty, NULL, 0, 1) != 0 ||
            empty_us.Buffer == 0 ||
            lwk_guest_unicode_string_validate(&empty_us, NULL, NULL) !=
                LWK_STRING_VALID) {
            fprintf(stderr, "empty allocated string failed\n");
            return 1;
        }
        lwk_driver_entry_free_object(&empty);
    }

    /* Patch 3: generation identity and allocator overflow. */
    if (lwk_address_space_unregister(RW_BASE) != 0 ||
        lwk_address_space_register(RW_BASE, backing, sizeof(backing),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 1, &gen2) != 0 ||
        gen1 == gen2) {
        fprintf(stderr, "generation did not change on reuse\n");
        return 1;
    }
    if (lwk_address_space_register(UINT64_MAX - 7, backing, 16,
                                   LWK_REGION_PERM_READ, LWK_REGION_OBJECT,
                                   3, NULL) == 0) {
        fprintf(stderr, "overflowing registration accepted\n");
        return 1;
    }

    printf("guest-translation-contract=ok gen=%llu/%llu\n",
           (unsigned long long)gen1, (unsigned long long)gen2);
    return 0;
}
