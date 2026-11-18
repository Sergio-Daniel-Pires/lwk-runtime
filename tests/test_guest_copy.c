#include "nt/guest_copy.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static uint64_t next_base = UINT64_C(0xFFFF900001000000);

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

static uint64_t region(size_t size, uint32_t permissions,
                       LwkRegionClass region_class, uint8_t** host) {
    uint8_t* backing = (uint8_t*)malloc(size);
    if (!backing) {
        fprintf(stderr, "FAIL: allocation\n");
        exit(2);
    }
    memset(backing, 0, size);
    uint64_t guest = next_base;
    next_base += 0x10000;
    if (lwk_address_space_register(guest, backing, size, permissions,
                                   region_class, 0, NULL) != 0) {
        fprintf(stderr, "FAIL: register %#zx\n", size);
        exit(2);
    }
    *host = backing;
    return guest;
}

static void pattern(uint8_t* host, size_t size, uint8_t seed) {
    for (size_t i = 0; i < size; ++i) host[i] = (uint8_t)(seed + i * 7);
}

static void assert_bytes(const uint8_t* host, const uint8_t* expected,
                         size_t size, const char* label) {
    if (memcmp(host, expected, size) != 0) {
        size_t at = 0;
        while (at < size && host[at] == expected[at]) ++at;
        fprintf(stderr,
                "FAIL: %s differs at %zu got=0x%02X want=0x%02X (size %zu)\n",
                label, at, at < size ? host[at] : 0,
                at < size ? expected[at] : 0, size);
        ++failures;
    }
}

static void copy_matrix(size_t length) {
    uint8_t* source_host = NULL;
    uint8_t* dest_host = NULL;
    uint8_t* reference = (uint8_t*)malloc(length);
    if (!reference) exit(2);
    uint64_t source = region(length, LWK_REGION_PERM_READ |
                            LWK_REGION_PERM_WRITE, LWK_REGION_POOL, &source_host);
    uint64_t dest = region(length, LWK_REGION_PERM_READ |
                          LWK_REGION_PERM_WRITE, LWK_REGION_BUFFER, &dest_host);
    pattern(source_host, length, 0x11);
    memcpy(reference, source_host, length);

    lwk_copy_result_t result = lwk_guest_memmove(dest, source, length);
    CHECK(result.status == LWK_COPY_OK, "72/92/128 copy must succeed");
    CHECK(result.copied == length, "copied byte count");
    CHECK(result.source_generation != 0 && result.dest_generation != 0,
          "both regions are identified");
    assert_bytes(dest_host, reference, length, "cross-region copy");

    /* Forward overlap: dest = source + 8. */
    memset(dest_host, 0, length);
    memcpy(reference, source_host, length);
    memmove(reference + 8, reference, length - 8);
    result = lwk_guest_memmove(source + 8, source, length - 8);
    CHECK(result.status == LWK_COPY_OK, "forward overlap must succeed");
    assert_bytes(source_host, reference, length, "forward overlap");

    /* Backward overlap: dest = source - 8 into a fresh region. */
    pattern(source_host, length, 0x40);
    memset(dest_host, 0, length);
    memcpy(reference, source_host, length);
    memmove(reference, reference + 8, length - 8);
    result = lwk_guest_memmove(source, source + 8, length - 8);
    CHECK(result.status == LWK_COPY_OK, "backward overlap must succeed");
    assert_bytes(source_host, reference, length, "backward overlap");

    printf("copy-matrix=ok length=%zu\n", length);
    free(reference);
}

int main(void) {
    /* Contract tests use the same fidelity mode as the canonical runs. */
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();

    copy_matrix(72);
    copy_matrix(92);
    copy_matrix(128);

    uint8_t* ro_host = NULL;
    uint8_t* rw_host = NULL;
    uint64_t read_only = region(64, LWK_REGION_PERM_READ, LWK_REGION_BUFFER,
                                &ro_host);
    uint64_t writable = region(64, LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                               LWK_REGION_BUFFER, &rw_host);

    /* Every failure class is reported independently of the others. */
    lwk_copy_result_t result = lwk_guest_memmove(read_only, writable, 32);
    CHECK(result.status == LWK_COPY_DEST_PERMISSION_DENIED,
          "read-only destination reports permission, not unmapped");
    CHECK(result.dest_generation != 0, "destination region still identified");

    result = lwk_guest_memmove(writable, UINT64_C(0x0000123400000000), 32);
    CHECK(result.status == LWK_COPY_SOURCE_UNMAPPED,
          "unmapped source is a translation failure");

    result = lwk_guest_memmove(writable + 32, writable, 64);
    CHECK(result.status == LWK_COPY_DEST_OUT_OF_BOUNDS,
          "range crossing the region end is out-of-bounds");

    result = lwk_guest_memmove(writable, UINT64_MAX - 4, 8);
    CHECK(result.status == LWK_COPY_LENGTH_OVERFLOW,
          "source address overflow is classified");

    result = lwk_guest_memmove(writable, writable, 0);
    CHECK(result.status == LWK_COPY_OK, "zero-length copy is a no-op");

    /* Structurally invalid arguments stay distinct from translation. */
    result = lwk_guest_copy_to_host(NULL, writable, 8);
    CHECK(result.status == LWK_COPY_INVALID_ARGUMENT, "null host destination");

    uint8_t out[64];
    uint8_t in[64];
    pattern(in, sizeof(in), 0x90);
    result = lwk_guest_copy_from_host(writable, in, sizeof(in));
    CHECK(result.status == LWK_COPY_OK, "host to guest");
    result = lwk_guest_copy_to_host(out, writable, sizeof(out));
    CHECK(result.status == LWK_COPY_OK, "guest to host");
    CHECK(memcmp(in, out, sizeof(in)) == 0, "host round-trip bytes");
    result = lwk_guest_copy_from_host(writable + 32, in, 64);
    CHECK(result.status == LWK_COPY_DEST_OUT_OF_BOUNDS,
          "host copy respects the destination region end");

    for (int status = LWK_COPY_OK; status <= LWK_COPY_DEST_PERMISSION_DENIED;
         ++status) {
        CHECK(lwk_copy_status_name((lwk_copy_status_t)status) != NULL,
              "every status has a stable name");
        CHECK(lwk_copy_status_ok((lwk_copy_status_t)status) ==
              (status == LWK_COPY_OK), "only OK is success");
    }

    if (failures) {
        fprintf(stderr, "guest-copy: %d failure(s)\n", failures);
        return 1;
    }
    printf("guest-copy=ok sizes=72/92/128 overlap=forward+backward "
           "statuses=translation/copy/structure\n");
    return 0;
}
