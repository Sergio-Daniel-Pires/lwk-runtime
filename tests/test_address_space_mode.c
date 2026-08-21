#include "runtime/address_space.h"
#include "nt/guest_ptr.h"
#include "pe/import_address_space.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    const char* expected = getenv("TEST_EXPECT_ADDRESS_MODE");
    const char* actual = lwk_address_mode_name();

    if (expected && strcmp(expected, actual) != 0) {
        fprintf(stderr, "expected address mode %s, got %s\n", expected, actual);
        return 1;
    }

    if (!expected && strcmp(actual, "native") != 0) {
        fprintf(stderr, "unexpected default address mode %s\n", actual);
        return 1;
    }

    printf("address-mode=%s\n", actual);

    const char* expected_raw = getenv("TEST_EXPECT_RAW_FALLBACK");
    if (expected_raw && guest_ptr_allow_raw_fallback() != atoi(expected_raw)) {
        fprintf(stderr, "unexpected raw fallback policy\n");
        return 1;
    }

    const char* expected_import = getenv("TEST_EXPECT_IMPORT_GUEST");
    if (expected_import && lwk_import_guest_lazy_enabled() != atoi(expected_import)) {
        fprintf(stderr, "unexpected import address policy\n");
        return 1;
    }

    return 0;
}
