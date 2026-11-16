#include "nt/stub_override.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void expect_u64(const char* name, int present, uint64_t expected) {
    uint64_t value = 0;
    int found = lwk_stub_override_u64(name, &value);
    if (found != present) {
        printf("FAIL: %s present=%d expected %d\n", name, found, present);
        ++failures;
        return;
    }
    if (present && value != expected) {
        printf("FAIL: %s value=0x%llX expected 0x%llX\n", name,
               (unsigned long long)value, (unsigned long long)expected);
        ++failures;
    }
}

int main(void) {
    lwk_stub_override_reset();
    if (lwk_stub_override_count() != 0) {
        printf("FAIL: reset left %zu entries\n", lwk_stub_override_count());
        ++failures;
    }
    expect_u64("ZwOpenKey", 0, 0);

    lwk_stub_override_configure(
        "ZwOpenKey:0xC0000034; BCryptVerifySignature:0 ;NtClose:0x1234");
    if (lwk_stub_override_count() != 3) {
        printf("FAIL: parsed %zu entries, expected 3\n",
               lwk_stub_override_count());
        ++failures;
    }
    expect_u64("ZwOpenKey", 1, UINT64_C(0xC0000034));
    expect_u64("BCryptVerifySignature", 1, 0);
    expect_u64("NtClose", 1, UINT64_C(0x1234));
    expect_u64("ntclose", 0, 0);
    expect_u64("NtClose ", 0, 0);

    if (lwk_stub_override_status("ZwOpenKey", 0x77) != (NTSTATUS)0xC0000034) {
        printf("FAIL: status override not applied\n");
        ++failures;
    }
    if (lwk_stub_override_status("Unknown", 0x77) != (NTSTATUS)0x77) {
        printf("FAIL: fallback not returned\n");
        ++failures;
    }

    /* Malformed entries are skipped without dropping the valid ones. */
    lwk_stub_override_configure("garbage;:1;A:;B:0x;Good:7");
    if (lwk_stub_override_count() != 1) {
        printf("FAIL: malformed spec kept %zu entries\n",
               lwk_stub_override_count());
        ++failures;
    }
    expect_u64("Good", 1, 7);

    /* NULL re-reads the environment; with it unset the table is empty. */
    lwk_stub_override_configure(NULL);
    if (lwk_stub_override_count() != 0) {
        printf("FAIL: NULL spec should read the (unset) environment\n");
        ++failures;
    }
    expect_u64("Good", 0, 0);

    /* Later entries replace earlier ones for lookup purposes. */
    lwk_stub_override_configure("A:1;A:2");
    expect_u64("A", 1, 2);

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}
