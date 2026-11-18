#include "driver/driver_entry_env.h"
#include "nt/guest_ptr.h"
#include "nt/ntcrt_stubs.h"
#include "runtime/address_space.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

static void to_units(const char* text, uint16_t* out, size_t capacity) {
    size_t chars = strlen(text);
    for (size_t i = 0; i < chars && i + 1 < capacity; ++i)
        out[i] = (uint16_t)(unsigned char)text[i];
    out[chars < capacity ? chars : capacity - 1] = 0;
}

static int out_equals(const uint16_t* out, const char* expected) {
    size_t chars = strlen(expected);
    for (size_t i = 0; i < chars; ++i)
        if (out[i] != (uint16_t)(unsigned char)expected[i]) return 0;
    return out[chars] == 0;
}

int main(void) {
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();

    /* A small kernel string buffer: smaller than GUEST_STRING_MAX_BOUND, which
     * is exactly the case the old formatter rejected as <bad-str>. */
    LWK_GUEST_OBJECT string;
    CHECK(lwk_guest_kernel_alloc(64, 2, "crt.string", &string) == 0,
          "small guest string allocated");
    const char* path = "\\SystemRoot\\Logs";
    uint16_t units[32];
    to_units(path, units, 32);
    memcpy(string.host_ptr, units, (strlen(path) + 1) * sizeof(uint16_t));

    const uint16_t* span = NULL;
    size_t chars = 0;
    CHECK(runtime_guest_wstring_span(string.guest_va, &span, &chars) == 0,
          "span resolves a small region");
    CHECK(chars == strlen(path), "span length");
    CHECK(span && memcmp(span, units, (chars + 1) * sizeof(uint16_t)) == 0,
          "span content");

    uint16_t format[64];
    to_units("open %s ok", format, 64);
    uint16_t output[128];
    memset(output, 0xCC, sizeof(output));
    int written = swprintf_s(output, 128, format,
                             (const uint16_t*)(uintptr_t)string.guest_va);
    CHECK(written > 0, "swprintf_s succeeds");
    CHECK(out_equals(output, "open \\SystemRoot\\Logs ok"),
          "guest string formatted without <bad-str>");

    /* An unreadable pointer still substitutes, and is reported. */
    uint16_t bad_output[128];
    written = swprintf_s(bad_output, 128, format,
                         (const uint16_t*)(uintptr_t)0x0000123400000000ull);
    CHECK(written > 0, "swprintf_s survives an unmapped argument");
    CHECK(out_equals(bad_output, "open <bad-str> ok"),
          "unmapped argument is explicit, not silently empty");

    if (failures) {
        fprintf(stderr, "crt-strings: %d failure(s)\n", failures);
        return 1;
    }
    printf("crt-strings=ok small-region-span swprintf=counted "
           "unmapped=<bad-str>\n");
    return 0;
}
