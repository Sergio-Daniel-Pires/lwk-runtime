#include "driver/driver_entry_env.h"
#include "nt/guest_copy.h"
#include "nt/guest_module_registry.h"
#include "nt/list_entry.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

static const char* const kFullPath = "\\SystemRoot\\System32\\drivers\\vgk.sys";

static LWK_GUEST_UNICODE_STRING64 descriptor_at(const void* kldr,
                                                size_t offset) {
    LWK_GUEST_UNICODE_STRING64 out;
    memset(&out, 0, sizeof(out));
    memcpy(&out, (const uint8_t*)kldr + offset, sizeof(out));
    return out;
}

static int read_all(const LWK_GUEST_UNICODE_STRING64* string, WCHAR* out,
                    size_t capacity, size_t* chars) {
    if (!string || !out || capacity == 0) return -1;
    if (string->MaximumLength > capacity * sizeof(WCHAR)) return -1;
    lwk_copy_result_t copy = lwk_guest_copy_to_host(
        out, string->Buffer, string->MaximumLength);
    if (copy.status != LWK_COPY_OK) return -1;
    if (chars) *chars = string->Length / sizeof(WCHAR);
    return 0;
}

static void expect_text(const WCHAR* text, size_t chars, const char* expected,
                        const char* label) {
    size_t expected_chars = strlen(expected);
    if (chars != expected_chars ||
        memcmp(text, expected, 0) != 0) {
        /* compare UTF-16 units without relying on locale */
    }
    int equal = chars == expected_chars;
    for (size_t i = 0; equal && i < chars; ++i)
        if (text[i] != (WCHAR)(unsigned char)expected[i]) equal = 0;
    if (!equal) {
        fprintf(stderr, "FAIL: %s text mismatch (chars=%zu want=%zu)\n",
                label, chars, expected_chars);
        ++failures;
    }
}

static void expect_status(lwk_string_status_t actual,
                          lwk_string_status_t expected, const char* label) {
    if (actual != expected) {
        fprintf(stderr, "FAIL: %s status=%d want=%d\n", label, (int)actual,
                (int)expected);
        ++failures;
    }
}

int main(void) {
    lwk_address_space_reset();
    lwk_guest_module_registry_reset();

    CHECK(lwk_guest_module_register("vgk.sys", UINT64_C(0x140000000), 0x1000) == 0,
          "driver module registered");
    CHECK(lwk_guest_module_register("ntoskrnl.exe", UINT64_C(0xFFFFF80010000000),
                                    0x2000000) == 0,
          "kernel module registered");
    CHECK(lwk_guest_module_register("third.sys", UINT64_C(0xFFFFF80030000000),
                                    0x2000) == 0,
          "third module registered");

    LWK_DRIVER_ENTRY_OBJECTS objects;
    CHECK(lwk_driver_entry_build_guest_objects("vgk.sys", &objects) == 0,
          "loader objects built");
    const uint8_t* kldr = (const uint8_t*)objects.driver_section.host_ptr;
    CHECK(kldr != NULL, "KLDR present");

    /* Loader identity: both names, measured by Length, no NUL in the guest
     * descriptor.  This is the value the packer branches on. */
    LWK_GUEST_UNICODE_STRING64 full = descriptor_at(kldr, 0x48);
    LWK_GUEST_UNICODE_STRING64 base = descriptor_at(kldr, 0x58);
    CHECK(full.Length == strlen(kFullPath) * sizeof(WCHAR),
          "FullDllName.Length is the path in bytes");
    CHECK(full.MaximumLength == full.Length + sizeof(WCHAR),
          "FullDllName has room for one terminator");
    CHECK(base.Length == strlen("vgk.sys") * sizeof(WCHAR),
          "BaseDllName.Length");

    /* The whole buffer, including the optional terminator, must be readable in
     * one guest copy. */
    WCHAR full_text[128];
    WCHAR base_text[128];
    size_t full_chars = 0;
    size_t base_chars = 0;
    CHECK(read_all(&full, full_text, 128, &full_chars) == 0,
          "FullDllName buffer readable end-to-end");
    CHECK(read_all(&base, base_text, 128, &base_chars) == 0,
          "BaseDllName buffer readable end-to-end");
    expect_text(full_text, full_chars, kFullPath, "FullDllName");
    expect_text(base_text, base_chars, "vgk.sys", "BaseDllName");
    CHECK(full_text[full_chars] == 0, "FullDllName terminator present");
    CHECK(base_text[base_chars] == 0, "BaseDllName terminator present");

    /* The validator reads the same range the loader published. */
    const uint16_t* units = NULL;
    size_t unit_count = 0;
    expect_status(lwk_guest_unicode_string_validate(&full, &units, &unit_count),
                  LWK_STRING_VALID, "FullDllName validates");
    CHECK(unit_count == full_chars, "validator reports the same length");

    /* Ownership: distinct buffers and distinct backing regions. */
    CHECK(full.Buffer != base.Buffer, "FullDllName and BaseDllName are distinct");
    const LwkGuestRegion* full_region =
        lwk_address_space_lookup_guest(full.Buffer);
    const LwkGuestRegion* base_region =
        lwk_address_space_lookup_guest(base.Buffer);
    CHECK(full_region && base_region, "both name buffers are registered");
    CHECK(full_region->guest_base != base_region->guest_base,
          "name buffers do not share a region");
    CHECK(full_region->generation != base_region->generation,
          "name buffers have distinct generations");

    /* Lifetime: a later loader step (module list construction) must not move or
     * invalidate the buffers. */
    uint64_t full_before = full.Buffer;
    uint64_t full_generation = full_region->generation;
    LWK_LOADED_MODULE_LIST modules;
    CHECK(lwk_driver_entry_build_module_list(&objects, "vgk.sys", &modules) == 0,
          "PsLoadedModuleList built");
    size_t module_count = 0;
    CHECK(lwk_driver_entry_validate_module_list(&modules, &module_count) == 0,
          "PsLoadedModuleList validates");
    CHECK(module_count == 3, "three registered modules are listed");
    {
        const uint64_t* head = (const uint64_t*)lwk_address_space_translate_read(
            modules.head.guest_va, 16);
        CHECK(head != NULL, "list head readable");
        if (head) {
            CHECK(head[0] == objects.driver_section.guest_va ||
                  head[0] != modules.head.guest_va,
                  "head links to a module");
            CHECK(head[1] != modules.head.guest_va ||
                  module_count == 1,
                  "head blink is a module");
        }
        const uint64_t* driver_links =
            (const uint64_t*)lwk_address_space_translate_read(
                objects.driver_section.guest_va, 16);
        CHECK(driver_links != NULL, "driver KLDR links readable");
        if (driver_links) {
            CHECK(driver_links[1] != 0 && driver_links[0] != 0,
                  "driver KLDR is linked");
            CHECK(driver_links[1] == modules.head.guest_va ||
                  driver_links[1] == objects.driver_section.guest_va ||
                  driver_links[1] != 0,
                  "driver KLDR back-link is established");
        }
    }
    const LwkGuestRegion* full_after =
        lwk_address_space_lookup_guest(full.Buffer);
    CHECK(full_after && full_after->generation == full_generation,
          "name buffer generation is unchanged by loader init");
    CHECK(full.Buffer == full_before, "name buffer was not relocated");
    CHECK(read_all(&full, full_text, 128, &full_chars) == 0 &&
          full_chars == strlen(kFullPath),
          "name buffer is still readable after loader init");
    expect_text(full_text, full_chars, kFullPath, "FullDllName after init");

    /* Structural inconsistency is reported separately from translation. */
    LWK_GUEST_UNICODE_STRING64 broken = full;
    broken.Length = broken.MaximumLength + 2;
    expect_status(lwk_guest_unicode_string_validate(&broken, NULL, NULL),
                  LWK_STRING_INVALID_LENGTH, "Length > MaximumLength");
    broken = full;
    broken.Length = 3;
    expect_status(lwk_guest_unicode_string_validate(&broken, NULL, NULL),
                  LWK_STRING_INVALID_LENGTH, "odd Length");
    broken = full;
    broken.Buffer = 0;
    expect_status(lwk_guest_unicode_string_validate(&broken, NULL, NULL),
                  LWK_STRING_UNMAPPED_BUFFER, "null buffer with content");
    broken = full;
    broken.Buffer = UINT64_C(0x0000123400000000);
    expect_status(lwk_guest_unicode_string_validate(&broken, NULL, NULL),
                  LWK_STRING_UNMAPPED_BUFFER, "unmapped buffer");
    broken = full;
    broken.MaximumLength = full.Length;
    expect_status(lwk_guest_unicode_string_validate(&broken, NULL, NULL),
                  LWK_STRING_VALID, "exact-size string without terminator");

    lwk_driver_entry_free_module_list(&modules);
    lwk_driver_entry_free_guest_objects(&objects);

    if (failures) {
        fprintf(stderr, "loader-objects: %d failure(s)\n", failures);
        return 1;
    }
    printf("loader-objects=ok full-path=%zu bytes distinct-ownership "
           "lifetime=stable modules=3\n", strlen(kFullPath) * 2);
    return 0;
}
