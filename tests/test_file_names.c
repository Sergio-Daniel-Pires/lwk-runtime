#include "driver/driver_entry_env.h"
#include "nt/file_names.h"
#include "runtime/address_space.h"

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

static int units_are(const uint16_t* units, size_t chars, const char* text) {
    size_t length = strlen(text);
    if (chars != length) return 0;
    for (size_t i = 0; i < chars; ++i)
        if (units[i] != (uint16_t)(unsigned char)text[i]) return 0;
    return 1;
}

static NTSTATUS resolve_utf8(const char* text, const char* root,
                             uint64_t root_handle, LWK_RESOLVED_PATH* out) {
    LWK_NT_PATH path;
    NTSTATUS status = lwk_nt_path_from_utf8(text, &path);
    if (!NT_SUCCESS(status)) return status;
    path.root_directory = root_handle;
    LWK_NT_PATH root_path;
    if (root) {
        NTSTATUS root_status = lwk_nt_path_from_utf8(root, &root_path);
        if (!NT_SUCCESS(root_status)) {
            lwk_nt_path_free(&path);
            return root_status;
        }
    }
    status = lwk_nt_path_resolve(&path, root ? root_path.units : NULL,
                                 root ? root_path.chars : 0, out);
    if (root) lwk_nt_path_free(&root_path);
    lwk_nt_path_free(&path);
    return status;
}

static void expect_resolve(const char* input, const char* expected,
                           const char* label) {
    LWK_RESOLVED_PATH resolved;
    NTSTATUS status = resolve_utf8(input, NULL, 0, &resolved);
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "FAIL: %s status=0x%08X\n", label, (unsigned)status);
        ++failures;
        return;
    }
    if (!units_are(resolved.units, resolved.chars, expected)) {
        char got[512];
        lwk_nt_path_to_utf8(resolved.units, resolved.chars, got, sizeof(got));
        fprintf(stderr, "FAIL: %s got='%s' want='%s'\n", label, got, expected);
        ++failures;
    }
    lwk_nt_resolved_free(&resolved);
}

static void expect_error(const char* input, const char* root,
                         uint64_t root_handle, NTSTATUS expected,
                         const char* label) {
    LWK_RESOLVED_PATH resolved;
    NTSTATUS status = resolve_utf8(input, root, root_handle, &resolved);
    if (status != expected) {
        fprintf(stderr, "FAIL: %s status=0x%08X want=0x%08X\n", label,
                (unsigned)status, (unsigned)expected);
        ++failures;
    }
    lwk_nt_resolved_free(&resolved);
}

static int make_guest_string(const uint16_t* units, size_t chars,
                             int terminator, LWK_GUEST_OBJECT* holder) {
    LWK_GUEST_UNICODE_STRING64 descriptor;
    LWK_GUEST_OBJECT storage;
    if (lwk_guest_unicode_string_build(&descriptor, &storage, units, chars,
                                       terminator) != 0)
        return -1;
    if (lwk_guest_kernel_alloc(sizeof(descriptor), 8, "test.ustring",
                               holder) != 0)
        return -1;
    memcpy(holder->host_ptr, &descriptor, sizeof(descriptor));
    return 0;
}

static int make_attributes_with_name(uint64_t name_guest,
                                     LWK_GUEST_OBJECT* out) {
    if (lwk_guest_kernel_alloc(0x30, 8, "test.oa", out) != 0) return -1;
    uint8_t* oa = (uint8_t*)out->host_ptr;
    memset(oa, 0, 0x30);
    *(uint32_t*)(oa + 0x00) = 0x30;
    *(uint64_t*)(oa + 0x10) = name_guest;
    *(uint32_t*)(oa + 0x18) = LWK_OBJ_CASE_INSENSITIVE;
    return 0;
}

int main(void) {
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();

    expect_resolve("\\SystemRoot\\System32\\drivers\\vgk.sys",
                   "\\??\\C:\\Windows\\System32\\drivers\\vgk.sys",
                   "SystemRoot alias");
    expect_resolve("\\DosDevices\\C:\\Windows\\x",
                   "\\??\\C:\\Windows\\x", "DosDevices alias");
    expect_resolve("\\??\\C:\\Windows\\\\System32\\\\.\\x",
                   "\\??\\C:\\Windows\\System32\\x",
                   "repeated separators and dot");
    expect_resolve("\\??\\C:\\Windows\\System32\\..\\x",
                   "\\??\\C:\\Windows\\x", "parent segment");
    expect_resolve("\\Device\\HarddiskVolume1\\x",
                   "\\Device\\HarddiskVolume1\\x", "device namespace kept");
    expect_resolve("\\", "\\", "root path");
    expect_resolve("\\??\\C:\\x", "\\??\\C:\\x", "already absolute");

    expect_resolve("\\??\\C:\\..\\x", "\\??\\x", "parent above the volume");
    expect_error("\\..\\x", NULL, 0, STATUS_OBJECT_NAME_INVALID,
                 "escape above the root");
    expect_error("relative.txt", NULL, 0, STATUS_OBJECT_NAME_INVALID,
                 "relative without root");

    LWK_RESOLVED_PATH relative;
    NTSTATUS status = resolve_utf8("sub\\file.dat", "\\??\\C:\\Windows",
                                   0x1234, &relative);
    CHECK(NT_SUCCESS(status), "relative with root");
    CHECK(relative.used_root_directory == 1, "root directory recorded");
    CHECK(units_are(relative.units, relative.chars,
                    "\\??\\C:\\Windows\\sub\\file.dat"),
          "relative path joined");
    lwk_nt_resolved_free(&relative);

    expect_error("sub\\file.dat", "\\??\\C:\\Windows", 0,
                 STATUS_OBJECT_NAME_INVALID, "relative needs a root handle");

    /* wchar_t is 4 bytes on this host: build UTF-16 units explicitly. */
    uint16_t ci_a[4], ci_b[4], ci_c[4];
    const char* ci_a_text = "A\\bC";
    const char* ci_b_text = "a\\Bc";
    const char* ci_c_text = "a\\Bd";
    for (int i = 0; i < 4; ++i) {
        ci_a[i] = (uint16_t)(unsigned char)ci_a_text[i];
        ci_b[i] = (uint16_t)(unsigned char)ci_b_text[i];
        ci_c[i] = (uint16_t)(unsigned char)ci_c_text[i];
    }
    CHECK(lwk_nt_path_equals_ci(ci_a, 4, ci_b, 4),
          "ASCII case-insensitive equality");
    CHECK(!lwk_nt_path_equals_ci(ci_a, 4, ci_c, 4),
          "case-insensitive inequality");
    CHECK(!lwk_nt_path_equals_cs(ci_a, 4, ci_b, 4),
          "case-sensitive inequality");

    CHECK(lwk_nt_path_alias_count() == 3, "declared alias table size");
    const char* from = NULL;
    const char* to = NULL;
    CHECK(lwk_nt_path_alias_at(0, &from, &to) == 0 &&
          strcmp(from, "\\SystemRoot") == 0, "alias entry 0");

    /* Counted guest read: no terminator at all, Buffer exactly Length bytes. */
    uint16_t path_units[64];
    size_t path_chars = strlen("\\SystemRoot\\System32\\drivers\\vgk.sys");
    for (size_t i = 0; i < path_chars; ++i)
        path_units[i] = (uint16_t)(unsigned char)
            "\\SystemRoot\\System32\\drivers\\vgk.sys"[i];
    LWK_GUEST_OBJECT name;
    CHECK(make_guest_string(path_units, path_chars, 0, &name) == 0,
          "guest descriptor built without a terminator");
    LWK_GUEST_OBJECT oa;
    CHECK(make_attributes_with_name(name.guest_va, &oa) == 0,
          "guest OBJECT_ATTRIBUTES built");
    LWK_NT_PATH parsed;
    status = lwk_nt_path_from_guest(oa.guest_va, &parsed);
    CHECK(NT_SUCCESS(status), "guest path read without a terminator");
    CHECK(parsed.chars == path_chars, "length comes from UNICODE_STRING.Length");
    CHECK(units_are(parsed.units, parsed.chars,
                    "\\SystemRoot\\System32\\drivers\\vgk.sys"),
          "counted guest bytes preserved");
    CHECK((parsed.attributes & LWK_OBJ_CASE_INSENSITIVE) != 0,
          "OBJECT_ATTRIBUTES.Attributes preserved");
    lwk_nt_path_free(&parsed);

    /* Structure inconsistencies are rejected, not approximated. */
    LWK_GUEST_UNICODE_STRING64* descriptor =
        (LWK_GUEST_UNICODE_STRING64*)name.host_ptr;
    descriptor->MaximumLength = (uint16_t)(descriptor->Length - 2);
    CHECK(lwk_nt_path_from_guest(oa.guest_va, &parsed) ==
          STATUS_OBJECT_NAME_INVALID, "Length > MaximumLength rejected");

    CHECK(make_guest_string(path_units, path_chars, 1, &name) == 0,
          "descriptor rebuilt");
    descriptor = (LWK_GUEST_UNICODE_STRING64*)name.host_ptr;
    descriptor->Buffer = 0x0000123400000000ull;
    CHECK(lwk_nt_path_from_guest(oa.guest_va, &parsed) ==
          STATUS_OBJECT_NAME_INVALID, "unmapped Buffer rejected");

    if (failures) {
        fprintf(stderr, "file-names: %d failure(s)\n", failures);
        return 1;
    }
    printf("file-names=ok aliases=declared normalization=dot/dotdot "
           "relative=root-gated counted-read=Length structure=validated\n");
    return 0;
}
