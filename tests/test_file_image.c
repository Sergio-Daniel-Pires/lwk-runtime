#include "driver/driver_entry_env.h"
#include "nt/file_stubs.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMAGE_SIZE 0x1000u

static int failures;
static uint8_t image[IMAGE_SIZE];

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

static int make_ustring(const char* text, LWK_GUEST_OBJECT* holder) {
    uint16_t units[192];
    size_t count = 0;
    while (text[count] && count < 190) {
        units[count] = (uint16_t)(unsigned char)text[count];
        ++count;
    }
    LWK_GUEST_UNICODE_STRING64 descriptor;
    LWK_GUEST_OBJECT storage;
    if (lwk_guest_unicode_string_build(&descriptor, &storage, units, count, 1) != 0)
        return -1;
    if (lwk_guest_kernel_alloc(sizeof(descriptor), 8, "test.ustring", holder) != 0)
        return -1;
    memcpy(holder->host_ptr, &descriptor, sizeof(descriptor));
    return 0;
}

static int make_attributes(const char* path, LWK_GUEST_OBJECT* out) {
    LWK_GUEST_OBJECT name;
    if (make_ustring(path, &name) != 0) return -1;
    if (lwk_guest_kernel_alloc(0x30, 8, "test.object_attributes", out) != 0)
        return -1;
    uint8_t* oa = (uint8_t*)out->host_ptr;
    memset(oa, 0, 0x30);
    *(uint32_t*)(oa + 0x00) = 0x30;             /* Length */
    *(uint64_t*)(oa + 0x10) = name.guest_va;    /* ObjectName */
    *(uint32_t*)(oa + 0x18) = 0x40;             /* Attributes */
    return 0;
}

static uint64_t open_path(const char* path, int* ok) {
    LWK_GUEST_OBJECT oa, handle, status;
    *ok = 0;
    if (make_attributes(path, &oa) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "test.handle", &handle) != 0 ||
        lwk_guest_kernel_alloc(16, 8, "test.io_status", &status) != 0)
        return 0;
    NTSTATUS result = IoCreateFileEx(
        (void*)(uintptr_t)handle.guest_va, 0x80000000u,
        (void*)(uintptr_t)oa.guest_va, (void*)(uintptr_t)status.guest_va,
        NULL, 0, 0, 1 /* FILE_OPEN */, 0, NULL, 0, 0, NULL, 0, NULL);
    if (result != 0) return 0;
    *ok = 1;
    return *(uint64_t*)handle.host_ptr;
}

static uint64_t read_file(uint64_t handle, uint64_t buffer, uint32_t length,
                          int64_t offset, NTSTATUS* status) {
    LWK_GUEST_OBJECT io_status, byte_offset;
    if (lwk_guest_kernel_alloc(16, 8, "test.io_status", &io_status) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "test.byte_offset", &byte_offset) != 0) {
        *status = (NTSTATUS)0xC0000001;
        return 0;
    }
    *(int64_t*)byte_offset.host_ptr = offset;
    *status = ZwReadFile((void*)(uintptr_t)handle, NULL, NULL, NULL,
                         (void*)(uintptr_t)io_status.guest_va,
                         (void*)(uintptr_t)buffer, length,
                         (void*)(uintptr_t)byte_offset.guest_va, NULL);
    return ((uint64_t*)io_status.host_ptr)[1];
}

int main(void) {
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    for (size_t i = 0; i < sizeof(image); ++i)
        image[i] = (uint8_t)(i * 13 + 5);

    const char* loader_path = "\\SystemRoot\\System32\\drivers\\vgk.sys";
    const char* dos_path = "\\??\\C:\\Windows\\System32\\drivers\\vgk.sys";
    CHECK(lwk_file_stub_register_image(loader_path, image, sizeof(image)) == 0,
          "image registration");
    CHECK(lwk_file_stub_image_size(loader_path) == sizeof(image),
          "image size by loader path");
    CHECK(lwk_file_stub_image_size(dos_path) == sizeof(image),
          "image size resolves by basename");

    int ok = 0;
    uint64_t handle = open_path(loader_path, &ok);
    CHECK(ok && handle != 0, "open loader path");

    LWK_GUEST_OBJECT buffer;
    CHECK(lwk_guest_kernel_alloc(0x2000, 8, "test.buffer", &buffer) == 0,
          "read buffer");
    NTSTATUS status = 0;
    uint64_t actual = read_file(handle, buffer.guest_va, 0x100, 0, &status);
    CHECK(status == 0 && actual == 0x100, "read 0x100 bytes at offset 0");
    CHECK(memcmp(buffer.host_ptr, image, 0x100) == 0,
          "read returns the loaded image bytes");

    actual = read_file(handle, buffer.guest_va, 0x1000, 0x800, &status);
    CHECK(status == 0 && actual == 0x800, "read clamps at image end");
    CHECK(memcmp(buffer.host_ptr, image + 0x800, 0x800) == 0,
          "tail bytes match the image");

    actual = read_file(handle, buffer.guest_va, 0x100, 0x2000, &status);
    CHECK(status == 0 && actual == 0, "read past EOF returns zero bytes");

    /* A different Windows spelling of the same file must hit the same backing. */
    handle = open_path(dos_path, &ok);
    CHECK(ok && handle != 0, "open DOS path spelling");
    actual = read_file(handle, buffer.guest_va, 0x40, 0x40, &status);
    CHECK(status == 0 && actual == 0x40, "read through the alias");
    CHECK(memcmp(buffer.host_ptr, image + 0x40, 0x40) == 0,
          "alias read matches the image");

    /* Written content wins over the image backing. */
    static const uint8_t marker[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    LWK_GUEST_OBJECT write_buffer;
    CHECK(lwk_guest_kernel_alloc(4, 4, "test.write", &write_buffer) == 0,
          "write buffer");
    memcpy(write_buffer.host_ptr, marker, sizeof(marker));
    LWK_GUEST_OBJECT io_status, byte_offset;
    CHECK(lwk_guest_kernel_alloc(16, 8, "test.io_status", &io_status) == 0 &&
          lwk_guest_kernel_alloc(8, 8, "test.byte_offset", &byte_offset) == 0,
          "write status objects");
    *(int64_t*)byte_offset.host_ptr = 0;
    status = ZwWriteFile((void*)(uintptr_t)handle, NULL, NULL, NULL,
                         (void*)(uintptr_t)io_status.guest_va,
                         (void*)(uintptr_t)write_buffer.guest_va, 4,
                         (void*)(uintptr_t)byte_offset.guest_va, NULL);
    CHECK(status == 0, "write succeeds");
    actual = read_file(handle, buffer.guest_va, 4, 0, &status);
    CHECK(actual == 4 && memcmp(buffer.host_ptr, marker, 4) == 0,
          "written bytes are returned");

    if (failures) {
        fprintf(stderr, "file-image: %d failure(s)\n", failures);
        return 1;
    }
    printf("file-image=ok backing=%u bytes path-spellings=basename "
           "read-clamp=eof write-over-image\n", IMAGE_SIZE);
    return 0;
}
