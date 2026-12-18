#include "driver/driver_entry_env.h"
#include "nt/file_stubs.h"
#include "nt/nt_file_defs.h"
#include "nt/object_manager.h"
#include "nt/system_stubs.h"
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

typedef struct {
    LWK_GUEST_OBJECT oa;
    LWK_GUEST_OBJECT handle;
    LWK_GUEST_OBJECT io_status;
} api_create;

static int make_ustring(const char* text, LWK_GUEST_OBJECT* holder) {
    uint16_t units[256];
    size_t chars = strlen(text);
    for (size_t i = 0; i < chars; ++i)
        units[i] = (uint16_t)(unsigned char)text[i];
    LWK_GUEST_UNICODE_STRING64 descriptor;
    LWK_GUEST_OBJECT storage;
    if (lwk_guest_unicode_string_build(&descriptor, &storage, units, chars, 0) != 0)
        return -1;
    if (lwk_guest_kernel_alloc(sizeof(descriptor), 8, "api.ustring", holder) != 0)
        return -1;
    memcpy(holder->host_ptr, &descriptor, sizeof(descriptor));
    return 0;
}

static int api_prepare(api_create* create, const char* path) {
    LWK_GUEST_OBJECT name;
    if (make_ustring(path, &name) != 0) return -1;
    if (lwk_guest_kernel_alloc(0x30, 8, "api.oa", &create->oa) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "api.handle", &create->handle) != 0 ||
        lwk_guest_kernel_alloc(16, 8, "api.io_status", &create->io_status) != 0)
        return -1;
    uint8_t* oa = (uint8_t*)create->oa.host_ptr;
    memset(oa, 0, 0x30);
    *(uint32_t*)(oa + 0x00) = 0x30;
    *(uint64_t*)(oa + 0x10) = name.guest_va;
    *(uint32_t*)(oa + 0x18) = LWK_OBJ_CASE_INSENSITIVE;
    return 0;
}

static NTSTATUS api_create_file(api_create* create, uint32_t access,
                                uint32_t share, uint32_t disposition,
                                uint32_t options) {
    return IoCreateFileEx(
        (void*)(uintptr_t)create->handle.guest_va, access,
        (void*)(uintptr_t)create->oa.guest_va,
        (void*)(uintptr_t)create->io_status.guest_va, NULL, 0, share,
        disposition, options, NULL, 0, 0, NULL, 0, NULL);
}

static uint64_t api_handle(const api_create* create) {
    return *(uint64_t*)create->handle.host_ptr;
}

static uint64_t api_information(const api_create* create) {
    return ((uint64_t*)create->io_status.host_ptr)[1];
}

static NTSTATUS api_status(const api_create* create) {
    return (NTSTATUS)(uint32_t)((uint64_t*)create->io_status.host_ptr)[0];
}

static api_create open_file(const char* path, uint32_t access,
                            uint32_t share, uint32_t disposition,
                            uint32_t options, NTSTATUS* status) {
    api_create create;
    memset(&create, 0, sizeof(create));
    if (api_prepare(&create, path) != 0 || create.handle.host_ptr == NULL) {
        *status = (NTSTATUS)0xC0000001;
        return create;
    }
    *status = api_create_file(&create, access, share, disposition, options);
    return create;
}

static uint64_t api_read(uint64_t handle, uint64_t buffer, uint32_t length,
                         int64_t offset, NTSTATUS* status, uint64_t* info) {
    LWK_GUEST_OBJECT io_status, byte_offset;
    if (lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "api.byte_offset", &byte_offset) != 0) {
        *status = (NTSTATUS)0xC0000001;
        return 0;
    }
    *(int64_t*)byte_offset.host_ptr = offset;
    *status = ZwReadFile((void*)(uintptr_t)handle, NULL, NULL, NULL,
                         (void*)(uintptr_t)io_status.guest_va,
                         (void*)(uintptr_t)buffer, length,
                         (void*)(uintptr_t)byte_offset.guest_va, NULL);
    *info = ((uint64_t*)io_status.host_ptr)[1];
    return *info;
}

static uint64_t api_write(uint64_t handle, uint64_t buffer, uint32_t length,
                          int64_t offset, NTSTATUS* status) {
    LWK_GUEST_OBJECT io_status, byte_offset;
    if (lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) != 0 ||
        lwk_guest_kernel_alloc(8, 8, "api.byte_offset", &byte_offset) != 0) {
        *status = (NTSTATUS)0xC0000001;
        return 0;
    }
    *(int64_t*)byte_offset.host_ptr = offset;
    *status = ZwWriteFile((void*)(uintptr_t)handle, NULL, NULL, NULL,
                          (void*)(uintptr_t)io_status.guest_va,
                          (void*)(uintptr_t)buffer, length,
                          (void*)(uintptr_t)byte_offset.guest_va, NULL);
    return ((uint64_t*)io_status.host_ptr)[1];
}

static uint64_t api_query(uint64_t handle, uint32_t info_class,
                          LWK_GUEST_OBJECT* buffer, NTSTATUS* status) {
    LWK_GUEST_OBJECT io_status;
    if (lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) != 0) {
        *status = (NTSTATUS)0xC0000001;
        return 0;
    }
    *status = ZwQueryInformationFile((void*)(uintptr_t)handle,
                                     (void*)(uintptr_t)io_status.guest_va,
                                     (void*)(uintptr_t)buffer->guest_va,
                                     (ULONG)buffer->size, info_class);
    return ((uint64_t*)io_status.host_ptr)[1];
}

int main(void) {
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    lwk_object_manager_init();

    NTSTATUS status = 0;
    LWK_GUEST_OBJECT buffer;
    CHECK(lwk_guest_kernel_alloc(0x200, 8, "api.buffer", &buffer) == 0,
          "buffer allocated");

    /* Scenario 1: missing file, create with FILE_OPEN_IF, close. */
    api_create missing = open_file(
        "\\??\\C:\\api\\missing.dat", LWK_GENERIC_READ, 0, LWK_DISP_OPEN, 0,
        &status);
    CHECK(status == STATUS_OBJECT_NAME_NOT_FOUND && api_handle(&missing) == 0,
          "ZwOpenFile-style open on a missing file fails");
    CHECK(((uint64_t*)missing.handle.host_ptr)[0] == 0, "handle is published as NULL");

    api_create created = open_file(
        "\\??\\C:\\api\\file.dat",
        LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
        LWK_DISP_OPEN_IF, 0, &status);
    CHECK(status == STATUS_SUCCESS, "FILE_OPEN_IF succeeds");
    CHECK(((uint64_t*)created.handle.host_ptr)[0] != 0, "handle published");
    /* Information is written into the same IO_STATUS_BLOCK used by the call. */
    {
        static api_create create;
        memset(&create, 0, sizeof(create));
        CHECK(api_prepare(&create, "\\??\\C:\\api\\file2.dat") == 0,
              "second create prepared");
        CHECK(api_create_file(&create, LWK_GENERIC_READ | LWK_GENERIC_WRITE,
                              0, LWK_DISP_OPEN_IF, 0) == STATUS_SUCCESS,
              "second create succeeds");
        CHECK(api_information(&create) == LWK_FILE_INFO_CREATED,
              "Information=FILE_CREATED");
        CHECK(ZwClose((void*)(uintptr_t)api_handle(&create)) == 0,
              "close the second file");
    }

    /* Scenario 2: persist content through a close/reopen. */
    memcpy(buffer.host_ptr, "ABCDEFGH", 8);
    uint64_t written = api_write(api_handle(&created), buffer.guest_va, 8, 0,
                                 &status);
    CHECK(status == STATUS_SUCCESS && written == 8, "write 8 bytes");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&created)) == 0,
          "close after write");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&created)) ==
          STATUS_INVALID_HANDLE, "double close is not idempotent");

    api_create reopened = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "reopen succeeds");
    uint64_t info = 0;
    uint64_t actual = api_read(api_handle(&reopened), buffer.guest_va, 8, 0,
                               &status, &info);
    CHECK(status == STATUS_SUCCESS && actual == 8 &&
          memcmp(buffer.host_ptr, "ABCDEFGH", 8) == 0,
          "content survives close");
    CHECK(info == 8, "Information is the transferred byte count");

    /* Scenario 3: offset write and read. */
    memcpy(buffer.host_ptr, "12", 2);
    CHECK(api_write(api_handle(&reopened), buffer.guest_va, 2, 3, &status) == 2 &&
          status == STATUS_SUCCESS, "write at offset 3");
    memset(buffer.host_ptr, 0, 16);
    actual = api_read(api_handle(&reopened), buffer.guest_va, 8, 0, &status,
                      &info);
    CHECK(actual == 8 && memcmp(buffer.host_ptr, "ABC12FGH", 8) == 0,
          "offset write is visible");

    /* Scenario 4: two handles with independent positions (synchronous I/O). */
    api_create second = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "second handle opens");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&reopened)) == 0,
          "close the first handle");
    LWK_GUEST_OBJECT offset_none;
    LWK_GUEST_OBJECT io_status;
    /* The reopened handle was opened without synchronous I/O, so NULL
     * ByteOffset must be rejected instead of inventing a cursor. */
    CHECK(lwk_guest_kernel_alloc(16, 8, "api.io_status", &io_status) == 0,
          "status block for cursor test");
    CHECK(lwk_guest_kernel_alloc(1, 1, "api.dummy", &offset_none) == 0,
          "dummy object");
    status = ZwReadFile((void*)(uintptr_t)api_handle(&second), NULL, NULL, NULL,
                        (void*)(uintptr_t)io_status.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 4, NULL, NULL);
    CHECK(status == STATUS_INVALID_PARAMETER,
          "NULL ByteOffset without synchronous I/O is rejected");

    /* Scenario 4b: a synchronous handle advances its own position. */
    api_create sync_handle = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ | LWK_SYNCHRONIZE,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN,
        LWK_FILE_SYNCHRONOUS_IO_NONALERT, &status);
    CHECK(status == STATUS_SUCCESS, "synchronous handle opens");
    LWK_GUEST_OBJECT cursor_io;
    CHECK(lwk_guest_kernel_alloc(16, 8, "api.cursor_io", &cursor_io) == 0,
          "cursor status block");
    memset(buffer.host_ptr, 0, 16);
    status = ZwReadFile((void*)(uintptr_t)api_handle(&sync_handle), NULL, NULL,
                        NULL, (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 3, NULL, NULL);
    CHECK(status == STATUS_SUCCESS && ((uint64_t*)cursor_io.host_ptr)[1] == 3,
          "first cursor read transfers 3 bytes");
    CHECK(memcmp(buffer.host_ptr, "ABC", 3) == 0, "first cursor read data");
    status = ZwReadFile((void*)(uintptr_t)api_handle(&sync_handle), NULL, NULL,
                        NULL, (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 2, NULL, NULL);
    CHECK(status == STATUS_SUCCESS && ((uint64_t*)cursor_io.host_ptr)[1] == 2,
          "second cursor read transfers 2 bytes");
    CHECK(memcmp(buffer.host_ptr, "12", 2) == 0, "second cursor read data");
    LWK_GUEST_OBJECT position;
    CHECK(lwk_guest_kernel_alloc(8, 8, "api.position", &position) == 0,
          "position buffer");
    CHECK(api_query(api_handle(&sync_handle), LWK_FILE_POSITION_INFORMATION,
                    &position, &status) == 8 && status == STATUS_SUCCESS &&
          *(uint64_t*)position.host_ptr == 5,
          "file position advanced to 5");

    /* A zero-length read is legal and transfers nothing. */
    status = ZwReadFile((void*)(uintptr_t)api_handle(&sync_handle), NULL, NULL,
                        NULL, (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)buffer.guest_va, 0, NULL, NULL);
    CHECK(status == STATUS_SUCCESS && ((uint64_t*)cursor_io.host_ptr)[1] == 0,
          "zero-length read succeeds with zero bytes");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&sync_handle)) == 0,
          "close the synchronous handle");

    /* A guest buffer that only partly fits its region must be refused before
     * any copy happens. */
    static uint8_t partial_backing[8];
    memset(partial_backing, 0x7E, sizeof(partial_backing));
    uint64_t partial_guest = 0xFFFF900001200000ull;
    CHECK(lwk_address_space_register(partial_guest, partial_backing,
                                     sizeof(partial_backing),
                                     LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                     LWK_REGION_BUFFER, 0, NULL) == 0,
          "partial guest region registered");
    LWK_GUEST_OBJECT partial_offset;
    CHECK(lwk_guest_kernel_alloc(8, 8, "api.partial_offset",
                                 &partial_offset) == 0,
          "partial offset object");
    *(int64_t*)partial_offset.host_ptr = 0;
    status = ZwReadFile((void*)(uintptr_t)api_handle(&second), NULL, NULL, NULL,
                        (void*)(uintptr_t)cursor_io.guest_va,
                        (void*)(uintptr_t)(partial_guest + 4), 8,
                        (void*)(uintptr_t)partial_offset.guest_va, NULL);
    CHECK(status == STATUS_INVALID_USER_BUFFER,
          "buffer crossing the region end is rejected");
    for (size_t i = 0; i < sizeof(partial_backing); ++i)
        CHECK(partial_backing[i] == 0x7E, "partial region was not written");

    /* Scenario 5: sharing violation. */
    api_create exclusive = open_file(
        "\\??\\C:\\api\\share.dat", LWK_GENERIC_READ, 0, LWK_DISP_OPEN_IF, 0,
        &status);
    CHECK(status == STATUS_SUCCESS, "exclusive open");
    api_create conflicting = open_file(
        "\\??\\C:\\api\\share.dat", LWK_GENERIC_READ, LWK_FILE_SHARE_READ,
        LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SHARING_VIOLATION &&
          api_handle(&conflicting) == 0, "sharing violation");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&exclusive)) == 0,
          "close the exclusive handle");

    CHECK(ZwClose((void*)(uintptr_t)api_handle(&second)) == 0,
          "close the second handle before the error cases");

    /* Scenario 6: real errors. */
    CHECK(ZwReadFile((void*)0xDEAD, NULL, NULL, NULL,
                     (void*)(uintptr_t)io_status.guest_va,
                     (void*)(uintptr_t)buffer.guest_va, 4, NULL, NULL) ==
          STATUS_INVALID_HANDLE, "invalid handle");
    CHECK((uint32_t)((uint64_t*)io_status.host_ptr)[0] ==
          (uint32_t)STATUS_INVALID_HANDLE,
          "invalid handle status is published");

    api_create write_only = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_WRITE, 0, LWK_DISP_OPEN,
        LWK_FILE_SYNCHRONOUS_IO_NONALERT, &status);
    CHECK(status == STATUS_SUCCESS, "write-only open");
    CHECK(ZwReadFile((void*)(uintptr_t)api_handle(&write_only), NULL, NULL,
                     NULL, (void*)(uintptr_t)io_status.guest_va,
                     (void*)(uintptr_t)buffer.guest_va, 4, NULL, NULL) ==
          STATUS_ACCESS_DENIED, "read without read access");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&write_only)) == 0,
          "close write-only");

    /* A read-only guest destination must fail before copying. */
    static uint8_t read_only_backing[16];
    memset(read_only_backing, 0x5A, sizeof(read_only_backing));
    uint64_t read_only_guest = 0xFFFF900001100000ull;
    CHECK(lwk_address_space_register(read_only_guest, read_only_backing,
                                     sizeof(read_only_backing),
                                     LWK_REGION_PERM_READ, LWK_REGION_BUFFER,
                                     0, NULL) == 0,
          "read-only guest buffer registered");
    api_create reader = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "reader opens");
    LWK_GUEST_OBJECT byte_offset;
    CHECK(lwk_guest_kernel_alloc(8, 8, "api.byte_offset", &byte_offset) == 0,
          "byte offset object");
    *(int64_t*)byte_offset.host_ptr = 0;
    CHECK(ZwReadFile((void*)(uintptr_t)api_handle(&reader), NULL, NULL, NULL,
                     (void*)(uintptr_t)io_status.guest_va,
                     (void*)(uintptr_t)read_only_guest, 4,
                     (void*)(uintptr_t)byte_offset.guest_va, NULL) ==
          STATUS_INVALID_USER_BUFFER, "read-only guest destination rejected");
    for (size_t i = 0; i < sizeof(read_only_backing); ++i)
        CHECK(read_only_backing[i] == 0x5A, "guest buffer was not written");
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&reader)) == 0, "close reader");

    /* Scenario 7: query through guest structures. */
    LWK_GUEST_OBJECT query_buffer;
    CHECK(lwk_guest_kernel_alloc(0x100, 8, "api.query", &query_buffer) == 0,
          "query buffer");
    api_create queried = open_file(
        "\\??\\C:\\api\\file.dat", LWK_GENERIC_READ,
        LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &status);
    CHECK(status == STATUS_SUCCESS, "query open");
    uint64_t queried_written = api_query(api_handle(&queried),
                                         LWK_FILE_STANDARD_INFORMATION,
                                         &query_buffer, &status);
    CHECK(status == STATUS_SUCCESS && queried_written == 24, "standard query");
    CHECK(*(uint64_t*)((uint8_t*)query_buffer.host_ptr + 0x08) == 8,
          "EndOfFile is the real size");
    queried_written = api_query(api_handle(&queried), LWK_FILE_NAME_INFORMATION,
                                &query_buffer, &status);
    CHECK(status == STATUS_SUCCESS, "name query");
    {
        uint32_t bytes = *(uint32_t*)query_buffer.host_ptr;
        CHECK(bytes == strlen("\\??\\C:\\api\\file.dat") * 2,
              "file name length");
        const char* expected_name = "\\??\\C:\\api\\file.dat";
        uint16_t expected_units[64];
        for (uint32_t i = 0; i < bytes / 2; ++i)
            expected_units[i] = (uint16_t)(unsigned char)expected_name[i];
        CHECK(memcmp((uint8_t*)query_buffer.host_ptr + 4, expected_units,
                     bytes) == 0, "file name text");
    }
    CHECK(api_query(api_handle(&queried), 999, &query_buffer, &status) == 0 &&
          status == STATUS_INVALID_INFO_CLASS, "unknown info class");
    {
        LWK_GUEST_OBJECT object_out, returned_length;
        CHECK(lwk_guest_kernel_alloc(8, 8, "api.file_object", &object_out) == 0 &&
              lwk_guest_kernel_alloc(4, 4, "api.returned_length",
                                     &returned_length) == 0,
              "IoQueryFileInformation buffers");
        status = ObReferenceObjectByHandle(
            (void*)(uintptr_t)api_handle(&queried), 0, NULL, 0,
            (void**)(uintptr_t)object_out.guest_va, NULL);
        CHECK(status == STATUS_SUCCESS,
              "ObReferenceObjectByHandle for file object");
        void* file_object = *(void**)object_out.host_ptr;
        memset(query_buffer.host_ptr, 0, query_buffer.size);
        status = IoQueryFileInformation(
            file_object, LWK_FILE_STANDARD_INFORMATION,
            sizeof(uint64_t) * 3, (void*)(uintptr_t)query_buffer.guest_va,
            (ULONG*)(uintptr_t)returned_length.guest_va);
        CHECK(status == STATUS_SUCCESS &&
              *(uint32_t*)returned_length.host_ptr == 24 &&
              *(uint64_t*)((uint8_t*)query_buffer.host_ptr + 0x08) == 8,
              "IoQueryFileInformation(FileStandardInformation) layout");
        ObfDereferenceObject(file_object);
    }
    CHECK(ZwClose((void*)(uintptr_t)api_handle(&queried)) == 0, "close queried");

    if (failures) {
        fprintf(stderr, "file-api: %d failure(s)\n", failures);
        return 1;
    }
    printf("file-api=ok create/open/close persistence offsets share errors "
           "guest-structures query\n");
    return 0;
}
