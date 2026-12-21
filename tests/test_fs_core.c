#include "nt/fs_core.h"
#include "nt/object_manager.h"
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

static uint64_t g_handle_serial;

static NTSTATUS open_file(const char* text, uint32_t access, uint32_t share,
                          uint32_t disposition, uint32_t options,
                          LWK_FS_OPEN_RESULT* result) {
    LWK_NT_PATH path;
    NTSTATUS status = lwk_nt_path_from_utf8(text, &path);
    if (!NT_SUCCESS(status)) return status;
    LWK_RESOLVED_PATH resolved;
    status = lwk_nt_path_resolve(&path, NULL, 0, &resolved);
    lwk_nt_path_free(&path);
    if (!NT_SUCCESS(status)) return status;
    LWK_FS_OPEN_REQUEST request;
    memset(&request, 0, sizeof(request));
    request.path = &resolved;
    request.desired_access = access;
    request.share_access = share;
    request.disposition = disposition;
    request.create_options = options;
    request.case_insensitive = 1;
    status = lwk_fs_open(&request, result);
    lwk_nt_resolved_free(&resolved);
    return status;
}

static void reset_fs(void) {
    lwk_fs_reset();
    lwk_object_manager_init();
    ++g_handle_serial;
}

static void write_bytes(LWK_FILE_OPEN* open, uint64_t offset,
                        const char* text) {
    size_t actual = 0;
    NTSTATUS status = lwk_fs_write(open, offset, text, strlen(text), &actual, 0);
    CHECK(NT_SUCCESS(status) && actual == strlen(text), "write_bytes");
}

static void read_expect(LWK_FILE_OPEN* open, uint64_t offset, size_t length,
                        const char* expected, NTSTATUS expected_status,
                        const char* label) {
    uint8_t buffer[256];
    memset(buffer, 0xCC, sizeof(buffer));
    size_t actual = 0;
    NTSTATUS status = lwk_fs_read(open, offset, buffer, length, &actual);
    if (status != expected_status) {
        fprintf(stderr, "FAIL: %s status=0x%08X want=0x%08X\n", label,
                (unsigned)status, (unsigned)expected_status);
        ++failures;
        return;
    }
    if (NT_SUCCESS(status) && expected) {
        size_t expected_length = strlen(expected);
        if (actual != expected_length ||
            memcmp(buffer, expected, expected_length) != 0) {
            fprintf(stderr, "FAIL: %s bytes actual=%zu\n", label, actual);
            ++failures;
        }
    }
}

int main(void) {
    NTSTATUS status = 0;
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();

    /* Dispositions. */
    reset_fs();
    LWK_FS_OPEN_RESULT result;
    CHECK(open_file("\\??\\C:\\d.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE,
                    0, LWK_DISP_OPEN, 0, &result) == STATUS_OBJECT_NAME_NOT_FOUND,
          "FILE_OPEN on a missing file fails");
    CHECK(open_file("\\??\\C:\\d.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE,
                    LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE,
                    LWK_DISP_OPEN_IF, 0, &result) == STATUS_SUCCESS &&
          result.information == LWK_FILE_INFO_CREATED,
          "FILE_OPEN_IF creates");
    LWK_FILE_OPEN* created = result.open;
    CHECK(lwk_fs_node_size(created->node) == 0, "created file is empty");
    lwk_fs_close(created);
    lwk_fs_release(created);

    CHECK(open_file("\\??\\C:\\d.dat", LWK_GENERIC_READ,
                    LWK_FILE_SHARE_READ, LWK_DISP_OPEN, 0, &result) ==
          STATUS_SUCCESS && result.information == LWK_FILE_INFO_OPENED,
          "FILE_OPEN opens an existing file");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);

    status = open_file("\\??\\C:\\d.dat", LWK_GENERIC_READ, 0, LWK_DISP_CREATE, 0,
                    &result);
    CHECK(status == STATUS_OBJECT_NAME_COLLISION,
          "FILE_CREATE on an existing file fails");

    /* Truncating needs write access: a read-only open must not discard data. */
    CHECK(open_file("\\??\\C:\\d.dat", LWK_GENERIC_READ, 0,
                    LWK_DISP_OVERWRITE_IF, 0, &result) == STATUS_ACCESS_DENIED,
          "FILE_OVERWRITE_IF with read access is denied");
    CHECK(open_file("\\??\\C:\\missing.dat", LWK_GENERIC_READ, 0,
                    LWK_DISP_OVERWRITE, 0, &result) ==
          STATUS_OBJECT_NAME_NOT_FOUND, "FILE_OVERWRITE on missing fails");
    status = open_file("\\??\\C:\\d.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_OVERWRITE, 0, &result);
    CHECK(status == STATUS_SUCCESS &&
          result.information == LWK_FILE_INFO_OVERWRITTEN,
          "FILE_OVERWRITE truncates");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    CHECK(open_file("\\??\\C:\\s.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_SUPERSEDE, 0, &result) == STATUS_SUCCESS &&
          result.information == LWK_FILE_INFO_CREATED,
          "FILE_SUPERSEDE creates");

    /* Persistence and offsets. */
    reset_fs();
    CHECK(open_file("\\??\\C:\\p.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_OPEN_IF, 0, &result) == STATUS_SUCCESS,
          "persistence open");
    write_bytes(result.open, 0, "ABCDEFGH");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    CHECK(open_file("\\??\\C:\\p.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE,
                    LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE,
                    LWK_DISP_OPEN, 0, &result) == STATUS_SUCCESS,
          "reopen for persistence");
    read_expect(result.open, 0, 8, "ABCDEFGH", STATUS_SUCCESS,
                "content survives close");
    write_bytes(result.open, 3, "12");
    read_expect(result.open, 0, 8, "ABC12FGH", STATUS_SUCCESS,
                "offset write overwrites in place");

    /* Two handles, independent positions. */
    LWK_FS_OPEN_RESULT second;
    CHECK(open_file("\\??\\C:\\p.dat", LWK_GENERIC_READ,
                    LWK_FILE_SHARE_READ | LWK_FILE_SHARE_WRITE,
                    LWK_DISP_OPEN, LWK_FILE_SYNCHRONOUS_IO_NONALERT, &second) ==
          STATUS_SUCCESS, "second handle opens");
    uint8_t small[8];
    size_t actual = 0;
    CHECK(lwk_fs_read(result.open, 0, small, 3, &actual) == STATUS_SUCCESS &&
          actual == 3, "first handle reads 3");
    result.open->current_offset = 3;
    CHECK(lwk_fs_read(second.open, 0, small, 2, &actual) == STATUS_SUCCESS &&
          actual == 2, "second handle reads 2");
    second.open->current_offset = 2;
    uint8_t position[8];
    size_t written = 0;
    CHECK(lwk_fs_query(result.open, LWK_FILE_POSITION_INFORMATION, position,
                       sizeof(position), &written) == STATUS_SUCCESS &&
          *(uint64_t*)position == 3, "first position is 3");
    CHECK(lwk_fs_query(second.open, LWK_FILE_POSITION_INFORMATION, position,
                       sizeof(position), &written) == STATUS_SUCCESS &&
          *(uint64_t*)position == 2, "second position is 2");
    lwk_fs_close(second.open);
    lwk_fs_release(second.open);

    /* Share violation. */
    reset_fs();
    LWK_FS_OPEN_RESULT exclusive;
    CHECK(open_file("\\??\\C:\\share.dat", LWK_GENERIC_READ, 0,
                    LWK_DISP_OPEN_IF, 0, &exclusive) == STATUS_SUCCESS,
          "exclusive open");
    CHECK(open_file("\\??\\C:\\share.dat", LWK_GENERIC_READ,
                    LWK_FILE_SHARE_READ, LWK_DISP_OPEN, 0, &result) ==
          STATUS_SHARING_VIOLATION, "share violation is reported");
    lwk_fs_close(exclusive.open);
    lwk_fs_release(exclusive.open);

    /* Share is checked in both directions: the access already granted to the
     * first open must be allowed by the new open's share mask. */
    reset_fs();
    CHECK(open_file("\\??\\C:\\share2.dat", LWK_GENERIC_READ,
                    LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN_IF, 0, &exclusive) ==
          STATUS_SUCCESS, "first open grants READ, shares only WRITE");
    CHECK(open_file("\\??\\C:\\share2.dat",
                    LWK_GENERIC_READ | LWK_GENERIC_WRITE,
                    LWK_FILE_SHARE_WRITE, LWK_DISP_OPEN, 0, &result) ==
          STATUS_SHARING_VIOLATION,
          "new share lacks READ for the access already granted");
    lwk_fs_close(exclusive.open);
    lwk_fs_release(exclusive.open);

    /* Access checks. */
    reset_fs();
    CHECK(open_file("\\??\\C:\\a.dat", LWK_GENERIC_READ, 0, LWK_DISP_OPEN_IF, 0,
                    &result) == STATUS_SUCCESS, "read-only open");
    actual = 0;
    CHECK(lwk_fs_write(result.open, 0, "x", 1, &actual, 0) ==
          STATUS_ACCESS_DENIED, "write without write access is denied");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    CHECK(open_file("\\??\\C:\\a.dat", LWK_GENERIC_WRITE, 0, LWK_DISP_OPEN, 0,
                    &result) == STATUS_SUCCESS, "write-only open");
    CHECK(lwk_fs_read(result.open, 0, small, 1, &actual) ==
          STATUS_ACCESS_DENIED, "read without read access is denied");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);

    /* EOF, zero length and holes. */
    reset_fs();
    CHECK(open_file("\\??\\C:\\e.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_OPEN_IF, 0, &result) == STATUS_SUCCESS,
          "eof open");
    write_bytes(result.open, 0, "0123456789");
    read_expect(result.open, 10, 4, NULL, STATUS_END_OF_FILE, "read at EOF");
    read_expect(result.open, 20, 4, NULL, STATUS_END_OF_FILE,
                "read beyond EOF");
    read_expect(result.open, 10, 0, NULL, STATUS_SUCCESS, "zero-length read");
    {
        size_t zero_actual = 99;
        CHECK(lwk_fs_read(result.open, 0, NULL, 0, &zero_actual) ==
              STATUS_SUCCESS && zero_actual == 0,
              "zero-length read accepts a NULL buffer");
    }
    write_bytes(result.open, 12, "XY");
    {
        uint8_t hole = 0;
        size_t hole_actual = 0;
        CHECK(lwk_fs_read(result.open, 10, &hole, 1, &hole_actual) ==
              STATUS_SUCCESS && hole == 0, "hole reads as zero");
        CHECK(lwk_fs_read(result.open, 12, &hole, 1, &hole_actual) ==
              STATUS_SUCCESS && hole == 'X', "data after the hole");
        CHECK(lwk_fs_node_size(result.open->node) == 14, "file extended");
    }
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);

    /* Append. */
    reset_fs();
    CHECK(open_file("\\??\\C:\\ap.dat",
                    LWK_GENERIC_READ | LWK_FILE_APPEND_DATA | LWK_SYNCHRONIZE,
                    LWK_FILE_SHARE_READ, LWK_DISP_OPEN_IF,
                    LWK_FILE_SYNCHRONOUS_IO_NONALERT, &result) == STATUS_SUCCESS,
          "append open");
    size_t appended = 0;
    CHECK(lwk_fs_write(result.open, 0, "AB", 2, &appended, 1) ==
          STATUS_SUCCESS && appended == 2, "append first");
    CHECK(lwk_fs_write(result.open, 0, "CD", 2, &appended, 1) ==
          STATUS_SUCCESS && appended == 2, "append second");
    read_expect(result.open, 0, 4, "ABCD", STATUS_SUCCESS, "append result");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);

    /* Query classes. */
    reset_fs();
    CHECK(open_file("\\??\\C:\\q.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_OPEN_IF, 0, &result) == STATUS_SUCCESS,
          "query open");
    write_bytes(result.open, 0, "0123456789");
    uint8_t standard[24];
    CHECK(lwk_fs_query(result.open, LWK_FILE_STANDARD_INFORMATION, standard,
                       sizeof(standard), &written) == STATUS_SUCCESS &&
          *(uint64_t*)(standard + 0x08) == 10 &&
          *(uint64_t*)(standard + 0x00) == 0x1000,
          "FileStandardInformation EndOfFile/AllocationSize");
    uint8_t name_info[128];
    CHECK(lwk_fs_query(result.open, LWK_FILE_NAME_INFORMATION, name_info,
                       sizeof(name_info), &written) == STATUS_SUCCESS,
          "FileNameInformation");
    CHECK(*(uint32_t*)name_info == strlen("\\??\\C:\\q.dat") * 2,
          "file name length is in bytes");
    {
        const char* expected_name = "\\??\\C:\\q.dat";
        uint16_t expected_units[32];
        size_t expected_chars = strlen(expected_name);
        for (size_t i = 0; i < expected_chars; ++i)
            expected_units[i] = (uint16_t)(unsigned char)expected_name[i];
        CHECK(memcmp(name_info + 4, expected_units,
                     expected_chars * sizeof(uint16_t)) == 0,
              "file name text");
    }
    {
        void* guest_object = lwk_fs_reference_object(result.open);
        uint8_t object_standard[24];
        size_t object_written = 0;
        CHECK(guest_object != NULL, "FS object reference exposes guest VA");
        CHECK(lwk_fs_query_object(guest_object, LWK_FILE_STANDARD_INFORMATION,
                                  object_standard, sizeof(object_standard),
                                  &object_written) == STATUS_SUCCESS &&
              object_written == sizeof(object_standard) &&
              *(uint64_t*)(object_standard + 0x08) == 10,
              "lwk_fs_query_object resolves the guest FILE_OBJECT");
        lwk_fs_dereference_object(guest_object);
    }
    uint8_t network[56];
    CHECK(lwk_fs_query(result.open, LWK_FILE_NETWORK_OPEN_INFORMATION, network,
                       sizeof(network), &written) == STATUS_SUCCESS,
          "FileNetworkOpenInformation");
    CHECK(lwk_fs_query(result.open, 999, network, sizeof(network), &written) ==
          STATUS_INVALID_INFO_CLASS, "unsupported class");
    CHECK(lwk_fs_query(result.open, LWK_FILE_STANDARD_INFORMATION, standard, 8,
                       &written) == STATUS_INFO_LENGTH_MISMATCH,
          "short buffer");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);

    /* Directories. */
    reset_fs();
    CHECK(open_file("\\??\\C:\\dir", LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_OPEN_IF, LWK_FILE_DIRECTORY_FILE, &result) ==
          STATUS_SUCCESS && result.open->node->is_directory,
          "directory created");
    uint64_t dir_handle = result.open->handle;
    const uint16_t* dir_units = NULL;
    size_t dir_chars = 0;
    CHECK(lwk_fs_directory_path(dir_handle, &dir_units, &dir_chars) ==
          STATUS_SUCCESS && dir_chars == strlen("\\??\\C:\\dir"),
          "directory path available for relative lookups");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    CHECK(open_file("\\??\\C:\\dir", LWK_GENERIC_READ, 0, LWK_DISP_OPEN, 0,
                    &result) == STATUS_SUCCESS,
          "directory opens without FILE_DIRECTORY_FILE");
    {
        uint8_t byte = 0;
        size_t dir_read = 0;
        CHECK(lwk_fs_read(result.open, 0, &byte, 1, &dir_read) ==
              STATUS_INVALID_DEVICE_REQUEST,
              "reading a directory is INVALID_DEVICE_REQUEST");
    }
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    CHECK(open_file("\\??\\C:\\dir", LWK_GENERIC_READ, 0, LWK_DISP_OPEN,
                    LWK_FILE_NON_DIRECTORY_FILE, &result) ==
          STATUS_FILE_IS_A_DIRECTORY, "FILE_NON_DIRECTORY_FILE on a directory");
    CHECK(open_file("\\??\\C:\\q.dat", LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_OPEN_IF, 0, &result) == STATUS_SUCCESS,
          "plain file for the directory check");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    CHECK(open_file("\\??\\C:\\q.dat", LWK_GENERIC_READ, 0, LWK_DISP_OPEN,
                    LWK_FILE_DIRECTORY_FILE, &result) ==
          STATUS_NOT_A_DIRECTORY, "FILE_DIRECTORY_FILE on a file");
    lwk_fs_reset();
    lwk_object_manager_init();

    /* Image backend is read-only and serves raw bytes. */
    reset_fs();
    static const uint8_t image[16] = {
        0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00
    };
    CHECK(lwk_fs_register_image_utf8("\\SystemRoot\\x.sys", image,
                                     sizeof(image)) == STATUS_SUCCESS,
          "image registered");
    CHECK(open_file("\\??\\C:\\Windows\\x.sys", LWK_GENERIC_READ, 0,
                    LWK_DISP_OPEN, 0, &result) == STATUS_SUCCESS,
          "image opens through the alias");
    read_expect(result.open, 2, 4, NULL, STATUS_SUCCESS, "image read");
    actual = 0;
    CHECK(lwk_fs_write(result.open, 0, "x", 1, &actual, 0) ==
          STATUS_ACCESS_DENIED, "read-only handle cannot write");
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    CHECK(open_file("\\??\\C:\\Windows\\x.sys",
                    LWK_GENERIC_READ | LWK_GENERIC_WRITE, 0,
                    LWK_DISP_OPEN, 0, &result) == STATUS_ACCESS_DENIED,
          "write access to a read-only image is denied at open");

    if (failures) {
        fprintf(stderr, "fs-core: %d failure(s)\n", failures);
        return 1;
    }
    printf("fs-core=ok dispositions=6 share=violation access=denied "
           "offset/EOF/hole/append query=5 lifetime=closed node-count=%zu\n",
           lwk_fs_node_count());
    return 0;
}
