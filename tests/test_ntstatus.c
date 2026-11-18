#include "nt/nt_file_defs.h"
#include "nt/ntstatus_decode.h"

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

static void expect_name(NTSTATUS status, const char* name) {
    const char* got = ntstatus_to_string(status);
    if (strcmp(got, name) != 0) {
        fprintf(stderr, "FAIL: 0x%08X decoded as '%s' want '%s'\n",
                (unsigned)status, got, name);
        ++failures;
    }
}

int main(void) {
    /* Documented value.  0xC000007F is STATUS_DISK_FULL, not
     * STATUS_PROCEDURE_NOT_FOUND; the two were conflated in ntdef.h. */
    CHECK((uint32_t)STATUS_PROCEDURE_NOT_FOUND == 0xC000007Au,
          "STATUS_PROCEDURE_NOT_FOUND is 0xC000007A");
    CHECK((uint32_t)STATUS_DISK_FULL == 0xC000007Fu,
          "STATUS_DISK_FULL is 0xC000007F");
    CHECK((uint32_t)STATUS_PROCEDURE_NOT_FOUND !=
          (uint32_t)STATUS_DISK_FULL,
          "the two codes are distinct");

    expect_name(STATUS_PROCEDURE_NOT_FOUND, "STATUS_PROCEDURE_NOT_FOUND");
    expect_name(STATUS_DISK_FULL, "STATUS_DISK_FULL");
    expect_name(STATUS_END_OF_FILE, "STATUS_END_OF_FILE");
    expect_name(STATUS_SHARING_VIOLATION, "STATUS_SHARING_VIOLATION");
    expect_name(STATUS_OBJECT_NAME_NOT_FOUND, "STATUS_OBJECT_NAME_NOT_FOUND");
    expect_name(STATUS_OBJECT_NAME_COLLISION, "STATUS_OBJECT_NAME_COLLISION");
    expect_name(STATUS_OBJECT_PATH_NOT_FOUND, "STATUS_OBJECT_PATH_NOT_FOUND");
    expect_name(STATUS_FILE_IS_A_DIRECTORY, "STATUS_FILE_IS_A_DIRECTORY");
    expect_name(STATUS_NOT_A_DIRECTORY, "STATUS_NOT_A_DIRECTORY");
    expect_name(STATUS_MEDIA_WRITE_PROTECTED, "STATUS_MEDIA_WRITE_PROTECTED");
    expect_name(STATUS_INVALID_INFO_CLASS, "STATUS_INVALID_INFO_CLASS");
    expect_name(STATUS_INFO_LENGTH_MISMATCH, "STATUS_INFO_LENGTH_MISMATCH");
    expect_name(STATUS_INVALID_USER_BUFFER, "STATUS_INVALID_USER_BUFFER");
    expect_name((NTSTATUS)0x12345678, "STATUS_UNKNOWN");

    if (failures) {
        fprintf(stderr, "ntstatus: %d failure(s)\n", failures);
        return 1;
    }
    printf("ntstatus=ok procedure_not_found=0xC000007A disk_full=0xC000007F "
           "fs-codes=named\n");
    return 0;
}
