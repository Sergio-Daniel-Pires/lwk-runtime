#include "nt/file_stubs.h"
#include "driver/log.h"
#include <stdio.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    NTSTATUS s;

    s = ZwClose(NULL);
    if (s != (NTSTATUS)STATUS_INVALID_PARAMETER) { printf("FAIL: ZwClose(NULL) expected INVALID_PARAMETER got 0x%08X\n", s); return 1; }

    s = ZwClose((void*)0xDEAD);
    if (s != (NTSTATUS)STATUS_SUCCESS) { printf("FAIL: ZwClose(0xDEAD) expected SUCCESS got 0x%08X\n", s); return 1; }

    IO_STATUS_BLOCK iosb = { 0 };
    s = ZwFlushBuffersFile((void*)1, &iosb);
    if (s != (NTSTATUS)STATUS_SUCCESS) { printf("FAIL: ZwFlushBuffersFile expected SUCCESS got 0x%08X\n", s); return 1; }

    s = ZwReadFile(NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    if (s != (NTSTATUS)STATUS_SUCCESS) { printf("FAIL: ZwReadFile(NULL) expected SUCCESS got 0x%08X\n", s); return 1; }

    s = ZwWriteFile(NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    if (s != (NTSTATUS)STATUS_SUCCESS) { printf("FAIL: ZwWriteFile(NULL) expected SUCCESS got 0x%08X\n", s); return 1; }

    printf("PASS\n");
    return 0;
}
