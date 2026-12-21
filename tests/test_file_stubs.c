#include "nt/file_stubs.h"
#include "driver/log.h"
#include <stdio.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    NTSTATUS s;

    s = ZwClose(NULL);
    if (s != (NTSTATUS)STATUS_INVALID_HANDLE) { printf("FAIL: ZwClose(NULL) expected INVALID_HANDLE got 0x%08X\n", s); return 1; }

    s = ZwClose((void*)0xDEAD);
    if (s != (NTSTATUS)STATUS_INVALID_HANDLE) { printf("FAIL: ZwClose(0xDEAD) expected INVALID_HANDLE got 0x%08X\n", s); return 1; }

    IO_STATUS_BLOCK iosb = { 0 };
    s = ZwFlushBuffersFile((void*)1, &iosb);
    if (s != (NTSTATUS)STATUS_INVALID_HANDLE) { printf("FAIL: ZwFlushBuffersFile expected INVALID_HANDLE got 0x%08X\n", s); return 1; }

    s = ZwReadFile(NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    if (s != (NTSTATUS)STATUS_INVALID_HANDLE) { printf("FAIL: ZwReadFile(NULL) expected INVALID_HANDLE got 0x%08X\n", s); return 1; }

    s = ZwWriteFile(NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    if (s != (NTSTATUS)STATUS_INVALID_HANDLE) { printf("FAIL: ZwWriteFile(NULL) expected INVALID_HANDLE got 0x%08X\n", s); return 1; }

    printf("PASS\n");
    return 0;
}
