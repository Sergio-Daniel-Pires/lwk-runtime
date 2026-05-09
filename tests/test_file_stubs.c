#include "nt/file_stubs.h"
#include "driver/log.h"
#include <stdio.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    NTSTATUS s;

    s = ZwClose(NULL);
    if (s != (NTSTATUS)STATUS_NOT_IMPLEMENTED) { printf("FAIL: ZwClose NULL\n"); return 1; }

    s = ZwClose((void*)0xDEAD);
    if (s != (NTSTATUS)STATUS_NOT_IMPLEMENTED) { printf("FAIL: ZwClose 0xDEAD\n"); return 1; }

    s = ZwFlushBuffersFile((void*)1);
    if (s != (NTSTATUS)STATUS_NOT_IMPLEMENTED) { printf("FAIL: ZwFlushBuffersFile\n"); return 1; }

    s = ZwReadFile(NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    if (s != (NTSTATUS)STATUS_NOT_IMPLEMENTED) { printf("FAIL: ZwReadFile\n"); return 1; }

    s = ZwWriteFile(NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    if (s != (NTSTATUS)STATUS_NOT_IMPLEMENTED) { printf("FAIL: ZwWriteFile\n"); return 1; }

    printf("PASS\n");
    return 0;
}
