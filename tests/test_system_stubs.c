#include "nt/system_stubs.h"
#include "nt/ntdef.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    int failures = 0;
    NTSTATUS status;
    ULONG ReturnLength;

    /* Test 1: SystemBasicInformation with valid buffer returns STATUS_SUCCESS */
    {
        SYSTEM_BASIC_INFORMATION_LWK info;
        memset(&info, 0, sizeof(info));
        ReturnLength = 0;
        status = ZwQuerySystemInformation(SystemBasicInformation, &info, sizeof(info), &ReturnLength);
        if (status != (NTSTATUS)STATUS_SUCCESS) {
            printf("FAIL: SystemBasicInformation status: 0x%lx\n", (long)status);
            failures++;
        }
    }

    /* Test 2: SystemBasicInformation fills ReturnLength */
    {
        SYSTEM_BASIC_INFORMATION_LWK info;
        ReturnLength = 0;
        ZwQuerySystemInformation(SystemBasicInformation, &info, sizeof(info), &ReturnLength);
        if (ReturnLength != sizeof(SYSTEM_BASIC_INFORMATION_LWK)) {
            printf("FAIL: SystemBasicInformation ReturnLength: %lu\n", (unsigned long)ReturnLength);
            failures++;
        }
    }

    /* Test 3: SystemBasicInformation with small buffer returns STATUS_INFO_LENGTH_MISMATCH */
    {
        ULONG small;
        ReturnLength = 0;
        status = ZwQuerySystemInformation(SystemBasicInformation, &small, 4, &ReturnLength);
        if (status != (NTSTATUS)STATUS_INFO_LENGTH_MISMATCH) {
            printf("FAIL: small buffer status: 0x%lx\n", (long)status);
            failures++;
        }
    }

    /* Test 4: SystemBasicInformation fills PageSize = 4096 */
    {
        SYSTEM_BASIC_INFORMATION_LWK info;
        ZwQuerySystemInformation(SystemBasicInformation, &info, sizeof(info), NULL);
        if (info.PageSize != 4096) {
            printf("FAIL: PageSize: %lu\n", (unsigned long)info.PageSize);
            failures++;
        }
    }

    /* Test 5: SystemBasicInformation fills NumberOfProcessors > 0 */
    {
        SYSTEM_BASIC_INFORMATION_LWK info;
        ZwQuerySystemInformation(SystemBasicInformation, &info, sizeof(info), NULL);
        if (info.NumberOfProcessors == 0) {
            printf("FAIL: NumberOfProcessors is 0\n");
            failures++;
        }
    }

    /* Test 6: SystemBasicInformation fills ActiveProcessorsAffinityMask */
    {
        SYSTEM_BASIC_INFORMATION_LWK info;
        ZwQuerySystemInformation(SystemBasicInformation, &info, sizeof(info), NULL);
        if (info.ActiveProcessorsAffinityMask == 0) {
            printf("FAIL: ActiveProcessorsAffinityMask is 0\n");
            failures++;
        }
    }

    /* Test 7: SystemProcessorInformation returns STATUS_SUCCESS */
    {
        SYSTEM_PROCESSOR_INFORMATION_LWK info;
        memset(&info, 0, sizeof(info));
        status = ZwQuerySystemInformation(SystemProcessorInformation, &info, sizeof(info), NULL);
        if (status != (NTSTATUS)STATUS_SUCCESS) {
            printf("FAIL: SystemProcessorInformation status: 0x%lx\n", (long)status);
            failures++;
        }
    }

    /* Test 8: SystemProcessorInformation fills ProcessorArchitecture = 9 (AMD64) */
    {
        SYSTEM_PROCESSOR_INFORMATION_LWK info;
        ZwQuerySystemInformation(SystemProcessorInformation, &info, sizeof(info), NULL);
        if (info.ProcessorArchitecture != 9) {
            printf("FAIL: ProcessorArchitecture: %u\n", (unsigned)info.ProcessorArchitecture);
            failures++;
        }
    }

    /* Test 9: SystemTimeOfDayInformation returns STATUS_SUCCESS */
    {
        SYSTEM_TIME_OF_DAY_INFORMATION_LWK info;
        memset(&info, 0, sizeof(info));
        status = ZwQuerySystemInformation(SystemTimeOfDayInformation, &info, sizeof(info), NULL);
        if (status != (NTSTATUS)STATUS_SUCCESS) {
            printf("FAIL: SystemTimeOfDayInformation status: 0x%lx\n", (long)status);
            failures++;
        }
    }

    /* Test 10: SystemTimeOfDayInformation fills CurrentTime non-zero */
    {
        SYSTEM_TIME_OF_DAY_INFORMATION_LWK info;
        ZwQuerySystemInformation(SystemTimeOfDayInformation, &info, sizeof(info), NULL);
        if (info.CurrentTime.QuadPart == 0) {
            printf("FAIL: CurrentTime is 0\n");
            failures++;
        }
    }

    /* Test 11: SystemTimeOfDayInformation fills BootTime non-zero */
    {
        SYSTEM_TIME_OF_DAY_INFORMATION_LWK info;
        ZwQuerySystemInformation(SystemTimeOfDayInformation, &info, sizeof(info), NULL);
        if (info.BootTime.QuadPart == 0) {
            printf("FAIL: BootTime is 0\n");
            failures++;
        }
    }

    /* Test 12: SystemTimeOfDayInformation BootTime < CurrentTime */
    {
        SYSTEM_TIME_OF_DAY_INFORMATION_LWK info;
        ZwQuerySystemInformation(SystemTimeOfDayInformation, &info, sizeof(info), NULL);
        if (info.BootTime.QuadPart >= info.CurrentTime.QuadPart) {
            printf("FAIL: BootTime not before CurrentTime\n");
            failures++;
        }
    }

    /* Test 13: Unknown class returns STATUS_INVALID_INFO_CLASS */
    {
        ReturnLength = 0;
        status = ZwQuerySystemInformation(999, NULL, 0, &ReturnLength);
        if (status != (NTSTATUS)STATUS_INVALID_INFO_CLASS) {
            printf("FAIL: unknown class status: 0x%lx\n", (long)status);
            failures++;
        }
    }

    /* Test 14: SystemInformation NULL returns STATUS_INFO_LENGTH_MISMATCH */
    {
        ReturnLength = 0;
        status = ZwQuerySystemInformation(SystemBasicInformation, NULL, 0, &ReturnLength);
        if (status != (NTSTATUS)STATUS_INFO_LENGTH_MISMATCH) {
            printf("FAIL: NULL buffer status: 0x%lx\n", (long)status);
            failures++;
        }
    }

    /* Test 15: ReturnLength NULL does not crash */
    {
        SYSTEM_BASIC_INFORMATION_LWK info;
        status = ZwQuerySystemInformation(SystemBasicInformation, &info, sizeof(info), NULL);
        if (status != (NTSTATUS)STATUS_SUCCESS) {
            printf("FAIL: ReturnLength=NULL status: 0x%lx\n", (long)status);
            failures++;
        }
    }

    /* Test 16: Second call with same buffer returns consistent data */
    {
        SYSTEM_BASIC_INFORMATION_LWK info1, info2;
        ZwQuerySystemInformation(SystemBasicInformation, &info1, sizeof(info1), NULL);
        ZwQuerySystemInformation(SystemBasicInformation, &info2, sizeof(info2), NULL);
        if (info1.PageSize != info2.PageSize) {
            printf("FAIL: inconsistent PageSize\n");
            failures++;
        }
    }

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}
