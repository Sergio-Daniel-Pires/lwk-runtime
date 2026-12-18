#include "nt/system_stubs.h"
#include "nt/guest_module_registry.h"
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

    /* Test 17: SystemModuleInformationEx NULL probe reports the linked-list size */
    {
        lwk_guest_module_registry_reset();
        if (lwk_guest_module_register("test-module-a.sys", UINT64_C(0x140000000), 0x2000) != 0 ||
            lwk_guest_module_register("test-module-b.sys", UINT64_C(0xFFFFF80010000000), 0x4000) != 0) {
            printf("FAIL: register modules for SystemModuleInformationEx\n");
            failures++;
        }
        const size_t entry_size = sizeof(RTL_PROCESS_MODULE_INFORMATION_EX_LWK);
        const ULONG expected = (ULONG)(2 * entry_size + sizeof(uint16_t));
        ReturnLength = 0;
        status = ZwQuerySystemInformation(SystemModuleInformationEx, NULL, 0, &ReturnLength);
        if (status != (NTSTATUS)STATUS_INFO_LENGTH_MISMATCH) {
            printf("FAIL: SystemModuleInformationEx NULL status: 0x%lx\n", (long)status);
            failures++;
        }
        if (ReturnLength != expected || entry_size != 0x140) {
            printf("FAIL: SystemModuleInformationEx required: got %lu expected %lu entry=0x%zx\n",
                   (unsigned long)ReturnLength, (unsigned long)expected, entry_size);
            failures++;
        }

        /* Test 18: the full buffer is a chain of 0x140-byte entries + zero tail */
        uint8_t buffer[2 * sizeof(RTL_PROCESS_MODULE_INFORMATION_EX_LWK) + sizeof(uint16_t)];
        memset(buffer, 0xAA, sizeof(buffer));
        ULONG reported = 0;
        status = ZwQuerySystemInformation(SystemModuleInformationEx, buffer, sizeof(buffer), &reported);
        if (status != (NTSTATUS)STATUS_SUCCESS || reported != expected) {
            printf("FAIL: SystemModuleInformationEx full status=0x%lx reported=%lu\n",
                   (long)status, (unsigned long)reported);
            failures++;
        }
        const RTL_PROCESS_MODULE_INFORMATION_EX_LWK* entries =
            (const RTL_PROCESS_MODULE_INFORMATION_EX_LWK*)buffer;
        if (entries[0].NextOffset != entry_size ||
            entries[1].NextOffset != entry_size ||
            entries[0].BaseInfo.ImageBase != (void*)(uintptr_t)UINT64_C(0x140000000) ||
            entries[1].BaseInfo.ImageBase != (void*)(uintptr_t)UINT64_C(0xFFFFF80010000000) ||
            entries[1].BaseInfo.LoadOrderIndex != 1 ||
            strstr((const char*)entries[0].BaseInfo.FullPathName, "test-module-a.sys") == NULL ||
            *(const uint16_t*)(buffer + 2 * entry_size) != 0) {
            printf("FAIL: SystemModuleInformationEx chain contents\n");
            failures++;
        }

        /* Test 19: a short buffer writes no partial entry and still reports size */
        uint8_t small[8];
        memset(small, 0xCC, sizeof(small));
        ReturnLength = 0;
        status = ZwQuerySystemInformation(SystemModuleInformationEx, small, sizeof(small), &ReturnLength);
        if (status != (NTSTATUS)STATUS_INFO_LENGTH_MISMATCH ||
            ReturnLength != expected ||
            small[0] != 0xCC) {
            printf("FAIL: SystemModuleInformationEx short buffer\n");
            failures++;
        }
        lwk_guest_module_registry_reset();
    }

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}
