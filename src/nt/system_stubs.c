#include "nt/system_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "nt/data_exports.h"
#include "trace/trace_dfg.h"
#include "driver/log.h"

extern int g_dfg_enabled;
#include <string.h>
#include <time.h>
#include <stdio.h>

#define LWK_NT_MAJOR_VERSION 10
#define LWK_NT_MINOR_VERSION 0
#define LWK_NT_BUILD_NUMBER  19045
#define LWK_PROCESSOR_COUNT  4
#define LWK_PAGE_SIZE        4096

#define EPOCH_OFFSET_SECONDS 11644473600ULL
#define NS100_PER_SEC        10000000ULL

static int g_zqsi_call_count = 0;

static void fill_system_basic_information(SYSTEM_BASIC_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->PageSize = LWK_PAGE_SIZE;
    info->NumberOfPhysicalPages = 1024 * 1024;
    info->AllocationGranularity = 65536;
    info->MinimumUserModeAddress = 0x10000;
    info->MaximumUserModeAddress = 0x00007FFFFFFEFFFF;
    info->ActiveProcessorsAffinityMask = 0xF;
    info->NumberOfProcessors = LWK_PROCESSOR_COUNT;
}

static void fill_system_processor_information(SYSTEM_PROCESSOR_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->ProcessorArchitecture = 9;
    info->ProcessorLevel = 6;
    info->ProcessorRevision = 0;
    info->MaximumProcessors = LWK_PROCESSOR_COUNT;
    info->ProcessorFeatureBits = 0;
}

static void fill_system_time_of_day_information(SYSTEM_TIME_OF_DAY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);

    int64_t nt_now = ((int64_t)ts.tv_sec + (int64_t)EPOCH_OFFSET_SECONDS) * (int64_t)NS100_PER_SEC
                   + ts.tv_nsec / 100;

    info->CurrentTime.QuadPart = nt_now;
    info->BootTime.QuadPart = nt_now - (60LL * NS100_PER_SEC);
    info->TimeZoneBias.QuadPart = 0;
    info->TimeZoneId = 0;
    info->BootTimeBias = 0;
    info->SleepTimeBias = 0;
}

__attribute__((ms_abi))
NTSTATUS ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    void* SystemInformation,
    ULONG SystemInformationLength,
    ULONG* ReturnLength
) {
    void* caller = __builtin_return_address(0);

    g_zqsi_call_count++;

    const char* class_name = "?";
    switch (SystemInformationClass) {
        case SystemBasicInformation:      class_name = "SystemBasicInformation(0)"; break;
        case SystemProcessorInformation:   class_name = "SystemProcessorInformation(1)"; break;
        case SystemTimeOfDayInformation:   class_name = "SystemTimeOfDayInformation(3)"; break;
        case SystemModuleInformation:      class_name = "SystemModuleInformation(77)"; break;
        case SystemProcessInformation:     class_name = "SystemProcessInformation(5)"; break;
        default:                           class_name = "UNKNOWN"; break;
    }

    LOG_ERROR("=== ZwQuerySystemInformation TRACE ===");
    LOG_ERROR("  call=%d class=0x%lx name=%s caller=%p",
              g_zqsi_call_count, (unsigned long)SystemInformationClass,
              class_name, caller);
    LOG_ERROR("  buffer=%p buffer_length=%lu ReturnLength=%p",
              SystemInformation, (unsigned long)SystemInformationLength, (void*)ReturnLength);

    ULONG RequiredLength = 0;
    int known_class = 0;

    switch (SystemInformationClass) {
        case SystemBasicInformation:
            RequiredLength = sizeof(SYSTEM_BASIC_INFORMATION_LWK);
            known_class = 1;
            break;
        case SystemProcessorInformation:
            RequiredLength = sizeof(SYSTEM_PROCESSOR_INFORMATION_LWK);
            known_class = 1;
            break;
        case SystemTimeOfDayInformation:
            RequiredLength = sizeof(SYSTEM_TIME_OF_DAY_INFORMATION_LWK);
            known_class = 1;
            break;
        case SystemModuleInformation: {
            // Standard 2-call flow: ntoskrnl.exe + HAL.dll
            int num_modules = 3;
            RequiredLength = sizeof(uint32_t) + num_modules * sizeof(RTL_PROCESS_MODULE_INFORMATION_LWK);
            known_class = 1;
            break;
        }
        case SystemProcessInformation: {
            // Return minimal: just process count
            RequiredLength = 8;
            known_class = 1;
            break;
        }
        default:
            LOG_WARN("[ZwQuerySystemInformation] unknown class: %lu", (unsigned long)SystemInformationClass);
            if (ReturnLength) *ReturnLength = 0;
            LOG_ERROR("  status=STATUS_INVALID_INFO_CLASS");
            return STATUS_INVALID_INFO_CLASS;
    }

    if (ReturnLength) {
        *ReturnLength = RequiredLength;
        LOG_ERROR("  RequiredLength=%lu", (unsigned long)RequiredLength);
    } else {
        LOG_ERROR("  RequiredLength=%lu (ReturnLength=NULL)", (unsigned long)RequiredLength);
    }

    if (!SystemInformation || SystemInformationLength < RequiredLength) {
        LOG_ERROR("  status=STATUS_INFO_LENGTH_MISMATCH (need %lu, got %lu)",
                  (unsigned long)RequiredLength, (unsigned long)SystemInformationLength);
        return STATUS_INFO_LENGTH_MISMATCH;
    }

    switch (SystemInformationClass) {
        case SystemBasicInformation:
            fill_system_basic_information((SYSTEM_BASIC_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemProcessorInformation:
            fill_system_processor_information((SYSTEM_PROCESSOR_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemTimeOfDayInformation:
            fill_system_time_of_day_information((SYSTEM_TIME_OF_DAY_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemModuleInformation: {
            memset(SystemInformation, 0, RequiredLength);
            uint32_t* num_ptr = (uint32_t*)SystemInformation;
            *num_ptr = 3;
            RTL_PROCESS_MODULE_INFORMATION_LWK* mod = (RTL_PROCESS_MODULE_INFORMATION_LWK*)(num_ptr + 1);

            // Module 0: ntoskrnl.exe
            mod[0].ImageBase = (void*)0xFFFFF80000000000ULL;
            mod[0].ImageSize = 0x00A00000;
            mod[0].LoadOrderIndex = 0;
            mod[0].Flags = 0;
            strcpy((char*)mod[0].FullPathName, "\\SystemRoot\\system32\\ntoskrnl.exe");
            mod[0].OffsetToFileName = 24;

            // Module 1: HAL.dll
            mod[1].ImageBase = (void*)0xFFFFF80000A00000ULL;
            mod[1].ImageSize = 0x00080000;
            mod[1].LoadOrderIndex = 1;
            mod[1].Flags = 0;
            strcpy((char*)mod[1].FullPathName, "\\SystemRoot\\system32\\HAL.dll");
            mod[1].OffsetToFileName = 24;

            // Module 2: vgk.sys itself
            mod[2].ImageBase = (void*)0xFFFFF80000C00000ULL;
            mod[2].ImageSize = 0x00200000;
            mod[2].LoadOrderIndex = 2;
            mod[2].Flags = 0;
            strcpy((char*)mod[2].FullPathName, "\\SystemRoot\\system32\\drivers\\vgk.sys");
            mod[2].OffsetToFileName = 34;

            LOG_ERROR("  dumped: modules=%d kernel_base=0xFFFFF80000000000", *num_ptr);
            break;
        }
        case SystemProcessInformation: {
            memset(SystemInformation, 0, RequiredLength);
            // Minimal: just zero out (process enumeration not needed for init)
            LOG_ERROR("  dumped: process_info (empty/zeroed)");
            break;
        }
    }

    LOG_ERROR("  status=STATUS_SUCCESS");
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ObReferenceObjectByHandle(
    void* Handle,
    uint32_t DesiredAccess,
    void* ObjectType,
    uint32_t AccessMode,
    void** Object,
    void* HandleInformation
) {
    runtime_trace_stub_call("ObReferenceObjectByHandle");

    (void)DesiredAccess;
    (void)AccessMode;
    (void)HandleInformation;

    if (ObjectType && ObjectType != &g_lwk_file_object_type) {
        runtime_trace_event("ObRefTypeMismatch",
            (uintptr_t)ObjectType, (uintptr_t)&g_lwk_file_object_type, 0, 0,
            0, STATUS_OBJECT_TYPE_MISMATCH, NULL);
    }

    if (!Handle || !Object) {
        runtime_trace_stub_failure("ObReferenceObjectByHandle", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    void* obj = NULL;
    NTSTATUS st = lwk_object_table_reference_by_handle(
        (uint64_t)Handle, LWK_OBJECT_TYPE_FILE, &obj);

    runtime_trace_event("ObRefByHandle",
        (uintptr_t)Handle, (uintptr_t)obj, 0, 0,
        (uintptr_t)obj, st, NULL);

    if (!NT_SUCCESS(st)) {
        runtime_trace_stub_failure("ObReferenceObjectByHandle", st);
        return st;
    }

    *Object = obj;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
unsigned KeRegisterBugCheckReasonCallback(
    void* CallbackRecord,
    void* CallbackRoutine,
    unsigned long Reason,
    const unsigned char* Component
) {
    runtime_trace_stub_call("KeRegisterBugCheckReasonCallback");
    runtime_trace_event("KeRegBugChkCB",
        (uintptr_t)CallbackRecord, (uintptr_t)CallbackRoutine,
        (uintptr_t)Reason, (uintptr_t)Component,
        1, 0, NULL);
    (void)CallbackRecord;
    (void)CallbackRoutine;
    (void)Reason;
    (void)Component;

    return 1;
}

__attribute__((ms_abi))
unsigned KeDeregisterBugCheckReasonCallback(
    void* CallbackRecord
) {
    runtime_trace_stub_call("KeDeregisterBugCheckReasonCallback");

    if (g_dfg_enabled) {
        uint64_t n = dfg_add_node(DFG_NODE_CLEANUP, 0, 0,
                                  "KeDeregisterBugCheckReasonCallback",
                                  (uint64_t)(uintptr_t)CallbackRecord,
                                  "cleanup path");
        (void)n;
        dfg_track_semantic_node(n);
    }
    runtime_trace_event("KeDeregBugChkCB",
        (uintptr_t)CallbackRecord, 0, 0, 0,
        1, 0, NULL);
    (void)CallbackRecord;

    {
        void* ret = __builtin_return_address(0);
        uintptr_t addr = (uintptr_t)ret;
        if (!g_bp_installed && ret && g_bp_image_base && addr >= g_bp_image_base && addr < g_bp_image_end) {
            g_bp_return_addr = addr;
            g_bp_original_byte = *(uint8_t*)addr;
            *(uint8_t*)addr = 0xCC;
            g_bp_installed = 1;
            LOG_INFO("[BP] installed at image+0x%lx (orig=0x%02x)",
                     (unsigned long)(addr - g_bp_image_base), g_bp_original_byte);
        }
    }

    return 1;
}

__attribute__((ms_abi))
void ObfDereferenceObject(void* Object) {
    (void)Object;
}

__attribute__((ms_abi))
void* IoGetCurrentProcess(void) {
    return (void*)0xFFFFF80000001000ULL;
}

__attribute__((ms_abi))
NTSTATUS IoQueryFileInformation(void* FileObject, unsigned long FileInformationClass, void* FileInformation, unsigned long Length, unsigned long* ReturnedLength) {
    (void)FileObject;
    (void)FileInformationClass;
    (void)FileInformation;
    (void)Length;
    if (ReturnedLength) *ReturnedLength = 0;
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
void* IoAllocateWorkItem(void* DeviceObject) {
    (void)DeviceObject;
    static char fake_work_item[256] = {0};
    return fake_work_item;
}

__attribute__((ms_abi))
void IoInitializeWorkItem(void* DeviceObject, void* IoWorkItem) {
    (void)DeviceObject;
    (void)IoWorkItem;
}

__attribute__((ms_abi))
void IoQueueWorkItem(void* IoWorkItem, void* WorkerRoutine, unsigned long QueueType, void* Context) {
    (void)IoWorkItem;
    (void)WorkerRoutine;
    (void)QueueType;
    (void)Context;
}

__attribute__((ms_abi))
unsigned long KeIpiGenericCall(void* BroadcastFunction, unsigned long Context) {
    (void)BroadcastFunction;
    (void)Context;
    return 0;
}
