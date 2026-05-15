#include "nt/system_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "nt/data_exports.h"
#include "driver/log.h"
#include <string.h>
#include <time.h>

#define LWK_NT_MAJOR_VERSION 10
#define LWK_NT_MINOR_VERSION 0
#define LWK_NT_BUILD_NUMBER  19045
#define LWK_PROCESSOR_COUNT  4
#define LWK_PAGE_SIZE        4096

#define EPOCH_OFFSET_SECONDS 11644473600ULL
#define NS100_PER_SEC        10000000ULL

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
    ULONG RequiredLength = 0;

    switch (SystemInformationClass) {
        case SystemBasicInformation:
            RequiredLength = sizeof(SYSTEM_BASIC_INFORMATION_LWK);
            break;
        case SystemProcessorInformation:
            RequiredLength = sizeof(SYSTEM_PROCESSOR_INFORMATION_LWK);
            break;
        case SystemTimeOfDayInformation:
            RequiredLength = sizeof(SYSTEM_TIME_OF_DAY_INFORMATION_LWK);
            break;
        default:
            LOG_WARN("[ZwQuerySystemInformation] unknown class: %lu", (unsigned long)SystemInformationClass);
            if (ReturnLength) *ReturnLength = 0;
            return STATUS_INVALID_INFO_CLASS;
    }

    if (ReturnLength) {
        *ReturnLength = RequiredLength;
    }

    if (!SystemInformation || SystemInformationLength < RequiredLength) {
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
    }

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
