#include "nt/system_stubs.h"
#include "nt/guest_module_registry.h"
#include "nt/determinism.h"
#include "runtime/scheduler.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "nt/fs_core.h"
#include "nt/data_exports.h"
#include "nt/trace_ring.h"
#include "nt/process_registry.h"
#include "trace/trace_dfg.h"
#include "driver/log.h"

extern int g_dfg_enabled;
#include <stdlib.h>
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
static int64_t g_boot_time;

static ULONG profile_build_number(void) {
    if (lwk_determinism_enabled())
        return (ULONG)lwk_det_build_number();
    const char* value = getenv("LWK_BUILD_NUMBER");
    return value && *value ? (ULONG)strtoul(value, NULL, 0) : LWK_NT_BUILD_NUMBER;
}

unsigned char KdDebuggerEnabled = 0;
unsigned char KdDebuggerNotPresent = 1;
unsigned char KdEnteredDebugger = 0;
ULONG KdChangeOption = 0;

static LWK_SYSTEM_ENVIRONMENT g_system_environment = {
    0, 0, 0, 0, 0, 1, 0, 0, NULL
};
static int g_system_environment_initialized;

static void system_environment_init_from_env(void) {
    if (g_system_environment_initialized) return;
    g_system_environment_initialized = 1;

    const char* value;
    value = getenv("LWK_CI_OPTIONS");
    if (value) g_system_environment.CodeIntegrityOptions = strtoul(value, NULL, 0);
    value = getenv("LWK_VSM_LEVEL");
    if (value) g_system_environment.VsmProtectionLevel = strtoul(value, NULL, 0);
    value = getenv("LWK_VSM_FLAGS");
    if (value) g_system_environment.VsmFlags = strtoul(value, NULL, 0);
    value = getenv("LWK_SECUREBOOT_POLICY");
    if (value) g_system_environment.SecureBootPolicy = strtoul(value, NULL, 0);
    value = getenv("LWK_KD_DEBUGGER_ENABLED");
    if (value) g_system_environment.DebuggerEnabled = (unsigned char)strtoul(value, NULL, 0);
    value = getenv("LWK_KD_DEBUGGER_NOT_PRESENT");
    if (value) g_system_environment.DebuggerNotPresent = (unsigned char)strtoul(value, NULL, 0);
    value = getenv("LWK_KD_ENTERED_DEBUGGER");
    if (value) g_system_environment.EnteredDebugger = (unsigned char)strtoul(value, NULL, 0);
    value = getenv("LWK_KD_CHANGE_OPTION");
    if (value) g_system_environment.DebugChangeOption = strtoul(value, NULL, 0);
    value = getenv("LWK_PROCESS_DEBUG_PORT");
    if (value) g_system_environment.ProcessDebugPort = (void*)(uintptr_t)strtoull(value, NULL, 0);

    KdDebuggerEnabled = g_system_environment.DebuggerEnabled;
    KdDebuggerNotPresent = g_system_environment.DebuggerNotPresent;
    KdEnteredDebugger = g_system_environment.EnteredDebugger;
    KdChangeOption = g_system_environment.DebugChangeOption;
}

typedef struct _LWK_SYSTEM_THREAD_OBJECT {
    uint32_t Magic;
    void (*StartRoutine)(void*);
    void* StartContext;
    ULONG DesiredAccess;
    void* ProcessHandle;
    int Started;
} LWK_SYSTEM_THREAD_OBJECT;

typedef struct _LWK_WORK_ITEM {
    void* DeviceObject;
    void* WorkerRoutine;
    void* Context;
    ULONG QueueType;
} LWK_WORK_ITEM;

static void run_work_item(void* opaque) {
    LWK_WORK_ITEM* work = (LWK_WORK_ITEM*)opaque;
    if (!work || !work->WorkerRoutine) return;
    typedef void (*WORKER)(void*, void*);
    ((WORKER)work->WorkerRoutine)(work->DeviceObject, work->Context);
}

#define LWK_SYSTEM_THREAD_MAGIC 0x54485244u

void lwk_system_environment_reset(void) {
    g_system_environment_initialized = 1;
    g_system_environment.CodeIntegrityOptions = 0;
    g_system_environment.VsmProtectionLevel = 0;
    g_system_environment.VsmFlags = 0;
    g_system_environment.SecureBootPolicy = 0;
    g_system_environment.DebuggerEnabled = 0;
    g_system_environment.DebuggerNotPresent = 1;
    g_system_environment.EnteredDebugger = 0;
    g_system_environment.DebugChangeOption = 0;
    g_system_environment.ProcessDebugPort = NULL;

    KdDebuggerEnabled = 0;
    KdDebuggerNotPresent = 1;
    KdEnteredDebugger = 0;
    KdChangeOption = 0;
}

void lwk_system_environment_get(LWK_SYSTEM_ENVIRONMENT* out) {
    system_environment_init_from_env();
    LOG_DEBUG("[OS_PROFILE] build=%u processors=%u page_size=%u",
              profile_build_number(), LWK_PROCESSOR_COUNT, LWK_PAGE_SIZE);
    if (out) *out = g_system_environment;
}

void lwk_system_environment_set(const LWK_SYSTEM_ENVIRONMENT* value) {
    if (!value) return;
    g_system_environment_initialized = 1;
    g_system_environment = *value;
    KdDebuggerEnabled = value->DebuggerEnabled;
    KdDebuggerNotPresent = value->DebuggerNotPresent;
    KdEnteredDebugger = value->EnteredDebugger;
    KdChangeOption = value->DebugChangeOption;
}

void lwk_set_process_debug_port(void* port) {
    g_system_environment_initialized = 1;
    g_system_environment.ProcessDebugPort = port;
}

static uint32_t active_processor_count(void) {
    if (lwk_determinism_enabled()) {
        uint32_t count = lwk_det_processor_count();
        if (count) return count;
    }
    return LWK_PROCESSOR_COUNT;
}

static uint32_t active_processor_affinity(uint32_t count) {
    return count >= 32 ? 0xFFFFFFFFu : ((1u << count) - 1u);
}

static void fill_system_basic_information(SYSTEM_BASIC_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    const uint32_t processors = active_processor_count();
    info->PageSize = LWK_PAGE_SIZE;
    info->NumberOfPhysicalPages = 1024 * 1024;
    info->AllocationGranularity = 65536;
    info->MinimumUserModeAddress = 0x10000;
    info->MaximumUserModeAddress = 0x00007FFFFFFEFFFF;
    info->ActiveProcessorsAffinityMask = active_processor_affinity(processors);
    info->NumberOfProcessors = processors;
}

static void fill_system_processor_information(SYSTEM_PROCESSOR_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->ProcessorArchitecture = 9;
    info->ProcessorLevel = 6;
    info->ProcessorRevision = 0;
    info->MaximumProcessors = active_processor_count();
    info->ProcessorFeatureBits = 0;
}

static void fill_system_time_of_day_information(SYSTEM_TIME_OF_DAY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));

    int64_t deterministic_time;
    if (lwk_det_try_system_time_100ns(&deterministic_time)) {
        lwk_det_mock_log("SystemTimeOfDayInformation",
                         (uint64_t)deterministic_time);
        info->CurrentTime.QuadPart = deterministic_time;
        info->BootTime.QuadPart = lwk_det_boot_time_100ns();
        int64_t deterministic_bias;
        if (lwk_det_try_timezone_bias_100ns(&deterministic_bias))
            info->TimeZoneBias.QuadPart = deterministic_bias;
        g_boot_time = info->BootTime.QuadPart;
        info->TimeZoneId = 0;
        info->BootTimeBias = 0;
        info->SleepTimeBias = 0;
        return;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);

    int64_t nt_now = ((int64_t)ts.tv_sec + (int64_t)EPOCH_OFFSET_SECONDS) * (int64_t)NS100_PER_SEC
                   + ts.tv_nsec / 100;

    if (!g_boot_time) g_boot_time = nt_now;
    info->CurrentTime.QuadPart = nt_now;
    info->BootTime.QuadPart = g_boot_time;
    info->TimeZoneBias.QuadPart = 0;
    info->TimeZoneId = 0;
    info->BootTimeBias = 0;
    info->SleepTimeBias = 0;
}

static void fill_code_integrity_information(SYSTEM_CODEINTEGRITY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->Length = sizeof(*info);
    info->CodeIntegrityOptions = g_system_environment.CodeIntegrityOptions;
}

static void fill_vsm_protection_information(SYSTEM_VSM_PROTECTION_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->Length = sizeof(*info);
    info->ProtectionLevel = g_system_environment.VsmProtectionLevel;
    info->Flags = g_system_environment.VsmFlags;
}

static void fill_secureboot_policy_information(SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK* info) {
    memset(info, 0, sizeof(*info));
    info->PolicyInformationSize = sizeof(info->PolicyInformation);
    info->PolicyInformation = g_system_environment.SecureBootPolicy;
}

__attribute__((ms_abi))
NTSTATUS ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    void* SystemInformation,
    ULONG SystemInformationLength,
    ULONG* ReturnLength
) {
    system_environment_init_from_env();
    void* caller = __builtin_return_address(0);

    g_zqsi_call_count++;

    const char* class_name = "?";
    switch (SystemInformationClass) {
        case SystemBasicInformation:      class_name = "SystemBasicInformation(0)"; break;
        case SystemProcessorInformation:   class_name = "SystemProcessorInformation(1)"; break;
        case SystemTimeOfDayInformation:   class_name = "SystemTimeOfDayInformation(3)"; break;
        case SystemModuleInformation:      class_name = "SystemModuleInformation(11)"; break;
        case SystemModuleInformationEx:    class_name = "SystemModuleInformationEx(77)"; break;
        case SystemProcessInformation:     class_name = "SystemProcessInformation(5)"; break;
        case SystemCodeIntegrityInformation: class_name = "SystemCodeIntegrityInformation(0x67)"; break;
        case SystemSecureBootPolicyInformation: class_name = "SystemSecureBootPolicyInformation(0xB7)"; break;
        case SystemVsmProtectionInformation: class_name = "SystemVsmProtectionInformation(0xDD)"; break;
        default:                           class_name = "UNKNOWN"; break;
    }

    LOG_ERROR("=== ZwQuerySystemInformation TRACE ===");
    LOG_ERROR("  call=%d class=0x%lx name=%s caller=%p",
              g_zqsi_call_count, (unsigned long)SystemInformationClass,
              class_name, caller);
    LOG_ERROR("  buffer=%p buffer_length=%lu ReturnLength=%p",
              SystemInformation, (unsigned long)SystemInformationLength, (void*)ReturnLength);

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
        case SystemModuleInformation: {
            size_t num_modules = lwk_guest_module_count();
            if (num_modules > UINT32_MAX) return STATUS_INSUFFICIENT_RESOURCES;
            RequiredLength = sizeof(uint32_t) + (ULONG)num_modules * sizeof(RTL_PROCESS_MODULE_INFORMATION_LWK);
            break;
        }
        case SystemModuleInformationEx:
            /* The extended class has a different contract and is not modeled. */
            if (ReturnLength) *ReturnLength = 0;
            return STATUS_NOT_SUPPORTED;
        case SystemProcessInformation: {
            // Return minimal: just process count
            RequiredLength = 8;
            break;
        }
        case SystemCodeIntegrityInformation:
            RequiredLength = sizeof(SYSTEM_CODEINTEGRITY_INFORMATION_LWK);
            break;
        case SystemSecureBootPolicyInformation:
            RequiredLength = sizeof(SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK);
            break;
        case SystemVsmProtectionInformation:
            RequiredLength = sizeof(SYSTEM_VSM_PROTECTION_INFORMATION_LWK);
            break;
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
            *num_ptr = (uint32_t)lwk_guest_module_count();
            RTL_PROCESS_MODULE_INFORMATION_LWK* mod = (RTL_PROCESS_MODULE_INFORMATION_LWK*)(num_ptr + 1);
            for (uint32_t i = 0; i < *num_ptr; ++i) {
                LWK_MODULE module;
                if (lwk_guest_module_get(i, &module) != 0) continue;
                mod[i].ImageBase = (void*)(uintptr_t)module.guest_base;
                mod[i].MappedBase = mod[i].ImageBase;
                mod[i].ImageSize = (uint32_t)module.guest_size;
                snprintf((char*)mod[i].FullPathName, sizeof(mod[i].FullPathName),
                         "\\SystemRoot\\system32\\%s", module.name);
                const char* slash = strrchr((char*)mod[i].FullPathName, '\\');
                mod[i].OffsetToFileName = slash ? (uint16_t)(slash + 1 - (char*)mod[i].FullPathName) : 0;
                mod[i].LoadOrderIndex = (uint16_t)i;
            }
            LOG_ERROR("  dumped: modules=%u", *num_ptr);
            break;
        }
        case SystemProcessInformation: {
            memset(SystemInformation, 0, RequiredLength);
            // Minimal: just zero out (process enumeration not needed for init)
            LOG_ERROR("  dumped: process_info (empty/zeroed)");
            break;
        }
        case SystemCodeIntegrityInformation:
            fill_code_integrity_information((SYSTEM_CODEINTEGRITY_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemSecureBootPolicyInformation:
            fill_secureboot_policy_information((SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK*)SystemInformation);
            break;
        case SystemVsmProtectionInformation:
            fill_vsm_protection_information((SYSTEM_VSM_PROTECTION_INFORMATION_LWK*)SystemInformation);
            break;
    }

    LOG_ERROR("  status=STATUS_SUCCESS");
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS PsCreateSystemThread(
    void** ThreadHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    void* ProcessHandle,
    LWK_CLIENT_ID* ClientId,
    void (*StartRoutine)(void*),
    void* StartContext
) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    (void)ObjectAttributes;
    runtime_trace_stub_call("PsCreateSystemThread");

    if (!ThreadHandle || !StartRoutine) {
        runtime_trace_stub_failure("PsCreateSystemThread", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    LWK_SYSTEM_THREAD_OBJECT* thread = calloc(1, sizeof(*thread));
    if (!thread) return STATUS_INSUFFICIENT_RESOURCES;

    thread->Magic = LWK_SYSTEM_THREAD_MAGIC;
    thread->StartRoutine = StartRoutine;
    thread->StartContext = StartContext;
    thread->DesiredAccess = DesiredAccess;
    thread->ProcessHandle = ProcessHandle;

    NTSTATUS schedule_status = lwk_scheduler_enqueue(
        (LWK_SCHEDULER_ROUTINE)StartRoutine, StartContext);
    if (!NT_SUCCESS(schedule_status)) {
        free(thread);
        return schedule_status;
    }

    LWK_THREAD_RECORD thread_record = {
        .pid = ProcessHandle ? (uint64_t)(uintptr_t)ProcessHandle : 4,
        .start_routine = StartRoutine,
        .start_context = StartContext
    };
    if (lwk_process_registry_add_thread(&thread_record) != 0) {
        free(thread);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    uint64_t handle_value = 0;
    if (!lwk_object_table_create_handle(thread, LWK_OBJECT_TYPE_THREAD, &handle_value)) {
        free(thread);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    *ThreadHandle = (void*)(uintptr_t)handle_value;
    if (ClientId) {
        ClientId->UniqueProcess = ProcessHandle ? ProcessHandle : (void*)(uintptr_t)4;
        ClientId->UniqueThread = (void*)(uintptr_t)handle_value;
    }

    runtime_trace_event("PsCreateSystemThread",
        (uintptr_t)*ThreadHandle, (uintptr_t)StartRoutine,
        (uintptr_t)StartContext, (uintptr_t)ProcessHandle,
        (uintptr_t)handle_value, STATUS_SUCCESS,
        "created; routine not scheduled");
    LOG_INFO("[PS_CREATE_SYSTEM_THREAD] caller_rip=0x%016lx start_routine=0x%016lx "
             "context=0x%016lx handle=0x%016lx status=0x%08x scheduled=NO",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)StartRoutine,
             (unsigned long)(uintptr_t)StartContext, (unsigned long)handle_value,
             (unsigned)STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void PsTerminateSystemThread(NTSTATUS ExitStatus) {
    lwk_scheduler_terminate_current(ExitStatus);
    runtime_trace_event("PsTerminateSystemThread", 0, 0, 0, 0, 0,
                        (uint32_t)ExitStatus, NULL);
}

__attribute__((ms_abi))
void* PsGetProcessDebugPort(void* Process) {
    system_environment_init_from_env();
    runtime_trace_event("PsGetProcessDebugPort", (uintptr_t)Process, 0, 0, 0,
                        (uintptr_t)g_system_environment.ProcessDebugPort,
                        STATUS_SUCCESS, NULL);
    return g_system_environment.ProcessDebugPort;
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

    /* Hand the guest the guest VA of the modeled FILE_OBJECT, never the host
     * pointer of the internal open. */
    *Object = lwk_fs_reference_object(obj);
    if (!*Object) {
        runtime_trace_stub_failure("ObReferenceObjectByHandle", STATUS_INVALID_HANDLE);
        return STATUS_INVALID_HANDLE;
    }
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
unsigned KeRegisterBugCheckReasonCallback(
    void* CallbackRecord,
    void* CallbackRoutine,
    ULONG Reason,
    const unsigned char* Component
) {
    runtime_trace_stub_call("KeRegisterBugCheckReasonCallback");
    runtime_trace_event("KeRegBugChkCB",
        (uintptr_t)CallbackRecord, (uintptr_t)CallbackRoutine,
        (uintptr_t)Reason, (uintptr_t)Component,
        1, 0, NULL);
    TRACE_STUB_ENTER(STUB_KEREGCB, (uint64_t)(uintptr_t)CallbackRecord, (uint64_t)(uintptr_t)CallbackRoutine);
    (void)CallbackRecord;
    (void)CallbackRoutine;
    (void)Reason;
    (void)Component;

    TRACE_STUB_EXIT(STUB_KEREGCB, 1);
    return 1;
}

__attribute__((ms_abi))
unsigned KeDeregisterBugCheckReasonCallback(
    void* CallbackRecord
) {
    runtime_trace_stub_call("KeDeregisterBugCheckReasonCallback");
    TRACE_STUB_ENTER(STUB_KEDEREGCB, (uint64_t)(uintptr_t)CallbackRecord, 0);
    (void)CallbackRecord;
    TRACE_STUB_EXIT(STUB_KEDEREGCB, 1);

    {
        const char* ret_off = getenv("LWK_KEDEREG_RET");
        if (ret_off) {
            uintptr_t off = (uintptr_t)strtoull(ret_off, NULL, 0);
            runtime_bp_install_at_image_offset(off);
        }
    }
    return 1;
}

__attribute__((ms_abi))
void ObfDereferenceObject(void* Object) {
    lwk_fs_dereference_object(Object);
}

__attribute__((ms_abi))
void* IoGetCurrentProcess(void) {
    return (void*)0xFFFFF80000001000ULL;
}

__attribute__((ms_abi))
NTSTATUS IoQueryFileInformation(void* FileObject, ULONG FileInformationClass, void* FileInformation, ULONG Length, ULONG* ReturnedLength) {
    (void)FileObject;
    (void)FileInformationClass;
    (void)FileInformation;
    (void)Length;
    if (ReturnedLength) *ReturnedLength = 0;
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
void* IoAllocateWorkItem(void* DeviceObject) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    (void)DeviceObject;
    LWK_WORK_ITEM* work_item = calloc(1, sizeof(*work_item));
    if (!work_item) return NULL;
    work_item->DeviceObject = DeviceObject;
    LOG_INFO("[WORK_ITEM_ALLOCATE] caller_rip=0x%016lx device=0x%016lx "
             "work_item=0x%016lx",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)DeviceObject,
             (unsigned long)(uintptr_t)work_item);
    return work_item;
}

__attribute__((ms_abi))
void IoInitializeWorkItem(void* DeviceObject, void* IoWorkItem) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    if (IoWorkItem) ((LWK_WORK_ITEM*)IoWorkItem)->DeviceObject = DeviceObject;
    LOG_INFO("[WORK_ITEM_INITIALIZE] caller_rip=0x%016lx device=0x%016lx "
             "work_item=0x%016lx",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)DeviceObject,
             (unsigned long)(uintptr_t)IoWorkItem);
}

__attribute__((ms_abi))
void IoQueueWorkItem(void* IoWorkItem, void* WorkerRoutine, ULONG QueueType, void* Context) {
    uintptr_t caller_rip = (uintptr_t)__builtin_return_address(0);
    if (!IoWorkItem || !WorkerRoutine) return;
    LWK_WORK_ITEM* work = (LWK_WORK_ITEM*)IoWorkItem;
    work->WorkerRoutine = WorkerRoutine;
    work->Context = Context;
    work->QueueType = QueueType;
    (void)lwk_scheduler_enqueue(run_work_item, work);
    LOG_INFO("[WORK_ITEM_QUEUE] caller_rip=0x%016lx worker_routine=0x%016lx "
             "context=0x%016lx work_item=0x%016lx queue_type=%lu queued=NO",
             (unsigned long)caller_rip, (unsigned long)(uintptr_t)WorkerRoutine,
             (unsigned long)(uintptr_t)Context, (unsigned long)(uintptr_t)IoWorkItem,
              QueueType);
}

__attribute__((ms_abi))
ULONG KeIpiGenericCall(void* BroadcastFunction, ULONG Context) {
    (void)BroadcastFunction;
    (void)Context;
    return 0;
}
