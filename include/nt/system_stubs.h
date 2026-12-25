#ifndef SYSTEM_STUBS_H
#define SYSTEM_STUBS_H

#include "nt/ntdef.h"
#include "nt/time_stubs.h"

void lwk_model_register_process_image_path(uint64_t process,
                                           const char* basename);

#define SystemBasicInformation           0
#define SystemProcessorInformation       1
#define SystemTimeOfDayInformation       3
#define SystemModuleInformation          11
#define SystemModuleInformationEx        77
#define SystemProcessInformation         5
#define SystemBootEnvironmentInformation 0x5A
#define SystemCodeIntegrityInformation    0x67
#define SystemSecureBootPolicyInformation 0x8F
#define SystemCodeIntegrityPolicyInformation 0xA4
#define SystemVsmProtectionInformation    0xA9
#define SystemShadowStackInformation      0xB7
#define SystemKernelVaShadowInformation   0xC4

typedef struct _SYSTEM_CODEINTEGRITY_INFORMATION_LWK {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} SYSTEM_CODEINTEGRITY_INFORMATION_LWK;

typedef struct _SYSTEM_BOOT_ENVIRONMENT_INFORMATION_LWK {
    uint8_t BootIdentifier[16];
    uint32_t FirmwareType;
    uint32_t Reserved;
    uint64_t BootFlags;
} SYSTEM_BOOT_ENVIRONMENT_INFORMATION_LWK;

typedef struct _SYSTEM_CODEINTEGRITY_POLICY_INFORMATION_LWK {
    ULONG Options;
    ULONG HVCIOptions;
    uint64_t Version;
    uint8_t PolicyGuid[16];
} SYSTEM_CODEINTEGRITY_POLICY_INFORMATION_LWK;

typedef struct _SYSTEM_KERNEL_VA_SHADOW_INFORMATION_LWK {
    ULONG KvaShadowFlags;
} SYSTEM_KERNEL_VA_SHADOW_INFORMATION_LWK;

typedef struct _SYSTEM_VSM_PROTECTION_INFORMATION_LWK {
    ULONG Length;
    ULONG ProtectionLevel;
    ULONG Flags;
} SYSTEM_VSM_PROTECTION_INFORMATION_LWK;

typedef struct _SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK {
    ULONG PolicyInformationSize;
    ULONG PolicyInformation;
} SYSTEM_SECUREBOOT_POLICY_INFORMATION_LWK;

typedef struct _LWK_CLIENT_ID {
    void* UniqueProcess;
    void* UniqueThread;
} LWK_CLIENT_ID;

typedef struct _LWK_SYSTEM_ENVIRONMENT {
    ULONG CodeIntegrityOptions;
    ULONG VsmProtectionLevel;
    ULONG VsmFlags;
    ULONG SecureBootPolicy;
    unsigned char DebuggerEnabled;
    unsigned char DebuggerNotPresent;
    unsigned char EnteredDebugger;
    ULONG DebugChangeOption;
    void* ProcessDebugPort;
} LWK_SYSTEM_ENVIRONMENT;

extern unsigned char KdDebuggerEnabled;
extern unsigned char KdDebuggerNotPresent;
extern unsigned char KdEnteredDebugger;
__attribute__((ms_abi))
NTSTATUS KdChangeOption(ULONG Option, ULONG InBufferLength, void* InBuffer,
                        ULONG OutBufferLength, void* OutBuffer, ULONG* ReturnLength);

void lwk_system_environment_reset(void);
void lwk_system_environment_get(LWK_SYSTEM_ENVIRONMENT* out);
void lwk_system_environment_set(const LWK_SYSTEM_ENVIRONMENT* value);
void lwk_set_process_debug_port(void* port);
/* OS build exposed to modeled time/version data; matches the mapped image. */
ULONG lwk_profile_build_number(void);

typedef struct _SYSTEM_BASIC_INFORMATION_LWK {
    ULONG Reserved;
    ULONG TimerResolution;
    ULONG PageSize;
    ULONG NumberOfPhysicalPages;
    ULONG LowestPhysicalPageNumber;
    ULONG HighestPhysicalPageNumber;
    ULONG AllocationGranularity;
    uint64_t MinimumUserModeAddress;
    uint64_t MaximumUserModeAddress;
    uint64_t ActiveProcessorsAffinityMask;
    uint8_t NumberOfProcessors;
} SYSTEM_BASIC_INFORMATION_LWK;

typedef struct _SYSTEM_PROCESSOR_INFORMATION_LWK {
    USHORT ProcessorArchitecture;
    USHORT ProcessorLevel;
    USHORT ProcessorRevision;
    USHORT MaximumProcessors;
    ULONG ProcessorFeatureBits;
} SYSTEM_PROCESSOR_INFORMATION_LWK;

typedef struct _SYSTEM_TIME_OF_DAY_INFORMATION_LWK {
    LARGE_INTEGER BootTime;
    LARGE_INTEGER CurrentTime;
    LARGE_INTEGER TimeZoneBias;
    ULONG TimeZoneId;
    ULONG Reserved;
    uint64_t BootTimeBias;
    uint64_t SleepTimeBias;
} SYSTEM_TIME_OF_DAY_INFORMATION_LWK;

typedef struct _RTL_PROCESS_MODULE_INFORMATION_LWK {
    void* Section;
    void* MappedBase;
    void* ImageBase;
    uint32_t ImageSize;
    uint32_t Flags;
    uint16_t LoadOrderIndex;
    uint16_t InitOrderIndex;
    uint16_t LoadCount;
    uint16_t OffsetToFileName;
    uint8_t FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION_LWK;

typedef struct _RTL_PROCESS_MODULE_INFORMATION_EX_LWK {
    uint16_t NextOffset;
    uint8_t Reserved[6];
    RTL_PROCESS_MODULE_INFORMATION_LWK BaseInfo;
    uint32_t ImageChecksum;
    uint32_t TimeDateStamp;
    void* DefaultBase;
} RTL_PROCESS_MODULE_INFORMATION_EX_LWK;

typedef struct _RTL_PROCESS_MODULES_LWK {
    uint32_t NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION_LWK Modules[1];
} RTL_PROCESS_MODULES_LWK;

__attribute__((ms_abi))
NTSTATUS ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    void* SystemInformation,
    ULONG SystemInformationLength,
    ULONG* ReturnLength
);

__attribute__((ms_abi))
NTSTATUS PsCreateSystemThread(
    void** ThreadHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    void* ProcessHandle,
    LWK_CLIENT_ID* ClientId,
    void (*StartRoutine)(void*),
    void* StartContext
);

__attribute__((ms_abi)) void PsTerminateSystemThread(NTSTATUS ExitStatus);
__attribute__((ms_abi)) void* PsGetProcessDebugPort(void* Process);

__attribute__((ms_abi))
NTSTATUS ObReferenceObjectByHandle(
    void* Handle,
    uint32_t DesiredAccess,
    void* ObjectType,
    uint32_t AccessMode,
    void** Object,
    void* HandleInformation
);

__attribute__((ms_abi))
unsigned KeRegisterBugCheckReasonCallback(
    void* CallbackRecord,
    void* CallbackRoutine,
    ULONG Reason,
    const unsigned char* Component
);

__attribute__((ms_abi))
unsigned KeDeregisterBugCheckReasonCallback(
    void* CallbackRecord
);

__attribute__((ms_abi)) void ObfDereferenceObject(void* Object);
__attribute__((ms_abi)) void ObfReferenceObject(void* Object);
__attribute__((ms_abi)) void* IoGetCurrentProcess(void);
__attribute__((ms_abi)) uint64_t PsGetCurrentProcessId(void);
__attribute__((ms_abi)) uint64_t PsGetCurrentThreadProcessId(void);
__attribute__((ms_abi)) uint64_t PsGetCurrentThreadId(void);
__attribute__((ms_abi)) NTSTATUS ObReferenceObjectByPointer(
    void* Object, ULONG DesiredAccess, void* ObjectType, uint8_t AccessMode);
__attribute__((ms_abi)) uint64_t PsGetProcessId(void* Process);
__attribute__((ms_abi)) char* PsGetProcessImageFileName(void* Process);
__attribute__((ms_abi)) void* PsGetProcessSectionBaseAddress(void* Process);
__attribute__((ms_abi)) uint32_t PsGetProcessSessionId(void* Process);
__attribute__((ms_abi)) NTSTATUS PsGetProcessExitStatus(void* Process);
__attribute__((ms_abi)) NTSTATUS PsGetThreadExitStatus(void* Thread);
__attribute__((ms_abi)) NTSTATUS PsAcquireProcessExitSynchronization(void* Process);
__attribute__((ms_abi)) void PsReleaseProcessExitSynchronization(void* Process);
__attribute__((ms_abi)) NTSTATUS PsLookupProcessByProcessId(
    uint64_t ProcessId, void** ProcessOut);
__attribute__((ms_abi)) NTSTATUS PsLookupThreadByThreadId(
    uint64_t ThreadId, void** ThreadOut);
__attribute__((ms_abi)) void* PsGetThreadProcess(void* Thread);
__attribute__((ms_abi)) void* PsGetProcessWin32Process(void* Process);
__attribute__((ms_abi)) void* PsGetProcessPeb(void* Process);
__attribute__((ms_abi)) unsigned char PsGetProcessExitProcessCalled(void* Process);
__attribute__((ms_abi)) unsigned char PsIsProtectedProcessLight(void* Process);
__attribute__((ms_abi)) unsigned char PsIsProtectedProcess(void* Process);
__attribute__((ms_abi)) void* ObReferenceProcessHandleTable(void* Process);
__attribute__((ms_abi)) NTSTATUS NtTraceControl(
    ULONG RequestCode, void* InputBuffer, ULONG InputBufferLength,
    void* OutputBuffer, ULONG OutputBufferLength, ULONG* ReturnLength);
__attribute__((ms_abi)) NTSTATUS ZwSetSystemInformation(
    ULONG SystemInformationClass, void* SystemInformation,
    ULONG SystemInformationLength);
__attribute__((ms_abi)) NTSTATUS ObOpenObjectByPointer(
    void* Object, ULONG HandleAttributes, void* PassedAccessState,
    ULONG DesiredAccess, void* ObjectType, uint8_t AccessMode,
    void** Handle);
__attribute__((ms_abi)) NTSTATUS ZwQueryInformationProcess(
    void* ProcessHandle, ULONG ProcessInformationClass,
    void* ProcessInformation, ULONG ProcessInformationLength,
    ULONG* ReturnLength);
__attribute__((ms_abi)) NTSTATUS SeLocateProcessImageName(
    void* Process, void** ImageFileName);
__attribute__((ms_abi)) NTSTATUS ZwQueryObject(
    void* Handle, ULONG ObjectInformationClass, void* ObjectInformation,
    ULONG ObjectInformationLength, ULONG* ReturnLength);
__attribute__((ms_abi)) NTSTATUS ZwQueryVirtualMemory(
    void* ProcessHandle, void* BaseAddress, ULONG MemoryInformationClass,
    void* MemoryInformation, SIZE_T MemoryInformationLength,
    SIZE_T* ReturnLength);
__attribute__((ms_abi)) NTSTATUS ZwAllocateVirtualMemory(
    void* ProcessHandle, void** BaseAddress, uint64_t ZeroBits,
    SIZE_T* RegionSize, uint32_t AllocationType, uint32_t Protect);
__attribute__((ms_abi)) NTSTATUS ZwFreeVirtualMemory(
    void* ProcessHandle, void** BaseAddress, SIZE_T* RegionSize,
    uint32_t FreeType);
__attribute__((ms_abi)) NTSTATUS ZwProtectVirtualMemory(
    void* ProcessHandle, void** BaseAddress, SIZE_T* RegionSize,
    uint32_t NewProtect, uint32_t* OldProtect);
__attribute__((ms_abi)) NTSTATUS ZwLockVirtualMemory(
    void* ProcessHandle, void** BaseAddress, SIZE_T* RegionSize,
    uint32_t LockType);
__attribute__((ms_abi)) NTSTATUS ZwUnlockVirtualMemory(
    void* ProcessHandle, void** BaseAddress, SIZE_T* RegionSize,
    uint32_t LockType);
__attribute__((ms_abi)) NTSTATUS ZwFlushVirtualMemory(
    void* ProcessHandle, void** BaseAddress, SIZE_T* RegionSize,
    void** IoStatus);
__attribute__((ms_abi)) NTSTATUS ExGetFirmwareEnvironmentVariable(
    void* VariableName, void* VendorGuid, void* Buffer,
    ULONG* BufferSize, ULONG* Attributes);
__attribute__((ms_abi)) unsigned char MmIsAddressValid(void* VirtualAddress);
__attribute__((ms_abi)) uint64_t MmGetPhysicalAddress(void* BaseAddress);
__attribute__((ms_abi)) void* MmGetPhysicalMemoryRanges(void);
__attribute__((ms_abi)) uint32_t KeCapturePersistentThreadState(
    void* Context, void* Thread, uint32_t BugCheckCode,
    uint64_t BugCheckParameter1, uint64_t BugCheckParameter2,
    uint64_t BugCheckParameter3, uint64_t BugCheckParameter4, void* Buffer);
__attribute__((ms_abi)) void KeStackAttachProcess(void* Process, void* ApcState);
__attribute__((ms_abi)) void KeUnstackDetachProcess(void* ApcState);
__attribute__((ms_abi)) NTSTATUS IoQueryFileInformation(void* FileObject, ULONG FileInformationClass, ULONG Length, void* FileInformation, ULONG* ReturnedLength);
__attribute__((ms_abi)) NTSTATUS MmCreateSection(void** SectionObject, uint32_t DesiredAccess,
    void* ObjectAttributes, int64_t* MaximumSize, uint32_t SectionPageProtection,
    uint32_t AllocationAttributes, void* FileHandle, void* FileObject);
__attribute__((ms_abi)) NTSTATUS ZwCreateSection(
    void** SectionHandle, ULONG DesiredAccess, void* ObjectAttributes,
    void* MaximumSize, ULONG SectionPageProtection,
    ULONG AllocationAttributes, void* FileHandle);
__attribute__((ms_abi)) NTSTATUS ZwMapViewOfSection(
    void* SectionHandle, void* ProcessHandle, void** BaseAddress,
    SIZE_T ZeroBits, SIZE_T CommitSize, void* SectionOffset,
    SIZE_T* ViewSize, ULONG InheritDisposition, ULONG AllocationType,
    ULONG Win32Protect);
__attribute__((ms_abi)) NTSTATUS ZwUnmapViewOfSection(
    void* ProcessHandle, void* BaseAddress);
__attribute__((ms_abi)) NTSTATUS MmMapViewInSystemSpace(void* Section, void** MappedBase,
    uint64_t* ViewSize);
__attribute__((ms_abi)) NTSTATUS MmUnmapViewInSystemSpace(void* MappedBase);
__attribute__((ms_abi)) NTSTATUS lwk_section_open_guest(
    void** SectionHandle, ULONG DesiredAccess, void* ObjectAttributes);
__attribute__((ms_abi)) NTSTATUS ZwMakeTemporaryObject(void* Handle);
void lwk_section_close_handle(void* Handle, void* Object);
int lwk_section_reference_object(void* Object, uint64_t* out_object);
int lwk_section_dereference_object(void* Object);
void lwk_section_reset(void);
__attribute__((ms_abi)) void* IoAllocateWorkItem(void* DeviceObject);
__attribute__((ms_abi)) void IoInitializeWorkItem(void* DeviceObject, void* IoWorkItem);
__attribute__((ms_abi)) void IoQueueWorkItem(void* IoWorkItem, void* WorkerRoutine, ULONG QueueType, void* Context);

__attribute__((ms_abi)) uint64_t KeIpiGenericCall(void* BroadcastFunction, uint64_t Context);
__attribute__((ms_abi)) NTSTATUS KeExpandKernelStackAndCalloutEx(void* Callout, void* Parameter, SIZE_T Size, unsigned char Wait, void* Context);

#endif
