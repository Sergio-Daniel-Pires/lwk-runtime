#ifndef SYSTEM_STUBS_H
#define SYSTEM_STUBS_H

#include "nt/ntdef.h"
#include "nt/time_stubs.h"

#define SystemBasicInformation           0
#define SystemProcessorInformation       1
#define SystemTimeOfDayInformation       3
#define SystemModuleInformation          77
#define SystemProcessInformation         5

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
    unsigned long Reason,
    const unsigned char* Component
);

__attribute__((ms_abi))
unsigned KeDeregisterBugCheckReasonCallback(
    void* CallbackRecord
);

__attribute__((ms_abi)) void ObfDereferenceObject(void* Object);
__attribute__((ms_abi)) void* IoGetCurrentProcess(void);
__attribute__((ms_abi)) NTSTATUS IoQueryFileInformation(void* FileObject, unsigned long FileInformationClass, void* FileInformation, unsigned long Length, unsigned long* ReturnedLength);
__attribute__((ms_abi)) void* IoAllocateWorkItem(void* DeviceObject);
__attribute__((ms_abi)) void IoInitializeWorkItem(void* DeviceObject, void* IoWorkItem);
__attribute__((ms_abi)) void IoQueueWorkItem(void* IoWorkItem, void* WorkerRoutine, unsigned long QueueType, void* Context);

__attribute__((ms_abi)) unsigned long KeIpiGenericCall(void* BroadcastFunction, unsigned long Context);

#endif
