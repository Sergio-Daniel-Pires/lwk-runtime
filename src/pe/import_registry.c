#include "pe/import_registry.h"
#include "nt/guest_module_registry.h"
#include "nt/ntcrt_stubs.h"
#include "nt/pool_stubs.h"
#include "nt/file_stubs.h"
#include "nt/registry_stubs.h"
#include "nt/time_stubs.h"
#include "nt/trap_stubs.h"
#include "nt/sync_stubs.h"
#include "nt/system_stubs.h"
#include "nt/data_exports.h"
#include "nt/timer_stubs.h"
#include "nt/cng_stubs.h"
#include "nt/ci_stubs.h"
#include "nt/cpu_environment.h"
#include "nt/kernel_callbacks.h"
#include "nt/mm_independent.h"
#include "driver/mdl.h"
#include <string.h>
#include <wchar.h>

typedef void (*IMPORT_FUNCTION_POINTER)(void);

static void *import_function_address(IMPORT_FUNCTION_POINTER function) {
    void *address = NULL;
    _Static_assert(sizeof(address) == sizeof(function),
                   "function and object pointer representations must have equal size");
    memcpy(&address, &function, sizeof(address));
    return address;
}

IMPORT_BACKEND_KIND g_import_backend = IMPORT_BACKEND_EMULATED;

extern int DbgPrint(const char* fmt);
extern uint32_t DbgPrompt(const char* Prompt, void* Response, uint32_t Length);

// Avoid exporting Windows-conflicting names from our C objects.
extern void lwk_stub_RtlInitUnicodeString(void* dst, const void* src);
extern void lwk_stub_RtlInitAnsiString(void* dst, const void* src);
extern void lwk_stub_RtlFreeUnicodeString(void* us);

#ifndef _WIN32
extern unsigned int lwk_stub_RtlCopyUnicodeString(void* dest, const void* src);
extern unsigned int lwk_stub_RtlAppendUnicodeStringToString(void* dest, const void* src);
extern unsigned int lwk_stub_RtlAnsiStringToUnicodeString(void* dest, const void* src, uint8_t allocate);
#endif
extern int IoCreateDevice(void* DriverObject, ULONG DeviceExtensionSize,
                          void* DeviceName, ULONG DeviceType,
                          ULONG DeviceCharacteristics,
                          int Exclusive, void** DeviceObject);
extern int IoRegisterShutdownNotification(void* DeviceObject);
extern void IoUnregisterShutdownNotification(void* DeviceObject);
extern int IoCreateSymbolicLink(void* SymbolicLinkName, void* DeviceName);
extern void IofCompleteRequest(void* Irp, unsigned char PriorityBoost);
extern int IoDeleteDevice(void* DeviceObject);
extern int IoDeleteSymbolicLink(void* SymbolicLinkName);
// On _WIN32, do not expose Windows-conflicting names directly.
// Use lwk_stub_* and map imported symbol names through import_registry.
extern void lwk_stub_ProbeForRead(const void* Address, unsigned long long Length, unsigned long Alignment);
extern int lwk_stub_C_specific_handler(void* ExceptionRecord, void* EstablisherFrame,
                                       void* ContextRecord, void* DispatcherContext);

extern void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage);
extern void KeInitializeGuardedMutex(void* Mutex);
extern void KeAcquireGuardedMutex(void* Mutex);
extern void KeReleaseGuardedMutex(void* Mutex);
extern char ExGetPreviousMode(void);
extern void ExInitializeRundownProtection(void* RunRef);
extern void ExWaitForRundownProtectionRelease(void* RunRef);
extern unsigned char ExAcquireRundownProtection(void* RunRef);
extern void ExReleaseRundownProtection(void* RunRef);
extern void* ExAllocateCacheAwareRundownProtection(unsigned short Flags);
extern void ExFreeCacheAwareRundownProtection(void* RunRef);
extern unsigned char ExAcquireRundownProtectionCacheAwareEx(void* RunRef, unsigned long Flags);
extern void ExReleaseRundownProtectionCacheAwareEx(void* RunRef, unsigned long Flags);
extern void ExWaitForRundownProtectionReleaseCacheAware(void* RunRef);
extern int DbgPrintEx(unsigned long ComponentId, unsigned long Level, const char* fmt, ...);
extern unsigned long KeQueryActiveProcessorCountEx(unsigned short GroupNumber);
extern long KeSetActualBasePriorityThread(void* Thread, long Priority);
extern long KeSetBasePriorityThread(void* Thread, long Increment);
extern int KeInitializeCrashDumpHeader(unsigned long DumpType, unsigned long Flags,
                                       void* Buffer, unsigned long BufferSize,
                                       unsigned long* BufferNeeded);
extern void lwk_stub_KdCopyDataBlock(void* Buffer);
extern unsigned long KeGetCurrentProcessorNumberEx(void* ProcessorNumber);
extern void* MmGetSystemRoutineAddress(UNICODE_STRING* SystemRoutineName);
extern void lwk_stub_ProbeForWrite(const void* Address, unsigned long long Length, unsigned long Alignment);
#include "nt/sync_stubs.h"
extern int strcpy_s(char* dst, unsigned long long dst_size, const char* src);
extern uint32_t RtlRandomEx(uint32_t* Seed);
extern NTSTATUS RtlStringFromGUID(const void* Guid, void* GuidString);
extern NTSTATUS FltRegisterFilter(void* DriverObject, void* Registration, void** RetFilter);
extern NTSTATUS FltStartFiltering(void* Filter);
extern void FltUnregisterFilter(void* Filter);
extern NTSTATUS FltBuildDefaultSecurityDescriptor(void** SecurityDescriptor, ULONG Flags);
extern void FltFreeSecurityDescriptor(void* SecurityDescriptor);
extern NTSTATUS FltGetFileNameInformation(void* CallbackData, ULONG NameOptions, void** FileNameInformation);
extern NTSTATUS FltParseFileNameInformation(void* FileNameInformation);
extern void FltReleaseFileNameInformation(void* FileNameInformation);
extern NTSTATUS FltQueryInformationFile(void* Instance, void* FileObject, void* IoStatusBlock, void* FileInformation, ULONG Length, ULONG FileInformationClass, ULONG* ReturnLength);
extern NTSTATUS FltReadFile(void* Instance, void* FileObject, void* ByteOffset, ULONG Length, void* Buffer, ULONG Flags, ULONG* BytesRead, void* CallbackRoutine, void* CallbackContext);
extern NTSTATUS FltCreateCommunicationPort(void* Filter, void** ServerPort, void* ObjectAttributes, void* PortName, void* ConnectNotify, void* DisconnectNotify, void* MessageNotify, LONG MaxConnections);
extern void FltCloseCommunicationPort(void* ServerPort);
extern void* FltGetRoutineAddress(const char* RoutineName, void* Filter);


#define IMPORT_STUB_FUNCTION IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_FUNCTION
#define IMPORT_TRAP_FUNCTION IMPORT_STUB_SAFETY_TRAP, IMPORT_SYMBOL_FUNCTION

static IMPORT_REGISTRY_ENTRY g_imports[] = {
    {"ntoskrnl.exe", "DbgPrint", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "DbgPrompt", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlInitUnicodeString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlInitAnsiString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlInitString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlAnsiStringToUnicodeString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlFreeUnicodeString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeGetCurrentIrql", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoCreateDevice", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoRegisterShutdownNotification", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoUnregisterShutdownNotification", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoCreateSymbolicLink", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IofCompleteRequest", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoDeleteDevice", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoDeleteSymbolicLink", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ProbeForRead", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "__C_specific_handler", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoAllocateMdl", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoFreeMdl", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmProbeAndLockPages", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmUnlockPages", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmMapLockedPagesSpecifyCache", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "qsort", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "bsearch", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "strcmp", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "strlen", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "memcpy", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "memset", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "strchr", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "wcslen", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "wcscpy_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "wcscat_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "strncpy_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "strnlen", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "KeBugCheckEx", NULL, IMPORT_TRAP_FUNCTION},
    {"ntoskrnl.exe", "KeRegisterBugCheckReasonCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeDeregisterBugCheckReasonCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwTerminateProcess", NULL, IMPORT_TRAP_FUNCTION},
    {"ntoskrnl.exe", "IoCreateFileEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwCreateFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtCreateFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQuerySystemInformation", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtQuerySystemInformation", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsCreateSystemThread", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsTerminateSystemThread", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessDebugPort", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsSetCreateProcessNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsSetCreateProcessNotifyRoutineEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsSetCreateThreadNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsRemoveCreateThreadNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsSetLoadImageNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsRemoveLoadImageNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObRegisterCallbacks", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObUnRegisterCallbacks", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "CmRegisterCallbackEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "CmUnRegisterCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExCreateCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExRegisterCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExUnregisterCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExNotifyCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KdDebuggerEnabled", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdDebuggerNotPresent", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdEnteredDebugger", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdChangeOption", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObReferenceObjectByHandle", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAllocatePoolWithTag", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAllocatePool", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExFreePoolWithTag", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExFreePool", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "ZwClose", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtClose", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwOpenKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryValueKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwSetValueKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtSetValueKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwDeleteValueKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtDeleteValueKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwOpenFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtOpenFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryInformationFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtQueryInformationFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwFlushBuffersFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtFlushBuffersFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwReadFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtReadFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwWriteFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtWriteFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwDeviceIoControlFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtDeviceIoControlFile", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "KeNumberProcessors", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "MmHighestUserAddress", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "IoFileObjectType", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "PsThreadType", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "ExEventObjectType", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},

    {"ntoskrnl.exe", "RtlPrefixUnicodeString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlMultiByteToUnicodeN", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObfDereferenceObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObfReferenceObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoGetCurrentProcess", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetCurrentProcessId", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetCurrentThreadProcessId", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessId", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessImageFileName", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessSectionBaseAddress", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessSessionId", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessExitStatus", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetThreadExitStatus", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsLookupProcessByProcessId", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsLookupThreadByThreadId", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetThreadProcess", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessWin32Process", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessPeb", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessExitProcessCalled", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsIsProtectedProcessLight", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsIsProtectedProcess", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtTraceControl", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwSetSystemInformation", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObOpenObjectByPointer", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryInformationProcess", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "SeLocateProcessImageName", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryVirtualMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwAllocateVirtualMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwFreeVirtualMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwProtectVirtualMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwLockVirtualMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwUnlockVirtualMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwFlushVirtualMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExGetFirmwareEnvironmentVariable", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmIsAddressValid", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmGetPhysicalAddress", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmGetPhysicalMemoryRanges", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeCapturePersistentThreadState", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeStackAttachProcess", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeUnstackDetachProcess", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoQueryFileInformation", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoAllocateWorkItem", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoInitializeWorkItem", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoQueueWorkItem", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeMutex", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeEvent", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeSetEvent", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeResetEvent", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeClearEvent", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReadStateEvent", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeWaitForSingleObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeWaitForMultipleObjects", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwWaitForSingleObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtWaitForSingleObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeDelayExecutionThread", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReleaseMutex", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeMutant", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeDpc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInsertQueueDpc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeTimer", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeTimerEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeSetTimer", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeSetTimerEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeCancelTimer", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReadStateTimer", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "RtlTimeToTimeFields", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExSystemTimeToLocalTime", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeQuerySystemTimePrecise", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "RtlDuplicateUnicodeString", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "_snprintf_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "vsprintf_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "swprintf_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "vswprintf_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "_vsnwprintf", NULL, IMPORT_STUB_FUNCTION},

    {"cng.sys", "BCryptOpenAlgorithmProvider", NULL, IMPORT_STUB_FUNCTION},
    {"cng.sys", "BCryptGetProperty", NULL, IMPORT_STUB_FUNCTION},
    {"cng.sys", "BCryptCreateHash", NULL, IMPORT_STUB_FUNCTION},
    {"cng.sys", "BCryptHashData", NULL, IMPORT_STUB_FUNCTION},
    {"cng.sys", "BCryptFinishHash", NULL, IMPORT_STUB_FUNCTION},
    {"cng.sys", "BCryptDestroyHash", NULL, IMPORT_STUB_FUNCTION},
    {"cng.sys", "BCryptCloseAlgorithmProvider", NULL, IMPORT_STUB_FUNCTION},

    {"cng.sys", "BCryptVerifySignature", NULL, IMPORT_STUB_FUNCTION},
    {"cng.sys", "BCryptImportKeyPair", NULL, IMPORT_STUB_FUNCTION},

    {"ci.dll", "CiCheckSignedFile", NULL, IMPORT_STUB_FUNCTION},
    {"ci.dll", "CiFreePolicyInfo", NULL, IMPORT_STUB_FUNCTION},
    {"ci.dll", "CiVerifyHashInCatalog", NULL, IMPORT_STUB_FUNCTION},
    {"ci.dll", "CiValidateFileObject", NULL, IMPORT_STUB_FUNCTION},

    {"HAL.dll", "KeQueryPerformanceCounter", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "KeInitializeSpinLock", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeAcquireSpinLockRaiseToDpc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReleaseSpinLock", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeAcquireSpinLockAtDpcLevel", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReleaseSpinLockFromDpcLevel", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAcquireSpinLockShared", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAcquireSpinLockExclusive", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExReleaseSpinLockShared", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExReleaseSpinLockExclusive", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExInitializePushLock", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeLowerIrql", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KfRaiseIrql", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeAreAllApcsDisabled", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "KeInitializeApc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInsertQueueApc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwOpenDirectoryObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryDirectoryObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwOpenSection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "NtOpenSection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwMakeTemporaryObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeIpiGenericCall", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeExpandKernelStackAndCalloutEx", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "RtlPcToFileHeader", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeGuardedMutex", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeAcquireGuardedMutex", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReleaseGuardedMutex", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExGetPreviousMode", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExInitializeRundownProtection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExWaitForRundownProtectionRelease", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "strcpy_s", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmUnmapLockedPages", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmAllocatePagesForMdl", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmFreePagesFromMdl", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmBuildMdlForNonPagedPool", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmCreateSection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwCreateSection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwMapViewOfSection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwUnmapViewOfSection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmMapViewInSystemSpace", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmUnmapViewInSystemSpace", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlRandomEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlStringFromGUID", NULL, IMPORT_STUB_FUNCTION},

    {"fltmgr.sys", "FltRegisterFilter", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltStartFiltering", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltUnregisterFilter", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltBuildDefaultSecurityDescriptor", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltFreeSecurityDescriptor", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltGetFileNameInformation", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltParseFileNameInformation", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltReleaseFileNameInformation", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltQueryInformationFile", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltReadFile", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltCreateCommunicationPort", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltCloseCommunicationPort", NULL, IMPORT_STUB_FUNCTION},
    {"fltmgr.sys", "FltGetRoutineAddress", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "ExAcquireRundownProtection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExReleaseRundownProtection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwCreateKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlCompareMemory", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAcquirePushLockExclusiveEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExReleasePushLockExclusiveEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "_stricmp", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "__chkstk", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeEnterCriticalRegion", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeLeaveCriticalRegion", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ProbeForWrite", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAcquirePushLockSharedEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExReleasePushLockSharedEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "MmGetSystemRoutineAddress", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "DbgPrintEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeQueryActiveProcessorCountEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeGetCurrentProcessorNumberEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAllocateCacheAwareRundownProtection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExFreeCacheAwareRundownProtection", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAcquireRundownProtectionCacheAwareEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExReleaseRundownProtectionCacheAwareEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExWaitForRundownProtectionReleaseCacheAware", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObReferenceObjectByPointer", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetCurrentThreadId", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeSetActualBasePriorityThread", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeSetBasePriorityThread", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeCrashDumpHeader", NULL, IMPORT_STUB_FUNCTION},

    {NULL, NULL, NULL, IMPORT_UNRESOLVED, IMPORT_SYMBOL_FUNCTION}
};

static void init_registry_entry(IMPORT_REGISTRY_ENTRY* e) {
    if (e->DllName && strcmp(e->DllName, "ntoskrnl.exe") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "DbgPrint") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&DbgPrint);
        else if (strcmp(e->SymbolName, "DbgPrompt") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&DbgPrompt);
        else if (strcmp(e->SymbolName, "RtlInitUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlInitUnicodeString);
        else if (strcmp(e->SymbolName, "RtlInitAnsiString") == 0 ||
                 strcmp(e->SymbolName, "RtlInitString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlInitAnsiString);
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "RtlCopyUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlCopyUnicodeString);
        else if (strcmp(e->SymbolName, "RtlAppendUnicodeStringToString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlAppendUnicodeStringToString);
#endif
        else if (strcmp(e->SymbolName, "RtlFreeUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlFreeUnicodeString);
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "RtlAnsiStringToUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlAnsiStringToUnicodeString);
#endif
        else if (strcmp(e->SymbolName, "KeGetCurrentIrql") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeGetCurrentIrql);
        else if (strcmp(e->SymbolName, "IoCreateDevice") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoCreateDevice);
        else if (strcmp(e->SymbolName, "IoRegisterShutdownNotification") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoRegisterShutdownNotification);
        else if (strcmp(e->SymbolName, "IoUnregisterShutdownNotification") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoUnregisterShutdownNotification);
        else if (strcmp(e->SymbolName, "IoCreateSymbolicLink") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoCreateSymbolicLink);
        else if (strcmp(e->SymbolName, "IofCompleteRequest") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IofCompleteRequest);
        else if (strcmp(e->SymbolName, "IoDeleteDevice") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoDeleteDevice);
        else if (strcmp(e->SymbolName, "IoDeleteSymbolicLink") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoDeleteSymbolicLink);
        else if (strcmp(e->SymbolName, "ProbeForRead") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_ProbeForRead);
        else if (strcmp(e->SymbolName, "__C_specific_handler") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_C_specific_handler);
        else if (strcmp(e->SymbolName, "IoAllocateMdl") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoAllocateMdl);
        else if (strcmp(e->SymbolName, "IoFreeMdl") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoFreeMdl);
        else if (strcmp(e->SymbolName, "MmProbeAndLockPages") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmProbeAndLockPages);
        else if (strcmp(e->SymbolName, "MmUnlockPages") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmUnlockPages);
        else if (strcmp(e->SymbolName, "MmMapLockedPagesSpecifyCache") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmMapLockedPagesSpecifyCache);
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "qsort") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_qsort);
        else if (strcmp(e->SymbolName, "bsearch") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_bsearch);
#endif
        else if (strcmp(e->SymbolName, "strcmp") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_strcmp);
        else if (strcmp(e->SymbolName, "strlen") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_strlen);
        else if (strcmp(e->SymbolName, "memcpy") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_memcpy);
        else if (strcmp(e->SymbolName, "memset") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_memset);
        else if (strcmp(e->SymbolName, "strchr") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_strchr);
        else if (strcmp(e->SymbolName, "wcslen") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_wcslen16);
        else if (strcmp(e->SymbolName, "wcscpy_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&wcscpy_s);
        else if (strcmp(e->SymbolName, "wcscat_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&wcscat_s);
        else if (strcmp(e->SymbolName, "strncpy_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&strncpy_s);
        else if (strcmp(e->SymbolName, "strnlen") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_strnlen);
        else if (strcmp(e->SymbolName, "KeBugCheckEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeBugCheckEx);
        else if (strcmp(e->SymbolName, "KeRegisterBugCheckReasonCallback") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeRegisterBugCheckReasonCallback);
        else if (strcmp(e->SymbolName, "KeDeregisterBugCheckReasonCallback") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeDeregisterBugCheckReasonCallback);
        else if (strcmp(e->SymbolName, "ZwTerminateProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwTerminateProcess);
        else if (strcmp(e->SymbolName, "ExFreePoolWithTag") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExFreePoolWithTag);
        else if (strcmp(e->SymbolName, "ExAllocatePoolWithTag") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAllocatePoolWithTag);
        else if (strcmp(e->SymbolName, "ExAllocatePool") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAllocatePool);
        else if (strcmp(e->SymbolName, "ExFreePool") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExFreePool);
        else if (strcmp(e->SymbolName, "ZwQuerySystemInformation") == 0 ||
                 strcmp(e->SymbolName, "NtQuerySystemInformation") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQuerySystemInformation);
        else if (strcmp(e->SymbolName, "PsCreateSystemThread") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsCreateSystemThread);
        else if (strcmp(e->SymbolName, "PsTerminateSystemThread") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsTerminateSystemThread);
        else if (strcmp(e->SymbolName, "PsGetProcessDebugPort") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessDebugPort);
        else if (strcmp(e->SymbolName, "PsSetCreateProcessNotifyRoutine") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsSetCreateProcessNotifyRoutine);
        else if (strcmp(e->SymbolName, "PsSetCreateProcessNotifyRoutineEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsSetCreateProcessNotifyRoutineEx);
        else if (strcmp(e->SymbolName, "PsSetCreateThreadNotifyRoutine") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsSetCreateThreadNotifyRoutine);
        else if (strcmp(e->SymbolName, "PsRemoveCreateThreadNotifyRoutine") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsRemoveCreateThreadNotifyRoutine);
        else if (strcmp(e->SymbolName, "PsSetLoadImageNotifyRoutine") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsSetLoadImageNotifyRoutine);
        else if (strcmp(e->SymbolName, "PsRemoveLoadImageNotifyRoutine") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsRemoveLoadImageNotifyRoutine);
        else if (strcmp(e->SymbolName, "ObRegisterCallbacks") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObRegisterCallbacks);
        else if (strcmp(e->SymbolName, "ObUnRegisterCallbacks") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObUnRegisterCallbacks);
        else if (strcmp(e->SymbolName, "CmRegisterCallbackEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&CmRegisterCallbackEx);
        else if (strcmp(e->SymbolName, "CmUnRegisterCallback") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&CmUnRegisterCallback);
        else if (strcmp(e->SymbolName, "ExCreateCallback") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExCreateCallback);
        else if (strcmp(e->SymbolName, "ExRegisterCallback") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExRegisterCallback);
        else if (strcmp(e->SymbolName, "ExUnregisterCallback") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExUnregisterCallback);
        else if (strcmp(e->SymbolName, "ExNotifyCallback") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExNotifyCallback);
        else if (strcmp(e->SymbolName, "KdDebuggerEnabled") == 0)
            e->Address = &KdDebuggerEnabled;
        else if (strcmp(e->SymbolName, "KdDebuggerNotPresent") == 0)
            e->Address = &KdDebuggerNotPresent;
        else if (strcmp(e->SymbolName, "KdEnteredDebugger") == 0)
            e->Address = &KdEnteredDebugger;
        else if (strcmp(e->SymbolName, "KdChangeOption") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KdChangeOption);
        else if (strcmp(e->SymbolName, "ZwClose") == 0 ||
                 strcmp(e->SymbolName, "NtClose") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwClose);
        else if (strcmp(e->SymbolName, "ZwOpenKey") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwOpenKey);
        else if (strcmp(e->SymbolName, "ZwQueryValueKey") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryValueKey);
        else if (strcmp(e->SymbolName, "ZwSetValueKey") == 0 ||
                 strcmp(e->SymbolName, "NtSetValueKey") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwSetValueKey);
        else if (strcmp(e->SymbolName, "ZwDeleteValueKey") == 0 ||
                 strcmp(e->SymbolName, "NtDeleteValueKey") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwDeleteValueKey);
        else if (strcmp(e->SymbolName, "ZwOpenFile") == 0 ||
                 strcmp(e->SymbolName, "NtOpenFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwOpenFile);
        else if (strcmp(e->SymbolName, "ZwQueryInformationFile") == 0 ||
                 strcmp(e->SymbolName, "NtQueryInformationFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryInformationFile);
        else if (strcmp(e->SymbolName, "ZwFlushBuffersFile") == 0 ||
                 strcmp(e->SymbolName, "NtFlushBuffersFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwFlushBuffersFile);
        else if (strcmp(e->SymbolName, "ZwReadFile") == 0 ||
                 strcmp(e->SymbolName, "NtReadFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwReadFile);
        else if (strcmp(e->SymbolName, "ZwWriteFile") == 0 ||
                 strcmp(e->SymbolName, "NtWriteFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwWriteFile);
        else if (strcmp(e->SymbolName, "ZwDeviceIoControlFile") == 0 ||
                 strcmp(e->SymbolName, "NtDeviceIoControlFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwDeviceIoControlFile);
        else if (strcmp(e->SymbolName, "IoCreateFileEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoCreateFileEx);
        else if (strcmp(e->SymbolName, "ZwCreateFile") == 0 ||
                 strcmp(e->SymbolName, "NtCreateFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwCreateFile);
        else if (strcmp(e->SymbolName, "ObReferenceObjectByHandle") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObReferenceObjectByHandle);
        else if (strcmp(e->SymbolName, "KeNumberProcessors") == 0)
            e->Address = &KeNumberProcessors;
        else if (strcmp(e->SymbolName, "MmHighestUserAddress") == 0)
            e->Address = &MmHighestUserAddress;
        else if (strcmp(e->SymbolName, "IoFileObjectType") == 0)
            e->Address = &IoFileObjectType;
        else if (strcmp(e->SymbolName, "PsThreadType") == 0)
            e->Address = &PsThreadType;
        else if (strcmp(e->SymbolName, "ExEventObjectType") == 0)
            e->Address = &ExEventObjectType;
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "RtlPrefixUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlPrefixUnicodeString);
#endif
        else if (strcmp(e->SymbolName, "RtlMultiByteToUnicodeN") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlMultiByteToUnicodeN);
        else if (strcmp(e->SymbolName, "ObfDereferenceObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObfDereferenceObject);
        else if (strcmp(e->SymbolName, "ObfReferenceObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObfReferenceObject);
        else if (strcmp(e->SymbolName, "IoGetCurrentProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoGetCurrentProcess);
        else if (strcmp(e->SymbolName, "PsGetCurrentProcessId") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetCurrentProcessId);
        else if (strcmp(e->SymbolName, "PsGetCurrentThreadProcessId") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetCurrentThreadProcessId);
        else if (strcmp(e->SymbolName, "PsGetProcessId") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessId);
        else if (strcmp(e->SymbolName, "PsGetProcessImageFileName") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessImageFileName);
        else if (strcmp(e->SymbolName, "PsGetProcessSectionBaseAddress") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessSectionBaseAddress);
        else if (strcmp(e->SymbolName, "PsGetProcessSessionId") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessSessionId);
        else if (strcmp(e->SymbolName, "PsGetProcessExitStatus") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessExitStatus);
        else if (strcmp(e->SymbolName, "PsGetThreadExitStatus") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetThreadExitStatus);
        else if (strcmp(e->SymbolName, "PsLookupProcessByProcessId") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsLookupProcessByProcessId);
        else if (strcmp(e->SymbolName, "PsLookupThreadByThreadId") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsLookupThreadByThreadId);
        else if (strcmp(e->SymbolName, "PsGetThreadProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetThreadProcess);
        else if (strcmp(e->SymbolName, "PsGetProcessWin32Process") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessWin32Process);
        else if (strcmp(e->SymbolName, "PsGetProcessPeb") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessPeb);
        else if (strcmp(e->SymbolName, "PsGetProcessExitProcessCalled") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessExitProcessCalled);
        else if (strcmp(e->SymbolName, "PsIsProtectedProcessLight") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsIsProtectedProcessLight);
        else if (strcmp(e->SymbolName, "PsIsProtectedProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsIsProtectedProcess);
        else if (strcmp(e->SymbolName, "NtTraceControl") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&NtTraceControl);
        else if (strcmp(e->SymbolName, "ZwSetSystemInformation") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwSetSystemInformation);
        else if (strcmp(e->SymbolName, "ObOpenObjectByPointer") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObOpenObjectByPointer);
        else if (strcmp(e->SymbolName, "ZwQueryInformationProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryInformationProcess);
        else if (strcmp(e->SymbolName, "SeLocateProcessImageName") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&SeLocateProcessImageName);
        else if (strcmp(e->SymbolName, "ZwQueryObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryObject);
        else if (strcmp(e->SymbolName, "ZwQueryVirtualMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryVirtualMemory);
        else if (strcmp(e->SymbolName, "ZwAllocateVirtualMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwAllocateVirtualMemory);
        else if (strcmp(e->SymbolName, "ZwFreeVirtualMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwFreeVirtualMemory);
        else if (strcmp(e->SymbolName, "ZwProtectVirtualMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwProtectVirtualMemory);
        else if (strcmp(e->SymbolName, "ZwLockVirtualMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwLockVirtualMemory);
        else if (strcmp(e->SymbolName, "ZwUnlockVirtualMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwUnlockVirtualMemory);
        else if (strcmp(e->SymbolName, "ZwFlushVirtualMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwFlushVirtualMemory);
        else if (strcmp(e->SymbolName, "ExGetFirmwareEnvironmentVariable") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExGetFirmwareEnvironmentVariable);
        else if (strcmp(e->SymbolName, "MmIsAddressValid") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmIsAddressValid);
        else if (strcmp(e->SymbolName, "MmGetPhysicalAddress") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmGetPhysicalAddress);
        else if (strcmp(e->SymbolName, "MmGetPhysicalMemoryRanges") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmGetPhysicalMemoryRanges);
        else if (strcmp(e->SymbolName, "KeCapturePersistentThreadState") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeCapturePersistentThreadState);
        else if (strcmp(e->SymbolName, "KeStackAttachProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeStackAttachProcess);
        else if (strcmp(e->SymbolName, "KeUnstackDetachProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeUnstackDetachProcess);
        else if (strcmp(e->SymbolName, "IoQueryFileInformation") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoQueryFileInformation);
        else if (strcmp(e->SymbolName, "IoAllocateWorkItem") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoAllocateWorkItem);
        else if (strcmp(e->SymbolName, "IoInitializeWorkItem") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoInitializeWorkItem);
        else if (strcmp(e->SymbolName, "IoQueueWorkItem") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoQueueWorkItem);
        else if (strcmp(e->SymbolName, "KeInitializeMutex") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeMutex);
        else if (strcmp(e->SymbolName, "KeInitializeEvent") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeEvent);
        else if (strcmp(e->SymbolName, "KeSetEvent") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeSetEvent);
        else if (strcmp(e->SymbolName, "KeResetEvent") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeResetEvent);
        else if (strcmp(e->SymbolName, "KeClearEvent") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeClearEvent);
        else if (strcmp(e->SymbolName, "KeReadStateEvent") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeReadStateEvent);
        else if (strcmp(e->SymbolName, "KeWaitForSingleObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeWaitForSingleObject);
        else if (strcmp(e->SymbolName, "KeWaitForMultipleObjects") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeWaitForMultipleObjects);
        else if (strcmp(e->SymbolName, "ZwWaitForSingleObject") == 0 ||
                 strcmp(e->SymbolName, "NtWaitForSingleObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwWaitForSingleObject);
        else if (strcmp(e->SymbolName, "KeDelayExecutionThread") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeDelayExecutionThread);
        else if (strcmp(e->SymbolName, "KeReleaseMutex") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeReleaseMutex);
        else if (strcmp(e->SymbolName, "KeInitializeMutant") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeMutant);
        else if (strcmp(e->SymbolName, "KeInitializeDpc") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeDpc);
        else if (strcmp(e->SymbolName, "KeInsertQueueDpc") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInsertQueueDpc);
        else if (strcmp(e->SymbolName, "KeInitializeTimer") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeTimer);
        else if (strcmp(e->SymbolName, "KeInitializeTimerEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeTimerEx);
        else if (strcmp(e->SymbolName, "KeSetTimer") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeSetTimer);
        else if (strcmp(e->SymbolName, "KeSetTimerEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeSetTimerEx);
        else if (strcmp(e->SymbolName, "KeCancelTimer") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeCancelTimer);
        else if (strcmp(e->SymbolName, "KeReadStateTimer") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeReadStateTimer);
        else if (strcmp(e->SymbolName, "RtlTimeToTimeFields") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlTimeToTimeFields);
        else if (strcmp(e->SymbolName, "ExSystemTimeToLocalTime") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExSystemTimeToLocalTime);
        else if (strcmp(e->SymbolName, "KeQuerySystemTimePrecise") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeQuerySystemTimePrecise);
        else if (strcmp(e->SymbolName, "RtlDuplicateUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlDuplicateUnicodeString);
        else if (strcmp(e->SymbolName, "_snprintf_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&_snprintf_s);
        else if (strcmp(e->SymbolName, "vsprintf_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&vsprintf_s);
        else if (strcmp(e->SymbolName, "swprintf_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&swprintf_s);
        else if (strcmp(e->SymbolName, "vswprintf_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&vswprintf_s);
        else if (strcmp(e->SymbolName, "_vsnwprintf") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&_vsnwprintf);
        else if (strcmp(e->SymbolName, "KeInitializeSpinLock") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeSpinLock);
        else if (strcmp(e->SymbolName, "KeAcquireSpinLockRaiseToDpc") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeAcquireSpinLockRaiseToDpc);
        else if (strcmp(e->SymbolName, "KeReleaseSpinLock") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeReleaseSpinLock);
        else if (strcmp(e->SymbolName, "KeAcquireSpinLockAtDpcLevel") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeAcquireSpinLockAtDpcLevel);
        else if (strcmp(e->SymbolName, "KeReleaseSpinLockFromDpcLevel") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeReleaseSpinLockFromDpcLevel);
        else if (strcmp(e->SymbolName, "ExAcquireSpinLockShared") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAcquireSpinLockShared);
        else if (strcmp(e->SymbolName, "ExAcquireSpinLockExclusive") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAcquireSpinLockExclusive);
        else if (strcmp(e->SymbolName, "ExReleaseSpinLockShared") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExReleaseSpinLockShared);
        else if (strcmp(e->SymbolName, "ExReleaseSpinLockExclusive") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExReleaseSpinLockExclusive);
        else if (strcmp(e->SymbolName, "ExInitializePushLock") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExInitializePushLock);
        else if (strcmp(e->SymbolName, "KeLowerIrql") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeLowerIrql);
        else if (strcmp(e->SymbolName, "KfRaiseIrql") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KfRaiseIrql);
        else if (strcmp(e->SymbolName, "KeAreAllApcsDisabled") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeAreAllApcsDisabled);
        else if (strcmp(e->SymbolName, "KeInitializeApc") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeApc);
        else if (strcmp(e->SymbolName, "KeInsertQueueApc") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInsertQueueApc);
        else if (strcmp(e->SymbolName, "ZwOpenDirectoryObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwOpenDirectoryObject);
        else if (strcmp(e->SymbolName, "ZwQueryDirectoryObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryDirectoryObject);
        else if (strcmp(e->SymbolName, "ZwOpenSection") == 0 ||
                 strcmp(e->SymbolName, "NtOpenSection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwOpenSection);
        else if (strcmp(e->SymbolName, "ZwMakeTemporaryObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwMakeTemporaryObject);
        else if (strcmp(e->SymbolName, "KeIpiGenericCall") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeIpiGenericCall);
        else if (strcmp(e->SymbolName, "KeExpandKernelStackAndCalloutEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeExpandKernelStackAndCalloutEx);
        else if (strcmp(e->SymbolName, "RtlPcToFileHeader") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlPcToFileHeader);
        else if (strcmp(e->SymbolName, "KeInitializeGuardedMutex") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeGuardedMutex);
        else if (strcmp(e->SymbolName, "KeAcquireGuardedMutex") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeAcquireGuardedMutex);
        else if (strcmp(e->SymbolName, "KeReleaseGuardedMutex") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeReleaseGuardedMutex);
        else if (strcmp(e->SymbolName, "ExGetPreviousMode") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExGetPreviousMode);
        else if (strcmp(e->SymbolName, "ExInitializeRundownProtection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExInitializeRundownProtection);
        else if (strcmp(e->SymbolName, "ExWaitForRundownProtectionRelease") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExWaitForRundownProtectionRelease);
        else if (strcmp(e->SymbolName, "strcpy_s") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&strcpy_s);
        else if (strcmp(e->SymbolName, "MmUnmapLockedPages") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmUnmapLockedPages);
        else if (strcmp(e->SymbolName, "MmAllocatePagesForMdl") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmAllocatePagesForMdl);
        else if (strcmp(e->SymbolName, "MmFreePagesFromMdl") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmFreePagesFromMdl);
        else if (strcmp(e->SymbolName, "MmBuildMdlForNonPagedPool") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmBuildMdlForNonPagedPool);
        else if (strcmp(e->SymbolName, "MmCreateSection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmCreateSection);
        else if (strcmp(e->SymbolName, "ZwCreateSection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwCreateSection);
        else if (strcmp(e->SymbolName, "ZwMapViewOfSection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwMapViewOfSection);
        else if (strcmp(e->SymbolName, "ZwUnmapViewOfSection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwUnmapViewOfSection);
        else if (strcmp(e->SymbolName, "MmMapViewInSystemSpace") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmMapViewInSystemSpace);
        else if (strcmp(e->SymbolName, "MmUnmapViewInSystemSpace") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmUnmapViewInSystemSpace);
        else if (strcmp(e->SymbolName, "RtlRandomEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlRandomEx);
        else if (strcmp(e->SymbolName, "RtlStringFromGUID") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlStringFromGUID);
        else if (strcmp(e->SymbolName, "ExAcquireRundownProtection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAcquireRundownProtection);
        else if (strcmp(e->SymbolName, "ExReleaseRundownProtection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExReleaseRundownProtection);
        else if (strcmp(e->SymbolName, "ZwCreateKey") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwCreateKey);
        else if (strcmp(e->SymbolName, "RtlCompareMemory") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_RtlCompareMemory);
        else if (strcmp(e->SymbolName, "ExAcquirePushLockExclusiveEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAcquirePushLockExclusiveEx);
        else if (strcmp(e->SymbolName, "ExReleasePushLockExclusiveEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExReleasePushLockExclusiveEx);
        else if (strcmp(e->SymbolName, "_stricmp") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&runtime_stricmp);
        else if (strcmp(e->SymbolName, "__chkstk") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_chkstk);
        else if (strcmp(e->SymbolName, "KeEnterCriticalRegion") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeEnterCriticalRegion);
        else if (strcmp(e->SymbolName, "KeLeaveCriticalRegion") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeLeaveCriticalRegion);
        else if (strcmp(e->SymbolName, "ProbeForWrite") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_ProbeForWrite);
        else if (strcmp(e->SymbolName, "ExAcquirePushLockSharedEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAcquirePushLockSharedEx);
        else if (strcmp(e->SymbolName, "ExReleasePushLockSharedEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExReleasePushLockSharedEx);
        else if (strcmp(e->SymbolName, "MmGetSystemRoutineAddress") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&MmGetSystemRoutineAddress);
        else if (strcmp(e->SymbolName, "DbgPrintEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&DbgPrintEx);
        else if (strcmp(e->SymbolName, "KeQueryActiveProcessorCountEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeQueryActiveProcessorCountEx);
        else if (strcmp(e->SymbolName, "KeGetCurrentProcessorNumberEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeGetCurrentProcessorNumberEx);
        else if (strcmp(e->SymbolName, "ExAllocateCacheAwareRundownProtection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAllocateCacheAwareRundownProtection);
        else if (strcmp(e->SymbolName, "ExFreeCacheAwareRundownProtection") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExFreeCacheAwareRundownProtection);
        else if (strcmp(e->SymbolName, "ExAcquireRundownProtectionCacheAwareEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExAcquireRundownProtectionCacheAwareEx);
        else if (strcmp(e->SymbolName, "ExReleaseRundownProtectionCacheAwareEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExReleaseRundownProtectionCacheAwareEx);
        else if (strcmp(e->SymbolName, "ExWaitForRundownProtectionReleaseCacheAware") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ExWaitForRundownProtectionReleaseCacheAware);
        else if (strcmp(e->SymbolName, "ObReferenceObjectByPointer") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObReferenceObjectByPointer);
        else if (strcmp(e->SymbolName, "PsGetCurrentThreadId") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetCurrentThreadId);
        else if (strcmp(e->SymbolName, "KeSetActualBasePriorityThread") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeSetActualBasePriorityThread);
        else if (strcmp(e->SymbolName, "KeSetBasePriorityThread") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeSetBasePriorityThread);
        else if (strcmp(e->SymbolName, "KeInitializeCrashDumpHeader") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeInitializeCrashDumpHeader);
    }
    if (e->DllName && strcmp(e->DllName, "HAL.dll") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "KeQueryPerformanceCounter") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeQueryPerformanceCounter);
    }
    if (e->DllName && strcmp(e->DllName, "cng.sys") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "BCryptOpenAlgorithmProvider") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptOpenAlgorithmProvider);
        else if (strcmp(e->SymbolName, "BCryptGetProperty") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptGetProperty);
        else if (strcmp(e->SymbolName, "BCryptCreateHash") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptCreateHash);
        else if (strcmp(e->SymbolName, "BCryptHashData") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptHashData);
        else if (strcmp(e->SymbolName, "BCryptFinishHash") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptFinishHash);
        else if (strcmp(e->SymbolName, "BCryptDestroyHash") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptDestroyHash);
        else if (strcmp(e->SymbolName, "BCryptCloseAlgorithmProvider") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptCloseAlgorithmProvider);
        else if (strcmp(e->SymbolName, "BCryptImportKeyPair") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptImportKeyPair);
        else if (strcmp(e->SymbolName, "BCryptVerifySignature") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&BCryptVerifySignature);
    }
    if (e->DllName && strcmp(e->DllName, "ci.dll") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "CiCheckSignedFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&CiCheckSignedFile);
        else if (strcmp(e->SymbolName, "CiFreePolicyInfo") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&CiFreePolicyInfo);
        else if (strcmp(e->SymbolName, "CiVerifyHashInCatalog") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&CiVerifyHashInCatalog);
        else if (strcmp(e->SymbolName, "CiValidateFileObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&CiValidateFileObject);
    }
    if (e->DllName && strcmp(e->DllName, "fltmgr.sys") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "FltRegisterFilter") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltRegisterFilter);
        else if (strcmp(e->SymbolName, "FltStartFiltering") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltStartFiltering);
        else if (strcmp(e->SymbolName, "FltUnregisterFilter") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltUnregisterFilter);
        else if (strcmp(e->SymbolName, "FltBuildDefaultSecurityDescriptor") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltBuildDefaultSecurityDescriptor);
        else if (strcmp(e->SymbolName, "FltFreeSecurityDescriptor") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltFreeSecurityDescriptor);
        else if (strcmp(e->SymbolName, "FltGetFileNameInformation") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltGetFileNameInformation);
        else if (strcmp(e->SymbolName, "FltParseFileNameInformation") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltParseFileNameInformation);
        else if (strcmp(e->SymbolName, "FltReleaseFileNameInformation") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltReleaseFileNameInformation);
        else if (strcmp(e->SymbolName, "FltQueryInformationFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltQueryInformationFile);
        else if (strcmp(e->SymbolName, "FltReadFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltReadFile);
        else if (strcmp(e->SymbolName, "FltCreateCommunicationPort") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltCreateCommunicationPort);
        else if (strcmp(e->SymbolName, "FltCloseCommunicationPort") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltCloseCommunicationPort);
        else if (strcmp(e->SymbolName, "FltGetRoutineAddress") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&FltGetRoutineAddress);
    }
}

static int g_initialized = 0;

const IMPORT_REGISTRY_ENTRY* import_registry_lookup(
    const char* dll_name,
    const char* symbol_name
) {
    if (!dll_name || !symbol_name) return NULL;

    if (!g_initialized) {
        for (IMPORT_REGISTRY_ENTRY* e = g_imports; e->DllName != NULL; e++) {
            init_registry_entry(e);
        }
        g_initialized = 1;
    }

    for (IMPORT_REGISTRY_ENTRY* e = g_imports; e->DllName != NULL; e++) {
        if (strcmp(e->DllName, dll_name) == 0 &&
            strcmp(e->SymbolName, symbol_name) == 0) {
            return e;
        }
    }

    return NULL;
}

int import_registry_has_module(const char* dll_name) {
    if (!dll_name) return 0;
    if (!g_initialized) {
        for (IMPORT_REGISTRY_ENTRY* e = g_imports; e->DllName != NULL; e++) {
            init_registry_entry(e);
        }
        g_initialized = 1;
    }
    for (IMPORT_REGISTRY_ENTRY* e = g_imports; e->DllName != NULL; e++) {
        if (strcmp(e->DllName, dll_name) == 0) return 1;
    }
    return 0;
}

void import_registry_bind_guest_exports(const char* dll_name) {
    if (!dll_name || !*dll_name) return;
    if (!g_initialized) {
        for (IMPORT_REGISTRY_ENTRY* e = g_imports; e->DllName != NULL; e++) {
            init_registry_entry(e);
        }
        g_initialized = 1;
    }
    for (IMPORT_REGISTRY_ENTRY* e = g_imports; e->DllName != NULL; e++) {
        if (strcmp(e->DllName, dll_name) != 0 || !e->SymbolName || !e->Address)
            continue;
        (void)lwk_guest_module_bind_export(dll_name, e->SymbolName, e->Address);
    }
    if (strcmp(dll_name, "ntoskrnl.exe") == 0) {
        LWK_MODULE module;
        if (lwk_guest_module_find("ntoskrnl.exe", &module) == 0 &&
            module.image && module.image->host_backing) {
            const uint8_t* bytes = (const uint8_t*)module.image->host_backing;
            uint32_t lfanew = 0;
            memcpy(&lfanew, bytes + 0x3c, sizeof(lfanew));
            uint32_t timestamp = 0;
            if (lfanew + 8 + sizeof(timestamp) <= module.image->image_size)
                memcpy(&timestamp, bytes + lfanew + 8, sizeof(timestamp));
            /* Non-exported ntoskrnl functions are build-specific.  The
             * current cached Windows 11 28000.3779 image resolves
             * ObReferenceProcessHandleTable to RVA 0x971D20 (confirmed by
             * its public PDB); other builds must not bind that address. */
            if (timestamp == 0xF9310087u) {
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "ObReferenceProcessHandleTable",
                    0x971D20u, import_function_address((IMPORT_FUNCTION_POINTER)&ObReferenceProcessHandleTable));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "KdCopyDataBlock",
                    0x603EE4u, import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_KdCopyDataBlock));
                /* Undocumented independent-page helpers used by vgk v1.19.
                 * RVAs from the matching ntkrnlmp.pdb for timestamp
                 * 0xF9310087 (28000.3779). */
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "MmAllocateIndependentPages",
                    0xB3BA10u, import_function_address((IMPORT_FUNCTION_POINTER)&MmAllocateIndependentPages));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "MmAllocateIndependentPagesEx",
                    0xB3BA2Cu, import_function_address((IMPORT_FUNCTION_POINTER)&MmAllocateIndependentPagesEx));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "MmSetPageProtection",
                    0x5121A0u, import_function_address((IMPORT_FUNCTION_POINTER)&MmSetPageProtection));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "MmFreeIndependentPages",
                    0x208EF0u, import_function_address((IMPORT_FUNCTION_POINTER)&MmFreeIndependentPages));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "SeRegisterImageVerificationCallback",
                    0x826110u, import_function_address((IMPORT_FUNCTION_POINTER)&SeRegisterImageVerificationCallback));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "SeUnregisterImageVerificationCallback",
                    0x826190u, import_function_address((IMPORT_FUNCTION_POINTER)&SeUnregisterImageVerificationCallback));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "PsAcquireProcessExitSynchronization",
                    0x957090u, import_function_address((IMPORT_FUNCTION_POINTER)&PsAcquireProcessExitSynchronization));
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "PsReleaseProcessExitSynchronization",
                    0xA6AB50u, import_function_address((IMPORT_FUNCTION_POINTER)&PsReleaseProcessExitSynchronization));
            }
            /* Windows 10 19041.7940: public ntkrnlmp.pdb RSDS identity
             * 91D0DC35-E73A-CA63-040B-E3D2B7C9940A, age 1, resolves
             * ObReferenceProcessHandleTable to PAGE:0xA6CEC (RVA 0x673CEC).
             * Require both PE timestamp and the exact RSDS record. */
            static const uint8_t rsds_19041[] = {
                'R', 'S', 'D', 'S',
                0x35, 0xDC, 0xD0, 0x91, 0x3A, 0xE7, 0x63, 0xCA,
                0x04, 0x0B, 0xE3, 0xD2, 0xB7, 0xC9, 0x94, 0x0A,
                0x01, 0x00, 0x00, 0x00
            };
            if (timestamp == 0x39584DE7u &&
                module.image->image_size >= 0x41220u + sizeof(rsds_19041) &&
                memcmp(bytes + 0x41220u, rsds_19041, sizeof(rsds_19041)) == 0) {
                (void)lwk_guest_module_bind_internal_rva(
                    "ntoskrnl.exe", "ObReferenceProcessHandleTable",
                    0x673CECu,
                    import_function_address((IMPORT_FUNCTION_POINTER)&ObReferenceProcessHandleTable));
            }
        }
    }
}

const char* import_resolution_kind_to_string(IMPORT_RESOLUTION_KIND kind) {
    switch (kind) {
        case IMPORT_RESOLVED_REAL:       return "resolved_real";
        case IMPORT_STUB_IMPLEMENTED:    return "stub_implemented";
        case IMPORT_STUB_NOOP:           return "stub_noop";
        case IMPORT_STUB_FAILURE:        return "stub_failure";
        case IMPORT_STUB_INSTRUMENTED:   return "stub_instrumented";
        case IMPORT_STUB_SAFETY_TRAP:    return "safety_trap";
        case IMPORT_UNRESOLVED:          return "unresolved";
        case IMPORT_BLOCKER:             return "blocker";
        default:                         return "unknown";
    }
}
