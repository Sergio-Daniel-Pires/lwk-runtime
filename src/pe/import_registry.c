#include "pe/import_registry.h"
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
#include "nt/cpu_environment.h"
#include "nt/kernel_callbacks.h"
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

// Avoid exporting Windows-conflicting names from our C objects.
extern void lwk_stub_RtlInitUnicodeString(void* dst, const void* src);
extern void lwk_stub_RtlFreeUnicodeString(void* us);

#ifndef _WIN32
extern unsigned int lwk_stub_RtlCopyUnicodeString(void* dest, const void* src);
extern unsigned int lwk_stub_RtlAppendUnicodeStringToString(void* dest, const void* src);
extern unsigned int lwk_stub_RtlAnsiStringToUnicodeString(void* dest, const void* src, int allocate);
#endif
extern int IoCreateDevice(void* DriverObject, ULONG DeviceExtensionSize,
                          void* DeviceName, ULONG DeviceType,
                          ULONG DeviceCharacteristics,
                          int Exclusive, void** DeviceObject);
extern int IoCreateSymbolicLink(void* SymbolicLinkName, void* DeviceName);
extern void IofCompleteRequest(void* Irp, unsigned char PriorityBoost);
extern int IoDeleteDevice(void* DeviceObject);
extern int IoDeleteSymbolicLink(void* SymbolicLinkName);
// On _WIN32, do not expose Windows-conflicting names directly.
// Use lwk_stub_* and map imported symbol names through import_registry.
extern void lwk_stub_ProbeForRead(const void* Address, unsigned long long Length, unsigned long Alignment);
extern int lwk_stub_C_specific_handler(void* ExceptionRecord, void* EstablisherFrame,
                                       void* ContextRecord, void* DispatcherContext);
extern void* IoAllocateMdl(void* VirtualAddress, unsigned long Length,
                            int SecondaryBuffer, int ChargeQuota, void* Irp);
extern void IoFreeMdl(void* Mdl);
extern int MmProbeAndLockPages(void* Mdl, int AccessMode, int Operation);
extern void MmUnlockPages(void* Mdl);
extern void* MmMapLockedPagesSpecifyCache(void* Mdl, int AccessMode,
                                           int CacheType, void* RequestedAddress,
                                           ULONG BugCheckOnFailure, ULONG Priority);

extern void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage);
extern void KeInitializeGuardedMutex(void* Mutex);
extern void KeAcquireGuardedMutex(void* Mutex);
extern void KeReleaseGuardedMutex(void* Mutex);
extern char ExGetPreviousMode(void);
extern void ExInitializeRundownProtection(void* RunRef);
extern void ExWaitForRundownProtectionRelease(void* RunRef);
extern int strcpy_s(char* dst, unsigned long long dst_size, const char* src);
extern void MmUnmapLockedPages(void* BaseAddress, void* Mdl);
extern unsigned long long MmAllocatePagesForMdl(long long LowAddress, long long HighAddress,
                                                  long long SkipBytes, unsigned long long TotalBytes);
extern void MmFreePagesFromMdl(void* MemoryDescriptorList);


#define IMPORT_STUB_FUNCTION IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_FUNCTION
#define IMPORT_TRAP_FUNCTION IMPORT_STUB_SAFETY_TRAP, IMPORT_SYMBOL_FUNCTION

static IMPORT_REGISTRY_ENTRY g_imports[] = {
    {"ntoskrnl.exe", "DbgPrint", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlInitUnicodeString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlFreeUnicodeString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeGetCurrentIrql", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoCreateDevice", NULL, IMPORT_STUB_FUNCTION},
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
    {"ntoskrnl.exe", "ZwQuerySystemInformation", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsCreateSystemThread", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsGetProcessDebugPort", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsSetCreateProcessNotifyRoutineEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsSetCreateThreadNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsRemoveCreateThreadNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsSetLoadImageNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "PsRemoveLoadImageNotifyRoutine", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObRegisterCallbacks", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObUnRegisterCallbacks", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "CmRegisterCallbackEx", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "CmUnRegisterCallback", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KdDebuggerEnabled", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdDebuggerNotPresent", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdEnteredDebugger", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdChangeOption", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "ObReferenceObjectByHandle", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAllocatePoolWithTag", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExAllocatePool", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExFreePoolWithTag", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ExFreePool", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "ZwClose", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwOpenKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryValueKey", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwOpenFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryInformationFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwFlushBuffersFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwReadFile", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwWriteFile", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "KeNumberProcessors", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "MmHighestUserAddress", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "IoFileObjectType", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},

    {"ntoskrnl.exe", "RtlPrefixUnicodeString", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "RtlMultiByteToUnicodeN", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ObfDereferenceObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoGetCurrentProcess", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoQueryFileInformation", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoAllocateWorkItem", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoInitializeWorkItem", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "IoQueueWorkItem", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeMutex", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReleaseMutex", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeMutant", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeDpc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInsertQueueDpc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInitializeTimer", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeSetTimer", NULL, IMPORT_STUB_FUNCTION},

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

    {"HAL.dll", "KeQueryPerformanceCounter", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "KeInitializeSpinLock", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeAcquireSpinLockRaiseToDpc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReleaseSpinLock", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeAcquireSpinLockAtDpcLevel", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeReleaseSpinLockFromDpcLevel", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeLowerIrql", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KfRaiseIrql", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeAreAllApcsDisabled", NULL, IMPORT_STUB_FUNCTION},

    {"ntoskrnl.exe", "KeInitializeApc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeInsertQueueApc", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwOpenDirectoryObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "ZwQueryDirectoryObject", NULL, IMPORT_STUB_FUNCTION},
    {"ntoskrnl.exe", "KeIpiGenericCall", NULL, IMPORT_STUB_FUNCTION},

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

    {NULL, NULL, NULL, IMPORT_UNRESOLVED, IMPORT_SYMBOL_FUNCTION}
};

static void init_registry_entry(IMPORT_REGISTRY_ENTRY* e) {
    if (e->DllName && strcmp(e->DllName, "ntoskrnl.exe") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "DbgPrint") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&DbgPrint);
        else if (strcmp(e->SymbolName, "RtlInitUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&lwk_stub_RtlInitUnicodeString);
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
        else if (strcmp(e->SymbolName, "ZwQuerySystemInformation") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQuerySystemInformation);
        else if (strcmp(e->SymbolName, "PsCreateSystemThread") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsCreateSystemThread);
        else if (strcmp(e->SymbolName, "PsGetProcessDebugPort") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&PsGetProcessDebugPort);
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
        else if (strcmp(e->SymbolName, "KdDebuggerEnabled") == 0)
            e->Address = &KdDebuggerEnabled;
        else if (strcmp(e->SymbolName, "KdDebuggerNotPresent") == 0)
            e->Address = &KdDebuggerNotPresent;
        else if (strcmp(e->SymbolName, "KdEnteredDebugger") == 0)
            e->Address = &KdEnteredDebugger;
        else if (strcmp(e->SymbolName, "KdChangeOption") == 0)
            e->Address = &KdChangeOption;
        else if (strcmp(e->SymbolName, "ZwClose") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwClose);
        else if (strcmp(e->SymbolName, "ZwOpenKey") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwOpenKey);
        else if (strcmp(e->SymbolName, "ZwQueryValueKey") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryValueKey);
        else if (strcmp(e->SymbolName, "ZwOpenFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwOpenFile);
        else if (strcmp(e->SymbolName, "ZwQueryInformationFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwQueryInformationFile);
        else if (strcmp(e->SymbolName, "ZwFlushBuffersFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwFlushBuffersFile);
        else if (strcmp(e->SymbolName, "ZwReadFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwReadFile);
        else if (strcmp(e->SymbolName, "ZwWriteFile") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ZwWriteFile);
        else if (strcmp(e->SymbolName, "IoCreateFileEx") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoCreateFileEx);
        else if (strcmp(e->SymbolName, "ObReferenceObjectByHandle") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObReferenceObjectByHandle);
        else if (strcmp(e->SymbolName, "KeNumberProcessors") == 0)
            e->Address = &KeNumberProcessors;
        else if (strcmp(e->SymbolName, "MmHighestUserAddress") == 0)
            e->Address = &MmHighestUserAddress;
        else if (strcmp(e->SymbolName, "IoFileObjectType") == 0)
            e->Address = &IoFileObjectType;
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "RtlPrefixUnicodeString") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlPrefixUnicodeString);
#endif
        else if (strcmp(e->SymbolName, "RtlMultiByteToUnicodeN") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&RtlMultiByteToUnicodeN);
        else if (strcmp(e->SymbolName, "ObfDereferenceObject") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&ObfDereferenceObject);
        else if (strcmp(e->SymbolName, "IoGetCurrentProcess") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&IoGetCurrentProcess);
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
        else if (strcmp(e->SymbolName, "KeSetTimer") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeSetTimer);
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
        else if (strcmp(e->SymbolName, "KeIpiGenericCall") == 0)
            e->Address = import_function_address((IMPORT_FUNCTION_POINTER)&KeIpiGenericCall);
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
