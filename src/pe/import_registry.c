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
extern int KeGetCurrentIrql(void);
extern int IoCreateDevice(void* DriverObject, unsigned long DeviceExtensionSize,
                          void* DeviceName, unsigned long DeviceType,
                          unsigned long DeviceCharacteristics,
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
extern void* MmMapLockedPagesSpecifyCache(void* Mdl, int AccessMode, void* MemoryType,
                                           int CacheType, void* RequestedAddress,
                                           unsigned long BugCheckOnFailure,
                                            unsigned long Priority);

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


static IMPORT_REGISTRY_ENTRY g_imports[] = {
    {"ntoskrnl.exe", "DbgPrint", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "RtlInitUnicodeString", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "RtlFreeUnicodeString", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeGetCurrentIrql", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoCreateDevice", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoCreateSymbolicLink", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IofCompleteRequest", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoDeleteDevice", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoDeleteSymbolicLink", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ProbeForRead", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "__C_specific_handler", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoAllocateMdl", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoFreeMdl", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "MmProbeAndLockPages", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "MmUnlockPages", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "MmMapLockedPagesSpecifyCache", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "strcmp", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "strlen", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "memcpy", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "memset", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "strchr", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "wcslen", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "wcscpy_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "wcscat_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "strncpy_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "strnlen", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "KeBugCheckEx", NULL, IMPORT_STUB_SAFETY_TRAP},
    {"ntoskrnl.exe", "KeRegisterBugCheckReasonCallback", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeDeregisterBugCheckReasonCallback", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwTerminateProcess", NULL, IMPORT_STUB_SAFETY_TRAP},
    {"ntoskrnl.exe", "IoCreateFileEx", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwQuerySystemInformation", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "PsCreateSystemThread", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "PsGetProcessDebugPort", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "PsSetCreateProcessNotifyRoutineEx", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "PsSetCreateThreadNotifyRoutine", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "PsRemoveCreateThreadNotifyRoutine", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "PsSetLoadImageNotifyRoutine", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "PsRemoveLoadImageNotifyRoutine", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ObRegisterCallbacks", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ObUnRegisterCallbacks", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "CmRegisterCallbackEx", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "CmUnRegisterCallback", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KdDebuggerEnabled", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdDebuggerNotPresent", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdEnteredDebugger", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "KdChangeOption", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "ObReferenceObjectByHandle", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExAllocatePoolWithTag", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExAllocatePool", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExFreePoolWithTag", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExFreePool", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "ZwClose", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwOpenKey", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwQueryValueKey", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwOpenFile", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwQueryInformationFile", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwFlushBuffersFile", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwReadFile", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwWriteFile", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "KeNumberProcessors", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "MmHighestUserAddress", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},
    {"ntoskrnl.exe", "IoFileObjectType", NULL, IMPORT_STUB_IMPLEMENTED, IMPORT_SYMBOL_DATA},

    {"ntoskrnl.exe", "RtlPrefixUnicodeString", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "RtlMultiByteToUnicodeN", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ObfDereferenceObject", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoGetCurrentProcess", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoQueryFileInformation", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoAllocateWorkItem", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoInitializeWorkItem", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "IoQueueWorkItem", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeInitializeMutex", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeReleaseMutex", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeInitializeMutant", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeInitializeDpc", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeInsertQueueDpc", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeInitializeTimer", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeSetTimer", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "RtlTimeToTimeFields", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExSystemTimeToLocalTime", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeQuerySystemTimePrecise", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "RtlDuplicateUnicodeString", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "_snprintf_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "vsprintf_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "swprintf_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "vswprintf_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "_vsnwprintf", NULL, IMPORT_STUB_IMPLEMENTED},

    {"cng.sys", "BCryptOpenAlgorithmProvider", NULL, IMPORT_STUB_IMPLEMENTED},
    {"cng.sys", "BCryptGetProperty", NULL, IMPORT_STUB_IMPLEMENTED},
    {"cng.sys", "BCryptCreateHash", NULL, IMPORT_STUB_IMPLEMENTED},
    {"cng.sys", "BCryptHashData", NULL, IMPORT_STUB_IMPLEMENTED},
    {"cng.sys", "BCryptFinishHash", NULL, IMPORT_STUB_IMPLEMENTED},
    {"cng.sys", "BCryptDestroyHash", NULL, IMPORT_STUB_IMPLEMENTED},
    {"cng.sys", "BCryptCloseAlgorithmProvider", NULL, IMPORT_STUB_IMPLEMENTED},

    {"cng.sys", "BCryptVerifySignature", NULL, IMPORT_STUB_IMPLEMENTED},
    {"cng.sys", "BCryptImportKeyPair", NULL, IMPORT_STUB_IMPLEMENTED},

    {"HAL.dll", "KeQueryPerformanceCounter", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "KeInitializeSpinLock", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeAcquireSpinLockRaiseToDpc", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeReleaseSpinLock", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeAcquireSpinLockAtDpcLevel", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeReleaseSpinLockFromDpcLevel", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeLowerIrql", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KfRaiseIrql", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeAreAllApcsDisabled", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "KeInitializeApc", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeInsertQueueApc", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwOpenDirectoryObject", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ZwQueryDirectoryObject", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeIpiGenericCall", NULL, IMPORT_STUB_IMPLEMENTED},

    {"ntoskrnl.exe", "RtlPcToFileHeader", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeInitializeGuardedMutex", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeAcquireGuardedMutex", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "KeReleaseGuardedMutex", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExGetPreviousMode", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExInitializeRundownProtection", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "ExWaitForRundownProtectionRelease", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "strcpy_s", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "MmUnmapLockedPages", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "MmAllocatePagesForMdl", NULL, IMPORT_STUB_IMPLEMENTED},
    {"ntoskrnl.exe", "MmFreePagesFromMdl", NULL, IMPORT_STUB_IMPLEMENTED},

    {NULL, NULL, NULL, IMPORT_UNRESOLVED}
};

static void init_registry_entry(IMPORT_REGISTRY_ENTRY* e) {
    if (e->DllName && strcmp(e->DllName, "ntoskrnl.exe") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "DbgPrint") == 0)
            e->Address = (void*)&DbgPrint;
        else if (strcmp(e->SymbolName, "RtlInitUnicodeString") == 0)
            e->Address = (void*)&lwk_stub_RtlInitUnicodeString;
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "RtlCopyUnicodeString") == 0)
            e->Address = (void*)&lwk_stub_RtlCopyUnicodeString;
        else if (strcmp(e->SymbolName, "RtlAppendUnicodeStringToString") == 0)
            e->Address = (void*)&lwk_stub_RtlAppendUnicodeStringToString;
#endif
        else if (strcmp(e->SymbolName, "RtlFreeUnicodeString") == 0)
            e->Address = (void*)&lwk_stub_RtlFreeUnicodeString;
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "RtlAnsiStringToUnicodeString") == 0)
            e->Address = (void*)&lwk_stub_RtlAnsiStringToUnicodeString;
#endif
        else if (strcmp(e->SymbolName, "KeGetCurrentIrql") == 0)
            e->Address = (void*)&KeGetCurrentIrql;
        else if (strcmp(e->SymbolName, "IoCreateDevice") == 0)
            e->Address = (void*)&IoCreateDevice;
        else if (strcmp(e->SymbolName, "IoCreateSymbolicLink") == 0)
            e->Address = (void*)&IoCreateSymbolicLink;
        else if (strcmp(e->SymbolName, "IofCompleteRequest") == 0)
            e->Address = (void*)&IofCompleteRequest;
        else if (strcmp(e->SymbolName, "IoDeleteDevice") == 0)
            e->Address = (void*)&IoDeleteDevice;
        else if (strcmp(e->SymbolName, "IoDeleteSymbolicLink") == 0)
            e->Address = (void*)&IoDeleteSymbolicLink;
        else if (strcmp(e->SymbolName, "ProbeForRead") == 0)
            e->Address = (void*)&lwk_stub_ProbeForRead;
        else if (strcmp(e->SymbolName, "__C_specific_handler") == 0)
            e->Address = (void*)&lwk_stub_C_specific_handler;
        else if (strcmp(e->SymbolName, "IoAllocateMdl") == 0)
            e->Address = (void*)&IoAllocateMdl;
        else if (strcmp(e->SymbolName, "IoFreeMdl") == 0)
            e->Address = (void*)&IoFreeMdl;
        else if (strcmp(e->SymbolName, "MmProbeAndLockPages") == 0)
            e->Address = (void*)&MmProbeAndLockPages;
        else if (strcmp(e->SymbolName, "MmUnlockPages") == 0)
            e->Address = (void*)&MmUnlockPages;
        else if (strcmp(e->SymbolName, "MmMapLockedPagesSpecifyCache") == 0)
            e->Address = (void*)&MmMapLockedPagesSpecifyCache;
        else if (strcmp(e->SymbolName, "strcmp") == 0)
            e->Address = (void*)&runtime_strcmp;
        else if (strcmp(e->SymbolName, "strlen") == 0)
            e->Address = (void*)&runtime_strlen;
        else if (strcmp(e->SymbolName, "memcpy") == 0)
            e->Address = (void*)&runtime_memcpy;
        else if (strcmp(e->SymbolName, "memset") == 0)
            e->Address = (void*)&runtime_memset;
        else if (strcmp(e->SymbolName, "strchr") == 0)
            e->Address = (void*)&runtime_strchr;
        else if (strcmp(e->SymbolName, "wcslen") == 0)
            e->Address = (void*)&runtime_wcslen16;
        else if (strcmp(e->SymbolName, "wcscpy_s") == 0)
            e->Address = (void*)&wcscpy_s;
        else if (strcmp(e->SymbolName, "wcscat_s") == 0)
            e->Address = (void*)&wcscat_s;
        else if (strcmp(e->SymbolName, "strncpy_s") == 0)
            e->Address = (void*)&strncpy_s;
        else if (strcmp(e->SymbolName, "strnlen") == 0)
            e->Address = (void*)&runtime_strnlen;
        else if (strcmp(e->SymbolName, "KeBugCheckEx") == 0)
            e->Address = (void*)&KeBugCheckEx;
        else if (strcmp(e->SymbolName, "KeRegisterBugCheckReasonCallback") == 0)
            e->Address = (void*)&KeRegisterBugCheckReasonCallback;
        else if (strcmp(e->SymbolName, "KeDeregisterBugCheckReasonCallback") == 0)
            e->Address = (void*)&KeDeregisterBugCheckReasonCallback;
        else if (strcmp(e->SymbolName, "ZwTerminateProcess") == 0)
            e->Address = (void*)&ZwTerminateProcess;
        else if (strcmp(e->SymbolName, "ExFreePoolWithTag") == 0)
            e->Address = (void*)&ExFreePoolWithTag;
        else if (strcmp(e->SymbolName, "ExAllocatePoolWithTag") == 0)
            e->Address = (void*)&ExAllocatePoolWithTag;
        else if (strcmp(e->SymbolName, "ExAllocatePool") == 0)
            e->Address = (void*)&ExAllocatePool;
        else if (strcmp(e->SymbolName, "ExFreePool") == 0)
            e->Address = (void*)&ExFreePool;
        else if (strcmp(e->SymbolName, "ZwQuerySystemInformation") == 0)
            e->Address = (void*)&ZwQuerySystemInformation;
        else if (strcmp(e->SymbolName, "PsCreateSystemThread") == 0)
            e->Address = (void*)&PsCreateSystemThread;
        else if (strcmp(e->SymbolName, "PsGetProcessDebugPort") == 0)
            e->Address = (void*)&PsGetProcessDebugPort;
        else if (strcmp(e->SymbolName, "PsSetCreateProcessNotifyRoutineEx") == 0)
            e->Address = (void*)&PsSetCreateProcessNotifyRoutineEx;
        else if (strcmp(e->SymbolName, "PsSetCreateThreadNotifyRoutine") == 0)
            e->Address = (void*)&PsSetCreateThreadNotifyRoutine;
        else if (strcmp(e->SymbolName, "PsRemoveCreateThreadNotifyRoutine") == 0)
            e->Address = (void*)&PsRemoveCreateThreadNotifyRoutine;
        else if (strcmp(e->SymbolName, "PsSetLoadImageNotifyRoutine") == 0)
            e->Address = (void*)&PsSetLoadImageNotifyRoutine;
        else if (strcmp(e->SymbolName, "PsRemoveLoadImageNotifyRoutine") == 0)
            e->Address = (void*)&PsRemoveLoadImageNotifyRoutine;
        else if (strcmp(e->SymbolName, "ObRegisterCallbacks") == 0)
            e->Address = (void*)&ObRegisterCallbacks;
        else if (strcmp(e->SymbolName, "ObUnRegisterCallbacks") == 0)
            e->Address = (void*)&ObUnRegisterCallbacks;
        else if (strcmp(e->SymbolName, "CmRegisterCallbackEx") == 0)
            e->Address = (void*)&CmRegisterCallbackEx;
        else if (strcmp(e->SymbolName, "CmUnRegisterCallback") == 0)
            e->Address = (void*)&CmUnRegisterCallback;
        else if (strcmp(e->SymbolName, "KdDebuggerEnabled") == 0)
            e->Address = (void*)&KdDebuggerEnabled;
        else if (strcmp(e->SymbolName, "KdDebuggerNotPresent") == 0)
            e->Address = (void*)&KdDebuggerNotPresent;
        else if (strcmp(e->SymbolName, "KdEnteredDebugger") == 0)
            e->Address = (void*)&KdEnteredDebugger;
        else if (strcmp(e->SymbolName, "KdChangeOption") == 0)
            e->Address = (void*)&KdChangeOption;
        else if (strcmp(e->SymbolName, "ZwClose") == 0)
            e->Address = (void*)&ZwClose;
        else if (strcmp(e->SymbolName, "ZwOpenKey") == 0)
            e->Address = (void*)&ZwOpenKey;
        else if (strcmp(e->SymbolName, "ZwQueryValueKey") == 0)
            e->Address = (void*)&ZwQueryValueKey;
        else if (strcmp(e->SymbolName, "ZwOpenFile") == 0)
            e->Address = (void*)&ZwOpenFile;
        else if (strcmp(e->SymbolName, "ZwQueryInformationFile") == 0)
            e->Address = (void*)&ZwQueryInformationFile;
        else if (strcmp(e->SymbolName, "ZwFlushBuffersFile") == 0)
            e->Address = (void*)&ZwFlushBuffersFile;
        else if (strcmp(e->SymbolName, "ZwReadFile") == 0)
            e->Address = (void*)&ZwReadFile;
        else if (strcmp(e->SymbolName, "ZwWriteFile") == 0)
            e->Address = (void*)&ZwWriteFile;
        else if (strcmp(e->SymbolName, "IoCreateFileEx") == 0)
            e->Address = (void*)&IoCreateFileEx;
        else if (strcmp(e->SymbolName, "ObReferenceObjectByHandle") == 0)
            e->Address = (void*)&ObReferenceObjectByHandle;
        else if (strcmp(e->SymbolName, "KeNumberProcessors") == 0)
            e->Address = (void*)&KeNumberProcessors;
        else if (strcmp(e->SymbolName, "MmHighestUserAddress") == 0)
            e->Address = (void*)&MmHighestUserAddress;
        else if (strcmp(e->SymbolName, "IoFileObjectType") == 0)
            e->Address = (void*)&IoFileObjectType;
#ifndef _WIN32
        else if (strcmp(e->SymbolName, "RtlPrefixUnicodeString") == 0)
            e->Address = (void*)&RtlPrefixUnicodeString;
#endif
        else if (strcmp(e->SymbolName, "RtlMultiByteToUnicodeN") == 0)
            e->Address = (void*)&RtlMultiByteToUnicodeN;
        else if (strcmp(e->SymbolName, "ObfDereferenceObject") == 0)
            e->Address = (void*)&ObfDereferenceObject;
        else if (strcmp(e->SymbolName, "IoGetCurrentProcess") == 0)
            e->Address = (void*)&IoGetCurrentProcess;
        else if (strcmp(e->SymbolName, "IoQueryFileInformation") == 0)
            e->Address = (void*)&IoQueryFileInformation;
        else if (strcmp(e->SymbolName, "IoAllocateWorkItem") == 0)
            e->Address = (void*)&IoAllocateWorkItem;
        else if (strcmp(e->SymbolName, "IoInitializeWorkItem") == 0)
            e->Address = (void*)&IoInitializeWorkItem;
        else if (strcmp(e->SymbolName, "IoQueueWorkItem") == 0)
            e->Address = (void*)&IoQueueWorkItem;
        else if (strcmp(e->SymbolName, "KeInitializeMutex") == 0)
            e->Address = (void*)&KeInitializeMutex;
        else if (strcmp(e->SymbolName, "KeReleaseMutex") == 0)
            e->Address = (void*)&KeReleaseMutex;
        else if (strcmp(e->SymbolName, "KeInitializeMutant") == 0)
            e->Address = (void*)&KeInitializeMutant;
        else if (strcmp(e->SymbolName, "KeInitializeDpc") == 0)
            e->Address = (void*)&KeInitializeDpc;
        else if (strcmp(e->SymbolName, "KeInsertQueueDpc") == 0)
            e->Address = (void*)&KeInsertQueueDpc;
        else if (strcmp(e->SymbolName, "KeInitializeTimer") == 0)
            e->Address = (void*)&KeInitializeTimer;
        else if (strcmp(e->SymbolName, "KeSetTimer") == 0)
            e->Address = (void*)&KeSetTimer;
        else if (strcmp(e->SymbolName, "RtlTimeToTimeFields") == 0)
            e->Address = (void*)&lwk_stub_RtlTimeToTimeFields;
        else if (strcmp(e->SymbolName, "ExSystemTimeToLocalTime") == 0)
            e->Address = (void*)&ExSystemTimeToLocalTime;
        else if (strcmp(e->SymbolName, "KeQuerySystemTimePrecise") == 0)
            e->Address = (void*)&KeQuerySystemTimePrecise;
        else if (strcmp(e->SymbolName, "RtlDuplicateUnicodeString") == 0)
            e->Address = (void*)&RtlDuplicateUnicodeString;
        else if (strcmp(e->SymbolName, "_snprintf_s") == 0)
            e->Address = (void*)&_snprintf_s;
        else if (strcmp(e->SymbolName, "vsprintf_s") == 0)
            e->Address = (void*)&vsprintf_s;
        else if (strcmp(e->SymbolName, "swprintf_s") == 0)
            e->Address = (void*)&swprintf_s;
        else if (strcmp(e->SymbolName, "vswprintf_s") == 0)
            e->Address = (void*)&vswprintf_s;
        else if (strcmp(e->SymbolName, "_vsnwprintf") == 0)
            e->Address = (void*)&_vsnwprintf;
        else if (strcmp(e->SymbolName, "KeInitializeSpinLock") == 0)
            e->Address = (void*)&KeInitializeSpinLock;
        else if (strcmp(e->SymbolName, "KeAcquireSpinLockRaiseToDpc") == 0)
            e->Address = (void*)&KeAcquireSpinLockRaiseToDpc;
        else if (strcmp(e->SymbolName, "KeReleaseSpinLock") == 0)
            e->Address = (void*)&KeReleaseSpinLock;
        else if (strcmp(e->SymbolName, "KeAcquireSpinLockAtDpcLevel") == 0)
            e->Address = (void*)&KeAcquireSpinLockAtDpcLevel;
        else if (strcmp(e->SymbolName, "KeReleaseSpinLockFromDpcLevel") == 0)
            e->Address = (void*)&KeReleaseSpinLockFromDpcLevel;
        else if (strcmp(e->SymbolName, "KeLowerIrql") == 0)
            e->Address = (void*)&KeLowerIrql;
        else if (strcmp(e->SymbolName, "KfRaiseIrql") == 0)
            e->Address = (void*)&KfRaiseIrql;
        else if (strcmp(e->SymbolName, "KeAreAllApcsDisabled") == 0)
            e->Address = (void*)&KeAreAllApcsDisabled;
        else if (strcmp(e->SymbolName, "KeInitializeApc") == 0)
            e->Address = (void*)&KeInitializeApc;
        else if (strcmp(e->SymbolName, "KeInsertQueueApc") == 0)
            e->Address = (void*)&KeInsertQueueApc;
        else if (strcmp(e->SymbolName, "ZwOpenDirectoryObject") == 0)
            e->Address = (void*)&ZwOpenDirectoryObject;
        else if (strcmp(e->SymbolName, "ZwQueryDirectoryObject") == 0)
            e->Address = (void*)&ZwQueryDirectoryObject;
        else if (strcmp(e->SymbolName, "KeIpiGenericCall") == 0)
            e->Address = (void*)&KeIpiGenericCall;
        else if (strcmp(e->SymbolName, "RtlPcToFileHeader") == 0)
            e->Address = (void*)&RtlPcToFileHeader;
        else if (strcmp(e->SymbolName, "KeInitializeGuardedMutex") == 0)
            e->Address = (void*)&KeInitializeGuardedMutex;
        else if (strcmp(e->SymbolName, "KeAcquireGuardedMutex") == 0)
            e->Address = (void*)&KeAcquireGuardedMutex;
        else if (strcmp(e->SymbolName, "KeReleaseGuardedMutex") == 0)
            e->Address = (void*)&KeReleaseGuardedMutex;
        else if (strcmp(e->SymbolName, "ExGetPreviousMode") == 0)
            e->Address = (void*)&ExGetPreviousMode;
        else if (strcmp(e->SymbolName, "ExInitializeRundownProtection") == 0)
            e->Address = (void*)&ExInitializeRundownProtection;
        else if (strcmp(e->SymbolName, "ExWaitForRundownProtectionRelease") == 0)
            e->Address = (void*)&ExWaitForRundownProtectionRelease;
        else if (strcmp(e->SymbolName, "strcpy_s") == 0)
            e->Address = (void*)&strcpy_s;
        else if (strcmp(e->SymbolName, "MmUnmapLockedPages") == 0)
            e->Address = (void*)&MmUnmapLockedPages;
        else if (strcmp(e->SymbolName, "MmAllocatePagesForMdl") == 0)
            e->Address = (void*)&MmAllocatePagesForMdl;
        else if (strcmp(e->SymbolName, "MmFreePagesFromMdl") == 0)
            e->Address = (void*)&MmFreePagesFromMdl;
    }
    if (e->DllName && strcmp(e->DllName, "HAL.dll") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "KeQueryPerformanceCounter") == 0)
            e->Address = (void*)&KeQueryPerformanceCounter;
    }
    if (e->DllName && strcmp(e->DllName, "cng.sys") == 0 && e->SymbolName) {
        if (strcmp(e->SymbolName, "BCryptOpenAlgorithmProvider") == 0)
            e->Address = (void*)&BCryptOpenAlgorithmProvider;
        else if (strcmp(e->SymbolName, "BCryptGetProperty") == 0)
            e->Address = (void*)&BCryptGetProperty;
        else if (strcmp(e->SymbolName, "BCryptCreateHash") == 0)
            e->Address = (void*)&BCryptCreateHash;
        else if (strcmp(e->SymbolName, "BCryptHashData") == 0)
            e->Address = (void*)&BCryptHashData;
        else if (strcmp(e->SymbolName, "BCryptFinishHash") == 0)
            e->Address = (void*)&BCryptFinishHash;
        else if (strcmp(e->SymbolName, "BCryptDestroyHash") == 0)
            e->Address = (void*)&BCryptDestroyHash;
        else if (strcmp(e->SymbolName, "BCryptCloseAlgorithmProvider") == 0)
            e->Address = (void*)&BCryptCloseAlgorithmProvider;
        else if (strcmp(e->SymbolName, "BCryptImportKeyPair") == 0)
            e->Address = (void*)&BCryptImportKeyPair;
        else if (strcmp(e->SymbolName, "BCryptVerifySignature") == 0)
            e->Address = (void*)&BCryptVerifySignature;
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
