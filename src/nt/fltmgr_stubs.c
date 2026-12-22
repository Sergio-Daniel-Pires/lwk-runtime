#include "nt/ntdef.h"
#include "nt/guest_ptr.h"
#include "nt/pool_stubs.h"
#include "nt/runtime_trace.h"
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static int flt_trace_enabled(void) {
    const char* v = getenv("LWK_FLT_TRACE");
    return v && *v && strcmp(v, "0") != 0;
}

static int flt_write_ptr(void* out, uint64_t value) {
    if (!out) return 0;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)out, sizeof(uint64_t), GUEST_ACCESS_WRITE);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t)) return 0;
    memcpy(tr.host_ptr, &value, sizeof(value));
    return 1;
}

__attribute__((ms_abi))
NTSTATUS FltRegisterFilter(void* DriverObject, void* Registration,
                           void** RetFilter) {
    runtime_trace_stub_call("FltRegisterFilter");
    (void)DriverObject;
    if (!Registration || !RetFilter) return STATUS_INVALID_PARAMETER;
    void* filter = ExAllocatePoolWithTag(0, 0x100, UINT32_C(0x466C7446));
    if (!filter) return STATUS_INSUFFICIENT_RESOURCES;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)filter, 0x100, GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= 0x100)
        memset(tr.host_ptr, 0, 0x100);
    if (!flt_write_ptr(RetFilter, (uint64_t)(uintptr_t)filter))
        return STATUS_ACCESS_VIOLATION;
    if (flt_trace_enabled())
        fprintf(stderr, "[FLT_TRACE] FltRegisterFilter driver=%p reg=%p filter=%p\n",
                DriverObject, Registration, filter);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS FltStartFiltering(void* Filter) {
    runtime_trace_stub_call("FltStartFiltering");
    if (flt_trace_enabled())
        fprintf(stderr, "[FLT_TRACE] FltStartFiltering filter=%p\n", Filter);
    if (!Filter) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void FltUnregisterFilter(void* Filter) {
    runtime_trace_stub_call("FltUnregisterFilter");
    if (flt_trace_enabled())
        fprintf(stderr, "[FLT_TRACE] FltUnregisterFilter filter=%p\n", Filter);
}

__attribute__((ms_abi))
NTSTATUS FltBuildDefaultSecurityDescriptor(void** SecurityDescriptor,
                                           ULONG Flags) {
    runtime_trace_stub_call("FltBuildDefaultSecurityDescriptor");
    (void)Flags;
    if (!SecurityDescriptor) return STATUS_INVALID_PARAMETER;
    void* sd = ExAllocatePoolWithTag(0, 0x40, UINT32_C(0x466C7446));
    if (!sd) return STATUS_INSUFFICIENT_RESOURCES;
    if (!flt_write_ptr(SecurityDescriptor, (uint64_t)(uintptr_t)sd))
        return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void FltFreeSecurityDescriptor(void* SecurityDescriptor) {
    runtime_trace_stub_call("FltFreeSecurityDescriptor");
    if (SecurityDescriptor) ExFreePoolWithTag(SecurityDescriptor, 0);
}

__attribute__((ms_abi))
NTSTATUS FltGetFileNameInformation(void* CallbackData, ULONG NameOptions,
                                   void** FileNameInformation) {
    runtime_trace_stub_call("FltGetFileNameInformation");
    (void)CallbackData; (void)NameOptions;
    if (!FileNameInformation) return STATUS_INVALID_PARAMETER;
    void* info = ExAllocatePoolWithTag(0, 0x100, UINT32_C(0x466C7446));
    if (!info) return STATUS_INSUFFICIENT_RESOURCES;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)info, 0x100, GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= 0x100)
        memset(tr.host_ptr, 0, 0x100);
    if (!flt_write_ptr(FileNameInformation, (uint64_t)(uintptr_t)info))
        return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS FltParseFileNameInformation(void* FileNameInformation) {
    runtime_trace_stub_call("FltParseFileNameInformation");
    (void)FileNameInformation;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void FltReleaseFileNameInformation(void* FileNameInformation) {
    runtime_trace_stub_call("FltReleaseFileNameInformation");
    if (FileNameInformation) ExFreePoolWithTag(FileNameInformation, 0);
}

__attribute__((ms_abi))
NTSTATUS FltQueryInformationFile(void* Instance, void* FileObject,
                                 void* IoStatusBlock, void* FileInformation,
                                 ULONG Length, ULONG FileInformationClass,
                                 ULONG* ReturnLength) {
    runtime_trace_stub_call("FltQueryInformationFile");
    (void)Instance; (void)FileObject; (void)FileInformationClass;
    if (IoStatusBlock) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)IoStatusBlock, 16, GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= 16) {
            memset(tr.host_ptr, 0, 16);
            /* IoStatusBlock.Status = STATUS_SUCCESS, Information = 0. */
        }
    }
    if (FileInformation && Length) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)FileInformation, Length, GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= Length)
            memset(tr.host_ptr, 0, Length);
    }
    if (ReturnLength) *ReturnLength = Length;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS FltReadFile(void* Instance, void* FileObject, void* ByteOffset,
                     ULONG Length, void* Buffer, ULONG Flags,
                     ULONG* BytesRead, void* CallbackRoutine,
                     void* CallbackContext) {
    runtime_trace_stub_call("FltReadFile");
    (void)Instance; (void)FileObject; (void)ByteOffset; (void)Buffer;
    (void)Flags; (void)CallbackRoutine; (void)CallbackContext;
    if (BytesRead) *BytesRead = 0;
    if (Length) return (NTSTATUS)0xC0000011u;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS FltCreateCommunicationPort(void* Filter, void** ServerPort,
                                    void* ObjectAttributes, void* PortName,
                                    void* ConnectNotify, void* DisconnectNotify,
                                    void* MessageNotify, LONG MaxConnections) {
    runtime_trace_stub_call("FltCreateCommunicationPort");
    (void)Filter; (void)ObjectAttributes; (void)PortName;
    (void)ConnectNotify; (void)DisconnectNotify; (void)MessageNotify;
    (void)MaxConnections;
    if (!ServerPort) return STATUS_INVALID_PARAMETER;
    void* port = ExAllocatePoolWithTag(0, 0x100, UINT32_C(0x466C7446));
    if (!port) return STATUS_INSUFFICIENT_RESOURCES;
    if (!flt_write_ptr(ServerPort, (uint64_t)(uintptr_t)port))
        return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
void FltCloseCommunicationPort(void* ServerPort) {
    runtime_trace_stub_call("FltCloseCommunicationPort");
    if (ServerPort) ExFreePoolWithTag(ServerPort, 0);
}

__attribute__((ms_abi))
void* FltGetRoutineAddress(const char* RoutineName, void* Filter) {
    runtime_trace_stub_call("FltGetRoutineAddress");
    (void)RoutineName; (void)Filter;
    return NULL;
}
