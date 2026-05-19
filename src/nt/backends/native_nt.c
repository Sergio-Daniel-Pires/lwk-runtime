#include "nt/backends/native_nt.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/guest_ptr.h"
#include "nt/object_manager.h"
#include "driver/log.h"
#include <string.h>

#ifdef _WIN32

#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *PFN_NtCreateFile)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

typedef NTSTATUS (NTAPI *PFN_NtReadFile)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, PLARGE_INTEGER, PULONG);

typedef NTSTATUS (NTAPI *PFN_NtWriteFile)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, PLARGE_INTEGER, PULONG);

typedef NTSTATUS (NTAPI *PFN_NtClose)(HANDLE);

typedef NTSTATUS (NTAPI *PFN_NtQueryInformationFile)(
    HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);

#define GET_NT(name) ((PFN_##name)GetProcAddress(g_ntdll, #name))

static HMODULE g_ntdll;

void native_nt_init(void) {
    g_ntdll = GetModuleHandleA("ntdll.dll");
    if (!g_ntdll) g_ntdll = LoadLibraryA("ntdll.dll");
}

NTSTATUS native_nt_IoCreateFileEx(
    void** FileHandle,
    unsigned long DesiredAccess,
    void* ObjectAttributes,
    void* IoStatusBlock,
    void* AllocationSize,
    unsigned long FileAttributes,
    unsigned long ShareAccess,
    unsigned long Disposition,
    unsigned long CreateOptions,
    void* EaBuffer,
    unsigned long EaLength,
    unsigned long CreateFileType,
    void* ExtraCreateParameters,
    unsigned long Options,
    void* DriverContext)
{
    runtime_trace_stub_call("IoCreateFileEx[NATIVE]");
    (void)AllocationSize; (void)FileAttributes;
    (void)EaBuffer; (void)EaLength;
    (void)CreateFileType; (void)ExtraCreateParameters;
    (void)Options; (void)DriverContext;

    if (!FileHandle) return STATUS_INVALID_PARAMETER;
    if (!g_ntdll) native_nt_init();

    HANDLE real_handle = INVALID_HANDLE_VALUE;
    IO_STATUS_BLOCK iosb = {0};

    NTSTATUS status = GET_NT(NtCreateFile)(
        &real_handle,
        DesiredAccess,
        (POBJECT_ATTRIBUTES)ObjectAttributes,
        IoStatusBlock ? (PIO_STATUS_BLOCK)IoStatusBlock : &iosb,
        (PLARGE_INTEGER)AllocationSize,
        FileAttributes,
        ShareAccess,
        Disposition,
        CreateOptions,
        EaBuffer,
        EaLength);

    if (!NT_SUCCESS(status) || real_handle == INVALID_HANDLE_VALUE) {
        LOG_DEBUG("[NATIVE] NtCreateFile -> 0x%08X", status);
        return status;
    }

    FILE_OBJECT* file = calloc(1, sizeof(FILE_OBJECT));
    if (!file) { GET_NT(NtClose)(real_handle); return STATUS_INSUFFICIENT_RESOURCES; }
    file->Type = 5;
    file->Size = sizeof(FILE_OBJECT);

    uint64_t lwk_handle = 0;
    if (!lwk_object_table_create_handle(file, LWK_OBJECT_TYPE_FILE, &lwk_handle)) {
        free(file);
        GET_NT(NtClose)(real_handle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    lwk_object_table_set_native_handle(lwk_handle, real_handle);
    *FileHandle = (void*)lwk_handle;

    LOG_DEBUG("[NATIVE] IoCreateFileEx -> lwk=0x%lx native=%p status=0x%08X",
              (unsigned long)lwk_handle, real_handle, status);

    return status;
}

NTSTATUS native_nt_ZwClose(void* Handle) {
    runtime_trace_stub_call("ZwClose[NATIVE]");
    if (!Handle) return STATUS_INVALID_PARAMETER;

    void* real_handle = lwk_object_table_get_native_handle((uintptr_t)Handle);
    if (real_handle) {
        GET_NT(NtClose)(real_handle);
    }

    lwk_object_table_close_handle((uintptr_t)Handle);
    return STATUS_SUCCESS;
}

NTSTATUS native_nt_ZwReadFile(
    void* Handle, void* Event, void* ApcRoutine,
    void* ApcContext, void* IoStatusBlock,
    void* Buffer, unsigned long Length,
    void* ByteOffset, void* Key)
{
    runtime_trace_stub_call("ZwReadFile[NATIVE]");
    (void)Event; (void)ApcRoutine; (void)ApcContext; (void)Key;

    void* real_handle = lwk_object_table_get_native_handle((uintptr_t)Handle);
    if (!real_handle) return STATUS_INVALID_HANDLE;

    IO_STATUS_BLOCK iosb = {0};

    NTSTATUS status = GET_NT(NtReadFile)(
        real_handle, NULL, NULL, NULL,
        IoStatusBlock ? (PIO_STATUS_BLOCK)IoStatusBlock : &iosb,
        Buffer, Length, (PLARGE_INTEGER)ByteOffset, NULL);

    return status;
}

NTSTATUS native_nt_ZwWriteFile(
    void* Handle, void* Event, void* ApcRoutine,
    void* ApcContext, void* IoStatusBlock,
    void* Buffer, unsigned long Length,
    void* ByteOffset, void* Key)
{
    runtime_trace_stub_call("ZwWriteFile[NATIVE]");
    (void)Event; (void)ApcRoutine; (void)ApcContext; (void)Key;

    void* real_handle = lwk_object_table_get_native_handle((uintptr_t)Handle);
    if (!real_handle) return STATUS_INVALID_HANDLE;

    IO_STATUS_BLOCK iosb = {0};

    NTSTATUS status = GET_NT(NtWriteFile)(
        real_handle, NULL, NULL, NULL,
        IoStatusBlock ? (PIO_STATUS_BLOCK)IoStatusBlock : &iosb,
        Buffer, Length, (PLARGE_INTEGER)ByteOffset, NULL);

    return status;
}

NTSTATUS native_nt_ZwQueryInformationFile(
    void* FileHandle, void* IoStatusBlock, void* FileInformation,
    unsigned long Length, unsigned long FileInformationClass)
{
    runtime_trace_stub_call("ZwQueryInformationFile[NATIVE]");

    void* real_handle = lwk_object_table_get_native_handle((uintptr_t)FileHandle);
    if (!real_handle) return STATUS_INVALID_HANDLE;

    IO_STATUS_BLOCK iosb = {0};

    NTSTATUS status = GET_NT(NtQueryInformationFile)(
        real_handle,
        IoStatusBlock ? (PIO_STATUS_BLOCK)IoStatusBlock : &iosb,
        FileInformation, Length, (FILE_INFORMATION_CLASS)FileInformationClass);

    return status;
}

#else

/* Linux stubs — compiled out when not on Windows */

static void native_nt_unavailable(const char* fn) {
    (void)fn;
}

__attribute__((ms_abi))
NTSTATUS native_nt_IoCreateFileEx(
    void** FileHandle, unsigned long DesiredAccess,
    void* ObjectAttributes, void* IoStatusBlock,
    void* AllocationSize, unsigned long FileAttributes,
    unsigned long ShareAccess, unsigned long Disposition,
    unsigned long CreateOptions, void* EaBuffer,
    unsigned long EaLength, unsigned long CreateFileType,
    void* ExtraCreateParameters, unsigned long Options,
    void* DriverContext)
{
    (void)FileHandle; (void)DesiredAccess; (void)ObjectAttributes;
    (void)IoStatusBlock; (void)AllocationSize; (void)FileAttributes;
    (void)ShareAccess; (void)Disposition; (void)CreateOptions;
    (void)EaBuffer; (void)EaLength; (void)CreateFileType;
    (void)ExtraCreateParameters; (void)Options; (void)DriverContext;
    native_nt_unavailable("IoCreateFileEx");
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS native_nt_ZwClose(void* Handle) {
    (void)Handle;
    native_nt_unavailable("ZwClose");
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS native_nt_ZwReadFile(
    void* Handle, void* Event, void* ApcRoutine,
    void* ApcContext, void* IoStatusBlock,
    void* Buffer, unsigned long Length,
    void* ByteOffset, void* Key)
{
    (void)Handle; (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)IoStatusBlock;
    (void)Buffer; (void)Length;
    (void)ByteOffset; (void)Key;
    native_nt_unavailable("ZwReadFile");
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS native_nt_ZwWriteFile(
    void* Handle, void* Event, void* ApcRoutine,
    void* ApcContext, void* IoStatusBlock,
    void* Buffer, unsigned long Length,
    void* ByteOffset, void* Key)
{
    (void)Handle; (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)IoStatusBlock;
    (void)Buffer; (void)Length;
    (void)ByteOffset; (void)Key;
    native_nt_unavailable("ZwWriteFile");
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS native_nt_ZwQueryInformationFile(
    void* FileHandle, void* IoStatusBlock,
    void* FileInformation, unsigned long Length,
    unsigned long FileInformationClass)
{
    (void)FileHandle; (void)IoStatusBlock;
    (void)FileInformation; (void)Length;
    (void)FileInformationClass;
    native_nt_unavailable("ZwQueryInformationFile");
    return STATUS_NOT_IMPLEMENTED;
}

#endif
