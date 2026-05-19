#ifndef NT_BACKENDS_NATIVE_NT_H
#define NT_BACKENDS_NATIVE_NT_H

#include "nt/ntdef.h"
#include "nt/object_manager.h"

/* Passthrough create-file: calls real NtCreateFile, stores native handle. */
NTSTATUS __attribute__((ms_abi))
native_nt_IoCreateFileEx(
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
    void* DriverContext);

/* Passthrough close: translates lwk_handle → native handle, calls NtClose. */
NTSTATUS __attribute__((ms_abi))
native_nt_ZwClose(void* Handle);

/* Passthrough read: translates handle, calls NtReadFile. */
NTSTATUS __attribute__((ms_abi))
native_nt_ZwReadFile(
    void* Handle, void* Event, void* ApcRoutine,
    void* ApcContext, void* IoStatusBlock,
    void* Buffer, unsigned long Length,
    void* ByteOffset, void* Key);

/* Passthrough write: translates handle, calls NtWriteFile. */
NTSTATUS __attribute__((ms_abi))
native_nt_ZwWriteFile(
    void* Handle, void* Event, void* ApcRoutine,
    void* ApcContext, void* IoStatusBlock,
    void* Buffer, unsigned long Length,
    void* ByteOffset, void* Key);

/* Passthrough query-info: translates handle, calls NtQueryInformationFile. */
NTSTATUS __attribute__((ms_abi))
native_nt_ZwQueryInformationFile(
    void* FileHandle, void* IoStatusBlock, void* FileInformation,
    unsigned long Length, unsigned long FileInformationClass);

#endif
