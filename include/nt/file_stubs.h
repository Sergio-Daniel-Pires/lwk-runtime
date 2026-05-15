#ifndef FILE_STUBS_H
#define FILE_STUBS_H

#include "nt/ntdef.h"
#include "nt/object_manager.h"

extern int g_call_count_ZwOpenDirectoryObject;
extern int g_call_count_ZwQueryDirectoryObject;

__attribute__((ms_abi)) NTSTATUS ZwClose(void* Handle);
__attribute__((ms_abi)) NTSTATUS ZwOpenFile(void** FileHandle, unsigned long DesiredAccess, void* ObjectAttributes, void* IoStatusBlock, unsigned long ShareAccess, unsigned long OpenOptions);
__attribute__((ms_abi)) NTSTATUS ZwQueryInformationFile(void* FileHandle, void* IoStatusBlock, void* FileInformation, unsigned long Length, unsigned long FileInformationClass);
__attribute__((ms_abi)) NTSTATUS ZwFlushBuffersFile(void* Handle);
__attribute__((ms_abi)) NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                                             void* ApcContext, void* IoStatusBlock,
                                             void* Buffer, unsigned long Length,
                                             void* ByteOffset, void* Key);
__attribute__((ms_abi)) NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                                              void* ApcContext, void* IoStatusBlock,
                                              void* Buffer, unsigned long Length,
                                              void* ByteOffset, void* Key);
__attribute__((ms_abi)) NTSTATUS IoCreateFileEx(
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

__attribute__((ms_abi)) NTSTATUS ZwOpenDirectoryObject(
    void** DirectoryHandle,
    unsigned long DesiredAccess,
    void* ObjectAttributes);

__attribute__((ms_abi)) NTSTATUS ZwQueryDirectoryObject(
    void* DirectoryHandle,
    void* Buffer,
    unsigned long Length,
    int ReturnSingleEntry,
    int RestartScan,
    unsigned long* Context,
    unsigned long* ReturnLength);

#endif
