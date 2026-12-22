#ifndef FILE_STUBS_H
#define FILE_STUBS_H

#include "nt/ntdef.h"
#include "nt/object_manager.h"

extern int g_call_count_ZwOpenDirectoryObject;
extern int g_call_count_ZwQueryDirectoryObject;

__attribute__((ms_abi)) NTSTATUS ZwClose(void* Handle);
__attribute__((ms_abi)) NTSTATUS ZwOpenFile(void** FileHandle, ULONG DesiredAccess, void* ObjectAttributes, void* IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions);
__attribute__((ms_abi)) NTSTATUS ZwCreateFile(void** FileHandle, ULONG DesiredAccess,
    void* ObjectAttributes, void* IoStatusBlock, void* AllocationSize,
    ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition,
    ULONG CreateOptions, void* EaBuffer, ULONG EaLength);
__attribute__((ms_abi)) NTSTATUS ZwQueryInformationFile(void* FileHandle, void* IoStatusBlock, void* FileInformation, ULONG Length, ULONG FileInformationClass);
__attribute__((ms_abi)) NTSTATUS ZwFlushBuffersFile(void* Handle, PIO_STATUS_BLOCK IoStatusBlock);
__attribute__((ms_abi)) NTSTATUS ZwDeviceIoControlFile(
    void* FileHandle, void* Event, void* ApcRoutine, void* ApcContext,
    void* IoStatusBlock, ULONG IoControlCode, void* InputBuffer,
    ULONG InputBufferLength, void* OutputBuffer, ULONG OutputBufferLength);
__attribute__((ms_abi)) NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                                             void* ApcContext, void* IoStatusBlock,
                                             void* Buffer, ULONG Length,
                                             void* ByteOffset, void* Key);
__attribute__((ms_abi)) NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                                              void* ApcContext, void* IoStatusBlock,
                                              void* Buffer, ULONG Length,
                                              void* ByteOffset, void* Key);
/* Read-only backing for a path served by the file stubs.  When a driver opens
 * its own image (or the kernel image) and reads it, the read must return the
 * bytes of the loaded image instead of an empty in-memory file.  Paths are
 * matched exactly first and then by basename, so the various Windows prefixes
 * (\SystemRoot\..., \??\C:\...) resolve to the same backing. */
int lwk_file_stub_register_image(const char* path, const void* data,
                                 size_t size);
size_t lwk_file_stub_image_size(const char* path);
int lwk_file_stub_host_disk_count(void);

__attribute__((ms_abi)) NTSTATUS IoCreateFileEx(
    void** FileHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    void* IoStatusBlock,
    void* AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG Disposition,
    ULONG CreateOptions,
    void* EaBuffer,
    ULONG EaLength,
    ULONG CreateFileType,
    void* ExtraCreateParameters,
    ULONG Options,
    void* DriverContext);

__attribute__((ms_abi)) NTSTATUS ZwOpenDirectoryObject(
    void** DirectoryHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes);

__attribute__((ms_abi)) NTSTATUS ZwQueryDirectoryObject(
    void* DirectoryHandle,
    void* Buffer,
    ULONG Length,
    int ReturnSingleEntry,
    int RestartScan,
    ULONG* Context,
    ULONG* ReturnLength);

__attribute__((ms_abi)) NTSTATUS ZwOpenSection(
    void** SectionHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes);

#endif
