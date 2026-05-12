#ifndef FILE_STUBS_H
#define FILE_STUBS_H

#include "nt/ntdef.h"
#include "nt/object_manager.h"

__attribute__((ms_abi)) NTSTATUS ZwClose(void* Handle);
__attribute__((ms_abi)) NTSTATUS ZwFlushBuffersFile(void* Handle);
__attribute__((ms_abi)) NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                                             void* ApcContext, void* IoStatusBlock,
                                             void* Buffer, unsigned long Length,
                                             void* ByteOffset, void* Key);
__attribute__((ms_abi)) NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                                              void* ApcContext, void* IoStatusBlock,
                                              void* Buffer, unsigned long Length,
                                              void* ByteOffset, void* Key);
__attribute__((ms_abi)) NTSTATUS IoCreateFileEx(void** FileHandle);

#endif
