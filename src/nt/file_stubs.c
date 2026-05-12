#include "nt/file_stubs.h"
#include "driver/log.h"

__attribute__((ms_abi))
NTSTATUS ZwClose(void* Handle) {
    LOG_DEBUG("ZwClose(Handle=%p)", Handle);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS ZwFlushBuffersFile(void* Handle) {
    LOG_DEBUG("ZwFlushBuffersFile(Handle=%p)", Handle);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                    void* ApcContext, void* IoStatusBlock,
                    void* Buffer, unsigned long Length,
                    void* ByteOffset, void* Key) {
    LOG_DEBUG("ZwReadFile(Handle=%p, Length=%lu)", Handle, (unsigned long)Length);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                     void* ApcContext, void* IoStatusBlock,
                     void* Buffer, unsigned long Length,
                     void* ByteOffset, void* Key) {
    LOG_DEBUG("ZwWriteFile(Handle=%p, Length=%lu)", Handle, (unsigned long)Length);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS IoCreateFileEx(void) {
    return STATUS_OBJECT_NAME_NOT_FOUND;
}
