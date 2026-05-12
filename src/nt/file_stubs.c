#include "nt/file_stubs.h"
#include "nt/runtime_trace.h"
#include "driver/log.h"

__attribute__((ms_abi))
NTSTATUS ZwClose(void* Handle) {
    runtime_trace_stub_call("ZwClose");
    LOG_DEBUG("ZwClose(Handle=%p)", Handle);
    runtime_trace_stub_failure("ZwClose", STATUS_NOT_IMPLEMENTED);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS ZwFlushBuffersFile(void* Handle) {
    runtime_trace_stub_call("ZwFlushBuffersFile");
    LOG_DEBUG("ZwFlushBuffersFile(Handle=%p)", Handle);
    runtime_trace_stub_failure("ZwFlushBuffersFile", STATUS_NOT_IMPLEMENTED);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                    void* ApcContext, void* IoStatusBlock,
                    void* Buffer, unsigned long Length,
                    void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwReadFile");
    LOG_DEBUG("ZwReadFile(Handle=%p, Length=%lu)", Handle, (unsigned long)Length);
    runtime_trace_stub_failure("ZwReadFile", STATUS_NOT_IMPLEMENTED);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                     void* ApcContext, void* IoStatusBlock,
                     void* Buffer, unsigned long Length,
                     void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwWriteFile");
    LOG_DEBUG("ZwWriteFile(Handle=%p, Length=%lu)", Handle, (unsigned long)Length);
    runtime_trace_stub_failure("ZwWriteFile", STATUS_NOT_IMPLEMENTED);
    return STATUS_NOT_IMPLEMENTED;
}

__attribute__((ms_abi))
NTSTATUS IoCreateFileEx(void) {
    runtime_trace_stub_call("IoCreateFileEx");
    return STATUS_SUCCESS;
}
