#include "nt/file_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/object_manager.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>

__attribute__((ms_abi))
NTSTATUS ZwClose(void* Handle) {
    runtime_trace_stub_call("ZwClose");

    if (!Handle) {
        runtime_trace_stub_failure("ZwClose", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    lwk_object_table_close_handle((uint64_t)Handle);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwFlushBuffersFile(void* Handle) {
    runtime_trace_stub_call("ZwFlushBuffersFile");
    (void)Handle;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                    void* ApcContext, void* IoStatusBlock,
                    void* Buffer, unsigned long Length,
                    void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwReadFile");
    (void)Handle; (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)IoStatusBlock;
    (void)Buffer; (void)Length; (void)ByteOffset; (void)Key;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                     void* ApcContext, void* IoStatusBlock,
                     void* Buffer, unsigned long Length,
                     void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwWriteFile");
    (void)Handle; (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)IoStatusBlock;
    (void)Buffer; (void)Length; (void)ByteOffset; (void)Key;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS IoCreateFileEx(void** FileHandle) {
    runtime_trace_stub_call("IoCreateFileEx");

    if (!FileHandle) {
        runtime_trace_stub_failure("IoCreateFileEx", STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    FILE_OBJECT* file = calloc(1, sizeof(FILE_OBJECT));
    if (!file) {
        runtime_trace_stub_failure("IoCreateFileEx", STATUS_INSUFFICIENT_RESOURCES);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    file->Type = 5;
    file->Size = sizeof(FILE_OBJECT);

    uint64_t handle_val = 0;
    if (!lwk_object_table_create_handle(file, LWK_OBJECT_TYPE_FILE, &handle_val)) {
        free(file);
        runtime_trace_stub_failure("IoCreateFileEx", STATUS_INSUFFICIENT_RESOURCES);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    *FileHandle = (void*)handle_val;
    return STATUS_SUCCESS;
}
