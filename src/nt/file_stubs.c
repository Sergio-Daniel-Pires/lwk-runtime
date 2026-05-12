#include "nt/file_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

__attribute__((ms_abi))
NTSTATUS ZwClose(void* Handle) {
    runtime_trace_stub_call("ZwClose");
    runtime_trace_event("ZwClose", (uintptr_t)Handle, 0, 0, 0, 0, 0, NULL);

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
    runtime_trace_event("ZwFlush", (uintptr_t)Handle, 0, 0, 0, 0, 0, NULL);
    (void)Handle;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                    void* ApcContext, void* IoStatusBlock,
                    void* Buffer, unsigned long Length,
                    void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwReadFile");
    runtime_trace_event("ZwReadFile", (uintptr_t)Handle, (uintptr_t)Buffer, Length, 0, 0, 0, NULL);
    (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)IoStatusBlock;
    (void)ByteOffset; (void)Key;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                     void* ApcContext, void* IoStatusBlock,
                     void* Buffer, unsigned long Length,
                     void* ByteOffset, void* Key) {
    runtime_trace_stub_call("ZwWriteFile");
    runtime_trace_event("ZwWriteFile", (uintptr_t)Handle, (uintptr_t)Buffer, Length, 0, 0, 0, NULL);
    (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)IoStatusBlock;
    (void)ByteOffset; (void)Key;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS IoCreateFileEx(void** FileHandle) {
    runtime_trace_stub_call("IoCreateFileEx");
    fprintf(stderr, "[IO_CREATE_FILE_EX_CALLED] FileHandle=%p\n", (void*)FileHandle);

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
    {
        char txt[96];
        snprintf(txt, sizeof(txt), "file=%p low32=0x%08x handle=0x%lx",
                 (void*)file, (uint32_t)(uintptr_t)file, (unsigned long)handle_val);
        runtime_trace_event("IoCreateFileEx",
            (uintptr_t)file, handle_val, 0, 0,
            handle_val, 0, txt);
    }
    return STATUS_SUCCESS;
}
