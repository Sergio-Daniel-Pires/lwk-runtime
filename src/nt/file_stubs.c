#include "nt/file_stubs.h"
#include "nt/registry_stubs.h"
#include "nt/fs_core.h"
#include "nt/file_names.h"
#include "pe/import_registry.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "nt/guest_ptr.h"
#include "driver/log.h"
#include "nt/trace_ring.h"
#include "trace/trace_dfg.h"
#include "nt/backends/native_nt.h"
#include <unistd.h>
#include "nt/platform/platform.h"
#include "runtime/address_space.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdio.h>

/* Guest adapters for the NT file APIs.
 *
 * This file only validates guest arguments, translates guest structures and
 * publishes results.  Every semantic decision (path identity, create
 * disposition, share access, offsets, EOF, object lifetime, query layout) is
 * made by fs_core.c.  The old address-keyed g_fs_files/g_fs_handles stores are
 * gone: the object manager is the single handle table and LWK_DISP_OPEN is the
 * single open identity.
 */

extern int g_dfg_enabled;

int g_call_count_ZwOpenDirectoryObject = 0;
int g_call_count_ZwQueryDirectoryObject = 0;

static int file_stub_diag_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_FILE_STUB_DIAG") ? 1 : 0;
    return enabled;
}

static int fs_store_u64(void* pointer, size_t offset, uint64_t value) {
    if (!pointer) return 0;
    uint64_t va = (uint64_t)(uintptr_t)pointer + offset;
    guest_ptr_result_t r = runtime_guest_to_host(va, sizeof(value),
                                                 GUEST_ACCESS_WRITE);
    if (r.host_ptr) {
        memcpy(r.host_ptr, &value, sizeof(value));
        return 1;
    }
    memcpy((uint8_t*)pointer + offset, &value, sizeof(value));
    return 1;
}

static int fs_load_u64(const void* pointer, size_t offset, uint64_t* value) {
    if (!pointer || !value) return 0;
    uint64_t va = (uint64_t)(uintptr_t)pointer + offset;
    guest_ptr_result_t r = runtime_guest_to_host(va, sizeof(*value),
                                                 GUEST_ACCESS_READ);
    if (r.host_ptr) {
        memcpy(value, r.host_ptr, sizeof(*value));
        return 1;
    }
    memcpy(value, (const uint8_t*)pointer + offset, sizeof(*value));
    return 1;
}

static void fs_publish_io_status(void* io_status_block, NTSTATUS status,
                                 uint64_t information) {
    if (!io_status_block) return;
    fs_store_u64(io_status_block, 0, (uint64_t)(uint32_t)status);
    fs_store_u64(io_status_block, 8, information);
}

static void fs_publish_handle(void* file_handle, uint64_t handle) {
    if (file_handle) fs_store_u64(file_handle, 0, handle);
}

static void fs_trace_result(const char* api, uint64_t handle, uint64_t offset,
                            uint64_t requested, uint64_t transferred,
                            NTSTATUS status, const char* extra) {
    char detail[320];
    snprintf(detail, sizeof(detail),
             "handle=0x%" PRIX64 " offset=%" PRIu64 " requested=%" PRIu64
             " transferred=%" PRIu64 " status=0x%08X%s%s",
             handle, offset, requested, transferred, (unsigned)status,
             extra && *extra ? " " : "", extra && *extra ? extra : "");
    lwk_fs_trace(LWK_FS_TRACE_OBJECT, api, detail);
}

static int path_utf8_contains(const LWK_RESOLVED_PATH* path, const char* text) {
    char utf8[512];
    if (lwk_nt_path_to_utf8(path->units, path->chars, utf8, sizeof(utf8)) < 0)
        return 0;
    return strstr(utf8, text) != NULL;
}

/* Resolve the OBJECT_ATTRIBUTES of a file API into an absolute namespace path.
 * A relative name requires a directory handle; the filesystem provides the
 * directory path, the resolver does the rest. */
static NTSTATUS fs_resolve_guest_path(uint64_t object_attributes_guest,
                                      LWK_NT_PATH* parsed,
                                      LWK_RESOLVED_PATH* resolved) {
    NTSTATUS status = lwk_nt_path_from_guest(object_attributes_guest, parsed);
    if (!NT_SUCCESS(status)) {
        lwk_fs_trace(LWK_FS_TRACE_PATH, "open",
                     "detail=object_attributes_unreadable");
        return status;
    }
    const uint16_t* root = NULL;
    size_t root_chars = 0;
    if (parsed->root_directory) {
        status = lwk_fs_directory_path(parsed->root_directory, &root,
                                       &root_chars);
        if (!NT_SUCCESS(status)) {
            lwk_nt_path_free(parsed);
            lwk_fs_trace(LWK_FS_TRACE_PATH, "open",
                         "detail=invalid_root_directory");
            return status;
        }
        resolved->used_root_directory = 1;
    }
    status = lwk_nt_path_resolve(parsed, root, root_chars, resolved);
    if (!NT_SUCCESS(status)) {
        char utf8[512];
        char hex[1024];
        lwk_nt_path_to_utf8(parsed->units, parsed->chars, utf8, sizeof(utf8));
        lwk_nt_path_hex(parsed->units, parsed->chars, hex, sizeof(hex));
        char detail[1024];
        snprintf(detail, sizeof(detail), "detail=resolve_failed path='%s' units=%s",
                 utf8, hex);
        lwk_fs_trace(LWK_FS_TRACE_PATH, "open", detail);
        lwk_nt_path_free(parsed);
        return status;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS fs_common_open(void** file_handle, uint32_t desired_access,
                               void* object_attributes, void* io_status_block,
                               uint32_t share_access, uint32_t disposition,
                               uint32_t create_options, uint32_t attributes,
                               const char* api) {
    if (!file_handle) return STATUS_INVALID_PARAMETER;
    fs_publish_handle(file_handle, 0);

    LWK_NT_PATH parsed;
    LWK_RESOLVED_PATH resolved;
    memset(&parsed, 0, sizeof(parsed));
    memset(&resolved, 0, sizeof(resolved));
    NTSTATUS status = fs_resolve_guest_path(
        (uint64_t)(uintptr_t)object_attributes, &parsed, &resolved);
    if (!NT_SUCCESS(status)) {
        fs_publish_io_status(io_status_block, status, 0);
        return status;
    }

    if (getenv("LWK_FS_PATH_TRACE")) {
        char utf8[512];
        if (lwk_nt_path_to_utf8(resolved.units, resolved.chars,
                                utf8, sizeof(utf8)) >= 0)
            fprintf(stderr, "[FS_OPEN_TRACE] api=%s path=\"%s\" disposition=%u"
                            " access=0x%X share=0x%X options=0x%X\n",
                    api, utf8, disposition, desired_access, share_access,
                    create_options);
    }

    /* Opt-in negative-path experiments kept from the previous model.  They are
     * explicit diagnostics and never active by default. */
    if (getenv("LWK_FILE_STUB_BOOTSTATUS_ENOENT") &&
        path_utf8_contains(&resolved, "vgkbootstatus")) {
        lwk_nt_path_free(&parsed);
        lwk_nt_resolved_free(&resolved);
        status = STATUS_OBJECT_NAME_NOT_FOUND;
        fs_publish_io_status(io_status_block, status, 0);
        lwk_fs_trace(LWK_FS_TRACE_PATH, api,
                     "detail=forced_not_found experiment=bootstatus");
        return status;
    }
    if (getenv("LWK_FILE_STUB_LOGS_ENOENT") &&
        path_utf8_contains(&resolved, "Logs")) {
        lwk_nt_path_free(&parsed);
        lwk_nt_resolved_free(&resolved);
        status = STATUS_OBJECT_PATH_NOT_FOUND;
        fs_publish_io_status(io_status_block, status, 0);
        lwk_fs_trace(LWK_FS_TRACE_PATH, api,
                     "detail=forced_path_not_found experiment=logs");
        return status;
    }

    LWK_FS_OPEN_REQUEST request;
    memset(&request, 0, sizeof(request));
    request.path = &resolved;
    request.desired_access = desired_access;
    request.share_access = share_access;
    request.disposition = disposition;
    request.create_options = create_options;
    request.file_attributes = attributes;
    request.case_insensitive =
        (parsed.attributes & LWK_OBJ_CASE_INSENSITIVE) != 0;

    LWK_FS_OPEN_RESULT result;
    status = lwk_fs_open(&request, &result);
    lwk_nt_path_free(&parsed);
    lwk_nt_resolved_free(&resolved);

    if (!NT_SUCCESS(status)) {
        fs_publish_io_status(io_status_block, status, 0);
        fs_trace_result(api, 0, 0, 0, 0, status, "phase=open");
        return status;
    }

    fs_publish_handle(file_handle, result.open->handle);
    fs_publish_io_status(io_status_block, STATUS_SUCCESS, result.information);

    /* Boot-companion signature model, explicitly opt-in. */
    if (getenv("LWK_FILE_BOOTSTATUS_PRESEED") &&
        strcmp(getenv("LWK_FILE_BOOTSTATUS_PRESEED"), "0") != 0 &&
        result.information == LWK_FILE_INFO_CREATED &&
        lwk_fs_node_size(result.open->node) == 0) {
        char utf8[512];
        lwk_nt_path_to_utf8(result.open->node->path,
                            result.open->node->path_chars,
                            utf8, sizeof(utf8));
        if (strstr(utf8, "vgkbootstatus")) {
            static const uint8_t signature[4] = { 'p', 'v', 'p', 'v' };
            size_t written = 0;
            (void)lwk_fs_write(result.open, 0, signature, sizeof(signature),
                               &written, 0);
        }
    }
    if (getenv("LWK_BOOTSTATUS_HEX")) {
        char utf8[512];
        lwk_nt_path_to_utf8(result.open->node->path,
                            result.open->node->path_chars,
                            utf8, sizeof(utf8));
        if (strstr(utf8, "vgkbootstatus")) {
            const char* hex = getenv("LWK_BOOTSTATUS_HEX");
            size_t chars = strlen(hex);
            size_t bytes = chars / 2;
            uint8_t* data = (uint8_t*)malloc(bytes ? bytes : 1);
            if (data) {
                for (size_t i = 0; i < bytes; ++i) {
                    unsigned value = 0;
                    sscanf(hex + 2 * i, "%2x", &value);
                    data[i] = (uint8_t)value;
                }
                size_t written = 0;
                (void)lwk_fs_write(result.open, 0, data, bytes, &written, 0);
                free(data);
            }
        }
    }

    fs_trace_result(api, result.open->handle, 0, 0, result.information,
                    STATUS_SUCCESS, "phase=open");
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS IoCreateFileEx(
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
    void* DriverContext)
{
    runtime_trace_stub_call("IoCreateFileEx");
    TRACE_STUB_ENTER(STUB_IOCREATEFILE, (uint64_t)(uintptr_t)FileHandle, 0);
    (void)AllocationSize;
    (void)EaBuffer;
    (void)EaLength;
    (void)CreateFileType;
    (void)ExtraCreateParameters;
    (void)Options;
    (void)DriverContext;

    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_IoCreateFileEx(
            FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
            AllocationSize, FileAttributes, ShareAccess, Disposition,
            CreateOptions, EaBuffer, EaLength, CreateFileType,
            ExtraCreateParameters, Options, DriverContext);
    }

    NTSTATUS status = fs_common_open(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        ShareAccess, Disposition, CreateOptions, FileAttributes,
        "IoCreateFileEx");
    TRACE_STUB_EXIT(STUB_IOCREATEFILE, status);
    return status;
}

__attribute__((ms_abi))
NTSTATUS ZwOpenFile(
    void** FileHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    void* IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions)
{
    runtime_trace_stub_call("ZwOpenFile");
    TRACE_STUB_ENTER(STUB_ZWOPENFILE, (uint64_t)(uintptr_t)FileHandle, 0);
    NTSTATUS status = fs_common_open(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        ShareAccess, LWK_DISP_OPEN, OpenOptions, 0, "ZwOpenFile");
    TRACE_STUB_EXIT(STUB_ZWOPENFILE, status);
    return status;
}

__attribute__((ms_abi))
NTSTATUS ZwCreateFile(
    void** FileHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    void* IoStatusBlock,
    void* AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    void* EaBuffer,
    ULONG EaLength)
{
    runtime_trace_stub_call("ZwCreateFile");
    (void)AllocationSize;
    (void)EaBuffer;
    (void)EaLength;
    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_IoCreateFileEx(
            FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
            AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
            CreateOptions, EaBuffer, EaLength, 0, NULL, 0, NULL);
    }
    return fs_common_open(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        ShareAccess, CreateDisposition, CreateOptions, FileAttributes,
        "ZwCreateFile");
}

static uint64_t fs_lookup_open(void* handle, NTSTATUS* status) {
    if (!handle) {
        *status = STATUS_INVALID_HANDLE;
        return 0;
    }
    void* object = NULL;
    *status = lwk_object_table_reference_by_handle(
        (uint64_t)(uintptr_t)handle, LWK_OBJECT_TYPE_FILE, &object);
    if (!NT_SUCCESS(*status)) return 0;
    return (uint64_t)(uintptr_t)object;
}

/* LARGE_INTEGER resolution: NULL means "file pointer" only for synchronous
 * opens; FILE_USE_FILE_POINTER_POSITION (-2 as a pointer) means the same. */
static NTSTATUS fs_resolve_offset(LWK_FILE_OPEN* open, void* byte_offset,
                                  uint64_t* offset, int* used_cursor) {
    *used_cursor = 0;
    if ((uint64_t)(uintptr_t)byte_offset == UINT64_MAX - 1) {
        *used_cursor = 1;
    } else if (byte_offset) {
        guest_ptr_result_t r = runtime_guest_to_host(
            (uint64_t)(uintptr_t)byte_offset, sizeof(uint64_t),
            GUEST_ACCESS_READ);
        if (!r.host_ptr)
            return STATUS_INVALID_PARAMETER;
        int64_t value = *(const int64_t*)r.host_ptr;
        if (value < 0) return STATUS_INVALID_PARAMETER;
        *offset = (uint64_t)value;
        return STATUS_SUCCESS;
    } else {
        *used_cursor = 1;
    }
    if (!*used_cursor) return STATUS_SUCCESS;
    if (!open->synchronous_io) return STATUS_INVALID_PARAMETER;
    *offset = open->current_offset;
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                    void* ApcContext, void* IoStatusBlock,
                    void* Buffer, ULONG Length,
                    void* ByteOffset, void* Key)
{
    runtime_trace_stub_call("ZwReadFile");
    TRACE_STUB_ENTER(STUB_ZWREADFILE, (uint64_t)(uintptr_t)Handle,
                     (uint64_t)Length);
    (void)Event; (void)ApcRoutine; (void)ApcContext; (void)Key;

    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_ZwReadFile(Handle, Event, ApcRoutine, ApcContext,
                                    IoStatusBlock, Buffer, Length, ByteOffset,
                                    Key);
    }

    NTSTATUS status = STATUS_SUCCESS;
    uint64_t raw = fs_lookup_open(Handle, &status);
    if (!NT_SUCCESS(status)) {
        fs_publish_io_status(IoStatusBlock, status, 0);
        fs_trace_result("ZwReadFile", (uint64_t)(uintptr_t)Handle, 0, Length,
                        0, status, "phase=handle");
        TRACE_STUB_EXIT(STUB_ZWREADFILE, status);
        return status;
    }
    LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)raw;
    lwk_fs_reference(open);

    if (Length && !Buffer) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        uint8_t* host = NULL;
        if (Length) {
            guest_ptr_result_t translated = runtime_guest_to_host(
                (uint64_t)(uintptr_t)Buffer, Length, GUEST_ACCESS_WRITE);
            if (!translated.host_ptr || translated.status != LWK_TRANSLATE_OK) {
                status = STATUS_INVALID_USER_BUFFER;
            } else {
                host = (uint8_t*)translated.host_ptr;
            }
        }
        uint64_t offset = 0;
        int used_cursor = 0;
        if (NT_SUCCESS(status))
            status = fs_resolve_offset(open, ByteOffset, &offset, &used_cursor);
        if (NT_SUCCESS(status)) {
            size_t actual = 0;
            status = lwk_fs_read(open, offset, host, Length, &actual);
            if ((status == STATUS_SUCCESS || status == STATUS_END_OF_FILE) &&
                used_cursor)
                open->current_offset = offset + actual;
            fs_publish_io_status(IoStatusBlock, status, actual);
            fs_trace_result("ZwReadFile", open->handle, offset, Length, actual,
                            status, "");
            lwk_fs_release(open);
            if (status == STATUS_END_OF_FILE) {
                TRACE_STUB_EXIT(STUB_ZWREADFILE, status);
                return status;
            }
            TRACE_STUB_EXIT(STUB_ZWREADFILE, status);
            return status;
        }
    }
    fs_publish_io_status(IoStatusBlock, status, 0);
    fs_trace_result("ZwReadFile", open->handle, 0, Length, 0, status,
                    "phase=argument");
    lwk_fs_release(open);
    TRACE_STUB_EXIT(STUB_ZWREADFILE, status);
    return status;
}

__attribute__((ms_abi))
NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                     void* ApcContext, void* IoStatusBlock,
                     void* Buffer, ULONG Length,
                     void* ByteOffset, void* Key)
{
    runtime_trace_stub_call("ZwWriteFile");
    TRACE_STUB_ENTER(STUB_ZWWRITEFILE, (uint64_t)(uintptr_t)Handle,
                     (uint64_t)Length);
    (void)Event; (void)ApcRoutine; (void)ApcContext; (void)Key;

    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_ZwWriteFile(Handle, Event, ApcRoutine, ApcContext,
                                     IoStatusBlock, Buffer, Length, ByteOffset,
                                     Key);
    }

    NTSTATUS status = STATUS_SUCCESS;
    uint64_t raw = fs_lookup_open(Handle, &status);
    if (!NT_SUCCESS(status)) {
        fs_publish_io_status(IoStatusBlock, status, 0);
        fs_trace_result("ZwWriteFile", (uint64_t)(uintptr_t)Handle, 0, Length,
                        0, status, "phase=handle");
        TRACE_STUB_EXIT(STUB_ZWWRITEFILE, status);
        return status;
    }
    LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)raw;
    lwk_fs_reference(open);

    const uint8_t* host = NULL;
    if (Length) {
        guest_ptr_result_t translated = runtime_guest_to_host(
            (uint64_t)(uintptr_t)Buffer, Length, GUEST_ACCESS_READ);
        if (!translated.host_ptr || translated.status != LWK_TRANSLATE_OK)
            status = STATUS_INVALID_USER_BUFFER;
        else
            host = (const uint8_t*)translated.host_ptr;
    }
    if (host && Length && getenv("LWK_FS_WRITE_DUMP")) {
        fprintf(stderr, "[FS_WRITE_DUMP] handle=0x%llX length=%lu data=",
                (unsigned long long)open->handle, (unsigned long)Length);
        size_t dump_n = Length < 1024u ? Length : 1024u;
        for (size_t di = 0; di < dump_n; ++di) {
            unsigned char c = host[di];
            if (c >= 0x20 && c < 0x7F) fputc(c, stderr);
            else if (c == '\n') fputs("\\n", stderr);
            else if (c == '\r') fputs("\\r", stderr);
            else if (c == '\t') fputs("\\t", stderr);
            else fprintf(stderr, "\\x%02X", c);
        }
        fprintf(stderr, "\n");
    }
    uint64_t offset = 0;
    int used_cursor = 0;
    if (NT_SUCCESS(status))
        status = fs_resolve_offset(open, ByteOffset, &offset, &used_cursor);
    if (NT_SUCCESS(status)) {
        int append = (open->granted_access & LWK_FILE_APPEND_DATA) &&
                     !(open->granted_access & LWK_FILE_WRITE_DATA);
        size_t actual = 0;
        status = lwk_fs_write(open, offset, host, Length, &actual, append);
        if (NT_SUCCESS(status) && used_cursor)
            open->current_offset = offset + actual;
        fs_publish_io_status(IoStatusBlock, status, actual);
        fs_trace_result("ZwWriteFile", open->handle, offset, Length, actual,
                        status, "");
        lwk_fs_release(open);
        TRACE_STUB_EXIT(STUB_ZWWRITEFILE, status);
        return status;
    }
    fs_publish_io_status(IoStatusBlock, status, 0);
    fs_trace_result("ZwWriteFile", open->handle, 0, Length, 0, status,
                    "phase=argument");
    lwk_fs_release(open);
    TRACE_STUB_EXIT(STUB_ZWWRITEFILE, status);
    return status;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryInformationFile(
    void* FileHandle, void* IoStatusBlock, void* FileInformation,
    ULONG Length, ULONG FileInformationClass)
{
    runtime_trace_stub_call("ZwQueryInformationFile");
    TRACE_STUB_ENTER(STUB_ZWQUERYINFO, (uint64_t)(uintptr_t)FileHandle,
                     (uint64_t)FileInformationClass);

    if (g_import_backend != IMPORT_BACKEND_EMULATED)
        return native_nt_ZwQueryInformationFile(
            FileHandle, IoStatusBlock, FileInformation, Length,
            FileInformationClass);

    NTSTATUS status = STATUS_SUCCESS;
    uint64_t raw = fs_lookup_open(FileHandle, &status);
    if (!NT_SUCCESS(status)) {
        fs_publish_io_status(IoStatusBlock, status, 0);
        TRACE_STUB_EXIT(STUB_ZWQUERYINFO, status);
        return status;
    }
    LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)raw;
    lwk_fs_reference(open);

    guest_ptr_result_t buffer = runtime_guest_to_host(
        (uint64_t)(uintptr_t)FileInformation, Length, GUEST_ACCESS_WRITE);
    size_t written = 0;
    if (!buffer.host_ptr || buffer.status != LWK_TRANSLATE_OK) {
        status = STATUS_INVALID_USER_BUFFER;
    } else {
        status = lwk_fs_query(open, FileInformationClass, buffer.host_ptr,
                              Length, &written);
        if (!NT_SUCCESS(status)) written = 0;
        fs_trace_result("ZwQueryInformationFile", open->handle, 0, Length,
                        written, status, "");
    }
    /* One publication per call: Status and Information always describe the
     * same outcome. */
    fs_publish_io_status(IoStatusBlock, status, written);
    lwk_fs_release(open);
    TRACE_STUB_EXIT(STUB_ZWQUERYINFO, status);
    return status;
}

__attribute__((ms_abi))
NTSTATUS ZwClose(void* Handle)
{
    runtime_trace_stub_call("ZwClose");
    runtime_trace_event("ZwClose", (uintptr_t)Handle, 0, 0, 0, 0, 0, NULL);
    TRACE_STUB_ENTER(STUB_ZWCLOSE, (uint64_t)(uintptr_t)Handle, 0);
    if (g_import_backend != IMPORT_BACKEND_EMULATED)
        return native_nt_ZwClose(Handle);

    if (!Handle) {
        TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_INVALID_HANDLE);
        return STATUS_INVALID_HANDLE;
    }

    /* Registry handles are a different object namespace. */
    NTSTATUS registry_status = lwk_registry_handle_close(Handle);
    if (registry_status == STATUS_SUCCESS) {
        TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_SUCCESS);
        return STATUS_SUCCESS;
    }
    if (registry_status != STATUS_INVALID_HANDLE) {
        TRACE_STUB_EXIT(STUB_ZWCLOSE, registry_status);
        return registry_status;
    }

    NTSTATUS status = STATUS_INVALID_HANDLE;
    void* object = NULL;
    uint32_t object_type = 0;
    NTSTATUS ref_status = lwk_object_table_reference_by_handle_any(
        (uint64_t)(uintptr_t)Handle, &object, &object_type);
    if (NT_SUCCESS(ref_status) && object_type == LWK_OBJECT_TYPE_FILE) {
        LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)object;
        lwk_fs_close(open);
        lwk_object_table_close_handle((uint64_t)(uintptr_t)Handle);
        lwk_fs_release(open);
        status = STATUS_SUCCESS;
    } else if (NT_SUCCESS(ref_status) && object_type == LWK_OBJECT_TYPE_THREAD) {
        lwk_object_table_close_handle((uint64_t)(uintptr_t)Handle);
        status = STATUS_SUCCESS;
    } else if (NT_SUCCESS(ref_status)) {
        lwk_object_table_close_handle((uint64_t)(uintptr_t)Handle);
        status = STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        fs_trace_result("ZwClose", (uint64_t)(uintptr_t)Handle, 0, 0, 0,
                        status, "phase=handle");
        TRACE_STUB_EXIT(STUB_ZWCLOSE, status);
        return status;
    }
    fs_trace_result("ZwClose", (uint64_t)(uintptr_t)Handle, 0, 0, 0,
                    STATUS_SUCCESS, "phase=close");
    TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwFlushBuffersFile(void* Handle, PIO_STATUS_BLOCK IoStatusBlock)
{
    runtime_trace_stub_call("ZwFlushBuffersFile");
    TRACE_STUB_ENTER(STUB_ZWCLOSE, (uint64_t)(uintptr_t)Handle, 0);
    NTSTATUS status = STATUS_SUCCESS;
    uint64_t raw = fs_lookup_open(Handle, &status);
    if (NT_SUCCESS(status)) {
        LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)raw;
        lwk_fs_reference(open);
        status = lwk_fs_flush(open);
        lwk_fs_release(open);
    }
    fs_publish_io_status(IoStatusBlock, status, 0);
    TRACE_STUB_EXIT(STUB_ZWCLOSE, status);
    return status;
}

/* ------------------------------------------------------------------ */
/* Image registration API kept for the harness and tests               */
/* ------------------------------------------------------------------ */

int lwk_file_stub_register_image(const char* path, const void* data,
                                 size_t size) {
    if (!path || !*path || !data || !size) return -1;
    NTSTATUS status = lwk_fs_register_image_utf8(path, data, size);
    return NT_SUCCESS(status) ? 0 : -1;
}

size_t lwk_file_stub_image_size(const char* path) {
    if (!path || !*path) return 0;
    return (size_t)lwk_fs_image_size_utf8(path);
}

/* ------------------------------------------------------------------ */
/* Directory object namespace (separate from file objects)             */
/* ------------------------------------------------------------------ */

static uint64_t g_next_dir_handle = 0x1010;

__attribute__((ms_abi))
NTSTATUS ZwOpenDirectoryObject(void** DirectoryHandle, ULONG DesiredAccess,
                               void* ObjectAttributes)
{
    runtime_trace_stub_call("ZwOpenDirectoryObject");
    ++g_call_count_ZwOpenDirectoryObject;
    (void)DesiredAccess;
    if (!DirectoryHandle) return STATUS_INVALID_PARAMETER;
    LWK_NT_PATH parsed;
    char utf8[256] = "?";
    if (NT_SUCCESS(lwk_nt_path_from_guest((uint64_t)(uintptr_t)ObjectAttributes,
                                          &parsed))) {
        lwk_nt_path_to_utf8(parsed.units, parsed.chars, utf8, sizeof(utf8));
        lwk_nt_path_free(&parsed);
    }
    uint64_t handle = g_next_dir_handle++;
    fs_store_u64(DirectoryHandle, 0, handle);
    runtime_trace_event("ZwOpenDirObj", (uintptr_t)DirectoryHandle, handle, 0,
                        0, handle, STATUS_SUCCESS, utf8);
    LOG_DEBUG("[ZwOpenDirectoryObject] path='%s' handle=0x%lx", utf8,
              (unsigned long)handle);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryDirectoryObject(void* DirectoryHandle, void* Buffer,
                                ULONG Length, int ReturnSingleEntry,
                                int RestartScan, ULONG* Context,
                                ULONG* ReturnLength)
{
    runtime_trace_stub_call("ZwQueryDirectoryObject");
    ++g_call_count_ZwQueryDirectoryObject;
    (void)DirectoryHandle; (void)Buffer; (void)Length; (void)ReturnSingleEntry;
    (void)RestartScan; (void)Context;
    if (ReturnLength) *ReturnLength = 0;
    return STATUS_NO_MORE_ENTRIES;
}

__attribute__((ms_abi))
NTSTATUS ZwOpenSection(void** SectionHandle, ULONG DesiredAccess,
                       void* ObjectAttributes)
{
    runtime_trace_stub_call("ZwOpenSection");
    if (SectionHandle) fs_store_u64(SectionHandle, 0, 0);
    LWK_NT_PATH parsed;
    char utf8[256] = "?";
    if (NT_SUCCESS(lwk_nt_path_from_guest((uint64_t)(uintptr_t)ObjectAttributes,
                                          &parsed))) {
        lwk_nt_path_to_utf8(parsed.units, parsed.chars, utf8, sizeof(utf8));
        lwk_nt_path_free(&parsed);
    }
    if (getenv("LWK_OPEN_SECTION_TRACE"))
        fprintf(stderr, "[OPEN_SECTION_TRACE] path='%s' access=0x%lx"
                        " handle_slot=0x%llx attrs=0x%llx\n",
                utf8, (unsigned long)DesiredAccess,
                (unsigned long long)(uintptr_t)SectionHandle,
                (unsigned long long)(uintptr_t)ObjectAttributes);
    NTSTATUS status = STATUS_OBJECT_NAME_NOT_FOUND;
    runtime_trace_event("ZwOpenSection", (uintptr_t)SectionHandle,
                        DesiredAccess, 0, 0, 0, status, utf8);
    LOG_WARN("[ZwOpenSection] path='%s' access=0x%lx status=0x%08X",
             utf8, (unsigned long)DesiredAccess, (unsigned)status);
    return status;
}
