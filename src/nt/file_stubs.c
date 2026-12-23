#include "nt/file_stubs.h"
#include "nt/registry_stubs.h"
#include "nt/fs_core.h"
#include "nt/file_names.h"
#include "pe/import_registry.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/object_manager.h"
#include "nt/system_stubs.h"
#include "nt/guest_ptr.h"
#include "driver/log.h"
#include "nt/trace_ring.h"
#include "trace/trace_dfg.h"
#include "nt/backends/native_nt.h"
#include <unistd.h>
#include <dirent.h>
#include <ctype.h>
#include "nt/platform/platform.h"
#include "runtime/address_space.h"
#include "runtime/support_modules.h"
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

    /* Resolve boot-support images on demand using the shared support-module
     * registry; unknown paths remain absent (fail-closed). */
    {
        char support_utf8[512];
        if (lwk_nt_path_to_utf8(resolved.units, resolved.chars,
                                support_utf8, sizeof(support_utf8)) >= 0)
            (void)lwk_support_modules_resolve_guest_file(support_utf8);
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
    if (host && Length && getenv("LWK_FS_WRITE_SAVE")) {
        const char* save = getenv("LWK_FS_WRITE_SAVE");
        if (save && *save && Length >= 65536u) {
            FILE* fp = fopen(save, "wb");
            if (fp) {
                (void)fwrite(host, 1, Length, fp);
                fclose(fp);
                fprintf(stderr, "[FS_WRITE_SAVE] length=%lu path=%s\n",
                        (unsigned long)Length, save);
            }
        }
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
    } else if (NT_SUCCESS(ref_status) && object_type == LWK_OBJECT_TYPE_SECTION) {
        lwk_section_close_handle(Handle, object);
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

static void fs_ata_string(uint8_t* dst, size_t field_bytes, const char* text) {
    size_t n = strlen(text);
    if (n > field_bytes) n = field_bytes;
    for (size_t i = 0; i < field_bytes; i += 2) {
        uint8_t a = i < n ? (uint8_t)text[i] : (uint8_t)' ';
        uint8_t b = i + 1 < n ? (uint8_t)text[i + 1] : (uint8_t)' ';
        /* ATA IDENTIFY strings are words whose bytes are swapped in memory. */
        dst[i] = b;
        dst[i + 1] = a;
    }
}

typedef struct fs_host_disk_info {
    char name[32];
    char vendor[64];
    char product[64];
    char revision[32];
    char serial[128];
    uint64_t sectors;
    uint32_t bus_type;
    int rotational;
    int is_ata;
} fs_host_disk_info;

static void fs_trim_text(char* s) {
    if (!s) return;
    char* p = s;
    while (*p && isspace((unsigned char)*p)) ++p;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

static int fs_read_text(const char* path, char* out, size_t out_size) {
    if (!path || !out || out_size < 2) return 0;
    out[0] = '\0';
    FILE* f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(out, 1, out_size - 1, f);
    fclose(f);
    out[n] = '\0';
    fs_trim_text(out);
    return out[0] != '\0';
}

static int fs_read_vpd_text(const char* path, char* out, size_t out_size) {
    if (!path || !out || out_size < 2) return 0;
    out[0] = '\0';
    FILE* f = fopen(path, "rb");
    if (!f) return 0;
    unsigned char buf[256];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    size_t best_off = 0, best_len = 0, cur_off = 0, cur_len = 0;
    for (size_t i = 0; i < n; ++i) {
        if (buf[i] >= 0x20 && buf[i] < 0x7F) {
            if (!cur_len) cur_off = i;
            ++cur_len;
            if (cur_len > best_len) {
                best_len = cur_len;
                best_off = cur_off;
            }
        } else {
            cur_len = 0;
        }
    }
    if (best_len < 4) return 0;
    if (best_len >= out_size) best_len = out_size - 1;
    memcpy(out, buf + best_off, best_len);
    out[best_len] = '\0';
    fs_trim_text(out);
    return out[0] != '\0';
}

static int fs_host_disk_name_cmp(const void* a, const void* b) {
    return strcmp((const char*)a, (const char*)b);
}

static int fs_host_disk_names(char names[][32], int max) {
    if (max <= 0) return 0;
    DIR* dir = opendir("/sys/block");
    if (!dir) return 0;
    int count = 0;
    struct dirent* ent;
    while ((ent = readdir(dir)) != NULL && count < max) {
        const char* name = ent->d_name;
        if (!name || !*name || name[0] == '.') continue;
        if (!strncmp(name, "loop", 4) || !strncmp(name, "ram", 3) ||
            !strncmp(name, "zram", 4) || !strncmp(name, "dm-", 3) ||
            !strncmp(name, "md", 2))
            continue;
        char path[256];
        snprintf(path, sizeof(path), "/sys/block/%s/device", name);
        if (access(path, F_OK) != 0) continue;
        strncpy(names[count], name, 31);
        names[count][31] = '\0';
        ++count;
    }
    closedir(dir);
    qsort(names, (size_t)count, 32, fs_host_disk_name_cmp);
    return count;
}

int lwk_file_stub_host_disk_count(void) {
    char names[32][32];
    return fs_host_disk_names(names, 32);
}

static int fs_host_disk_load(int index, fs_host_disk_info* out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    out->bus_type = 0x01; /* BusTypeScsi */
    out->rotational = 1;
    char names[32][32];
    int count = fs_host_disk_names(names, 32);
    if (count <= 0) {
        snprintf(out->name, sizeof(out->name), "disk0");
        snprintf(out->serial, sizeof(out->serial), "LKWDISK0");
        return 0;
    }
    if (index < 0 || index >= count) index = 0;
    snprintf(out->name, sizeof(out->name), "%s", names[index]);

    char base[160];
    char path[320];
    char num[64];
    snprintf(base, sizeof(base), "/sys/block/%s", out->name);
    snprintf(path, sizeof(path), "%s/device/vendor", base);
    (void)fs_read_text(path, out->vendor, sizeof(out->vendor));
    snprintf(path, sizeof(path), "%s/device/model", base);
    (void)fs_read_text(path, out->product, sizeof(out->product));
    snprintf(path, sizeof(path), "%s/device/rev", base);
    (void)fs_read_text(path, out->revision, sizeof(out->revision));
    snprintf(path, sizeof(path), "%s/device/serial", base);
    (void)fs_read_text(path, out->serial, sizeof(out->serial));
    if (!out->serial[0]) {
        snprintf(path, sizeof(path), "%s/device/vpd_pg83", base);
        (void)fs_read_vpd_text(path, out->serial, sizeof(out->serial));
    }
    if (!out->serial[0]) {
        snprintf(path, sizeof(path), "%s/device/wwid", base);
        (void)fs_read_text(path, out->serial, sizeof(out->serial));
    }
    if (!out->serial[0])
        snprintf(out->serial, sizeof(out->serial), "%s", out->name);

    snprintf(path, sizeof(path), "%s/size", base);
    if (fs_read_text(path, num, sizeof(num)))
        out->sectors = strtoull(num, NULL, 10);
    snprintf(path, sizeof(path), "%s/queue/rotational", base);
    if (fs_read_text(path, num, sizeof(num)))
        out->rotational = atoi(num);

    char link[512];
    ssize_t link_len = readlink(base, link, sizeof(link) - 1);
    if (link_len > 0) link[link_len] = '\0';
    else link[0] = '\0';
    if (strstr(link, "nvme") || !strncmp(out->name, "nvme", 4))
        out->bus_type = 0x11; /* BusTypeNvme */
    else if (strstr(link, "usb"))
        out->bus_type = 0x07; /* BusTypeUsb */
    else if (strstr(link, "/ata") || strstr(link, "sata"))
        out->bus_type = 0x0B; /* BusTypeSata */
    else
        out->bus_type = 0x01; /* BusTypeScsi */
    out->is_ata = (out->bus_type == 0x03 || out->bus_type == 0x0B);
    return 1;
}

static void fs_build_identify_data(uint8_t* out, size_t len,
                                   const fs_host_disk_info* disk) {
    if (!out || len < 512 || !disk) return;
    memset(out, 0, 512);
    uint16_t* w = (uint16_t*)out;
    w[0] = 0x0040; /* fixed disk, LBA */
    char model[64];
    if (disk->vendor[0] && disk->product[0] &&
        !strstr(disk->product, disk->vendor)) {
        snprintf(model, sizeof(model), "%s %s", disk->vendor, disk->product);
    } else {
        snprintf(model, sizeof(model), "%s",
                 disk->product[0] ? disk->product : disk->name);
    }
    fs_ata_string(out + 20, 20, disk->serial);
    fs_ata_string(out + 46, 8, disk->revision);
    fs_ata_string(out + 54, 40, model);
    w[49] = 0x0F00; /* IORDY/LBA/DMA capabilities */
    w[53] = 0x0007; /* words 54..58, 64..70, 88 valid */
    const uint64_t sectors = disk->sectors;
    w[60] = (uint16_t)(sectors & 0xFFFF);
    w[61] = (uint16_t)((sectors >> 16) & 0xFFFF);
    w[63] = 0x0407;
    w[80] = 0x01F0; /* ATA8-ACS3 and older */
    w[83] = 0x7400;
    w[84] = 0x4023;
    w[86] = 0x3400;
    w[87] = 0x4023;
    w[88] = 0x007F;
    w[100] = (uint16_t)(sectors & 0xFFFF);
    w[101] = (uint16_t)((sectors >> 16) & 0xFFFF);
    w[102] = (uint16_t)((sectors >> 32) & 0xFFFF);
    w[103] = (uint16_t)((sectors >> 48) & 0xFFFF);
    w[169] = 0x0001; /* TRIM supported */
    w[217] = disk->rotational == 0 ? 0x0001 : 0x0000;
    w[219] = 0x0000;
    w[222] = 0x0000;
    uint32_t sum = 0;
    for (int i = 0; i < 255; ++i) sum += w[i];
    w[255] = (uint16_t)(0u - sum);
}

__attribute__((ms_abi))
NTSTATUS ZwDeviceIoControlFile(void* FileHandle, void* Event,
                               void* ApcRoutine, void* ApcContext,
                               void* IoStatusBlock, ULONG IoControlCode,
                               void* InputBuffer, ULONG InputBufferLength,
                               void* OutputBuffer, ULONG OutputBufferLength)
{
    runtime_trace_stub_call("ZwDeviceIoControlFile");
    (void)Event; (void)ApcRoutine; (void)ApcContext;
    if (getenv("LWK_DEVICE_IOCTL_TRACE")) {
        fprintf(stderr,
                "[DEVICE_IOCTL_TRACE] handle=0x%016" PRIXPTR
                " code=0x%08lX in=%p/%lu out=%p/%lu\n",
                (uintptr_t)FileHandle, (unsigned long)IoControlCode,
                InputBuffer, (unsigned long)InputBufferLength,
                OutputBuffer, (unsigned long)OutputBufferLength);
    }
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    uint64_t information = 0;

    if (IoControlCode == 0x0004D02Cu && /* IOCTL_ATA_PASS_THROUGH */
        InputBuffer && InputBufferLength >= 48 && OutputBuffer &&
        OutputBufferLength >= 512) {
        guest_ptr_result_t in = runtime_guest_to_host(
            (uint64_t)(uintptr_t)InputBuffer, 48, GUEST_ACCESS_READ);
        uint8_t ata[48];
        if (in.host_ptr && in.available_bytes >= 48) {
            memcpy(ata, in.host_ptr, sizeof(ata));
            uint32_t data_len = 0, data_off = 0;
            memcpy(&data_len, ata + 8, 4);
            memcpy(&data_off, ata + 20, 4);
            fs_host_disk_info disk;
            int have_disk = fs_host_disk_load(0, &disk);
            if (getenv("LWK_DEVICE_IOCTL_TRACE")) {
                fprintf(stderr,
                        "[ATA_PASS_THROUGH_TRACE] flags=0x%04X data_len=%u"
                        " data_off=%u current=%02X%02X%02X%02X%02X%02X%02X%02X"
                        " host_disk=%s bus=0x%X is_ata=%d\n",
                        (unsigned)ata[2] | ((unsigned)ata[3] << 8), data_len,
                        data_off, ata[40], ata[41], ata[42], ata[43], ata[44],
                        ata[45], ata[46], ata[47], disk.name, disk.bus_type,
                        disk.is_ata);
            }
            if (!have_disk || !disk.is_ata) {
                if (getenv("LWK_DEVICE_IOCTL_TRACE")) {
                    fprintf(stderr,
                            "[ATA_PASS_THROUGH_MODEL] host_disk=%s bus=0x%X"
                            " is_ata=%d status=0xC000000D\n",
                            disk.name, disk.bus_type, disk.is_ata);
                }
                status = STATUS_INVALID_PARAMETER;
            } else {
                uint8_t identify[512];
                fs_build_identify_data(identify, sizeof(identify), &disk);
                guest_ptr_result_t out = runtime_guest_to_host(
                    (uint64_t)(uintptr_t)OutputBuffer, OutputBufferLength,
                    GUEST_ACCESS_WRITE);
                if (out.host_ptr && out.available_bytes >= 512) {
                    memcpy(out.host_ptr, identify, 512);
                    status = STATUS_SUCCESS;
                    information = 512;
                } else {
                    status = STATUS_ACCESS_VIOLATION;
                }
            }
        } else {
            status = STATUS_ACCESS_VIOLATION;
        }
    } else if (IoControlCode == 0x002D1400u && /* IOCTL_STORAGE_QUERY_PROPERTY */
               InputBuffer && InputBufferLength >= 12 && OutputBuffer &&
               OutputBufferLength >= 8) {
        guest_ptr_result_t in = runtime_guest_to_host(
            (uint64_t)(uintptr_t)InputBuffer, InputBufferLength, GUEST_ACCESS_READ);
        if (!in.host_ptr || in.available_bytes < 12) {
            status = STATUS_ACCESS_VIOLATION;
        } else {
            uint32_t property_id = 0, query_type = 0;
            memcpy(&property_id, in.host_ptr, 4);
            memcpy(&query_type, in.host_ptr + 4, 4);
            if (getenv("LWK_DEVICE_IOCTL_TRACE")) {
                fprintf(stderr,
                        "[STORAGE_QUERY_TRACE] property=0x%lX type=0x%lX\n",
                        (unsigned long)property_id, (unsigned long)query_type);
            }
            if (property_id == 0) { /* StorageDeviceProperty */
                fs_host_disk_info disk;
                (void)fs_host_disk_load(0, &disk);
                uint8_t desc[512];
                memset(desc, 0, sizeof(desc));
                uint32_t size = 0;
                size_t off = 40;
                uint32_t vendor_off = (uint32_t)off;
                strcpy((char*)desc + off, disk.vendor);
                off += strlen(disk.vendor) + 1;
                uint32_t product_off = (uint32_t)off;
                strcpy((char*)desc + off, disk.product);
                off += strlen(disk.product) + 1;
                uint32_t revision_off = (uint32_t)off;
                strcpy((char*)desc + off, disk.revision);
                off += strlen(disk.revision) + 1;
                uint32_t serial_off = (uint32_t)off;
                strcpy((char*)desc + off, disk.serial);
                off += strlen(disk.serial) + 1;
                size = (uint32_t)off;
                desc[8] = 7;   /* FILE_DEVICE_DISK */
                desc[9] = 0;
                desc[10] = 0;  /* RemovableMedia */
                desc[11] = 1;  /* CommandQueueing */
                memcpy(desc + 12, &vendor_off, 4);
                memcpy(desc + 16, &product_off, 4);
                memcpy(desc + 20, &revision_off, 4);
                memcpy(desc + 24, &serial_off, 4);
                uint32_t bus_type = disk.bus_type;
                memcpy(desc + 28, &bus_type, 4);
                uint32_t raw_len = 0;
                memcpy(desc + 32, &raw_len, 4);
                memcpy(desc + 4, &size, 4);
                if (getenv("LWK_DEVICE_IOCTL_TRACE")) {
                    fprintf(stderr,
                            "[STORAGE_QUERY_MODEL] host_disk=%s vendor=\"%s\""
                            " product=\"%s\" revision=\"%s\" serial=\"%s\""
                            " bus=0x%X sectors=%llu size=%u\n",
                            disk.name, disk.vendor, disk.product,
                            disk.revision, disk.serial, disk.bus_type,
                            (unsigned long long)disk.sectors, size);
                }
                guest_ptr_result_t out = runtime_guest_to_host(
                    (uint64_t)(uintptr_t)OutputBuffer, OutputBufferLength,
                    GUEST_ACCESS_WRITE);
                if (!out.host_ptr || out.available_bytes < 8) {
                    status = STATUS_ACCESS_VIOLATION;
                } else {
                    size_t copy = out.available_bytes < size
                        ? out.available_bytes : size;
                    if (copy > sizeof(desc)) copy = sizeof(desc);
                    memcpy(out.host_ptr, desc, copy);
                    if (OutputBufferLength >= size) {
                        status = STATUS_SUCCESS;
                        information = size;
                    } else {
                        /* The storage stack returns the header prefix with
                         * success and the copied length for short queries. */
                        status = STATUS_SUCCESS;
                        information = copy;
                    }
                }
            } else {
                status = STATUS_INVALID_DEVICE_REQUEST;
            }
        }
    }
    fs_publish_io_status(IoStatusBlock, status, information);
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
    return lwk_section_open_guest(SectionHandle, DesiredAccess,
                                  ObjectAttributes);
}
