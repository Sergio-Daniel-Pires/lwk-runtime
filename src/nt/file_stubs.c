#include "nt/file_stubs.h"
#include "nt/registry_stubs.h"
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
#include <stdio.h>

extern int g_dfg_enabled;

int g_call_count_ZwOpenDirectoryObject = 0;
int g_call_count_ZwQueryDirectoryObject = 0;

static uintptr_t g_vgk_log_handle = 0;
static uintptr_t g_vgk_bootstatus_handle = 0;

static int scenario_fixture_enabled(void) {
    const char* value = getenv("LWK_SCENARIO_VGK_FIXTURE");
    return value && atoi(value) != 0;
}

/* Opt-in, log_mute-immune file-stub trace. Writes directly to stderr so the
 * caller/arguments/status are observable during the muted DriverEntry run. */
static int file_stub_diag_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_FILE_STUB_DIAG") ? 1 : 0;
    return enabled;
}

static void dump_buffer_to_tmp(const char* path, const void* data, size_t size) {
    if (!data || size == 0) return;

    FILE* f = fopen(path, "wb");
    if (!f) return;

    fwrite(data, 1, size, f);
    fclose(f);
}

// === MINIMAL IN-MEMORY FILESYSTEM ===

#define FS_MAX_FILES 32
#define FS_PATH_MAX 512

typedef struct {
    char path[FS_PATH_MAX];
    uint8_t* data;
    size_t size;
    size_t capacity;
    int exists;
    const uint8_t* image_data;   /* read-only backing (loaded image) */
    size_t image_size;
} FS_FILE;

typedef struct {
    uint64_t handle_id;
    FS_FILE* file;
    size_t offset;
    char path[FS_PATH_MAX];
} FS_HANDLE;

static FS_FILE g_fs_files[FS_MAX_FILES];
static int g_fs_file_count = 0;
static FS_HANDLE* g_fs_handles[256];
static const char* fs_basename(const char* path) {
    const char* base = path;
    for (const char* p = path; p && *p; ++p)
        if (*p == '\\' || *p == '/') base = p + 1;
    return base;
}

static FS_FILE* fs_find_file(const char* path) {
    if (!path) return NULL;
    for (int i = 0; i < g_fs_file_count; i++)
        if (g_fs_files[i].exists && strcmp(g_fs_files[i].path, path) == 0)
            return &g_fs_files[i];
    /* Image backings are shared across the Windows path spellings. */
    const char* base = fs_basename(path);
    for (int i = 0; i < g_fs_file_count; i++)
        if (g_fs_files[i].exists && g_fs_files[i].image_data &&
            strcmp(fs_basename(g_fs_files[i].path), base) == 0)
            return &g_fs_files[i];
    return NULL;
}

static FS_FILE* fs_create_file(const char* path) {
    if (g_fs_file_count >= FS_MAX_FILES) return NULL;
    FS_FILE* f = &g_fs_files[g_fs_file_count++];
    strncpy(f->path, path, FS_PATH_MAX - 1);
    f->data = NULL;
    f->size = 0;
    f->capacity = 0;
    f->exists = 1;
    f->image_data = NULL;
    f->image_size = 0;
    return f;
}

static FS_FILE* fs_open_or_create(const char* path, int* created) {
    FS_FILE* f = fs_find_file(path);
    if (f) { if (created) *created = 0; return f; }
    f = fs_create_file(path);
    if (f && created) *created = 1;
    return f;
}

static FS_HANDLE* fs_lookup_handle(uint64_t hid) {
    for (int i = 0; i < 256; i++)
        if (g_fs_handles[i] && g_fs_handles[i]->handle_id == hid)
            return g_fs_handles[i];
    return NULL;
}

static uint64_t fs_register_handle(uint64_t hid, FS_FILE* file, const char* path) {
    for (int i = 0; i < 256; i++) {
        if (!g_fs_handles[i]) {
            g_fs_handles[i] = calloc(1, sizeof(FS_HANDLE));
            g_fs_handles[i]->handle_id = hid;
            g_fs_handles[i]->file = file;
            g_fs_handles[i]->offset = 0;
            strncpy(g_fs_handles[i]->path, path, FS_PATH_MAX - 1);
            return hid;
        }
    }
    return 0;
}

static void fs_close_handle(uint64_t hid) {
    for (int i = 0; i < 256; i++) {
        if (g_fs_handles[i] && g_fs_handles[i]->handle_id == hid) {
            free(g_fs_handles[i]);
            g_fs_handles[i] = NULL;
            return;
        }
    }
}

/* Append (has_offset=0) or write at an explicit byte offset (has_offset=1).
 * Windows honors ByteOffset on ZwWriteFile; the old model always appended,
 * which broke write/read round-trips for files written at an offset.
 * NOTE(model): does not model section objects, cached writes, or EOF semantics. */
static size_t fs_write_data(FS_FILE* file, const uint8_t* buf, size_t len,
                            int64_t byte_offset, int has_offset) {
    if (!file || !buf || len == 0) return 0;
    size_t at = (has_offset && byte_offset >= 0) ? (size_t)byte_offset : file->size;
    size_t end = at + len;
    if (end > file->capacity) {
        size_t new_cap = end + 4096;
        uint8_t* nd = realloc(file->data, new_cap);
        if (!nd) return 0;
        if (at > file->size) memset(nd + file->size, 0, at - file->size);
        file->data = nd;
        file->capacity = new_cap;
    }
    memcpy(file->data + at, buf, len);
    if (end > file->size) file->size = end;
    return len;
}

/* Read at an explicit byte offset (has_offset=1, Windows ByteOffset) or from the
 * handle cursor (has_offset=0, which advances).  Reads past EOF return 0. */
static size_t fs_read_data(FS_FILE* file, FS_HANDLE* h, uint8_t* buf, size_t len,
                           int64_t byte_offset, int has_offset) {
    if (!file || !h || !buf) return 0;
    /* Written content wins; otherwise serve the read-only image backing. */
    const uint8_t* source = file->size > 0 ? file->data : file->image_data;
    size_t source_size = file->size > 0 ? file->size : file->image_size;
    size_t at = (has_offset && byte_offset >= 0) ? (size_t)byte_offset : h->offset;
    if (!source || at >= source_size) { h->offset = at; return 0; }
    size_t avail = source_size - at;
    size_t to_read = len < avail ? len : avail;
    memcpy(buf, source + at, to_read);
    h->offset = at + to_read;
    return to_read;
}

int lwk_file_stub_register_image(const char* path, const void* data,
                                 size_t size) {
    if (!path || !*path || !data || !size || size > FS_PATH_MAX * 0x100000)
        return -1;
    FS_FILE* existing = fs_find_file(path);
    if (existing && existing->image_data) return 0;
    FS_FILE* file = existing ? existing : fs_create_file(path);
    if (!file) return -1;
    file->image_data = (const uint8_t*)data;
    file->image_size = size;
    return 0;
}

size_t lwk_file_stub_image_size(const char* path) {
    FS_FILE* file = fs_find_file(path);
    return file ? file->image_size : 0;
}

/* Resolve the optional LARGE_INTEGER ByteOffset argument (a guest pointer) into
 * a host int64. Returns 1 when a usable offset was obtained. NOTE(model): if the
 * pointer is inaccessible, callers fall back to the sequential handle cursor. */
/* Write through a pointer that may be a guest VA or a host address.  The
 * object-manager contract is a guest VA; the fallback keeps host callers
 * (harness probes, tests) working without ever dereferencing an unmapped
 * guest pointer. */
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

static int fs_resolve_byte_offset(void* byte_offset, int64_t* out) {
    if (!byte_offset) return 0;
    guest_ptr_result_t r = runtime_guest_to_host(
        (uint64_t)(uintptr_t)byte_offset, sizeof(int64_t), GUEST_ACCESS_READ);
    if (r.host_ptr && r.exact) { *out = *(int64_t*)r.host_ptr; return 1; }
    return 0;
}

// === STUBS ===

__attribute__((ms_abi))
NTSTATUS ZwClose(void* Handle) {
    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_ZwClose(Handle);
    }

    runtime_trace_stub_call("ZwClose");
    runtime_trace_event("ZwClose", (uintptr_t)Handle, 0, 0, 0, 0, 0, NULL);
    TRACE_STUB_ENTER(STUB_ZWCLOSE, (uint64_t)(uintptr_t)Handle, 0);
    if (file_stub_diag_enabled())
        fprintf(stderr, "[FILE_STUB_DIAG] ZwClose handle=0x%lx\n",
                (unsigned long)(uintptr_t)Handle);

    if (!Handle) {
        runtime_trace_stub_failure("ZwClose", STATUS_INVALID_PARAMETER);
        TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_INVALID_PARAMETER);
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS registry_status = lwk_registry_handle_close(Handle);
    if (registry_status == STATUS_SUCCESS) {
        TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_SUCCESS);
        return STATUS_SUCCESS;
    }
    if (registry_status != (NTSTATUS)STATUS_INVALID_HANDLE) {
        runtime_trace_stub_failure("ZwClose", registry_status);
        TRACE_STUB_EXIT(STUB_ZWCLOSE, registry_status);
        return registry_status;
    }

    uint32_t object_type = 0;
    if (lwk_object_table_is_live_handle((uint64_t)(uintptr_t)Handle, &object_type)) {
        lwk_object_table_close_handle((uint64_t)(uintptr_t)Handle);
        runtime_trace_event("ZwCloseObject", (uintptr_t)Handle, object_type,
                            0, 0, 0, STATUS_SUCCESS, NULL);
        TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_SUCCESS);
        return STATUS_SUCCESS;
    }

    // PERSISTENCE BRIDGE: save log file content to /tmp on close
    FS_HANDLE* fh = fs_lookup_handle((uintptr_t)Handle);
    if (scenario_fixture_enabled() && fh && fh->file && fh->file->size > 0 && (uintptr_t)Handle == g_vgk_log_handle) {
        dump_buffer_to_tmp("/tmp/vgk_runtime_log_persist.bin", fh->file->data, fh->file->size);
    }
    fs_close_handle((uintptr_t)Handle);
    TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwFlushBuffersFile(void* Handle, PIO_STATUS_BLOCK IoStatusBlock) {
    runtime_trace_stub_call("ZwFlushBuffersFile");
    runtime_trace_event("ZwFlush", (uintptr_t)Handle, 0, 0, 0, 0, 0, NULL);
    TRACE_STUB_ENTER(STUB_ZWCLOSE, (uint64_t)(uintptr_t)Handle, 0);
    (void)Handle;
    if (IoStatusBlock) {
        IoStatusBlock->Status = STATUS_SUCCESS;
        IoStatusBlock->Information = 0;
    }
    TRACE_STUB_EXIT(STUB_ZWCLOSE, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwReadFile(void* Handle, void* Event, void* ApcRoutine,
                    void* ApcContext, void* IoStatusBlock,
                    void* Buffer, ULONG Length,
                    void* ByteOffset, void* Key) {
    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_ZwReadFile(Handle, Event, ApcRoutine,
                                    ApcContext, IoStatusBlock,
                                    Buffer, Length, ByteOffset, Key);
    }

    runtime_trace_stub_call("ZwReadFile");
    TRACE_STUB_ENTER(STUB_ZWREADFILE, (uint64_t)(uintptr_t)Handle, (uint64_t)Length);

    if (g_dfg_enabled) {
        char dlbl[128]; snprintf(dlbl, sizeof(dlbl), "ZwReadFile handle=0x%llx", (unsigned long long)(uintptr_t)Handle);
        char dd[256]; snprintf(dd, sizeof(dd), "offset=0x%llx length=%lu", (unsigned long long)ByteOffset, (unsigned long)Length);
        uint64_t n = dfg_add_node(DFG_NODE_FILE_READ, 0, 0, dlbl, (uint64_t)(uintptr_t)Handle, dd);
        (void)n;
        dfg_track_semantic_node(n);
    }
    runtime_trace_event("ZwReadFile", (uintptr_t)Handle, (uintptr_t)Buffer, Length, 0, 0, 0, NULL);
    (void)Event; (void)ApcRoutine;
    (void)ApcContext; (void)Key;

    // Translate guest Buffer to host pointer before writing to it
    uint8_t* host_buf = NULL;
    if (Buffer) {
        guest_ptr_result_t br = runtime_guest_to_host(
            (uint64_t)(uintptr_t)Buffer, Length & 0xFFFFFFFF, GUEST_ACCESS_WRITE);
        if (br.host_ptr) {
            host_buf = (uint8_t*)br.host_ptr;
        } else {
            LOG_DEBUG("[ZwReadFile] Buffer translation FAILED: %s",
                    br.fail_reason ? br.fail_reason : "?");
            host_buf = (uint8_t*)Buffer;
        }
    }

    unsigned long actual = 0;

    // FS-based read. Honors Windows ByteOffset; no cross-file "persistence
    // bridge". NOTE(model): the previous code echoed the log file (0x1004) as
    // the bootstatus content and fabricated 52 bytes of 0x2c for unknown
    // handles; both were hacks and are removed here.
    FS_HANDLE* fh = fs_lookup_handle((uintptr_t)Handle);
    if (fh && fh->file && fh->file->exists &&
        (fh->file->size > 0 || fh->file->image_data)) {
        unsigned long req_len = Length & 0xFFFFFFFF;
        if (req_len > 0 && host_buf) {
            int64_t byteoff = 0;
            int has_off = fs_resolve_byte_offset(ByteOffset, &byteoff);
            actual = fs_read_data(fh->file, fh, host_buf, req_len, byteoff, has_off);
        }
    } else if (fh && fh->file && fh->file->size == 0) {
        actual = 0;   /* empty file: read returns 0 bytes, like Windows EOF */
    } else {
        actual = 0;   /* unknown handle: no fabricated buffer */
    }

    // Dump bootstatus read data for analysis
    if (scenario_fixture_enabled() && (uintptr_t)Handle == 0x1008 && getenv("LWK_DUMP_SWPRINTF") && host_buf) {
        write(STDERR_FILENO, "[BS_READ] actual=", 17);
        unsigned long t = actual; char tb[16]; int ti = 0;
        do { tb[ti++] = '0' + (t % 10); t /= 10; } while (t);
        while (ti > 0) write(STDERR_FILENO, &tb[--ti], 1);
        write(STDERR_FILENO, " hex=", 5);
        for (size_t i = 0; i < actual && i < 72; i++) {
            char hc[3]; hc[0] = "0123456789abcdef"[(host_buf[i]>>4)&0xF];
            hc[1] = "0123456789abcdef"[host_buf[i]&0xF]; hc[2] = 0;
            write(STDERR_FILENO, hc, 2);
        }
        write(STDERR_FILENO, "\n", 1);
    }

    if (IoStatusBlock) {
        uint64_t iob_guest = (uint64_t)(uintptr_t)IoStatusBlock;
        guest_ptr_result_t iob_r;
        uintptr_t* iob = guest_ptr_read(iob_guest, 2 * sizeof(uintptr_t), &iob_r);
        if (iob) {
            iob[0] = 0;         // STATUS_SUCCESS
            iob[1] = actual;
        } else {
            // Legacy fallback
            uintptr_t* iob_raw = (uintptr_t*)IoStatusBlock;
            iob_raw[0] = 0;
            iob_raw[1] = actual;
        }
    }

    LOG_DEBUG("[ZwReadFile] h=0x%lx actual=%lu file_sz=%zu",
            (unsigned long)(uintptr_t)Handle, actual,
            fh && fh->file ? fh->file->size : 0UL);

    if ((uintptr_t)Handle == g_vgk_bootstatus_handle && Buffer && actual > 0) {
        dump_buffer_to_tmp("/tmp/vgkbootstatus_read.bin", Buffer, actual);
        if (getenv("LWK_DUMP") || getenv("LWK_DIAG"))
            LOG_ERROR("[DUMP_READ] saved /tmp/vgkbootstatus_read.bin actual=%lu", actual);
    }

    if (scenario_fixture_enabled() && fh && fh->file && (uintptr_t)Handle == g_vgk_bootstatus_handle) {
        dump_buffer_to_tmp("/tmp/vgkbootstatus_file.bin", fh->file->data, fh->file->size);
        if (getenv("LWK_DUMP") || getenv("LWK_DIAG"))
            fprintf(stderr, "[DUMP_READ] saved /tmp/vgkbootstatus_file.bin size=%zu\n", fh->file->size);
    }

    if (file_stub_diag_enabled()) {
        fprintf(stderr, "[FILE_STUB_DIAG] ZwReadFile handle=0x%lx len=%lu"
                        " actual=%lu fh=%p file_sz=%zu status=0x%08x hex=",
                (unsigned long)(uintptr_t)Handle, (unsigned long)(Length & 0xFFFFFFFF),
                actual, (void*)fh, fh && fh->file ? fh->file->size : 0UL,
                (unsigned)STATUS_SUCCESS);
        for (size_t i = 0; i < actual && i < 16; i++)
            fprintf(stderr, "%02x", host_buf ? host_buf[i] : 0);
        fprintf(stderr, "\n");
    }

    TRACE_STUB_EXIT(STUB_ZWREADFILE, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwWriteFile(void* Handle, void* Event, void* ApcRoutine,
                     void* ApcContext, void* IoStatusBlock,
                     void* Buffer, ULONG Length,
                     void* ByteOffset, void* Key) {
    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_ZwWriteFile(Handle, Event, ApcRoutine,
                                     ApcContext, IoStatusBlock,
                                     Buffer, Length, ByteOffset, Key);
    }

    runtime_trace_stub_call("ZwWriteFile");
    TRACE_STUB_ENTER(STUB_ZWWRITEFILE, (uint64_t)(uintptr_t)Handle, (uint64_t)Length);

    if (g_dfg_enabled) {
        char dlbl[128];
        snprintf(dlbl, sizeof(dlbl), "ZwWriteFile handle=0x%llx",
                 (unsigned long long)(uintptr_t)Handle);

        char dd[256];
        snprintf(dd, sizeof(dd), "offset=0x%llx length=%lu",
                 (unsigned long long)ByteOffset, (unsigned long)Length);

        uint64_t n = dfg_add_node(
            DFG_NODE_FILE_WRITE, 0, 0, dlbl,
            (uint64_t)(uintptr_t)Handle, dd
        );
        (void)n;
        dfg_track_semantic_node(n);
    }

    runtime_trace_event("ZwWriteFile", (uintptr_t)Handle,
                        (uintptr_t)Buffer, Length, 0, 0, 0, NULL);

    (void)Event;
    (void)ApcRoutine;
    (void)ApcContext;
    (void)Key;

    unsigned long actual_len = Length & 0xFFFFFFFF;
    if (actual_len > 0x1000000) {
        actual_len = 0;
    }

    FS_HANDLE* fh = fs_lookup_handle((uintptr_t)Handle);

    // Translate guest Buffer to host pointer before reading from it
    const uint8_t* host_buf = NULL;
    if (Buffer) {
        guest_ptr_result_t br = runtime_guest_to_host(
            (uint64_t)(uintptr_t)Buffer, actual_len, GUEST_ACCESS_READ);
        if (br.host_ptr) {
            host_buf = (const uint8_t*)br.host_ptr;
        } else {
            LOG_DEBUG("[ZwWriteFile] Buffer translation FAILED: %s",
                    br.fail_reason ? br.fail_reason : "?");
            host_buf = (const uint8_t*)Buffer;
        }
    }

    if (fh && fh->file && host_buf && actual_len > 0) {
        int64_t byteoff = 0;
        int has_off = fs_resolve_byte_offset(ByteOffset, &byteoff);
        fs_write_data(fh->file, host_buf, actual_len, byteoff, has_off);

        // Dump data written to log file (bootstatus tracing)
        if (scenario_fixture_enabled() && (uintptr_t)Handle == g_vgk_log_handle && getenv("LWK_DUMP_SWPRINTF")) {
            // Save payload buffer for write tracking in single-step window
            extern void trace_ring_set_payload_track(uint64_t guest_ea, size_t len);
            trace_ring_set_payload_track((uint64_t)(uintptr_t)Buffer, actual_len);
            write(STDERR_FILENO, "[ZwWriteFile LOG] len=", 21);
            char lbuf[16]; int li = 0; unsigned long tl = actual_len;
            do { lbuf[li++] = '0' + (tl % 10); tl /= 10; } while (tl);
            while (li > 0) write(STDERR_FILENO, &lbuf[--li], 1);
            write(STDERR_FILENO, " total_sz=", 10);
            size_t ts = fh->file->size;
            tl = ts; li = 0;
            do { lbuf[li++] = '0' + (tl % 10); tl /= 10; } while (tl);
            while (li > 0) write(STDERR_FILENO, &lbuf[--li], 1);
            write(STDERR_FILENO, " first_bytes: ", 14);
            for (size_t i = 0; i < actual_len && i < 64; i += 2) {
                uint16_t wc = ((uint16_t*)host_buf)[i/2];
                if (wc >= 32 && wc < 128 && wc != '\\') { char c = (char)wc; write(STDERR_FILENO, &c, 1); }
                else if (wc == 0) { write(STDERR_FILENO, ".", 1); break; }
                else { write(STDERR_FILENO, "?", 1); }
            }
            write(STDERR_FILENO, "\n", 1);
            // Also dump raw hex of first 128 bytes
            write(STDERR_FILENO, "  hex: ", 7);
            for (size_t i = 0; i < actual_len && i < 128; i++) {
                char hc[3]; hc[0] = "0123456789abcdef"[(host_buf[i]>>4)&0xF];
                hc[1] = "0123456789abcdef"[host_buf[i]&0xF]; hc[2] = 0;
                write(STDERR_FILENO, hc, 2);
            }
            write(STDERR_FILENO, "\n", 1);
        }
    }

    LOG_DEBUG("[ZwWriteFile] h=0x%lx len=%lu fs_sz=%zu fh=%p",
            (unsigned long)(uintptr_t)Handle,
            actual_len,
            fh && fh->file ? fh->file->size : 0UL,
            (void*)fh);

    if (scenario_fixture_enabled() && fh && fh->file && (uintptr_t)Handle == g_vgk_log_handle) {
        dump_buffer_to_tmp("/tmp/vgk_runtime_log_persist.bin", fh->file->data, fh->file->size);
    }
    if (scenario_fixture_enabled() && fh && fh->file && (uintptr_t)Handle == g_vgk_log_handle) {
        dump_buffer_to_tmp(
            "/tmp/vgk_runtime_log.bin",
            fh->file->data,
            fh->file->size
        );
        if (getenv("LWK_DUMP") || getenv("LWK_DIAG"))
            LOG_ERROR("[DUMP_WRITE] saved /tmp/vgk_runtime_log.bin size=%zu",
                      fh->file->size);
    }

    if (scenario_fixture_enabled() && fh && fh->file && (uintptr_t)Handle == g_vgk_bootstatus_handle) {
        dump_buffer_to_tmp(
            "/tmp/vgkbootstatus.bin",
            fh->file->data,
            fh->file->size
        );
        if (getenv("LWK_DUMP") || getenv("LWK_DIAG"))
            LOG_ERROR("[DUMP_WRITE] saved /tmp/vgkbootstatus.bin size=%zu",
                      fh->file->size);
    }

    if (IoStatusBlock) {
        fs_store_u64(IoStatusBlock, 0, 0);
        fs_store_u64(IoStatusBlock, 8, actual_len);
    }

    if (file_stub_diag_enabled()) {
        fprintf(stderr, "[FILE_STUB_DIAG] ZwWriteFile handle=0x%lx len=%lu"
                        " status=0x%08x\n",
                (unsigned long)(uintptr_t)Handle, actual_len,
                (unsigned)STATUS_SUCCESS);
    }

    TRACE_STUB_EXIT(STUB_ZWWRITEFILE, STATUS_SUCCESS);

    /* Opt-in diagnostic (default OFF, no behaviour change): pin a
     * caller-visible value in the volatile guest r9 across the ms_abi return.
     * This is the same register file the driver runs on, so a native
     * (no-single-step) run can show whether the caller consumes r9 after this
     * call.  LWK_MUT_ZWWRITE_R9=<hex>; documented probe default is the
     * little-endian ASCII "fuck" = 0x6B637566. */
    {
        const char* mut = getenv("LWK_MUT_ZWWRITE_R9");
        if (mut && *mut) {
            register uint64_t lwk_force_r9 __asm__("r9") =
                (uint64_t)strtoull(mut, NULL, 0);
            __asm__ __volatile__("" : "+r"(lwk_force_r9));
        }
    }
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

    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_IoCreateFileEx(
            FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
            AllocationSize, FileAttributes, ShareAccess, Disposition,
            CreateOptions, EaBuffer, EaLength, CreateFileType,
            ExtraCreateParameters, Options, DriverContext);
    }

    LOG_DEBUG("[IO_CREATE_FILE_EX_CALLED] FileHandle=%p IoStatusBlock=%p Access=0x%lx Disp=%lu Opt=0x%lx",
            (void*)FileHandle, IoStatusBlock, DesiredAccess,
            Disposition, CreateOptions);

    (void)AllocationSize;
    (void)FileAttributes;
    (void)ShareAccess;
    (void)EaBuffer;
    (void)EaLength;
    (void)CreateFileType;
    (void)ExtraCreateParameters;
    (void)Options;
    (void)DriverContext;

    if (!FileHandle) {
        return STATUS_INVALID_PARAMETER;
    }

    char path[256] = "?";

    if (ObjectAttributes) {
        uint64_t oa_guest = (uint64_t)(uintptr_t)ObjectAttributes;
        guest_ptr_result_t oa_r;
        uint8_t* oa = guest_ptr_read(oa_guest, 0x18, &oa_r);
        if (!oa) {
            if (file_stub_diag_enabled())
                fprintf(stderr, "[FILE_STUB_DIAG] IoCreateFileEx OA=0x%lx"
                                " oa_read_fail=%s\n",
                        (unsigned long)oa_guest,
                        oa_r.fail_reason ? oa_r.fail_reason : "?");
            goto skip_objattr;
        }

        void* object_name = *(void**)(oa + 0x10);

        if (object_name) {
            uint64_t us_guest = (uint64_t)(uintptr_t)object_name;
            guest_ptr_result_t us_r;
            uint8_t* us = guest_ptr_read(us_guest, 0x10, &us_r);
            if (!us) {
                if (file_stub_diag_enabled())
                    fprintf(stderr, "[FILE_STUB_DIAG] IoCreateFileEx OA=0x%lx"
                                    " name=0x%lx us_read_fail=%s\n",
                            (unsigned long)oa_guest,
                            (unsigned long)us_guest,
                            us_r.fail_reason ? us_r.fail_reason : "?");
                goto skip_objname;
            }

            uint16_t us_len = *(uint16_t*)(us + 0);
            void* us_buf = *(void**)(us + 8);

            if (file_stub_diag_enabled())
                fprintf(stderr, "[FILE_STUB_DIAG] IoCreateFileEx OA=0x%lx"
                                " name=0x%lx us_len=%u us_buf=0x%lx\n",
                        (unsigned long)oa_guest, (unsigned long)us_guest,
                        (unsigned)us_len, (unsigned long)(uintptr_t)us_buf);

            if (us_buf && us_len > 0 && us_len < 512) {
                uint64_t buf_guest = (uint64_t)(uintptr_t)us_buf;
                guest_ptr_result_t buf_r;
                /* Read exactly Length bytes of the guest UNICODE_STRING.  A
                 * bounded wide-string scan (GUEST_STRING_MAX_BOUND) fails for
                 * every normal short buffer, and the historical fallback only
                 * populated the path when the diagnostic env var was set, so
                 * the model opened "?" instead of the real name. */
                const uint16_t* wbuf =
                    (const uint16_t*)guest_ptr_read(buf_guest, us_len, &buf_r);
                if (!wbuf) {
                    if (file_stub_diag_enabled())
                        fprintf(stderr, "[FILE_STUB_DIAG] IoCreateFileEx"
                                        " us_buf=0x%lx read_fail=%s\n",
                                (unsigned long)buf_guest,
                                buf_r.fail_reason ? buf_r.fail_reason : "?");
                    goto skip_objname;
                }

                int pi = 0;
                for (int i = 0; i < (int)(us_len / 2) && pi < (int)sizeof(path) - 1; i++) {
                    uint16_t wc = wbuf[i];
                    path[pi++] = (wc >= 32 && wc < 127) ? (char)wc : '?' ;
                }
                path[pi] = 0;
                /* A/B only: the Kernemul reference route matches a model where
                 * every open resolves to the same opaque name.  Keeping this
                 * explicit lets the canonical run stay reference-aligned while
                 * the real-path behaviour is what the stubs implement. */
                if (getenv("LWK_FILE_PATH_LEGACY")) {
                    snprintf(path, sizeof(path), "?");
                }
            }
            skip_objname:;
        }
        skip_objattr:;
    }

    static int if_create_count = 0;
    if_create_count++;

    void* caller_ret = __builtin_return_address(0);
    uintptr_t caller_off = (uintptr_t)caller_ret - g_bp_image_base;

        LOG_DEBUG("[IoCreateFileEx #%d] caller=image+0x%lx FileHandle=%p",
             if_create_count, (unsigned long)caller_off, (void*)FileHandle);

    /* Causal experiment: the Windows reference fails the Riot Vanguard\Logs
     * directory create with STATUS_OBJECT_PATH_NOT_FOUND because the parent
     * path is absent. Gate behind an env var to measure the terminal effect. */
    if (getenv("LWK_FILE_STUB_BOOTSTATUS_ENOENT") && path[0] &&
        strstr(path, "vgkbootstatus")) {
        if (FileHandle) *FileHandle = NULL;
        if (IoStatusBlock) {
            uintptr_t* iob = (uintptr_t*)IoStatusBlock;
            iob[0] = 0xC0000034;  /* STATUS_OBJECT_NAME_NOT_FOUND */
            iob[1] = 0;
        }
        if (file_stub_diag_enabled())
            fprintf(stderr, "[FILE_STUB_DIAG] IoCreateFileEx path='%s'"
                            " -> forced 0xC0000034\n", path);
        TRACE_STUB_EXIT(STUB_IOCREATEFILE, (NTSTATUS)0xC0000034);
        return (NTSTATUS)0xC0000034;
    }

    if (getenv("LWK_FILE_STUB_LOGS_ENOENT") && path[0] &&
        strstr(path, "Logs")) {
        if (FileHandle) *FileHandle = NULL;
        if (IoStatusBlock) {
            uintptr_t* iob = (uintptr_t*)IoStatusBlock;
            iob[0] = 0xC000003A;
            iob[1] = 0;
        }
        if (file_stub_diag_enabled())
            fprintf(stderr, "[FILE_STUB_DIAG] IoCreateFileEx path='%s'"
                            " -> forced 0xC000003A\n", path);
        TRACE_STUB_EXIT(STUB_IOCREATEFILE, (NTSTATUS)0xC000003A);
        return (NTSTATUS)0xC000003A;
    }

    FILE_OBJECT* file = calloc(1, sizeof(FILE_OBJECT));
    if (!file) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    file->Type = 5;
    file->Size = sizeof(FILE_OBJECT);

    uint64_t handle_val = 0;
    if (!lwk_object_table_create_handle(file, LWK_OBJECT_TYPE_FILE, &handle_val)) {
        free(file);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    fs_store_u64(FileHandle, 0, handle_val);

    int created = 0;
    FS_FILE* ff = fs_open_or_create(path, &created);
    if (ff) {
        fs_register_handle(handle_val, ff, path);
    }

    /* Model the boot-companion driver vgk_boot.sys, which writes the healthy
     * vgkbootstatus.dat signature before vgk.sys loads. LWK does not run that
     * companion, so pre-seed the observed healthy content on first create so
     * the later read round-trips instead of hitting a fabricated default.
     * NOTE(model): only the leading "pvpv" signature is modeled; vgk_boot.sys
     * also writes a structured record beyond it (archive/docs/re_code_analysis.md
     * 4.3). Override for experiments with LWK_BOOTSTATUS_HEX below. */
    /* NOTE(model): the healthy signature is a *choice*, not an observation.
     * Enabling it selects the 0x186E691 branch that skips 0xD59863/0xD5A7F0;
     * the KE reference follows the no-data route.  Keep it opt-in and decide
     * with KE file-content evidence (docs/lwk_copy_and_loader_contracts.md). */
    const char* bootstatus_seed = getenv("LWK_FILE_BOOTSTATUS_PRESEED");
    if (ff && path[0] && strstr(path, "vgkbootstatus") && created && ff->size == 0 &&
        bootstatus_seed && strcmp(bootstatus_seed, "0") != 0) {
        static const uint8_t bootstatus_signature[] = { 'p', 'v', 'p', 'v' };
        fs_write_data(ff, bootstatus_signature, sizeof(bootstatus_signature), 0, 1);
        if (file_stub_diag_enabled())
            fprintf(stderr, "[FILE_STUB_DIAG] bootstatus pre-seeded healthy"
                            " signature 'pvpv' (%zu bytes)\n", sizeof(bootstatus_signature));
    }

    /* Causal experiment: seed the bootstatus file content so the driver's
     * bootstatus probe can be exercised with known bytes. */
    if (ff && path[0] && strstr(path, "vgkbootstatus") &&
        getenv("LWK_BOOTSTATUS_HEX")) {
        const char* hx = getenv("LWK_BOOTSTATUS_HEX");
        size_t n = strlen(hx) / 2;
        uint8_t* d = realloc(ff->data, n ? n : 1);
        if (d) {
            for (size_t i = 0; i < n; i++) {
                unsigned b = 0;
                sscanf(hx + 2 * i, "%2x", &b);
                d[i] = (uint8_t)b;
            }
            ff->data = d;
            ff->size = n;
            ff->capacity = n;
            if (file_stub_diag_enabled())
                fprintf(stderr, "[FILE_STUB_DIAG] bootstatus seeded"
                                " bytes=%zu from '%s'\n", n, hx);
        }
    }

    LOG_DEBUG("[FS] open path='%s' handle=0x%lx created=%d",
            path, handle_val, created);

    if (file_stub_diag_enabled()) {
        fprintf(stderr, "[FILE_STUB_DIAG] IoCreateFileEx caller=image+0x%lx"
                        " path='%s' access=0x%lx disp=%lu opt=0x%lx"
                        " handle=0x%lx created=%d status=0x%08x\n",
                (unsigned long)caller_off, path,
                (unsigned long)DesiredAccess, (unsigned long)Disposition,
                (unsigned long)CreateOptions, (unsigned long)handle_val,
                created, (unsigned)STATUS_SUCCESS);
    }

    /* The guest UNICODE_STRING for this path is only partially readable in the
     * stub (the "vgk_" component comes back as <bad-str>), so the historical
     * "Logs"+"vgk_" match never fired and the log was never persisted. Match the
     * log *file* open instead of the "\Logs\" directory: the directory sets
     * FILE_DIRECTORY_FILE (0x1), the file clears it. */
    if (scenario_fixture_enabled() && path[0] && strstr(path, "Logs") &&
        (CreateOptions & 0x1) == 0) {
        g_vgk_log_handle = handle_val;
        // PERSISTENCE BRIDGE: preload from previous run
        {
            FILE* pf = fopen("/tmp/vgk_runtime_log_persist.bin", "rb");
            if (pf) {
                fseek(pf, 0, SEEK_END); long sz = ftell(pf); rewind(pf);
                if (sz > 0) {
                    FS_FILE* f = fs_open_or_create(path, &(int){0});
                    if (f) {
                        f->exists = 1; f->size = (size_t)sz;
                        f->data = realloc(f->data, sz);
                        fread(f->data, 1, sz, pf);
                    }
                }
                fclose(pf);
            }
        }
        if (getenv("LWK_DUMP") || getenv("LWK_DIAG"))
            LOG_ERROR("[DUMP_ARM] vgk log handle=0x%lx path='%s'",
                      (unsigned long)g_vgk_log_handle, path);
    }

    if (scenario_fixture_enabled() && path[0] && strstr(path, "vgkbootstatus.dat")) {
        g_vgk_bootstatus_handle = handle_val;
        if (getenv("LWK_DUMP") || getenv("LWK_DIAG"))
            LOG_ERROR("[DUMP_ARM] bootstatus handle=0x%lx path='%s'",
                      (unsigned long)g_vgk_bootstatus_handle, path);
    }

    if (g_dfg_enabled) {
        char dlbl[128];
        snprintf(dlbl, sizeof(dlbl), "IoCreateFileEx '%.*s'",
                 (int)(sizeof(dlbl) - sizeof("IoCreateFileEx ''")), path);

        char dd[256];
        snprintf(dd, sizeof(dd),
                 "handle=0x%lx disp=%lu access=0x%lx created=%d",
                 handle_val, Disposition, DesiredAccess, created);

        uint64_t n = dfg_add_node(
            DFG_NODE_FILE_WRITE, 0, 0, dlbl, handle_val, dd
        );
        (void)n;
        dfg_track_semantic_node(n);
    }

    if (IoStatusBlock) {
        fs_store_u64(IoStatusBlock, 0, 0);
        fs_store_u64(IoStatusBlock, 8, 1);
    } else {
        LOG_DEBUG("[IoCreateFileEx] IO_STATUS_BLOCK = NULL");
    }

    {
        char txt[96];
        snprintf(txt, sizeof(txt),
                 "file=%p low32=0x%08x handle=0x%lx",
                 (void*)file, (uint32_t)(uintptr_t)file,
                 (unsigned long)handle_val);

        runtime_trace_event("IoCreateFileEx",
                            (uintptr_t)file, handle_val, 0, 0,
                            handle_val, 0, txt);
    }

    TRACE_STUB_EXIT(STUB_IOCREATEFILE, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

// ---- ZwOpenFile / ZwQueryInformationFile ----

__attribute__((ms_abi))
NTSTATUS ZwOpenFile(
    void** FileHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    void* IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions)
{
    (void)DesiredAccess;
    (void)ShareAccess;
    (void)OpenOptions;
    runtime_trace_stub_call("ZwOpenFile");
    TRACE_STUB_ENTER(STUB_ZWOPENFILE, (uint64_t)(uintptr_t)FileHandle, 0);
    char path[256] = "?";
    if (ObjectAttributes) {
        void* obj_name = *(void**)((uint8_t*)ObjectAttributes + 0x10);
        if (obj_name) {
            uint16_t us_len = *(uint16_t*)((uint8_t*)obj_name + 0);
            void* us_buf = *(void**)((uint8_t*)obj_name + 8);
            if (us_buf && us_len > 0 && us_len < 512) {
                int pi = 0;
                const uint16_t* wbuf = (const uint16_t*)us_buf;
                for (int i = 0; i < (int)(us_len/2) && pi < 250; i++)
                    path[pi++] = (wbuf[i] >= 32 && wbuf[i] < 127) ? (char)wbuf[i] : '?';
                path[pi] = 0;
            }
        }
    }
    LOG_DEBUG("[ZwOpenFile] path='%s' Handle=%p", path, FileHandle);
    if (IoStatusBlock) {
        uintptr_t* iob = (uintptr_t*)IoStatusBlock;
        LOG_DEBUG("[ZwOpenFile] IO_STATUS: S=%016lx I=%016lx", (unsigned long)iob[0], (unsigned long)iob[1]);
    }

    FILE_OBJECT* file = calloc(1, sizeof(FILE_OBJECT));
    if (!file) { if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = STATUS_INSUFFICIENT_RESOURCES; iob[1] = 0; } return STATUS_INSUFFICIENT_RESOURCES; }
    file->Type = 5; file->Size = sizeof(FILE_OBJECT);
    uint64_t hv = 0;
    lwk_object_table_create_handle(file, LWK_OBJECT_TYPE_FILE, &hv);
    *FileHandle = (void*)hv;
    if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = 0; iob[1] = 1; }
    LOG_DEBUG("[ZwOpenFile] success handle=0x%lx", hv);
    TRACE_STUB_EXIT(STUB_ZWOPENFILE, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryInformationFile(
    void* FileHandle, void* IoStatusBlock, void* FileInformation,
    ULONG Length, ULONG FileInformationClass)
{
    TRACE_STUB_ENTER(STUB_ZWQUERYINFO, (uint64_t)(uintptr_t)FileHandle, (uint64_t)FileInformationClass);

    if (g_import_backend != IMPORT_BACKEND_EMULATED) {
        return native_nt_ZwQueryInformationFile(
            FileHandle, IoStatusBlock, FileInformation,
            Length, FileInformationClass);
    }

    LOG_DEBUG("[ZwQueryInformationFile] handle=%p buf=%p len=%lu class=%lu",
            FileHandle, FileInformation, Length, FileInformationClass);
    if (IoStatusBlock) {
        uintptr_t* iob = (uintptr_t*)IoStatusBlock;
        LOG_DEBUG("[ZwQueryInformationFile] IO_STATUS before: S=%016lx I=%016lx", (unsigned long)iob[0], (unsigned long)iob[1]);
    }

    unsigned long info_sz = 0;
    const char* cn = "?";
    switch (FileInformationClass) {
        case 4:  // FileBasicInformation 40b
            if (Length >= 40 && FileInformation) memset(FileInformation, 0, 40);
            info_sz = 40; cn = "Basic"; break;
        case 5:  // FileStandardInformation 24b
            if (Length >= 24 && FileInformation) {
                struct { int64_t Alloc; int64_t End; uint32_t Links; uint8_t Del; uint8_t Dir; } *si = FileInformation;
                memset(si, 0, sizeof(*si)); si->Links = 1;
            }
            info_sz = 24; cn = "Standard"; break;
        case 9:  // FileNameInformation
            if (Length >= 6 && FileInformation) {
                uint32_t* fl = (uint32_t*)FileInformation;
                *fl = 2; ((uint16_t*)(fl+1))[0] = '?';
            }
            info_sz = 6; cn = "Name"; break;
        case 14: // FilePositionInformation 8b
            if (Length >= 8 && FileInformation) *(uint64_t*)FileInformation = 0;
            info_sz = 8; cn = "Position"; break;
        case 34: // FileNetworkOpenInformation 56b
            if (Length >= 56 && FileInformation) memset(FileInformation, 0, 56);
            info_sz = 56; cn = "NetOpen"; break;
        default:
            /* An unknown FileInformationClass is STATUS_INVALID_INFO_CLASS, not
             * STATUS_FAILED_DRIVER_ENTRY (0xC0000365). The previous value was a
             * code smell: it fabricated a DriverEntry-failure status for an
             * unrelated file query, which could masquerade as the terminal C365. */
            LOG_DEBUG("[ZwQueryInformationFile] UNKNOWN class=%lu -> STATUS_INVALID_INFO_CLASS",
                      FileInformationClass);
            if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = STATUS_INVALID_INFO_CLASS; iob[1] = 0; }
            TRACE_STUB_EXIT(STUB_ZWQUERYINFO, STATUS_INVALID_INFO_CLASS);
            return STATUS_INVALID_INFO_CLASS;
    }

    if (IoStatusBlock) { uintptr_t* iob = (uintptr_t*)IoStatusBlock; iob[0] = 0; iob[1] = info_sz; }
    LOG_DEBUG("[ZwQueryInformationFile] success class=%s sz=%lu", cn, info_sz);
    TRACE_STUB_EXIT(STUB_ZWQUERYINFO, STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

// === ZwOpenDirectoryObject / ZwQueryDirectoryObject ===

static uint64_t g_next_dir_handle = 0x1010;

__attribute__((ms_abi))
NTSTATUS ZwOpenDirectoryObject(
    void** DirectoryHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes)
{
    runtime_trace_stub_call("ZwOpenDirectoryObject");
    g_call_count_ZwOpenDirectoryObject++;

    char path[256] = "?";
    if (ObjectAttributes) {
        void* obj_name = *(void**)((uint8_t*)ObjectAttributes + 0x10);
        if (obj_name) {
            uint16_t us_len = *(uint16_t*)((uint8_t*)obj_name + 0);
            void* us_buf = *(void**)((uint8_t*)obj_name + 8);
            if (us_buf && us_len > 0 && us_len < 512) {
                int pi = 0;
                const uint16_t* wbuf = (const uint16_t*)us_buf;
                for (int i = 0; i < (int)(us_len/2) && pi < 250; i++)
                    path[pi++] = (wbuf[i] >= 32 && wbuf[i] < 127) ? (char)wbuf[i] : '?';
                path[pi] = 0;
            }
        }
    }

    (void)DesiredAccess;

    uint64_t handle = g_next_dir_handle++;
    *DirectoryHandle = (void*)handle;

    LOG_DEBUG("[ZwOpenDirectoryObject] path='%s' handle=0x%lx", path, (unsigned long)handle);

    runtime_trace_event("ZwOpenDirObj",
        (uintptr_t)*DirectoryHandle, handle, 0, 0,
        handle, STATUS_SUCCESS, path);

    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwQueryDirectoryObject(
    void* DirectoryHandle,
    void* Buffer,
    ULONG Length,
    int ReturnSingleEntry,
    int RestartScan,
    ULONG* Context,
    ULONG* ReturnLength)
{
    runtime_trace_stub_call("ZwQueryDirectoryObject");
    g_call_count_ZwQueryDirectoryObject++;

    (void)DirectoryHandle;
    (void)Buffer;
    (void)Length;
    (void)ReturnSingleEntry;
    (void)RestartScan;
    (void)Context;

    if (ReturnLength) *ReturnLength = 0;

    LOG_DEBUG("[ZwQueryDirectoryObject] handle=0x%lx -> STATUS_NO_MORE_ENTRIES",
            (unsigned long)(uintptr_t)DirectoryHandle);

    runtime_trace_event("ZwQueryDirObj",
        (uintptr_t)DirectoryHandle, (uintptr_t)Buffer,
        (uintptr_t)Length, 0,
        0, 0x8000001A, NULL);

    return 0x8000001A; // STATUS_NO_MORE_ENTRIES
}
