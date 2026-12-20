#include "nt/fs_core.h"
#include "nt/object_manager.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LWK_FS_MAX_NODES 64u

/* ------------------------------------------------------------------ */
/* Memory backend                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t* data;
    uint64_t size;
    uint64_t capacity;
} memory_store;

static NTSTATUS memory_read_at(void* context, uint64_t offset, void* buffer,
                               size_t length, size_t* actual) {
    memory_store* store = (memory_store*)context;
    if (!store || !buffer) return STATUS_INVALID_PARAMETER;
    if (offset >= store->size) { *actual = 0; return STATUS_END_OF_FILE; }
    uint64_t available = store->size - offset;
    size_t to_read = (uint64_t)length < available ? length : (size_t)available;
    memcpy(buffer, store->data + offset, to_read);
    *actual = to_read;
    return STATUS_SUCCESS;
}

static NTSTATUS memory_write_at(void* context, uint64_t offset,
                                const void* buffer, size_t length,
                                size_t* actual) {
    memory_store* store = (memory_store*)context;
    if (!store || (!buffer && length)) return STATUS_INVALID_PARAMETER;
    *actual = 0;
    if (offset > UINT64_MAX - length) return STATUS_INVALID_PARAMETER;
    uint64_t end = offset + length;
    if (end > store->capacity) {
        uint64_t capacity = end + 0x1000;
        if (capacity < end) return STATUS_DISK_FULL;
        uint64_t old_capacity = store->capacity;
        uint8_t* grown = (uint8_t*)realloc(store->data, (size_t)capacity);
        if (!grown) return STATUS_DISK_FULL;
        /* Zero both the newly allocated tail and the hole between the old
         * logical size and the write offset.  realloc does not zero. */
        if (capacity > old_capacity)
            memset(grown + old_capacity, 0, (size_t)(capacity - old_capacity));
        store->data = grown;
        store->capacity = capacity;
    }
    if (offset > store->size)
        memset(store->data + store->size, 0, (size_t)(offset - store->size));
    if (length) memcpy(store->data + offset, buffer, length);
    if (end > store->size) store->size = end;
    *actual = length;
    return STATUS_SUCCESS;
}

static NTSTATUS memory_get_size(void* context, uint64_t* size) {
    memory_store* store = (memory_store*)context;
    if (!store || !size) return STATUS_INVALID_PARAMETER;
    *size = store->size;
    return STATUS_SUCCESS;
}

static NTSTATUS memory_flush(void* context) {
    return context ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

static void memory_destroy(void* context) {
    memory_store* store = (memory_store*)context;
    if (!store) return;
    free(store->data);
    free(store);
}

static const LWK_FS_BACKEND_OPS g_memory_ops = {
    memory_read_at, memory_write_at, memory_get_size, memory_flush,
    memory_destroy,
};

/* ------------------------------------------------------------------ */
/* Image backend (read-only, raw file bytes)                           */
/* ------------------------------------------------------------------ */

typedef struct {
    const uint8_t* data;
    uint64_t size;
} image_store;

static NTSTATUS image_read_at(void* context, uint64_t offset, void* buffer,
                              size_t length, size_t* actual) {
    image_store* store = (image_store*)context;
    if (!store || !buffer) return STATUS_INVALID_PARAMETER;
    if (offset >= store->size) { *actual = 0; return STATUS_END_OF_FILE; }
    uint64_t available = store->size - offset;
    size_t to_read = (uint64_t)length < available ? length : (size_t)available;
    memcpy(buffer, store->data + offset, to_read);
    *actual = to_read;
    return STATUS_SUCCESS;
}

static NTSTATUS image_write_at(void* context, uint64_t offset,
                               const void* buffer, size_t length,
                               size_t* actual) {
    (void)context; (void)offset; (void)buffer; (void)length;
    if (actual) *actual = 0;
    return STATUS_MEDIA_WRITE_PROTECTED;
}

static NTSTATUS image_get_size(void* context, uint64_t* size) {
    image_store* store = (image_store*)context;
    if (!store || !size) return STATUS_INVALID_PARAMETER;
    *size = store->size;
    return STATUS_SUCCESS;
}

static NTSTATUS image_flush(void* context) {
    return context ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

static void image_destroy(void* context) {
    free(context);
}

static const LWK_FS_BACKEND_OPS g_image_ops = {
    image_read_at, image_write_at, image_get_size, image_flush, image_destroy,
};

/* ------------------------------------------------------------------ */
/* Nodes and opens                                                     */
/* ------------------------------------------------------------------ */

static LWK_FS_NODE* g_nodes;
static size_t g_node_count;
static uint64_t g_next_file_id = 1;
static int g_initialized;

static int trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char* value = getenv("LWK_FS_CONTRACT_TRACE");
        enabled = (value && strcmp(value, "0") == 0) ? 0 : 1;
    }
    return enabled;
}

void lwk_fs_trace(lwk_fs_trace_category category, const char* api,
                  const char* detail) {
    if (!trace_enabled()) return;
    static const char* const names[] = {
        "FS_PATH_ERROR", "FS_OBJECT_ERROR", "FS_ACCESS_ERROR",
        "FS_BACKEND_ERROR", "FS_GUEST_MEMORY_ERROR", "FS_UNSUPPORTED_CONTRACT",
    };
    fprintf(stderr, "[FS_CONTRACT] category=%s api=%s %s\n",
            names[category], api ? api : "-", detail ? detail : "");
}

void lwk_fs_init(void) {
    if (g_initialized) return;
    g_initialized = 1;
}

static void node_free(LWK_FS_NODE* node) {
    if (!node) return;
    if (node->ops && node->ops->destroy) node->ops->destroy(node->backend);
    free(node->path);
    free(node);
}

void lwk_fs_reset(void) {
    LWK_FS_NODE* node = g_nodes;
    while (node) {
        LWK_FS_NODE* next = node->next;
        LWK_FILE_OPEN* open = node->opens;
        while (open) {
            LWK_FILE_OPEN* next_open = open->next_open;
            if (open->guest_object.host_ptr)
                lwk_driver_entry_free_object(&open->guest_object);
            free(open);
            open = next_open;
        }
        node_free(node);
        node = next;
    }
    g_nodes = NULL;
    g_node_count = 0;
    g_next_file_id = 1;
    g_initialized = 0;
    lwk_fs_init();
}

static LWK_FS_NODE* node_create(const uint16_t* path, size_t chars,
                                int is_directory,
                                const LWK_FS_BACKEND_OPS* ops, void* backend) {
    if (g_node_count >= LWK_FS_MAX_NODES) return NULL;
    LWK_FS_NODE* node = (LWK_FS_NODE*)calloc(1, sizeof(*node));
    if (!node) return NULL;
    node->path = (uint16_t*)malloc((chars ? chars : 1) * sizeof(uint16_t));
    if (!node->path) { free(node); return NULL; }
    if (chars) memcpy(node->path, path, chars * sizeof(uint16_t));
    node->path_chars = chars;
    node->file_id = g_next_file_id++;
    node->is_directory = is_directory;
    node->attributes = is_directory ? LWK_FILE_ATTRIBUTE_DIRECTORY
                                    : LWK_FILE_ATTRIBUTE_NORMAL;
    node->ops = ops;
    node->backend = backend;
    node->next = g_nodes;
    g_nodes = node;
    ++g_node_count;
    return node;
}

const LWK_FS_NODE* lwk_fs_find_path(const uint16_t* path, size_t chars,
                                    int case_insensitive) {
    for (LWK_FS_NODE* node = g_nodes; node; node = node->next) {
        int equal = case_insensitive
            ? lwk_nt_path_equals_ci(node->path, node->path_chars, path, chars)
            : lwk_nt_path_equals_cs(node->path, node->path_chars, path, chars);
        if (equal) return node;
    }
    return NULL;
}

size_t lwk_fs_node_count(void) { return g_node_count; }

const LWK_FS_NODE* lwk_fs_node_at(size_t index) {
    for (LWK_FS_NODE* node = g_nodes; node; node = node->next) {
        if (index-- == 0) return node;
    }
    return NULL;
}

uint64_t lwk_fs_node_size(const LWK_FS_NODE* node) {
    if (!node || !node->ops || !node->ops->get_size) return 0;
    uint64_t size = 0;
    if (!NT_SUCCESS(node->ops->get_size(node->backend, &size))) return 0;
    return size;
}

NTSTATUS lwk_fs_register_image(const uint16_t* path, size_t chars,
                               const uint8_t* data, size_t size) {
    if (!path || !chars || !data || !size) return STATUS_INVALID_PARAMETER;
    lwk_fs_init();
    LWK_FS_NODE* node = (LWK_FS_NODE*)lwk_fs_find_path(path, chars, 1);
    if (node) {
        if (!node->read_only || node->ops != &g_image_ops)
            return STATUS_OBJECT_NAME_COLLISION;
        image_store* store = (image_store*)node->backend;
        if (store) { store->data = data; store->size = size; }
        return STATUS_SUCCESS;
    }
    image_store* store = (image_store*)calloc(1, sizeof(*store));
    if (!store) return STATUS_INSUFFICIENT_RESOURCES;
    store->data = data;
    store->size = size;
    node = node_create(path, chars, 0, &g_image_ops, store);
    if (!node) { free(store); return STATUS_INSUFFICIENT_RESOURCES; }
    node->read_only = 1;
    node->attributes = LWK_FILE_ATTRIBUTE_READONLY;
    return STATUS_SUCCESS;
}

NTSTATUS lwk_fs_register_image_utf8(const char* path, const void* data,
                                    size_t size) {
    LWK_NT_PATH parsed;
    NTSTATUS status = lwk_nt_path_from_utf8(path, &parsed);
    if (!NT_SUCCESS(status)) return status;
    LWK_RESOLVED_PATH resolved;
    status = lwk_nt_path_resolve(&parsed, NULL, 0, &resolved);
    lwk_nt_path_free(&parsed);
    if (!NT_SUCCESS(status)) return status;
    status = lwk_fs_register_image(resolved.units, resolved.chars,
                                   (const uint8_t*)data, size);
    lwk_nt_resolved_free(&resolved);
    return status;
}

NTSTATUS lwk_fs_preseed_file_utf8(const char* path, const void* data,
                                  size_t size) {
    if (!path || !*path) return STATUS_INVALID_PARAMETER;
    lwk_fs_init();
    LWK_NT_PATH parsed;
    NTSTATUS status = lwk_nt_path_from_utf8(path, &parsed);
    if (!NT_SUCCESS(status)) return status;
    LWK_RESOLVED_PATH resolved;
    status = lwk_nt_path_resolve(&parsed, NULL, 0, &resolved);
    lwk_nt_path_free(&parsed);
    if (!NT_SUCCESS(status)) return status;
    LWK_FS_NODE* node = (LWK_FS_NODE*)lwk_fs_find_path(
        resolved.units, resolved.chars, 1);
    memory_store* store = NULL;
    if (node) {
        if (node->ops != &g_memory_ops) {
            lwk_nt_resolved_free(&resolved);
            return STATUS_OBJECT_NAME_COLLISION;
        }
        store = (memory_store*)node->backend;
    } else {
        store = (memory_store*)calloc(1, sizeof(*store));
        if (!store) {
            lwk_nt_resolved_free(&resolved);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        node = node_create(resolved.units, resolved.chars, 0,
                           &g_memory_ops, store);
        if (!node) {
            free(store);
            lwk_nt_resolved_free(&resolved);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    lwk_nt_resolved_free(&resolved);
    node->read_only = 0;
    if (size && data) {
        size_t actual = 0;
        status = memory_write_at(store, 0, data, size, &actual);
        if (!NT_SUCCESS(status) || actual != size)
            return STATUS_INSUFFICIENT_RESOURCES;
    }
    return STATUS_SUCCESS;
}

uint64_t lwk_fs_image_size_utf8(const char* path) {
    LWK_NT_PATH parsed;
    if (!NT_SUCCESS(lwk_nt_path_from_utf8(path, &parsed))) return 0;
    LWK_RESOLVED_PATH resolved;
    uint64_t size = 0;
    if (NT_SUCCESS(lwk_nt_path_resolve(&parsed, NULL, 0, &resolved))) {
        const LWK_FS_NODE* node = lwk_fs_find_path(resolved.units,
                                                   resolved.chars, 1);
        if (node && node->read_only && node->ops == &g_image_ops)
            size = lwk_fs_node_size(node);
        lwk_nt_resolved_free(&resolved);
    }
    lwk_nt_path_free(&parsed);
    return size;
}

NTSTATUS lwk_fs_set_signature_valid_utf8(const char* path, int valid) {
    if (!path || !*path) return STATUS_INVALID_PARAMETER;
    LWK_NT_PATH parsed;
    NTSTATUS status = lwk_nt_path_from_utf8(path, &parsed);
    if (!NT_SUCCESS(status)) return status;
    LWK_RESOLVED_PATH resolved;
    status = lwk_nt_path_resolve(&parsed, NULL, 0, &resolved);
    lwk_nt_path_free(&parsed);
    if (!NT_SUCCESS(status)) return status;
    LWK_FS_NODE* node = (LWK_FS_NODE*)lwk_fs_find_path(
        resolved.units, resolved.chars, 1);
    lwk_nt_resolved_free(&resolved);
    if (!node) return STATUS_OBJECT_NAME_NOT_FOUND;
    node->signature_valid = valid != 0;
    return STATUS_SUCCESS;
}

int lwk_fs_object_signature_valid(const void* object) {
    LWK_FILE_OPEN* open = lwk_fs_open_from_object((void*)object);
    return open && open->node && open->node->signature_valid;
}

static uint32_t expand_access(uint32_t desired) {
    uint32_t access = desired;
    if (desired & LWK_GENERIC_READ)
        access |= LWK_FILE_READ_DATA | LWK_FILE_READ_ATTRIBUTES |
                  LWK_FILE_READ_EA | LWK_READ_CONTROL | LWK_SYNCHRONIZE;
    if (desired & LWK_GENERIC_WRITE)
        access |= LWK_FILE_WRITE_DATA | LWK_FILE_APPEND_DATA |
                  LWK_FILE_WRITE_ATTRIBUTES | LWK_FILE_WRITE_EA |
                  LWK_READ_CONTROL | LWK_SYNCHRONIZE;
    if (desired & LWK_GENERIC_ALL)
        access |= LWK_FILE_READ_DATA | LWK_FILE_WRITE_DATA |
                  LWK_FILE_APPEND_DATA | LWK_FILE_READ_EA |
                  LWK_FILE_WRITE_EA | LWK_FILE_READ_ATTRIBUTES |
                  LWK_FILE_WRITE_ATTRIBUTES | LWK_DELETE | LWK_READ_CONTROL |
                  LWK_WRITE_DAC | LWK_WRITE_OWNER | LWK_SYNCHRONIZE;
    return access;
}

static NTSTATUS check_share(const LWK_FS_NODE* node, uint32_t desired,
                            uint32_t share) {
    if (!node) return STATUS_SUCCESS;
    uint32_t wants_read = desired & LWK_FILE_READ_DATA;
    uint32_t wants_write = desired & (LWK_FILE_WRITE_DATA | LWK_FILE_APPEND_DATA);
    uint32_t wants_delete = desired & LWK_DELETE;
    for (LWK_FILE_OPEN* open = node->opens; open; open = open->next_open) {
        if (open->cleanup_complete) continue;
        if (wants_read && !(open->share_access & LWK_FILE_SHARE_READ))
            return STATUS_SHARING_VIOLATION;
        if (wants_write && !(open->share_access & LWK_FILE_SHARE_WRITE))
            return STATUS_SHARING_VIOLATION;
        if (wants_delete && !(open->share_access & LWK_FILE_SHARE_DELETE))
            return STATUS_SHARING_VIOLATION;
        if ((open->granted_access & LWK_FILE_READ_DATA) &&
            !(share & LWK_FILE_SHARE_READ))
            return STATUS_SHARING_VIOLATION;
        if ((open->granted_access & (LWK_FILE_WRITE_DATA | LWK_FILE_APPEND_DATA)) &&
            !(share & LWK_FILE_SHARE_WRITE))
            return STATUS_SHARING_VIOLATION;
        if ((open->granted_access & LWK_DELETE) &&
            !(share & LWK_FILE_SHARE_DELETE))
            return STATUS_SHARING_VIOLATION;
    }
    return STATUS_SUCCESS;
}

static const uint32_t k_understood_create_options =
    LWK_FILE_DIRECTORY_FILE | LWK_FILE_WRITE_THROUGH |
    LWK_FILE_SEQUENTIAL_ONLY | LWK_FILE_NO_INTERMEDIATE_BUFFERING |
    LWK_FILE_SYNCHRONOUS_IO_ALERT | LWK_FILE_SYNCHRONOUS_IO_NONALERT |
    LWK_FILE_NON_DIRECTORY_FILE | 0x00000200u /* NO_EA_KNOWLEDGE */ |
    0x00000800u /* RANDOM_ACCESS */ | LWK_FILE_OPEN_REPARSE_POINT |
    0x00400000u /* OPEN_FOR_BACKUP_INTENT */ |
    0x00800000u /* NO_COMPRESSION */;

NTSTATUS lwk_fs_open(const LWK_FS_OPEN_REQUEST* request,
                     LWK_FS_OPEN_RESULT* result) {
    if (!request || !result || !request->path || !request->path->units)
        return STATUS_INVALID_PARAMETER;
    memset(result, 0, sizeof(*result));
    lwk_fs_init();

    char detail[512];
    NTSTATUS status;
    uint32_t desired = expand_access(request->desired_access);
    uint32_t share = request->share_access;
    uint32_t options = request->create_options;

    if ((options & (LWK_FILE_DIRECTORY_FILE | LWK_FILE_NON_DIRECTORY_FILE)) ==
        (LWK_FILE_DIRECTORY_FILE | LWK_FILE_NON_DIRECTORY_FILE)) {
        lwk_fs_trace(LWK_FS_TRACE_UNSUPPORTED, "open",
                     "detail=conflicting_directory_options");
        return STATUS_INVALID_PARAMETER;
    }
    if (options & ~k_understood_create_options) {
        snprintf(detail, sizeof(detail), "detail=unsupported_options=0x%X",
                 options & ~k_understood_create_options);
        lwk_fs_trace(LWK_FS_TRACE_UNSUPPORTED, "open", detail);
        return STATUS_NOT_SUPPORTED;
    }
    if ((options & (LWK_FILE_SYNCHRONOUS_IO_ALERT |
                    LWK_FILE_SYNCHRONOUS_IO_NONALERT)) &&
        !(desired & LWK_SYNCHRONIZE)) {
        lwk_fs_trace(LWK_FS_TRACE_ACCESS, "open",
                     "detail=synchronous_without_synchronize");
        return STATUS_INVALID_PARAMETER;
    }

    LWK_FS_NODE* node = (LWK_FS_NODE*)lwk_fs_find_path(
        request->path->units, request->path->chars,
        request->case_insensitive);
    int exists = node != NULL;
    uint32_t information = 0;
    int create = 0;
    int truncate = 0;
    NTSTATUS failure = STATUS_SUCCESS;

    switch (request->disposition) {
        case LWK_DISP_SUPERSEDE:
            if (exists) { information = LWK_FILE_INFO_SUPERSEDED; truncate = 1; }
            else { create = 1; information = LWK_FILE_INFO_CREATED; }
            break;
        case LWK_DISP_OPEN:
            if (!exists) status = STATUS_OBJECT_NAME_NOT_FOUND;
            else information = LWK_FILE_INFO_OPENED;
            break;
        case LWK_DISP_CREATE:
            if (exists) failure = STATUS_OBJECT_NAME_COLLISION;
            else { create = 1; information = LWK_FILE_INFO_CREATED; }
            break;
        case LWK_DISP_OPEN_IF:
            if (exists) information = LWK_FILE_INFO_OPENED;
            else { create = 1; information = LWK_FILE_INFO_CREATED; }
            break;
        case LWK_DISP_OVERWRITE:
            if (!exists) status = STATUS_OBJECT_NAME_NOT_FOUND;
            else { information = LWK_FILE_INFO_OVERWRITTEN; truncate = 1; }
            break;
        case LWK_DISP_OVERWRITE_IF:
            if (exists) { information = LWK_FILE_INFO_OVERWRITTEN; truncate = 1; }
            else { create = 1; information = LWK_FILE_INFO_CREATED; }
            break;
        default:
            lwk_fs_trace(LWK_FS_TRACE_UNSUPPORTED, "open",
                         "detail=invalid_disposition");
            return STATUS_INVALID_PARAMETER;
    }
    if (!NT_SUCCESS(failure)) {
        snprintf(detail, sizeof(detail), "detail=name_collision path_chars=%zu",
                 request->path->chars);
        lwk_fs_trace(LWK_FS_TRACE_PATH, "open", detail);
        return failure;
    }
    if (!create && !exists) {
        if (getenv("LWK_FS_PATH_TRACE")) {
            char utf8[512];
            if (lwk_nt_path_to_utf8(request->path->units, request->path->chars,
                                    utf8, sizeof(utf8)) >= 0)
                fprintf(stderr, "[FS_PATH_NOT_FOUND] path=\"%s\" chars=%zu\n",
                        utf8, request->path->chars);
        }
        snprintf(detail, sizeof(detail), "detail=not_found path_chars=%zu",
                 request->path->chars);
        lwk_fs_trace(LWK_FS_TRACE_PATH, "open", detail);
        return status;
    }

    int wants_directory = (options & LWK_FILE_DIRECTORY_FILE) != 0;
    int wants_non_directory = (options & LWK_FILE_NON_DIRECTORY_FILE) != 0;
    if (exists) {
        if (wants_non_directory && node->is_directory)
            return STATUS_FILE_IS_A_DIRECTORY;
        if (wants_directory && !node->is_directory)
            return STATUS_NOT_A_DIRECTORY;
        if (truncate &&
            !(desired & (LWK_FILE_WRITE_DATA | LWK_FILE_APPEND_DATA))) {
            /* Overwrite and supersede discard the data, so NT requires write
             * access for them; this is not a read-only operation. */
            lwk_fs_trace(LWK_FS_TRACE_ACCESS, "open",
                         "detail=truncate_without_write_access");
            return STATUS_ACCESS_DENIED;
        }
        if (truncate && (node->is_directory || node->read_only))
            return node->read_only ? STATUS_ACCESS_DENIED
                                   : STATUS_INVALID_DEVICE_REQUEST;
        /* A read-only file denies write access at open time, like NT does for
         * FILE_ATTRIBUTE_READONLY.  MEDIA_WRITE_PROTECTED is reserved for a
         * write reaching a write-protected backend (defense in depth). */
        if ((desired & (LWK_FILE_WRITE_DATA | LWK_FILE_APPEND_DATA)) &&
            node->read_only)
            return STATUS_ACCESS_DENIED;
    }

    status = check_share(node, desired, share);
    if (!NT_SUCCESS(status)) {
        snprintf(detail, sizeof(detail), "detail=sharing_violation file_id=%" PRIu64,
                 node ? node->file_id : 0);
        lwk_fs_trace(LWK_FS_TRACE_ACCESS, "open", detail);
        return status;
    }

    /* Prepare the node without changing content yet. */
    LWK_FS_NODE* prepared = node;
    if (create) {
        if (wants_directory) {
            prepared = node_create(request->path->units, request->path->chars,
                                   1, NULL, NULL);
        } else {
            memory_store* store = (memory_store*)calloc(1, sizeof(*store));
            if (!store) return STATUS_INSUFFICIENT_RESOURCES;
            prepared = node_create(request->path->units, request->path->chars,
                                   0, &g_memory_ops, store);
            if (!prepared) { free(store); return STATUS_INSUFFICIENT_RESOURCES; }
        }
        if (!prepared) return STATUS_INSUFFICIENT_RESOURCES;
        prepared->attributes = wants_directory
            ? LWK_FILE_ATTRIBUTE_DIRECTORY
            : (request->file_attributes & ~LWK_FILE_ATTRIBUTE_DIRECTORY);
        if (!prepared->attributes)
            prepared->attributes = wants_directory ? LWK_FILE_ATTRIBUTE_DIRECTORY
                                                   : LWK_FILE_ATTRIBUTE_NORMAL;
    }

    LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)calloc(1, sizeof(*open));
    if (!open) {
        if (create && prepared) { /* undo the fresh node */
            g_nodes = prepared->next;
            --g_node_count;
            node_free(prepared);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    open->node = prepared;
    open->granted_access = desired;
    open->share_access = share;
    open->create_options = options;
    open->synchronous_io =
        (options & (LWK_FILE_SYNCHRONOUS_IO_ALERT |
                    LWK_FILE_SYNCHRONOUS_IO_NONALERT)) != 0;
    open->reference_count = 1;
    open->current_offset = 0;

    uint64_t handle = 0;
    if (!lwk_object_table_create_handle(open, LWK_OBJECT_TYPE_FILE, &handle)) {
        free(open);
        if (create && prepared) {
            g_nodes = prepared->next;
            --g_node_count;
            node_free(prepared);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    open->handle = handle;

    if (lwk_guest_kernel_alloc(sizeof(FILE_OBJECT), 0x10, "FileObject",
                               &open->guest_object) == 0) {
        FILE_OBJECT* object = (FILE_OBJECT*)open->guest_object.host_ptr;
        object->Type = 5;
        object->Size = sizeof(FILE_OBJECT);
        open->guest_object_va = open->guest_object.guest_va;
    }

    /* Content change is applied only after every failure point above. */
    if (truncate && prepared->ops == &g_memory_ops) {
        memory_store* store = (memory_store*)prepared->backend;
        if (store) { store->size = 0; }
    }

    open->next_open = prepared->opens;
    prepared->opens = open;
    ++prepared->open_count;

    result->open = open;
    result->information = information;
    snprintf(detail, sizeof(detail),
             "handle=0x%" PRIX64 " file_id=%" PRIu64 " information=%u"
             " access=0x%X share=0x%X disposition=%u options=0x%X",
             handle, prepared->file_id, information, desired, share,
             request->disposition, options);
    lwk_fs_trace(LWK_FS_TRACE_OBJECT, "open", detail);
    return STATUS_SUCCESS;
}

NTSTATUS lwk_fs_directory_path(uint64_t directory_handle,
                               const uint16_t** units, size_t* chars) {
    if (!directory_handle || !units || !chars) return STATUS_INVALID_PARAMETER;
    void* object = NULL;
    NTSTATUS status = lwk_object_table_reference_by_handle(
        directory_handle, LWK_OBJECT_TYPE_FILE, &object);
    if (!NT_SUCCESS(status)) return status;
    LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)object;
    if (!open->node || !open->node->is_directory)
        return STATUS_NOT_A_DIRECTORY;
    *units = open->node->path;
    *chars = open->node->path_chars;
    return STATUS_SUCCESS;
}

NTSTATUS lwk_fs_read(LWK_FILE_OPEN* open, uint64_t offset, void* destination,
                     size_t requested, size_t* actual) {
    if (actual) *actual = 0;
    if (!open || !open->node) return STATUS_INVALID_PARAMETER;
    if (open->cleanup_complete) return STATUS_INVALID_HANDLE;
    if (open->node->is_directory) return STATUS_INVALID_DEVICE_REQUEST;
    if (!(open->granted_access & LWK_FILE_READ_DATA))
        return STATUS_ACCESS_DENIED;
    /* A zero-length read is legal with no buffer at all: check it before the
     * destination, otherwise the API path (which passes NULL for Length 0)
     * wrongly reports STATUS_INVALID_PARAMETER. */
    if (requested == 0) return STATUS_SUCCESS;
    if (!open->node->ops || !destination) return STATUS_INVALID_PARAMETER;
    uint64_t size = lwk_fs_node_size(open->node);
    if (offset >= size) return STATUS_END_OF_FILE;
    uint64_t available = size - offset;
    size_t to_read = (uint64_t)requested < available ? requested
                                                    : (size_t)available;
    if (to_read == 0) return STATUS_END_OF_FILE;
    NTSTATUS status = open->node->ops->read_at(open->node->backend, offset,
                                               destination, to_read, actual);
    if (!NT_SUCCESS(status) && status != STATUS_END_OF_FILE) return status;
    return status;
}

NTSTATUS lwk_fs_write(LWK_FILE_OPEN* open, uint64_t offset,
                      const void* source, size_t requested, size_t* actual,
                      int append) {
    if (actual) *actual = 0;
    if (!open || !open->node || !open->node->ops)
        return STATUS_INVALID_PARAMETER;
    if (open->cleanup_complete) return STATUS_INVALID_HANDLE;
    if (open->node->is_directory) return STATUS_INVALID_DEVICE_REQUEST;
    if (!(open->granted_access & (LWK_FILE_WRITE_DATA | LWK_FILE_APPEND_DATA)))
        return STATUS_ACCESS_DENIED;
    if (open->node->read_only) return STATUS_MEDIA_WRITE_PROTECTED;
    if (!source && requested) return STATUS_INVALID_PARAMETER;
    if (requested == 0) return STATUS_SUCCESS;
    if (append && !(open->granted_access & LWK_FILE_WRITE_DATA))
        offset = lwk_fs_node_size(open->node);
    if (offset > UINT64_MAX - requested) return STATUS_INVALID_PARAMETER;
    return open->node->ops->write_at(open->node->backend, offset, source,
                                     requested, actual);
}

static uint64_t allocation_round(uint64_t size) {
    if (size > UINT64_MAX - 0xFFF) return size;
    return (size + 0xFFF) & ~UINT64_C(0xFFF);
}

NTSTATUS lwk_fs_query(LWK_FILE_OPEN* open, uint32_t information_class,
                      void* buffer, size_t capacity, size_t* written) {
    if (written) *written = 0;
    if (!open || !open->node || !buffer) return STATUS_INVALID_PARAMETER;
    if (open->cleanup_complete) return STATUS_INVALID_HANDLE;
    LWK_FS_NODE* node = open->node;
    uint64_t size = lwk_fs_node_size(node);

    switch (information_class) {
        case LWK_FILE_BASIC_INFORMATION: {
            if (capacity < 40) return STATUS_INFO_LENGTH_MISMATCH;
            uint8_t* out = (uint8_t*)buffer;
            memset(out, 0, 40);
            *(uint32_t*)(out + 0x20) = node->attributes;
            if (written) *written = 40;
            return STATUS_SUCCESS;
        }
        case LWK_FILE_STANDARD_INFORMATION: {
            if (capacity < 24) return STATUS_INFO_LENGTH_MISMATCH;
            uint8_t* out = (uint8_t*)buffer;
            memset(out, 0, 24);
            *(uint64_t*)(out + 0x00) = allocation_round(size);
            *(uint64_t*)(out + 0x08) = size;
            *(uint32_t*)(out + 0x10) = 1;
            out[0x14] = node->delete_pending ? 1 : 0;
            out[0x15] = node->is_directory ? 1 : 0;
            if (written) *written = 24;
            return STATUS_SUCCESS;
        }
        case LWK_FILE_NAME_INFORMATION: {
            size_t needed = 4 + node->path_chars * sizeof(uint16_t);
            if (capacity < 4) return STATUS_INFO_LENGTH_MISMATCH;
            uint8_t* out = (uint8_t*)buffer;
            size_t room = (capacity - 4) / sizeof(uint16_t);
            size_t chars = room < node->path_chars ? room : node->path_chars;
            *(uint32_t*)out = (uint32_t)(node->path_chars * sizeof(uint16_t));
            if (chars) memcpy(out + 4, node->path, chars * sizeof(uint16_t));
            if (written) *written = 4 + chars * sizeof(uint16_t);
            return chars < node->path_chars ? STATUS_BUFFER_OVERFLOW
                                            : STATUS_SUCCESS;
        }
        case LWK_FILE_POSITION_INFORMATION: {
            if (capacity < 8) return STATUS_INFO_LENGTH_MISMATCH;
            *(uint64_t*)buffer = open->current_offset;
            if (written) *written = 8;
            return STATUS_SUCCESS;
        }
        case LWK_FILE_NETWORK_OPEN_INFORMATION: {
            if (capacity < 56) return STATUS_INFO_LENGTH_MISMATCH;
            uint8_t* out = (uint8_t*)buffer;
            memset(out, 0, 56);
            *(uint64_t*)(out + 0x20) = allocation_round(size);
            *(uint64_t*)(out + 0x28) = size;
            *(uint32_t*)(out + 0x30) = node->attributes;
            if (written) *written = 56;
            return STATUS_SUCCESS;
        }
        default:
            return STATUS_INVALID_INFO_CLASS;
    }
}

NTSTATUS lwk_fs_flush(LWK_FILE_OPEN* open) {
    if (!open || !open->node || !open->node->ops) return STATUS_INVALID_PARAMETER;
    if (open->cleanup_complete) return STATUS_INVALID_HANDLE;
    if (open->node->is_directory) return STATUS_SUCCESS;
    if (!open->node->ops->flush) return STATUS_SUCCESS;
    return open->node->ops->flush(open->node->backend);
}

void lwk_fs_reference(LWK_FILE_OPEN* open) {
    if (open) ++open->reference_count;
}

void lwk_fs_close(LWK_FILE_OPEN* open) {
    if (!open || open->cleanup_complete) return;
    open->cleanup_complete = 1;
    if (open->node && open->node->open_count) --open->node->open_count;
    if (open->node && open->node->ops && open->node->ops->flush)
        (void)open->node->ops->flush(open->node->backend);
}

void lwk_fs_release(LWK_FILE_OPEN* open) {
    if (!open) return;
    if (open->reference_count > 1) { --open->reference_count; return; }
    if (open->node) {
        LWK_FILE_OPEN** slot = &open->node->opens;
        while (*slot) {
            if (*slot == open) { *slot = open->next_open; break; }
            slot = &(*slot)->next_open;
        }
    }
    if (open->guest_object.host_ptr)
        lwk_driver_entry_free_object(&open->guest_object);
    free(open);
}

void* lwk_fs_reference_object(void* object) {
    LWK_FILE_OPEN* open = (LWK_FILE_OPEN*)object;
    if (!open || open->cleanup_complete) return NULL;
    lwk_fs_reference(open);
    return (void*)(uintptr_t)open->guest_object_va;
}

LWK_FILE_OPEN* lwk_fs_open_from_object(void* object) {
    uint64_t guest = (uint64_t)(uintptr_t)object;
    if (!guest) return NULL;
    for (LWK_FS_NODE* node = g_nodes; node; node = node->next) {
        for (LWK_FILE_OPEN* open = node->opens; open; open = open->next_open) {
            if (open->guest_object_va == guest) return open;
        }
    }
    return NULL;
}

void lwk_fs_dereference_object(void* object) {
    LWK_FILE_OPEN* open = lwk_fs_open_from_object(object);
    if (open) lwk_fs_release(open);
}

NTSTATUS lwk_fs_query_object(void* object, uint32_t information_class,
                             void* buffer, size_t capacity, size_t* written) {
    LWK_FILE_OPEN* open = lwk_fs_open_from_object(object);
    if (!open) return STATUS_INVALID_HANDLE;
    return lwk_fs_query(open, information_class, buffer, capacity, written);
}
