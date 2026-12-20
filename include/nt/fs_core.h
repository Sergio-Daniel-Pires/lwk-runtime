#ifndef LWK_FS_CORE_H
#define LWK_FS_CORE_H

#include "driver/driver_entry_env.h"
#include "nt/file_names.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* NT file core: nodes, opens, dispositions, access/share, offsets and the
 * storage backends.  The guest adapters (file_stubs.c) only translate guest
 * structures; every semantic decision lives here. */

typedef struct LWK_FS_BACKEND_OPS {
    NTSTATUS (*read_at)(void* context, uint64_t offset, void* buffer,
                        size_t length, size_t* actual);
    NTSTATUS (*write_at)(void* context, uint64_t offset, const void* buffer,
                         size_t length, size_t* actual);
    NTSTATUS (*get_size)(void* context, uint64_t* size);
    NTSTATUS (*flush)(void* context);
    void (*destroy)(void* context);
} LWK_FS_BACKEND_OPS;

typedef struct LWK_FS_NODE {
    uint64_t file_id;
    uint16_t* path;
    size_t path_chars;
    uint32_t attributes;
    int is_directory;
    int read_only;
    int signature_valid;   /* modeled CiValidateFileObject trust result */
    int delete_pending;
    const LWK_FS_BACKEND_OPS* ops;
    void* backend;
    uint32_t open_count;
    struct LWK_FILE_OPEN* opens;
    struct LWK_FS_NODE* next;
} LWK_FS_NODE;

typedef struct LWK_FILE_OPEN {
    LWK_FS_NODE* node;
    uint32_t granted_access;
    uint32_t share_access;
    uint32_t create_options;
    uint64_t current_offset;
    int synchronous_io;
    uint32_t reference_count;
    int cleanup_complete;
    uint64_t handle;
    uint64_t guest_object_va;
    LWK_GUEST_OBJECT guest_object;
    struct LWK_FILE_OPEN* next_open;
} LWK_FILE_OPEN;

typedef struct {
    const LWK_RESOLVED_PATH* path;
    uint32_t desired_access;
    uint32_t share_access;
    uint32_t disposition;
    uint32_t create_options;
    uint32_t file_attributes;
    int case_insensitive;
    int has_allocation_size;
    uint64_t allocation_size;
} LWK_FS_OPEN_REQUEST;

typedef struct {
    LWK_FILE_OPEN* open;
    uint32_t information;   /* FILE_OPENED / FILE_CREATED / ... */
} LWK_FS_OPEN_RESULT;

typedef enum {
    LWK_FS_TRACE_PATH = 0,
    LWK_FS_TRACE_OBJECT,
    LWK_FS_TRACE_ACCESS,
    LWK_FS_TRACE_BACKEND,
    LWK_FS_TRACE_GUEST_MEMORY,
    LWK_FS_TRACE_UNSUPPORTED,
} lwk_fs_trace_category;

/* Lifecycle.  lwk_fs_reset() releases every node/open (tests and reruns). */
void lwk_fs_init(void);
void lwk_fs_reset(void);

/* Register a read-only image file.  Paths are matched case-insensitively. */
NTSTATUS lwk_fs_register_image(const uint16_t* path, size_t chars,
                               const uint8_t* data, size_t size);
NTSTATUS lwk_fs_register_image_utf8(const char* path, const void* data,
                                    size_t size);
/* Size of a registered read-only image, 0 when the path is not image-backed. */
uint64_t lwk_fs_image_size_utf8(const char* path);
/* Preload a writable in-memory file with initial contents (diagnostics). */
NTSTATUS lwk_fs_preseed_file_utf8(const char* path, const void* data,
                                  size_t size);
/* Model whether the image file's Authenticode/catalog signature validates. */
NTSTATUS lwk_fs_set_signature_valid_utf8(const char* path, int valid);
int lwk_fs_object_signature_valid(const void* object);

/* Directory path used to resolve a relative OBJECT_ATTRIBUTES name. */
NTSTATUS lwk_fs_directory_path(uint64_t directory_handle,
                               const uint16_t** units, size_t* chars);

NTSTATUS lwk_fs_open(const LWK_FS_OPEN_REQUEST* request,
                     LWK_FS_OPEN_RESULT* result);
NTSTATUS lwk_fs_read(LWK_FILE_OPEN* open, uint64_t offset, void* destination,
                     size_t requested, size_t* actual);
NTSTATUS lwk_fs_write(LWK_FILE_OPEN* open, uint64_t offset,
                      const void* source, size_t requested, size_t* actual,
                      int append);
NTSTATUS lwk_fs_query(LWK_FILE_OPEN* open, uint32_t information_class,
                      void* buffer, size_t capacity, size_t* written);
NTSTATUS lwk_fs_flush(LWK_FILE_OPEN* open);

void lwk_fs_reference(LWK_FILE_OPEN* open);
void lwk_fs_release(LWK_FILE_OPEN* open);
void lwk_fs_close(LWK_FILE_OPEN* open);

/* Object-manager integration used by ObReferenceObjectByHandle /
 * ObfDereferenceObject: the guest receives the guest VA of the modeled
 * FILE_OBJECT, never a host pointer. */
void* lwk_fs_reference_object(void* object);
void lwk_fs_dereference_object(void* object);
NTSTATUS lwk_fs_query_object(void* object, uint32_t information_class,
                             void* buffer, size_t capacity, size_t* written);
LWK_FILE_OPEN* lwk_fs_open_from_object(void* object);

/* Inspection for tests. */
size_t lwk_fs_node_count(void);
const LWK_FS_NODE* lwk_fs_node_at(size_t index);
const LWK_FS_NODE* lwk_fs_find_path(const uint16_t* path, size_t chars,
                                    int case_insensitive);
uint64_t lwk_fs_node_size(const LWK_FS_NODE* node);

void lwk_fs_trace(lwk_fs_trace_category category, const char* api,
                  const char* detail);

#ifdef __cplusplus
}
#endif

#endif
