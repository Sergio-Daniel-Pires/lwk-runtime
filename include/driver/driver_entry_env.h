#ifndef LWK_DRIVER_ENTRY_ENV_H
#define LWK_DRIVER_ENTRY_ENV_H

#include "nt/ntdef.h"
#include "nt/thread_environment.h"
#include "pe/pe_loader.h"
#include <stddef.h>
#include <stdint.h>

typedef struct _LWK_DRIVER_ENTRY_CPU_CONTEXT {
    uint64_t gpr[16];
    uint64_t rflags;
    uint32_t valid_gpr_mask;
    int rflags_valid;
} LWK_DRIVER_ENTRY_CPU_CONTEXT;

typedef struct {
    uint64_t return_address_guest;
    uint8_t inherited_bytes[0x400];
    uint8_t inherited_valid[0x400];
} LWK_DRIVER_ENTRY_STACK_CONTEXT;

typedef struct {
    uint8_t irql;
    int previous_mode_valid;
    KPROCESSOR_MODE previous_mode;
    uint64_t gs_base;
} LWK_DRIVER_ENTRY_THREAD_PROFILE;

typedef struct {
    uint64_t guest_va;
    void* host_ptr;
    size_t size;
} LWK_GUEST_OBJECT;

typedef struct {
    LWK_GUEST_OBJECT descriptor;
    LWK_GUEST_OBJECT buffer;
    UNICODE_STRING* host_descriptor;
    WCHAR* host_buffer;
    uint64_t guest_descriptor;
    uint64_t guest_buffer;
} LWK_GUEST_UNICODE_STRING;

/* Guest-visible UNICODE_STRING (Windows x64 layout).  Buffer is a guest VA. */
typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t ReservedPadding;
    uint64_t Buffer;
} LWK_GUEST_UNICODE_STRING64;

_Static_assert(sizeof(LWK_GUEST_UNICODE_STRING64) == 16,
               "LWK_GUEST_UNICODE_STRING64 size mismatch");
_Static_assert(offsetof(LWK_GUEST_UNICODE_STRING64, Buffer) == 8,
               "LWK_GUEST_UNICODE_STRING64 Buffer offset mismatch");

typedef enum {
    LWK_STRING_VALID = 0,
    LWK_STRING_INVALID_LENGTH,
    LWK_STRING_INVALID_ENCODING,
    LWK_STRING_UNMAPPED_BUFFER,
    LWK_STRING_INVALID_DESCRIPTOR
} lwk_string_status_t;

int lwk_guest_unicode_string_build(LWK_GUEST_UNICODE_STRING64* out,
                                   LWK_GUEST_OBJECT* storage,
                                   const uint16_t* units, size_t count,
                                   int nul_terminate);
lwk_string_status_t lwk_guest_unicode_string_validate(
    const LWK_GUEST_UNICODE_STRING64* in,
    const uint16_t** units,
    size_t* count);

typedef struct {
    LWK_GUEST_OBJECT driver_section;
    LWK_GUEST_OBJECT driver_extension;
    LWK_GUEST_OBJECT default_dispatch;
    LWK_GUEST_OBJECT section_full_name;
    LWK_GUEST_OBJECT section_base_name;
    uint64_t driver_object_guest_va;
} LWK_DRIVER_ENTRY_OBJECTS;

#define LWK_LOADED_MODULE_MAX 16u

/* PsLoadedModuleList plus the KLDR_DATA_TABLE_ENTRY blocks reachable from it.
 * The head is a guest LIST_ENTRY; every entry is another module's
 * InLoadOrderLinks at offset 0 (Windows KLDR layout). */
typedef struct {
    LWK_GUEST_OBJECT head;
    LWK_GUEST_OBJECT allocated_head;
    LWK_GUEST_OBJECT blocks[LWK_LOADED_MODULE_MAX];
    size_t block_count;
    LWK_GUEST_OBJECT name_buffers[LWK_LOADED_MODULE_MAX * 2u];
    size_t name_buffer_count;
    size_t module_count;
} LWK_LOADED_MODULE_LIST;

int lwk_guest_kernel_alloc(size_t size, size_t alignment, const char* name,
                           LWK_GUEST_OBJECT* out);
void lwk_guest_kernel_free(void* host_ptr);
int lwk_guest_kernel_arena_info(uint64_t* guest_base, void** host_base,
                                size_t* size);
int lwk_guest_kernel_alloc_paged(size_t size, size_t alignment, const char* name,
                                 LWK_GUEST_OBJECT* out);
int lwk_driver_entry_build_registry_path(LWK_GUEST_UNICODE_STRING* out);
int lwk_driver_entry_build_guest_objects(const char* module_name,
                                         LWK_DRIVER_ENTRY_OBJECTS* out);
int lwk_driver_entry_link_driver_object(LWK_DRIVER_ENTRY_OBJECTS* objects,
                                        uint64_t driver_object_guest_va);
void lwk_driver_entry_free_guest_objects(LWK_DRIVER_ENTRY_OBJECTS* objects);

/* Build a real PsLoadedModuleList over the registered guest modules.  The
 * driver module reuses `objects->driver_section` so its loader identity stays
 * the single source of truth; every other module gets its own KLDR block.
 * Returns 0 and a validated list (bidirectional links + head termination). */
int lwk_driver_entry_build_module_list(LWK_DRIVER_ENTRY_OBJECTS* objects,
                                       const char* driver_module_name,
                                       LWK_LOADED_MODULE_LIST* out);
int lwk_driver_entry_validate_module_list(const LWK_LOADED_MODULE_LIST* list,
                                          size_t* count);
/* Publish the built list head at ntoskrnl!PsLoadedModuleList's export
 * address.  Windows exports PsLoadedModuleList as an inline LIST_ENTRY, not as
 * a pointer to one, so drivers that resolve the export and walk Flink must see
 * the list head at that exact VA. */
int lwk_driver_entry_publish_module_list(LWK_LOADED_MODULE_LIST* list);
void lwk_driver_entry_free_module_list(LWK_LOADED_MODULE_LIST* list);
void lwk_driver_entry_stack_context_init(LWK_DRIVER_ENTRY_STACK_CONTEXT* out);
void lwk_driver_entry_free_object(LWK_GUEST_OBJECT* object);

#endif
