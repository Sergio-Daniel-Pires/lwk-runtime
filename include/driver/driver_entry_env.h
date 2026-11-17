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

typedef struct {
    LWK_GUEST_OBJECT driver_section;
    LWK_GUEST_OBJECT driver_extension;
    LWK_GUEST_OBJECT default_dispatch;
    LWK_GUEST_OBJECT section_full_name;
    LWK_GUEST_OBJECT section_base_name;
    uint64_t driver_object_guest_va;
} LWK_DRIVER_ENTRY_OBJECTS;

int lwk_guest_kernel_alloc(size_t size, size_t alignment, const char* name,
                           LWK_GUEST_OBJECT* out);
int lwk_guest_kernel_alloc_paged(size_t size, size_t alignment, const char* name,
                                 LWK_GUEST_OBJECT* out);
int lwk_driver_entry_build_registry_path(LWK_GUEST_UNICODE_STRING* out);
int lwk_driver_entry_build_guest_objects(const char* module_name,
                                         LWK_DRIVER_ENTRY_OBJECTS* out);
int lwk_driver_entry_link_driver_object(LWK_DRIVER_ENTRY_OBJECTS* objects,
                                        uint64_t driver_object_guest_va);
void lwk_driver_entry_free_guest_objects(LWK_DRIVER_ENTRY_OBJECTS* objects);
void lwk_driver_entry_stack_context_init(LWK_DRIVER_ENTRY_STACK_CONTEXT* out);
void lwk_driver_entry_free_object(LWK_GUEST_OBJECT* object);

#endif
