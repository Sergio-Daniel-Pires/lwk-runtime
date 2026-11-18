#include "driver/driver_entry_env.h"
#include "nt/utf16.h"
#include "runtime/address_space.h"
#include "nt/guest_ptr.h"
#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LWK_GUEST_KERNEL_OBJECT_BASE UINT64_C(0xFFFF900000000000)

/* Windows 10 kernel _KLDR_DATA_TABLE_ENTRY (the struct DriverSection points
 * to).  The user-mode LDR_DATA_TABLE_ENTRY has a different prefix; do not
 * reuse its 0x10/0x20 list offsets here. */
typedef struct __attribute__((packed)) {
    uint64_t in_load_flink;        /* +0x00 */
    uint64_t in_load_blink;        /* +0x08 */
    uint64_t exception_table;      /* +0x10 */
    uint32_t exception_table_size; /* +0x18 */
    uint32_t pad_1c;               /* +0x1c */
    uint64_t gp_value;             /* +0x20 */
    uint64_t nonpaged_debug_info;  /* +0x28 */
    uint64_t dll_base;             /* +0x30 */
    uint64_t entry_point;          /* +0x38 */
    uint32_t size_of_image;        /* +0x40 */
    uint32_t pad_44;               /* +0x44 */
    UNICODE_STRING full_dll_name;  /* +0x48 */
    UNICODE_STRING base_dll_name;  /* +0x58 */
    uint32_t flags;                /* +0x68 */
    uint16_t load_count;           /* +0x6c */
    uint16_t pad_6e;               /* +0x6e */
} LWK_KLDR_DATA_TABLE_ENTRY;

static uint64_t g_next_object;

static int initialize_guest_object_arena(void) {
    if (g_next_object) return 0;
    const char* configured = getenv("LWK_GUEST_OBJECT_ARENA_BASE");
    uint64_t base = configured && *configured
        ? strtoull(configured, NULL, 0) : LWK_GUEST_KERNEL_OBJECT_BASE;
    /* This arena models kernel object VAs and is serviced by the guest fault
     * translator; it must remain canonical and must not wrap. */
    if (!base || (base >> 48) != UINT64_C(0xFFFF) || (base & 0xF)) return -1;
    g_next_object = base;
    return 0;
}

int lwk_guest_kernel_alloc(size_t size, size_t alignment, const char* name,
                           LWK_GUEST_OBJECT* out) {
    if (!size || !out || !alignment || (alignment & (alignment - 1))) return -1;
    if (initialize_guest_object_arena() != 0) return -1;
    uint64_t guest = (g_next_object + alignment - 1) & ~(uint64_t)(alignment - 1);
    uint64_t end = guest + size;
    if (end < guest) return -1;
    void* host = calloc(1, size);
    if (!host) return -1;
    if (lwk_address_space_register(guest, host, size,
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_OBJECT, 0, NULL) != 0) {
        free(host);
        return -1;
    }
    lwk_address_space_record_producer(guest, host, size, LWK_REGION_OBJECT,
                                      name ? name : "kernel_object");
    out->guest_va = guest;
    out->host_ptr = host;
    out->size = size;
    g_next_object = (end + 0xF) & ~UINT64_C(0xF);
    return 0;
}

int lwk_guest_kernel_alloc_paged(size_t size, size_t alignment, const char* name,
                                 LWK_GUEST_OBJECT* out) {
    if (!size || size > SIZE_MAX - (LWK_PAGE_SIZE - 1)) return -1;
    size_t rounded = (size + LWK_PAGE_SIZE - 1) & ~(size_t)(LWK_PAGE_SIZE - 1);
    if (lwk_guest_kernel_alloc(rounded, alignment, name, out) != 0) return -1;
    for (size_t offset = 0; offset < rounded; offset += LWK_PAGE_SIZE) {
        LWK_PAGE_INFO page = {
            out->guest_va + offset,
            (out->guest_va + offset) & ~(uint64_t)(LWK_PAGE_SIZE - 1),
            LWK_PAGE_PRESENT | LWK_PAGE_WRITE,
            LWK_PAGE_MODELED,
            (uint8_t*)out->host_ptr + offset
        };
        if (lwk_page_provider_register(&page) != 0) {
            lwk_page_provider_unregister_range(out->guest_va, rounded);
            lwk_driver_entry_free_object(out);
            return -1;
        }
    }
    return 0;
}

void lwk_driver_entry_free_object(LWK_GUEST_OBJECT* object) {
    if (!object || !object->host_ptr) return;
    lwk_address_space_unregister(object->guest_va);
    free(object->host_ptr);
    memset(object, 0, sizeof(*object));
}

int lwk_driver_entry_build_registry_path(LWK_GUEST_UNICODE_STRING* out) {
    static const char path[] =
        "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\vgk";
    size_t chars = strlen(path);
    if (!out || chars != 51) return -1;
    memset(out, 0, sizeof(*out));
    if (lwk_guest_kernel_alloc(sizeof(UNICODE_STRING), 0x10,
                               "DriverEntry.RegistryPath", &out->descriptor) != 0)
        return -1;
    if (lwk_guest_kernel_alloc((chars + 1) * sizeof(WCHAR), 2,
                               "DriverEntry.RegistryPath.Buffer", &out->buffer) != 0) {
        lwk_driver_entry_free_object(&out->descriptor);
        return -1;
    }
    out->host_descriptor = (UNICODE_STRING*)out->descriptor.host_ptr;
    out->host_buffer = (WCHAR*)out->buffer.host_ptr;
    lwk_utf16_from_ascii(out->host_buffer, chars + 1, path);
    out->host_descriptor->Length = (USHORT)(chars * sizeof(WCHAR));
    out->host_descriptor->MaximumLength = (USHORT)(chars * sizeof(WCHAR));
    out->host_descriptor->Buffer = (WCHAR*)(uintptr_t)out->buffer.guest_va;
    out->guest_descriptor = out->descriptor.guest_va;
    out->guest_buffer = out->buffer.guest_va;
    return 0;
}

int lwk_driver_entry_build_guest_objects(const char* module_name,
                                         LWK_DRIVER_ENTRY_OBJECTS* out) {
    LWK_MODULE module;
    if (!module_name || !out || lwk_guest_module_find(module_name, &module) != 0)
        return -1;
    memset(out, 0, sizeof(*out));
    if (lwk_guest_kernel_alloc(0x100, 0x10, "DriverEntry.DriverSection",
                               &out->driver_section) != 0 ||
        lwk_guest_kernel_alloc(0x40, 0x10, "DriverEntry.DriverExtension",
                               &out->driver_extension) != 0 ||
        lwk_guest_kernel_alloc(1, 1, "DriverEntry.DefaultDispatch",
                               &out->default_dispatch) != 0) {
        lwk_driver_entry_free_guest_objects(out);
        return -1;
    }
    {
        /* P2 A/B: pointer fields and self-links only; names stay empty. */
        LWK_KLDR_DATA_TABLE_ENTRY* kldr =
            (LWK_KLDR_DATA_TABLE_ENTRY*)out->driver_section.host_ptr;
        uint64_t self = out->driver_section.guest_va;
        kldr->in_load_flink = self;
        kldr->in_load_blink = self;
        kldr->dll_base = module.guest_base;
        kldr->entry_point = module.entry_guest_va;
        kldr->size_of_image = (uint32_t)module.guest_size;
        kldr->load_count = 1;

        /* Diagnostic A/B: LWK_LDR_NAMES=none|full|base|both|full_only|base_only|short.
         * Default is none (pointer fields only).  Names are loader-owned. */
        const char* names = getenv("LWK_LDR_NAMES");
        if (!names || !*names) names = "base_only";
        if (strcmp(names, "none") != 0) {
            int want_full = strcmp(names, "full") == 0 ||
                            strcmp(names, "both") == 0 ||
                            strcmp(names, "full_only") == 0 ||
                            strcmp(names, "short") == 0;
            int want_base = strcmp(names, "base") == 0 ||
                            strcmp(names, "both") == 0 ||
                            strcmp(names, "base_only") == 0 ||
                            strcmp(names, "short") == 0;
            const char* full_text = strcmp(names, "short") == 0
                ? "vgk.sys" : "\\SystemRoot\\System32\\drivers\\vgk.sys";
            const char* base_text = "vgk.sys";
            if (want_full) {
                size_t chars = strlen(full_text);
                if (lwk_guest_kernel_alloc((chars + 1) * sizeof(WCHAR), 2,
                                           "DriverEntry.DriverSection.FullName",
                                           &out->section_full_name) == 0) {
                    lwk_utf16_from_ascii((WCHAR*)out->section_full_name.host_ptr,
                                         chars + 1, full_text);
                    kldr->full_dll_name.Length = (USHORT)(chars * sizeof(WCHAR));
                    kldr->full_dll_name.MaximumLength =
                        (USHORT)((chars + 1) * sizeof(WCHAR));
                    kldr->full_dll_name.Buffer = (WCHAR*)(uintptr_t)
                        out->section_full_name.guest_va;
                }
            }
            if (want_base) {
                size_t chars = strlen(base_text);
                if (lwk_guest_kernel_alloc((chars + 1) * sizeof(WCHAR), 2,
                                           "DriverEntry.DriverSection.BaseName",
                                           &out->section_base_name) == 0) {
                    lwk_utf16_from_ascii((WCHAR*)out->section_base_name.host_ptr,
                                         chars + 1, base_text);
                    kldr->base_dll_name.Length = (USHORT)(chars * sizeof(WCHAR));
                    kldr->base_dll_name.MaximumLength =
                        (USHORT)((chars + 1) * sizeof(WCHAR));
                    kldr->base_dll_name.Buffer = (WCHAR*)(uintptr_t)
                        out->section_base_name.guest_va;
                }
            }
        }
    }
    if (lwk_guest_module_set_driver_section(module_name,
                                            out->driver_section.guest_va) != 0) {
        lwk_driver_entry_free_guest_objects(out);
        return -1;
    }
    return 0;
}

int lwk_guest_unicode_string_build(LWK_GUEST_UNICODE_STRING64* out,
                                   LWK_GUEST_OBJECT* storage,
                                   const uint16_t* units, size_t count,
                                   int nul_terminate) {
    if (!out || !storage || (count && !units)) return -1;
    if (count > UINT16_MAX / sizeof(uint16_t)) return -1;
    size_t alloc_units = count + (nul_terminate ? 1 : 0);
    if (alloc_units > UINT16_MAX / sizeof(uint16_t)) return -1;
    memset(out, 0, sizeof(*out));
    memset(storage, 0, sizeof(*storage));
    if (alloc_units == 0) return 0;
    if (lwk_guest_kernel_alloc(alloc_units * sizeof(uint16_t), 2,
                               "GuestUnicodeString.Buffer", storage) != 0)
        return -1;
    uint16_t* host = (uint16_t*)storage->host_ptr;
    if (count) memcpy(host, units, count * sizeof(uint16_t));
    host[count] = 0;
    out->Length = (uint16_t)(count * sizeof(uint16_t));
    out->MaximumLength = (uint16_t)(alloc_units * sizeof(uint16_t));
    out->ReservedPadding = 0;
    out->Buffer = storage->guest_va;
    return 0;
}

lwk_string_status_t lwk_guest_unicode_string_validate(
    const LWK_GUEST_UNICODE_STRING64* in,
    const uint16_t** units,
    size_t* count) {
    if (units) *units = NULL;
    if (count) *count = 0;
    if (!in) return LWK_STRING_INVALID_DESCRIPTOR;
    if (in->Length > in->MaximumLength || (in->Length & 1))
        return LWK_STRING_INVALID_LENGTH;
    if (in->Length == 0) return LWK_STRING_VALID;
    if (!in->Buffer) return LWK_STRING_UNMAPPED_BUFFER;
    guest_ptr_result_t r = runtime_guest_to_host(in->Buffer, in->Length,
                                                 GUEST_ACCESS_READ);
    if (!r.host_ptr || r.status != LWK_TRANSLATE_OK)
        return LWK_STRING_UNMAPPED_BUFFER;
    if (units) *units = (const uint16_t*)r.host_ptr;
    if (count) *count = in->Length / sizeof(uint16_t);
    return LWK_STRING_VALID;
}

int lwk_driver_entry_link_driver_object(LWK_DRIVER_ENTRY_OBJECTS* objects,
                                        uint64_t driver_object_guest_va) {
    if (!objects || !objects->driver_extension.host_ptr ||
        !driver_object_guest_va)
        return -1;
    *(uint64_t*)objects->driver_extension.host_ptr = driver_object_guest_va;
    objects->driver_object_guest_va = driver_object_guest_va;
    return 0;
}

void lwk_driver_entry_free_guest_objects(LWK_DRIVER_ENTRY_OBJECTS* objects) {
    if (!objects) return;
    lwk_driver_entry_free_object(&objects->section_base_name);
    lwk_driver_entry_free_object(&objects->section_full_name);
    lwk_driver_entry_free_object(&objects->default_dispatch);
    lwk_driver_entry_free_object(&objects->driver_extension);
    lwk_driver_entry_free_object(&objects->driver_section);
}

void lwk_driver_entry_stack_context_init(LWK_DRIVER_ENTRY_STACK_CONTEXT* out) {
    if (out) memset(out, 0, sizeof(*out));
}
