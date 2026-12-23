#include "driver/driver_entry_env.h"
#include "nt/utf16.h"
#include "runtime/address_space.h"
#include "nt/guest_ptr.h"
#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "nt/list_entry.h"
#include "nt/guest_copy.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#endif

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

#define LWK_KLDR_IN_LOAD_ORDER_LINKS 0x00u

static uint64_t g_next_object;
static uint64_t g_object_page_base;
static uint8_t* g_object_host_mapping;
static size_t g_object_host_size;
#define LWK_OBJECT_HOST_ARENA_BYTES ((size_t)512u * 1024u * 1024u)

static int initialize_guest_object_arena(void) {
    if (g_next_object) return 0;
    const char* configured = getenv("LWK_GUEST_OBJECT_ARENA_BASE");
    uint64_t base = configured && *configured
        ? strtoull(configured, NULL, 0) : LWK_GUEST_KERNEL_OBJECT_BASE;
    /* This arena models kernel object VAs and is serviced by the guest fault
     * translator; it must remain canonical and must not wrap. */
    if (!base || (base >> 48) != UINT64_C(0xFFFF) || (base & 0xF)) return -1;
#ifndef _WIN32
    g_object_page_base = base & ~UINT64_C(0xFFF);
    g_object_host_size = LWK_OBJECT_HOST_ARENA_BYTES;
    void* mapping = mmap(NULL, g_object_host_size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS
#ifdef MAP_NORESERVE
                             | MAP_NORESERVE
#endif
                         , -1, 0);
    if (mapping == MAP_FAILED) {
        g_object_host_mapping = NULL;
        g_object_host_size = 0;
        return -1;
    }
    g_object_host_mapping = (uint8_t*)mapping;
#endif
    g_next_object = base;
    return 0;
}

void lwk_guest_kernel_free(void* host_ptr) {
#ifndef _WIN32
    if (g_object_host_mapping && host_ptr &&
        (uint8_t*)host_ptr >= g_object_host_mapping &&
        (uint8_t*)host_ptr < g_object_host_mapping + g_object_host_size)
        return; /* arena-owned: guest VAs are never reused */
#endif
    free(host_ptr);
}

int lwk_guest_kernel_arena_info(uint64_t* guest_base, void** host_base,
                                size_t* size) {
#ifndef _WIN32
    if (!g_object_host_mapping) return 0;
    if (guest_base) *guest_base = g_object_page_base;
    if (host_base) *host_base = (void*)g_object_host_mapping;
    if (size) *size = g_object_host_size;
    return 1;
#else
    (void)guest_base; (void)host_base; (void)size;
    return 0;
#endif
}

int lwk_guest_kernel_alloc(size_t size, size_t alignment, const char* name,
                           LWK_GUEST_OBJECT* out) {
    if (!size || !out || !alignment || (alignment & (alignment - 1))) return -1;
    if (initialize_guest_object_arena() != 0) return -1;
    uint64_t guest = (g_next_object + alignment - 1) & ~(uint64_t)(alignment - 1);
    uint64_t end = guest + size;
    if (end < guest) return -1;
    void* host = NULL;
#ifndef _WIN32
    uint64_t offset = guest - g_object_page_base;
    if (!g_object_host_mapping || offset > g_object_host_size ||
        size > g_object_host_size - offset)
        return -1;
    host = g_object_host_mapping + offset;
    memset(host, 0, size);
#else
    host = calloc(1, size);
    if (!host) return -1;
#endif
    if (lwk_address_space_register(guest, host, size,
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_OBJECT, 0, NULL) != 0) {
        lwk_guest_kernel_free(host);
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
    if (lwk_guest_kernel_alloc(rounded, alignment, name, out) != 0) {
        if (getenv("LWK_ALLOC_DIAG"))
            fprintf(stderr, "[PAGED_ALLOC_FAIL] name=%s size=0x%zx"
                            " regions=%zu next=0x%016" PRIX64 "\n",
                    name ? name : "?", rounded, lwk_address_space_region_count(),
                    g_next_object);
        return -1;
    }
    for (size_t offset = 0; offset < rounded; offset += LWK_PAGE_SIZE) {
        LWK_PAGE_INFO page = {
            out->guest_va + offset,
            (out->guest_va + offset) & ~(uint64_t)(LWK_PAGE_SIZE - 1),
            LWK_PAGE_PRESENT | LWK_PAGE_WRITE,
            LWK_PAGE_MODELED,
            (uint8_t*)out->host_ptr + offset
        };
        if (lwk_page_provider_register(&page) != 0) {
            if (getenv("LWK_ALLOC_DIAG"))
                fprintf(stderr, "[PAGED_PAGE_FAIL] name=%s base=0x%016" PRIX64
                                " size=0x%zx offset=0x%zx page=0x%016" PRIX64
                                " pages=%zu regions=%zu\n",
                        name ? name : "?", out->guest_va, rounded, offset,
                        page.guest_page, lwk_page_provider_count(),
                        lwk_address_space_region_count());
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
    lwk_guest_kernel_free(object->host_ptr);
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

        /* Loader identity.  The Windows loader publishes both names, and the
         * packer branches on the full path (0x186E691): a base-only model is
         * not a faithful environment even though it executes.  Default is
         * therefore both; LWK_LDR_NAMES=none|base|base_only|short|full|
         * full_only|both remains available as an explicit A/B. */
        const char* names = getenv("LWK_LDR_NAMES");
        if (!names || !*names) names = "both";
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


static int build_kldr_names(LWK_LOADED_MODULE_LIST* list,
                            uint8_t* kldr_host,
                            const char* base_text,
                            const char* full_text) {
    if (!list || !kldr_host || !base_text || !full_text) return -1;
    struct {
        size_t offset;
        const char* text;
    } fields[2] = {{0x58u, base_text}, {0x48u, full_text}};
    for (unsigned i = 0; i < 2; ++i) {
        size_t chars = strlen(fields[i].text);
        if (list->name_buffer_count >=
            sizeof(list->name_buffers) / sizeof(list->name_buffers[0]))
            return -1;
        LWK_GUEST_OBJECT* buffer =
            &list->name_buffers[list->name_buffer_count];
        if (lwk_guest_kernel_alloc((chars + 1) * sizeof(WCHAR), 2,
                                   "PsLoadedModuleList.Name", buffer) != 0)
            return -1;
        ++list->name_buffer_count;
        lwk_utf16_from_ascii((WCHAR*)buffer->host_ptr, chars + 1,
                             fields[i].text);
        uint8_t* descriptor = kldr_host + fields[i].offset;
        *(uint16_t*)(descriptor + 0) = (uint16_t)(chars * sizeof(WCHAR));
        *(uint16_t*)(descriptor + 2) = (uint16_t)((chars + 1) * sizeof(WCHAR));
        *(uint64_t*)(descriptor + 8) = buffer->guest_va;
    }
    return 0;
}

static int build_synthetic_kldr(LWK_LOADED_MODULE_LIST* list,
                                const LWK_MODULE* module) {
    if (!list || !module || list->block_count >= LWK_LOADED_MODULE_MAX)
        return -1;
    LWK_GUEST_OBJECT* block = &list->blocks[list->block_count];
    if (lwk_guest_kernel_alloc(0x100, 0x10, "PsLoadedModuleList.Entry",
                               block) != 0)
        return -1;
    ++list->block_count;
    uint8_t* kldr = (uint8_t*)block->host_ptr;
    *(uint64_t*)(kldr + 0x00) = block->guest_va;   /* InLoadOrderLinks.Flink */
    *(uint64_t*)(kldr + 0x08) = block->guest_va;   /* InLoadOrderLinks.Blink */
    *(uint64_t*)(kldr + 0x30) = module->guest_base;
    *(uint64_t*)(kldr + 0x38) = module->entry_guest_va;
    *(uint32_t*)(kldr + 0x40) = (uint32_t)module->guest_size;
    *(uint16_t*)(kldr + 0x6C) = 1;

    /* The full name mirrors the Windows loader convention. */
    char full[128];
    if (strncmp(module->name, "ntoskrnl", 8) == 0)
        snprintf(full, sizeof(full), "\\SystemRoot\\system32\\%s", module->name);
    else
        snprintf(full, sizeof(full), "\\SystemRoot\\System32\\drivers\\%s",
                 module->name);
    if (build_kldr_names(list, kldr, module->name, full) != 0) return -1;
    return 0;
}

static void module_list_debug(const char* step, int value) {
    if (getenv("LWK_MODULE_LIST_DEBUG"))
        fprintf(stderr, "[MODULE_LIST_DEBUG] step=%s value=%d\n", step, value);
}

int lwk_driver_entry_build_module_list(LWK_DRIVER_ENTRY_OBJECTS* objects,
                                       const char* driver_module_name,
                                       LWK_LOADED_MODULE_LIST* out) {
    if (!out || !driver_module_name) return -1;
    memset(out, 0, sizeof(*out));
    if (lwk_guest_kernel_alloc(0x10, 0x10, "PsLoadedModuleList",
                               &out->allocated_head) != 0) {
        module_list_debug("head_alloc", -1);
        return -1;
    }
    out->head = out->allocated_head;
    module_list_debug("modules", (int)lwk_guest_module_count());
    if (lwk_list_init(out->head.guest_va) != LWK_LIST_OK) {
        module_list_debug("list_init", -1);
        lwk_driver_entry_free_module_list(out);
        return -1;
    }

    size_t module_count = lwk_guest_module_count();
    uint64_t linked[LWK_LOADED_MODULE_MAX];
    size_t linked_count = 0;
    for (size_t index = 0; index < module_count &&
                           out->module_count < LWK_LOADED_MODULE_MAX; ++index) {
        LWK_MODULE module;
        if (lwk_guest_module_get(index, &module) != 0) continue;
        uint64_t entry = 0;
        if (getenv("LWK_MODULE_LIST_DEBUG"))
            fprintf(stderr, "[MODULE_LIST_DEBUG] module[%zu]=%s base=0x%016" PRIX64
                            "\n", index, module.name, module.guest_base);
        if (strcmp(module.name, driver_module_name) == 0 && objects &&
            objects->driver_section.guest_va) {
            entry = objects->driver_section.guest_va +
                    LWK_KLDR_IN_LOAD_ORDER_LINKS;
        } else {
            if (build_synthetic_kldr(out, &module) != 0) {
                module_list_debug("synthetic_kldr", -1);
                lwk_driver_entry_free_module_list(out);
                return -1;
            }
            entry = out->blocks[out->block_count - 1].guest_va +
                    LWK_KLDR_IN_LOAD_ORDER_LINKS;
        }
        int duplicate = 0;
        for (size_t k = 0; k < linked_count; ++k)
            if (linked[k] == entry) duplicate = 1;
        if (duplicate) continue;   /* the registry may hold aliases */
        if (lwk_list_insert_tail(out->head.guest_va, entry) != LWK_LIST_OK) {
            module_list_debug("insert_tail", -1);
            lwk_driver_entry_free_module_list(out);
            return -1;
        }
        linked[linked_count++] = entry;
        ++out->module_count;
    }
    if (lwk_driver_entry_validate_module_list(out, NULL) != 0) {
        size_t seen = 0;
        lwk_list_status_t status = lwk_list_validate(out->head.guest_va,
                                                     LWK_LOADED_MODULE_MAX,
                                                     &seen);
        if (getenv("LWK_MODULE_LIST_DEBUG"))
            fprintf(stderr, "[MODULE_LIST_DEBUG] validate=%s seen=%zu"
                            " expected=%zu\n", lwk_list_status_name(status),
                    seen, out->module_count);
        lwk_driver_entry_free_module_list(out);
        return -1;
    }
    return 0;
}

int lwk_driver_entry_validate_module_list(const LWK_LOADED_MODULE_LIST* list,
                                          size_t* count) {
    if (count) *count = 0;
    if (!list || !list->head.guest_va) return -1;
    size_t seen = 0;
    if (lwk_list_validate(list->head.guest_va, LWK_LOADED_MODULE_MAX,
                          &seen) != LWK_LIST_OK)
        return -1;
    if (seen != list->module_count) return -1;
    if (count) *count = seen;
    return 0;
}

int lwk_driver_entry_publish_module_list(LWK_LOADED_MODULE_LIST* list) {
    if (!list || !list->head.guest_va) return -1;
    if (lwk_driver_entry_validate_module_list(list, NULL) != 0) return -1;
    uint64_t export_va = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe", "PsLoadedModuleList",
                                     &export_va) != 0 || !export_va)
        return -1;
    if (export_va == list->head.guest_va) return 0;

    uint64_t old_head = list->head.guest_va;
    guest_ptr_result_t old_tr = runtime_guest_to_host(
        old_head, sizeof(LWK_LIST_ENTRY), GUEST_ACCESS_READ);
    if (!old_tr.host_ptr || old_tr.available_bytes < sizeof(LWK_LIST_ENTRY))
        return -1;
    LWK_LIST_ENTRY old_link;
    memcpy(&old_link, old_tr.host_ptr, sizeof(old_link));

    uint64_t entries[LWK_LOADED_MODULE_MAX];
    size_t count = 0;
    uint64_t cursor = old_link.flink;
    while (cursor != old_head && count < LWK_LOADED_MODULE_MAX) {
        if (!cursor) return -1;
        entries[count++] = cursor;
        guest_ptr_result_t tr = runtime_guest_to_host(
            cursor, sizeof(LWK_LIST_ENTRY), GUEST_ACCESS_READ);
        if (!tr.host_ptr || tr.available_bytes < sizeof(LWK_LIST_ENTRY))
            return -1;
        LWK_LIST_ENTRY link;
        memcpy(&link, tr.host_ptr, sizeof(link));
        cursor = link.flink;
    }
    if (cursor != old_head || count != list->module_count) return -1;

    guest_ptr_result_t new_tr = runtime_guest_to_host(
        export_va, sizeof(LWK_LIST_ENTRY), GUEST_ACCESS_WRITE);
    if (!new_tr.host_ptr || new_tr.available_bytes < sizeof(LWK_LIST_ENTRY))
        return -1;
    if (lwk_list_init(export_va) != LWK_LIST_OK) return -1;
    for (size_t i = 0; i < count; ++i)
        if (lwk_list_insert_tail(export_va, entries[i]) != LWK_LIST_OK)
            return -1;
    list->head.guest_va = export_va;
    list->head.host_ptr = new_tr.host_ptr;
    list->head.size = sizeof(LWK_LIST_ENTRY);
    if (lwk_driver_entry_validate_module_list(list, NULL) != 0) return -1;
    return 0;
}

void lwk_driver_entry_free_module_list(LWK_LOADED_MODULE_LIST* list) {
    if (!list) return;
    for (size_t i = 0; i < list->name_buffer_count; ++i)
        lwk_driver_entry_free_object(&list->name_buffers[i]);
    for (size_t i = 0; i < list->block_count; ++i)
        lwk_driver_entry_free_object(&list->blocks[i]);
    if (list->allocated_head.host_ptr)
        lwk_driver_entry_free_object(&list->allocated_head);
    else
        lwk_driver_entry_free_object(&list->head);
    memset(list, 0, sizeof(*list));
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
    /* Only write a terminator when the caller asked for room for one: with
     * nul_terminate=0 the allocation is exactly count units, and writing
     * host[count] used to overflow the guest buffer by two bytes. */
    if (nul_terminate) host[count] = 0;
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
