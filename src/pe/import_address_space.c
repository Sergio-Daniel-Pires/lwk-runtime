#include "pe/import_address_space.h"
#include "nt/guest_module_registry.h"
#include "nt/guest_address_profile.h"
#include "runtime/address_space.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define LWK_IMPORT_GUEST_STRIDE 0x100
#define LWK_IMPORT_MAX_TARGETS 2048

typedef struct _LWK_IMPORT_TARGET {
    uintptr_t guest_address;
    void* host_target;
    char dll_name[64];
    char symbol_name[128];
    lwk_code_map_kind_t kind;
    int is_data;
    size_t size;
} LWK_IMPORT_TARGET;

static LWK_IMPORT_TARGET g_targets[LWK_IMPORT_MAX_TARGETS];
static size_t g_target_count;

static uint64_t import_guest_base(int is_data) {
    const char* code_override = getenv("LWK_IMPORT_GUEST_BASE");
    const char* data_override = getenv("LWK_IMPORT_DATA_GUEST_BASE");
    if (is_data) {
        if (data_override && *data_override)
            return strtoull(data_override, NULL, 0);
        return LWK_DEFAULT_IMPORT_DATA_GUEST_BASE;
    }
    return code_override && *code_override
        ? strtoull(code_override, NULL, 0)
        : LWK_DEFAULT_IMPORT_GUEST_BASE;
}

int lwk_import_guest_lazy_enabled(void) {
    return lwk_address_mode_is_hybrid() || lwk_address_mode_is_strict() ||
           lwk_address_mode_is_windows_profile();
}

uintptr_t lwk_import_resolve_address(
    const IMPORT_REGISTRY_ENTRY* reg,
    const char* dll_name,
    const char* symbol_name
) {
    if (!reg || !reg->Address) return 0;
    if (!lwk_import_guest_lazy_enabled())
        return (uintptr_t)reg->Address;

    /* In image mode, use the PE's real export RVA as the guest identity and
     * keep the host implementation only in the execution binding table. */
    uint64_t exported_guest = 0;
    if (lwk_guest_module_find_export(dll_name, symbol_name, &exported_guest) == 0) {
        if (lwk_guest_module_bind_export(dll_name, symbol_name, reg->Address) == 0)
            return (uintptr_t)exported_guest;
    }

    for (size_t i = 0; i < g_target_count; i++) {
        if (g_targets[i].host_target == reg->Address &&
            strcmp(g_targets[i].dll_name, dll_name ? dll_name : "") == 0 &&
            strcmp(g_targets[i].symbol_name, symbol_name ? symbol_name : "") == 0)
            return g_targets[i].guest_address;
    }

    if (g_target_count >= LWK_IMPORT_MAX_TARGETS)
        return (uintptr_t)reg->Address;

    LWK_IMPORT_TARGET* target = &g_targets[g_target_count++];
    target->is_data = reg->SymbolKind == IMPORT_SYMBOL_DATA;
    target->size = target->is_data ? sizeof(uint64_t) : 1;
    target->guest_address = import_guest_base(target->is_data) +
                            (g_target_count * LWK_IMPORT_GUEST_STRIDE);
    target->host_target = reg->Address;
    target->kind = target->is_data ? LWK_CODE_MAP_INVALID : LWK_CODE_MAP_STUB;
    snprintf(target->dll_name, sizeof(target->dll_name), "%s", dll_name ? dll_name : "");
    snprintf(target->symbol_name, sizeof(target->symbol_name), "%s", symbol_name ? symbol_name : "");
    if (lwk_address_space_register(
            target->guest_address, target->host_target, target->size,
            target->is_data ? (LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE)
                            : LWK_REGION_PERM_EXEC,
            target->is_data ? LWK_REGION_OBJECT : LWK_REGION_KERNEL_EXPORT,
            0, NULL) != 0) {
        /* A duplicate/overlapping map must not silently become a raw pointer. */
        g_target_count--;
        return 0;
    }
    (void)lwk_address_space_record_producer(
        target->guest_address, target->host_target, 1,
            target->is_data ? LWK_REGION_OBJECT : LWK_REGION_KERNEL_EXPORT,
            target->is_data ? "import_guest_data" : "import_guest_stub");
    return target->guest_address;
}

void* lwk_import_host_target(uintptr_t guest_address) {
    if (!lwk_import_guest_lazy_enabled()) return NULL;
    void* bound = lwk_guest_module_resolve_binding(guest_address);
    if (bound) {
        lwk_address_space_record_code_dispatch(1);
        return bound;
    }
    for (size_t i = 0; i < g_target_count; i++) {
        if (g_targets[i].guest_address != guest_address) continue;
        if (g_targets[i].is_data) return NULL;
        void* target = lwk_address_space_translate_exec(guest_address, 1);
        if (target) lwk_address_space_record_code_dispatch(1);
        return target;
    }
    uint64_t code_base = import_guest_base(0);
    if (guest_address >= code_base &&
        guest_address < code_base + LWK_IMPORT_MAX_TARGETS * LWK_IMPORT_GUEST_STRIDE)
        lwk_address_space_record_code_dispatch(0);
    return NULL;
}

lwk_code_map_kind_t lwk_import_code_kind(uintptr_t guest_address) {
    for (size_t i = 0; i < g_target_count; i++)
        if (g_targets[i].guest_address == guest_address)
            return g_targets[i].kind;
    return LWK_CODE_MAP_INVALID;
}
