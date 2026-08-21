#include "pe/import_address_space.h"
#include "runtime/address_space.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define LWK_IMPORT_GUEST_BASE UINT64_C(0xFFFFF80010000000)
#define LWK_IMPORT_GUEST_STRIDE 0x100
#define LWK_IMPORT_MAX_TARGETS 2048

typedef struct _LWK_IMPORT_TARGET {
    uintptr_t guest_address;
    void* host_target;
    char dll_name[64];
    char symbol_name[128];
} LWK_IMPORT_TARGET;

static LWK_IMPORT_TARGET g_targets[LWK_IMPORT_MAX_TARGETS];
static size_t g_target_count;

int lwk_import_guest_lazy_enabled(void) {
    return lwk_address_mode_is_hybrid() || lwk_address_mode_is_strict();
}

uintptr_t lwk_import_resolve_address(
    const IMPORT_REGISTRY_ENTRY* reg,
    const char* dll_name,
    const char* symbol_name
) {
    if (!reg || !reg->Address) return 0;
    if (!lwk_import_guest_lazy_enabled() || reg->SymbolKind == IMPORT_SYMBOL_DATA)
        return (uintptr_t)reg->Address;

    for (size_t i = 0; i < g_target_count; i++) {
        if (g_targets[i].host_target == reg->Address &&
            strcmp(g_targets[i].dll_name, dll_name ? dll_name : "") == 0 &&
            strcmp(g_targets[i].symbol_name, symbol_name ? symbol_name : "") == 0)
            return g_targets[i].guest_address;
    }

    if (g_target_count >= LWK_IMPORT_MAX_TARGETS)
        return (uintptr_t)reg->Address;

    LWK_IMPORT_TARGET* target = &g_targets[g_target_count++];
    target->guest_address = LWK_IMPORT_GUEST_BASE +
                            (g_target_count * LWK_IMPORT_GUEST_STRIDE);
    target->host_target = reg->Address;
    snprintf(target->dll_name, sizeof(target->dll_name), "%s", dll_name ? dll_name : "");
    snprintf(target->symbol_name, sizeof(target->symbol_name), "%s", symbol_name ? symbol_name : "");
    return target->guest_address;
}

void* lwk_import_host_target(uintptr_t guest_address) {
    if (!lwk_import_guest_lazy_enabled()) return NULL;
    for (size_t i = 0; i < g_target_count; i++)
        if (g_targets[i].guest_address == guest_address)
            return g_targets[i].host_target;
    return NULL;
}
