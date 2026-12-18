#include "nt/guest_module_registry.h"
#include "pe/pe_loader.h"

#include <stddef.h>
#include <string.h>
#include <strings.h>

#define LWK_GUEST_MODULE_MAX 16

typedef struct {
    LWK_MODULE public_data;
} LWK_GUEST_MODULE;

typedef struct {
    uint64_t guest_va;
    void* host_target;
    char module_name[64];
    char symbol_name[128];
} LWK_EXPORT_BINDING;

static LWK_GUEST_MODULE g_modules[LWK_GUEST_MODULE_MAX];
static size_t g_module_count;
static LWK_EXPORT_BINDING g_bindings[512];
static size_t g_binding_count;

void lwk_guest_module_registry_reset(void) {
    memset(g_modules, 0, sizeof(g_modules));
    g_module_count = 0;
    memset(g_bindings, 0, sizeof(g_bindings));
    g_binding_count = 0;
}

int lwk_guest_module_register(const char* name, uint64_t guest_base,
                              uint64_t guest_size) {
    if (!name || !*name || !guest_size || guest_base > UINT64_MAX - guest_size ||
        g_module_count >= LWK_GUEST_MODULE_MAX)
        return -1;
    LWK_GUEST_MODULE* module = &g_modules[g_module_count++];
    memset(module, 0, sizeof(*module));
    strncpy(module->public_data.name, name, sizeof(module->public_data.name) - 1);
    module->public_data.guest_base = guest_base;
    module->public_data.guest_size = guest_size;
    return 0;
}

int lwk_guest_module_register_image(const char* name, const PE_IMAGE* image) {
    if (!image) return -1;
    if (lwk_guest_module_register(name, image->guest_base, image->image_size) != 0)
        return -1;
    g_modules[g_module_count - 1].public_data.image = image;
    g_modules[g_module_count - 1].public_data.entry_guest_va = image->guest_entry_point;
    return 0;
}

uint64_t lwk_guest_module_find_base(uint64_t guest_pc) {
    for (size_t i = 0; i < g_module_count; ++i) {
        uint64_t end = g_modules[i].public_data.guest_base +
                       g_modules[i].public_data.guest_size;
        if (guest_pc >= g_modules[i].public_data.guest_base && guest_pc < end)
            return g_modules[i].public_data.guest_base;
    }
    return 0;
}

int lwk_guest_module_find_export(const char* module_name, const char* symbol,
                                 uint64_t* guest_va) {
    for (size_t i = 0; i < g_module_count; ++i) {
        PE_EXPORT_KIND kind;
        if (!g_modules[i].public_data.image ||
            strcasecmp(g_modules[i].public_data.name, module_name) != 0)
            continue;
        if (pe_find_export(g_modules[i].public_data.image, symbol, guest_va, &kind) != 0)
            return -1;
        return kind == PE_EXPORT_FORWARDER ? 1 : 0;
    }
    return -1;
}

int lwk_guest_module_lookup_export(const char* module_name, const char* symbol,
                                   uint16_t ordinal, int by_ordinal,
                                   PE_EXPORT_RESULT* out) {
    if (!module_name || !out) return -2;
    memset(out, 0, sizeof(*out));
    for (size_t i = 0; i < g_module_count; ++i) {
        if (strcmp(g_modules[i].public_data.name, module_name) != 0) continue;
        const PE_IMAGE* image = g_modules[i].public_data.image;
        if (!image) {
            out->status = PE_EXPORT_INVALID_IMAGE;
            return -3;
        }
        if (pe_lookup_export(image, symbol, ordinal, by_ordinal, out) != 0 ||
            out->status == PE_EXPORT_INVALID_IMAGE)
            return -3;
        switch (out->status) {
            case PE_EXPORT_FOUND: return 0;
            case PE_EXPORT_IS_FORWARDER: return 1;
            default: return -1;
        }
    }
    out->status = PE_EXPORT_NOT_FOUND;
    return -2;
}

size_t lwk_guest_module_count(void) {
    return g_module_count;
}

int lwk_guest_module_get(size_t index, LWK_MODULE* out) {
    if (!out || index >= g_module_count) return -1;
    *out = g_modules[index].public_data;
    return 0;
}

int lwk_guest_module_find(const char* name, LWK_MODULE* out) {
    if (!name || !out) return -1;
    for (size_t i = 0; i < g_module_count; ++i) {
        if (strcmp(g_modules[i].public_data.name, name) == 0) {
            *out = g_modules[i].public_data;
            return 0;
        }
    }
    return -1;
}

int lwk_guest_module_set_driver_section(const char* name, uint64_t guest_va) {
    if (!name || !*name || !guest_va) return -1;
    for (size_t i = 0; i < g_module_count; ++i) {
        if (strcmp(g_modules[i].public_data.name, name) == 0) {
            g_modules[i].public_data.driver_section_guest_va = guest_va;
            return 0;
        }
    }
    return -1;
}

static void copy_name(char* dst, size_t capacity, const char* src) {
    if (!dst || !capacity) return;
    if (!src) { dst[0] = '\0'; return; }
    strncpy(dst, src, capacity - 1);
    dst[capacity - 1] = '\0';
}

static int bind_guest_va(const char* module_name, const char* symbol,
                         uint64_t guest_va, void* host_target) {
    if (!guest_va || !host_target) return -1;
    /* Distinct exported names can share one RVA (the ntoskrnl image merges
     * identical implementations, e.g. KeReadStateEvent/KeReadStateTimer or
     * KeInitializeSpinLock/ExInitializeRundownProtection).  A re-bind of the
     * same symbol updates the implementation; a different symbol at the same
     * guest VA must not silently replace the canonical first binding. */
    for (size_t i = 0; i < g_binding_count; ++i)
        if (g_bindings[i].guest_va == guest_va) {
            if (strcmp(g_bindings[i].module_name, module_name ? module_name : "") == 0 &&
                strcmp(g_bindings[i].symbol_name, symbol ? symbol : "") == 0)
                g_bindings[i].host_target = host_target;
            return 0;
        }
    if (g_binding_count >= 512) return -1;
    LWK_EXPORT_BINDING* binding = &g_bindings[g_binding_count++];
    memset(binding, 0, sizeof(*binding));
    binding->guest_va = guest_va;
    binding->host_target = host_target;
    copy_name(binding->module_name, sizeof(binding->module_name), module_name);
    copy_name(binding->symbol_name, sizeof(binding->symbol_name), symbol);
    return 0;
}

int lwk_guest_module_bind_export(const char* module_name, const char* symbol,
                                 void* host_target) {
    uint64_t guest_va = 0;
    int result = lwk_guest_module_find_export(module_name, symbol, &guest_va);
    if (result != 0 || !guest_va || !host_target)
        return -1;
    return bind_guest_va(module_name, symbol, guest_va, host_target);
}

int lwk_guest_module_bind_internal_rva(const char* module_name, const char* symbol,
                                       uint64_t rva, void* host_target) {
    LWK_MODULE module;
    if (lwk_guest_module_find(module_name, &module) != 0) return -1;
    if (rva >= module.guest_size) return -1;
    return bind_guest_va(module_name, symbol, module.guest_base + rva,
                         host_target);
}

void* lwk_guest_module_resolve_binding(uint64_t guest_va) {
    for (size_t i = 0; i < g_binding_count; ++i)
        if (g_bindings[i].guest_va == guest_va)
            return g_bindings[i].host_target;
    return NULL;
}
