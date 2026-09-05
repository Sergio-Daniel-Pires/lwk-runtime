#include "nt/guest_module_registry.h"

#include <stddef.h>
#include <string.h>

#define LWK_GUEST_MODULE_MAX 16

typedef struct {
    const char* name;
    uint64_t base;
    uint64_t size;
} LWK_GUEST_MODULE;

static LWK_GUEST_MODULE g_modules[LWK_GUEST_MODULE_MAX];
static size_t g_module_count;

void lwk_guest_module_registry_reset(void) {
    memset(g_modules, 0, sizeof(g_modules));
    g_module_count = 0;
}

int lwk_guest_module_register(const char* name, uint64_t guest_base,
                              uint64_t guest_size) {
    if (!name || !*name || !guest_size || guest_base > UINT64_MAX - guest_size ||
        g_module_count >= LWK_GUEST_MODULE_MAX)
        return -1;
    g_modules[g_module_count++] = (LWK_GUEST_MODULE){name, guest_base, guest_size};
    return 0;
}

uint64_t lwk_guest_module_find_base(uint64_t guest_pc) {
    for (size_t i = 0; i < g_module_count; ++i) {
        uint64_t end = g_modules[i].base + g_modules[i].size;
        if (guest_pc >= g_modules[i].base && guest_pc < end)
            return g_modules[i].base;
    }
    return 0;
}
