#include "runtime/address_space.h"

#include <stdlib.h>
#include <string.h>

static int g_initialized;
static lwk_address_mode_t g_mode;

static lwk_address_mode_t parse_mode(const char* value) {
    if (!value || !value[0] || strcmp(value, "native") == 0)
        return LWK_ADDRESS_MODE_NATIVE;
    if (strcmp(value, "hybrid") == 0)
        return LWK_ADDRESS_MODE_HYBRID;
    if (strcmp(value, "strict") == 0)
        return LWK_ADDRESS_MODE_STRICT;

    /* Preserve the old opt-in import behavior without making it strict. */
    if (strcmp(value, "guest") == 0 || strcmp(value, "guest-lazy") == 0)
        return LWK_ADDRESS_MODE_HYBRID;

    return LWK_ADDRESS_MODE_NATIVE;
}

lwk_address_mode_t lwk_address_mode(void) {
    if (!g_initialized) {
        const char* mode = getenv("LWK_ADDRESS_MODE");
        if (!mode || !mode[0])
            mode = getenv("LWK_IMPORT_ADDRESS_MODE");
        g_mode = parse_mode(mode);
        g_initialized = 1;
    }
    return g_mode;
}

const char* lwk_address_mode_name(void) {
    switch (lwk_address_mode()) {
        case LWK_ADDRESS_MODE_HYBRID: return "hybrid";
        case LWK_ADDRESS_MODE_STRICT: return "strict";
        case LWK_ADDRESS_MODE_NATIVE:
        default: return "native";
    }
}

int lwk_address_mode_is_hybrid(void) {
    return lwk_address_mode() == LWK_ADDRESS_MODE_HYBRID;
}

int lwk_address_mode_is_strict(void) {
    return lwk_address_mode() == LWK_ADDRESS_MODE_STRICT;
}
