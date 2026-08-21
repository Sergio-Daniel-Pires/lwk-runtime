#ifndef PE_IMPORT_ADDRESS_SPACE_H
#define PE_IMPORT_ADDRESS_SPACE_H

#include "pe/import_registry.h"
#include <stdint.h>

typedef enum {
    LWK_CODE_MAP_IMAGE = 0,
    LWK_CODE_MAP_STUB,
    LWK_CODE_MAP_INVALID,
} lwk_code_map_kind_t;

/* The default remains host for compatibility. guest-lazy virtualizes code
 * identity and translates only when execution reaches the synthetic VA. */
int lwk_import_guest_lazy_enabled(void);
uintptr_t lwk_import_resolve_address(
    const IMPORT_REGISTRY_ENTRY* reg,
    const char* dll_name,
    const char* symbol_name
);
void* lwk_import_host_target(uintptr_t guest_address);
lwk_code_map_kind_t lwk_import_code_kind(uintptr_t guest_address);

#endif
