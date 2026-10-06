#ifndef LWK_MODULE_RUNTIME_H
#define LWK_MODULE_RUNTIME_H

#include "nt/kernel_profile.h"
#include "nt/ntdef.h"
#include <stdint.h>

typedef struct _LWK_MODULE_RUNTIME {
    uint64_t module_base;
    uint64_t field_guest_va;
    uint64_t pc_value;
    uint32_t writable_size;
} LWK_MODULE_RUNTIME;

/* Binds the profile-owned mutable field to its registered guest module. */
NTSTATUS lwk_module_runtime_bind_profile(LWK_MODULE_RUNTIME* out);
NTSTATUS lwk_module_runtime_validate(const LWK_MODULE_RUNTIME* runtime);

#endif
