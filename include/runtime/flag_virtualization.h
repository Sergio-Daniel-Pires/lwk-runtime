#ifndef LWK_RUNTIME_FLAG_VIRTUALIZATION_H
#define LWK_RUNTIME_FLAG_VIRTUALIZATION_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/flag_virtualization.c (exported across translation units). */
int virtualize_popfq(greg_t* raw, const GPR_SNAPSHOT* current);
int virtualize_flags_instruction(greg_t* raw, const GPR_SNAPSHOT* current);

#endif /* LWK_RUNTIME_FLAG_VIRTUALIZATION_H */
