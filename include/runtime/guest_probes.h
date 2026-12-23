#ifndef LWK_RUNTIME_GUEST_PROBES_H
#define LWK_RUNTIME_GUEST_PROBES_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/guest_probes.c (exported across translation units). */
void pop_probe(const char* phase, greg_t* raw, uintptr_t prev_rip);
void stack_store_probe(uintptr_t rip, const GPR_SNAPSHOT* regs);
void prepare_current_instruction(uintptr_t rip, const GPR_SNAPSHOT* regs);

#endif /* LWK_RUNTIME_GUEST_PROBES_H */
