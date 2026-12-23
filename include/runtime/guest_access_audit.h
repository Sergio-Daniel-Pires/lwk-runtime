#ifndef LWK_RUNTIME_GUEST_ACCESS_AUDIT_H
#define LWK_RUNTIME_GUEST_ACCESS_AUDIT_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/guest_access_audit.c (exported across translation units). */
void log_d49_root_rip(const GPR_SNAPSHOT* regs);
void record_gs_access(const GPR_SNAPSHOT* regs);
void record_gs_derived_access(const GPR_SNAPSHOT* regs, const GPR_SNAPSHOT* after);
void audit_iat_access(uintptr_t rip, const GPR_SNAPSHOT* regs);

#endif /* LWK_RUNTIME_GUEST_ACCESS_AUDIT_H */
