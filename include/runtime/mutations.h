#ifndef LWK_RUNTIME_MUTATIONS_H
#define LWK_RUNTIME_MUTATIONS_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/mutations.c (exported across translation units). */
void parse_reg_at_mutation(void);
void apply_reg_at_mutation(greg_t* raw, uintptr_t rip);
void disarm_mut_reg_at_hwbp(void);
void install_mut_reg_at_hwbp(void);
void apply_bcd_source_mutation(greg_t* raw, uintptr_t rip);
void apply_cookie_jcc_mutation(greg_t* raw, uintptr_t rip);
void trace_local_rcx_chain(const GPR_SNAPSHOT* current);
int is_zero_predicate_rip(uintptr_t rip);
void force_one_predicate(greg_t* raw, uintptr_t rip);

#endif /* LWK_RUNTIME_MUTATIONS_H */
