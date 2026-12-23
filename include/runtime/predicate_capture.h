#ifndef LWK_RUNTIME_PREDICATE_CAPTURE_H
#define LWK_RUNTIME_PREDICATE_CAPTURE_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/predicate_capture.c (exported across translation units). */
extern int g_force_one_predicates;
extern int g_force_zero_predicates;
void capture_raw_predicate_slots(const GPR_SNAPSHOT* regs, uint8_t slots[7]);
extern unsigned g_forced_zero_predicate_count;
extern GPR_SNAPSHOT g_raw_steps[400000];
extern unsigned g_raw_step_count;
extern GPR_SNAPSHOT g_raw_predicates[64];
extern unsigned g_raw_predicate_count;
extern GPR_SNAPSHOT g_raw_after_predicates[1024];
extern unsigned g_raw_after_predicate_count;
extern void* g_gs_page;

#endif /* LWK_RUNTIME_PREDICATE_CAPTURE_H */
