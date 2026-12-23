#ifndef LWK_RUNTIME_STEP_PROFILE_H
#define LWK_RUNTIME_STEP_PROFILE_H

#include "runtime/lwk_runtime_internal.h"

/* Module API for src/runtime/step_profile.c (exported across translation units). */
void step_profile_init(void);
uint64_t step_profile_rdtsc(void);
void step_profile_scope_end(STEP_PROFILE_SCOPE* scope);
void step_profile_report(void);
extern int g_step_profile_enabled;
extern const char* const g_step_profile_names[STEP_PROFILE_COUNT];
extern uint64_t g_step_profile_cycles[STEP_PROFILE_COUNT];
extern uint64_t g_step_profile_calls[STEP_PROFILE_COUNT];
extern uint64_t g_step_profile_samples;
extern uint64_t g_step_profile_steps;

#endif /* LWK_RUNTIME_STEP_PROFILE_H */
